//! RSS capture harness — the Node/Rust memory-baseline sampler (perf wave).
//!
//! Samples `/proc/<pid>/status` (VmRSS, VmHWM, Threads) at a fixed interval
//! while the 56-matrix load shapes run through the SAME loadgen driver the
//! E2E bench uses (`mod loadgen`) at bounded concurrency — identical load
//! shapes on both sides, the demonstrative-comparison posture the perf
//! domain demands.
//!
//! Targets:
//! * the Node fork (reference clone `/home/mint/directus`, sqlite profile,
//!   port 8066 per the port map — :8055 program instance and :8060 capture
//!   instance are owned elsewhere), pid resolved from the listening socket;
//! * the Rust api process (`directus_api` release build, port 8067 by
//!   convention), pid resolved the same way.
//!
//! The sampler is target-agnostic: it only needs `--port` (and resolves the
//! pid there, or takes `--pid` directly). Output: one JSON artifact with the
//! RSS sample table + the load summary (req/s, latency percentiles).
//!
//! Run: `cargo bench -p directus_api --bench rss_capture -- --port 8066
//! --secs 45 --label node --out crates/api/benches/data/node-rss-baseline.json`

#[path = "loadgen.rs"]
mod loadgen;

use loadgen::{QUANTILES, report_json, run_load, shapes, write_report};
use std::process::Command;
use std::time::{Duration, Instant};

struct Args {
    port: u16,
    pid: Option<String>,
    secs: u64,
    interval_ms: u64,
    label: String,
    token: String,
    concurrency: usize,
    out: Option<String>,
}

fn parse_args(args: &[String]) -> Args {
    let mut pending: Option<char> = None;
    let mut out = Args {
        port: 8066,
        pid: None,
        secs: 45,
        interval_ms: 250,
        label: "node".to_owned(),
        token: String::new(),
        concurrency: 8,
        out: None,
    };

    for arg in args {
        match pending.take() {
            Some('p') => out.port = arg.parse().expect("--port P"),
            Some('i') => out.pid = Some(arg.clone()),
            Some('s') => out.secs = arg.parse().expect("--secs N"),
            Some('v') => out.interval_ms = arg.parse().expect("--interval-ms MS"),
            Some('l') => out.label = arg.clone(),
            Some('t') => out.token = arg.clone(),
            Some('c') => out.concurrency = arg.parse().expect("--concurrency C"),
            Some('o') => out.out = Some(arg.clone()),
            _ => match arg.as_str() {
                "--port" => pending = Some('p'),
                "--pid" => pending = Some('i'),
                "--secs" => pending = Some('s'),
                "--interval-ms" => pending = Some('v'),
                "--label" => pending = Some('l'),
                "--token" => pending = Some('t'),
                "--concurrency" => pending = Some('c'),
                "--out" => pending = Some('o'),
                // cargo bench forwards harness flags (e.g. --bench) into the
                // argv of harness=false bench targets — ignore unknown flags
                // loudly instead of failing the run.
                other => eprintln!("[rss_capture] ignored argv {other:?}"),
            },
        }
    }

    out
}

/// Resolve the pid of the process listening on `port` via `ss -ltnpH` (same
/// user's processes list their pids without root).
fn resolve_pid(port: u16) -> u32 {
    let output = Command::new("ss")
        .args(["-ltnpH", "--no-header"])
        .env_clear()
        .output()
        .expect("ss runnable");
    let stdout = String::from_utf8_lossy(&output.stdout);

    let needle = format!(":{port} ");
    for line in stdout.lines() {
        if !line.contains(&needle) {
            continue;
        }
        // Format: RECV-Q SEND-Q LOCAL FOREIGN PROCESS ("users:(("node",pid=123,fd=22))")
        if let Some(pid_at) = line.find("pid=") {
            let digits: String = line[pid_at + 4..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            if let Ok(pid) = digits.parse::<u32>() {
                return pid;
            }
        }
    }

    panic!("no process listening on :{port} (boot the target first)");
}

/// One /proc/<pid>/status sample: (VmRSS kB, VmHWM kB, Threads).
fn sample_status(pid: u32) -> Option<(u64, u64, u64)> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let field = |name: &str| -> Option<u64> {
        raw.lines()
            .find(|line| line.starts_with(name))
            .and_then(|line| line.split(':').nth(1))
            .and_then(|value| {
                value
                    .trim()
                    .trim_end_matches(" kB")
                    .trim()
                    .parse::<u64>()
                    .ok()
            })
    };

    Some((field("VmRSS")?, field("VmHWM")?, field("Threads")?))
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let args = parse_args(&std::env::args().skip(1).collect::<Vec<_>>());

    let pid = match &args.pid {
        Some(raw) => raw.parse::<u32>().expect("--pid N"),
        None => resolve_pid(args.port),
    };

    addr_of_port(args.port)
        .await
        .expect("target reachable before load (bind it first)");

    let shapes = shapes();
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], args.port));

    // Load driver: same worker/wire posture as the e2e bench.
    let deadline = Instant::now() + Duration::from_secs(args.secs);
    let load = tokio::spawn({
        let shapes = shapes.clone();
        let token = args.token.clone();
        async move { run_load(addr, &shapes, &token, args.concurrency, deadline).await }
    });

    // Sampler: fixed interval for exactly the load window.
    let started = Instant::now();
    let mut samples: Vec<(u128, u64, u64, u64)> = Vec::new();
    while Instant::now() < deadline {
        if let Some((rss, hwm, threads)) = sample_status(pid) {
            samples.push((started.elapsed().as_millis(), rss, hwm, threads));
        } else {
            break; // process exited under load — record what we got
        }
        tokio::time::sleep(Duration::from_millis(args.interval_ms)).await;
    }
    let measured = started.elapsed().as_secs_f64();

    let stats = load.await.expect("load driver joins");

    let latencies = directus_xtest::loadgen::percentiles_blocking(
        stats
            .latencies_ns
            .iter()
            .map(|&ns| u64::try_from(ns).unwrap_or(u64::MAX))
            .collect(),
        QUANTILES.to_vec(),
    )
    .await;

    let rss_values: Vec<u64> = samples.iter().map(|&(_, rss, _, _)| rss).collect();
    let rss_summary = directus_xtest::loadgen::percentiles(&rss_values, &[0.0, 0.5, 1.0]);

    let mut report = report_json(
        args.label.as_str(),
        measured,
        args.concurrency,
        &stats,
        [latencies[0], latencies[1], latencies[2], latencies[3]],
    );
    report["rss"] = serde_json::json!({
        "pid": pid,
        "interval_ms": args.interval_ms,
        "sample_count": samples.len(),
        "min_kb": rss_summary[0],
        "median_kb": rss_summary[1],
        "max_kb": rss_summary[2],
        "hwm_kb": samples.last().map(|&(_, _, hwm, _)| hwm).unwrap_or(0),
        "threads_final": samples.last().map(|&(_, _, _, t)| t).unwrap_or(0),
        "samples": samples
            .iter()
            .map(|&(t, rss, hwm, threads)| serde_json::json!({
                "t_ms": t, "rss_kb": rss, "hwm_kb": hwm, "threads": threads,
            }))
            .collect::<Vec<_>>(),
    });
    report["shapes"] = serde_json::json!(
        "crates/api/tests/goldens/matrix.json (56 shapes) — identical driver, bounded concurrency"
    );

    println!("{}", serde_json::to_string_pretty(&report).expect("report"));
    if let Some(out) = args.out {
        write_report(std::path::Path::new(&out), &report);
    }
}

/// TCP check that the target answers before the load window starts.
async fn addr_of_port(port: u16) -> Option<()> {
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return Some(());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    None
}
