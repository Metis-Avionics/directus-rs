//! E2E router bench — the sealed-ceiling measurement vehicle (plain run).
//!
//! Boots `directus_api::router` in-process over the seeded fixture DB
//! (`mod boot`), serves it on a real socket bound to an ephemeral port, and
//! drives the 56-matrix request shapes (`mod loadgen`) with a raw hyper
//! client at fixed bounded concurrency for a fixed wall clock. Reports req/s
//! and nearest-rank latency percentiles (p50/p95/p99/max) as JSON.
//!
//! This is the PLAIN run: the router exactly as shipped — no sealing
//! machinery, no daf-resilience layer. The SEALED counterpart (every response
//! payload round-tripped through theSealedEntry via thesix/daf-messaging)
//! lives in the standalone bench crate `crates/api/benches-sealed/` behind
//! its `sealed-bench` feature; the committed comparison artifact pairs the
//! two runs under identical shapes, concurrency, and duration.
//!
//! Percentiles ride `directus_xtest::loadgen::percentiles_blocking` — the
//! rayon boundary consumer (spawn_blocking + rayon::scope), so the post-load
//! reduction never parks the async executor.
//!
//! Run: `cargo bench -p directus_api --bench e2e -- --secs 10
//! --concurrency 8 --out crates/api/benches/data/e2e-plain.json`

#[path = "boot.rs"]
mod boot;
#[path = "loadgen.rs"]
mod loadgen;

use std::time::{Duration, Instant};

use http_body_util::BodyExt as _;

// The loadgen's public surface re-exported through one name for this target.
use loadgen::{FullBody, QUANTILES, report_json, run_load, shapes, write_report};

#[derive(Debug)]
struct Args {
    secs: u64,
    concurrency: usize,
    out: Option<String>,
}

fn parse_args(args: &[String]) -> Args {
    let mut secs = 10u64;
    let mut concurrency = 8usize;
    let mut out: Option<String> = None;
    let mut pending: Option<char> = None;

    for arg in args {
        match pending.take() {
            Some('s') => secs = arg.parse().expect("--secs N"),
            Some('c') => concurrency = arg.parse().expect("--concurrency C"),
            Some('o') => out = Some(arg.clone()),
            _ => match arg.as_str() {
                "--secs" => pending = Some('s'),
                "--concurrency" => pending = Some('c'),
                "--out" => pending = Some('o'),
                // cargo bench forwards harness flags (e.g. --bench) into the
                // argv of harness=false bench targets — ignore unknown flags
                // instead of failing the run.
                other => eprintln!("[e2e] ignored argv {other:?}"),
            },
        }
    }

    Args {
        secs,
        concurrency,
        out,
    }
}

async fn run() -> (Args, serde_json::Value) {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help") {
        println!("usage: e2e --secs N --concurrency C --out PATH");
        std::process::exit(0);
    }
    let args = parse_args(&args);

    let (router, admin_token) = boot::seeded_router().await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("ephemeral bind");
    let addr = listener.local_addr().expect("listen addr");

    // Serve with post-load shutdown; the driver owns the wall clock.
    let shutdown = std::sync::Arc::new(tokio::sync::Notify::new());
    let shutdown_task = {
        let shutdown = std::sync::Arc::clone(&shutdown);
        async move {
            shutdown.notified().await;
        }
    };
    let server = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(shutdown_task)
            .await
            .expect("bench server");
    });

    // One ping through the socket before measuring (connection plumbing warm).
    wait_until_pong(addr).await;

    let shapes = shapes();
    let started = Instant::now();
    let deadline = started + Duration::from_secs(args.secs);

    let stats = run_load(addr, &shapes, &admin_token, args.concurrency, deadline).await;
    let measured = started.elapsed().as_secs_f64();

    shutdown.notify_waiters();
    server.abort();

    let samples: Vec<u64> = stats
        .latencies_ns
        .iter()
        .map(|&ns| u64::try_from(ns).unwrap_or(u64::MAX))
        .collect();

    let percentiles =
        directus_xtest::loadgen::percentiles_blocking(samples, QUANTILES.to_vec()).await;

    let mut report = report_json(
        "e2e plain",
        measured,
        args.concurrency,
        &stats,
        [
            percentiles[0],
            percentiles[1],
            percentiles[2],
            percentiles[3],
        ],
    );
    report["mode"] = serde_json::json!("plain");
    report["matrix"] = serde_json::json!("crates/api/tests/goldens/matrix.json (56 shapes)");
    report["auth"] = serde_json::json!("fork-shaped admin session JWT (in-process mint)");
    report["db"] = serde_json::json!("sqlite in-memory, shadow-selftest seed shape");

    (args, report)
}

async fn wait_until_pong(addr: std::net::SocketAddr) {
    for _ in 0..200 {
        if let Ok(Some(mut send)) =
            tokio::time::timeout(Duration::from_millis(250), try_connect(addr)).await
        {
            let request = hyper::Request::builder()
                .method(hyper::http::Method::GET)
                .uri(hyper::Uri::from_static("http://bench/server/ping"))
                .header("host", "bench")
                .body(FullBody::new(hyper::body::Bytes::new()))
                .expect("ping request");
            if let Ok(response) = send.send_request(request).await {
                let _ = response.into_body().collect().await;
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("bench server never answered /server/ping");
}

async fn try_connect(
    addr: std::net::SocketAddr,
) -> Option<hyper::client::conn::http1::SendRequest<FullBody>> {
    let stream = tokio::net::TcpStream::connect(addr).await.ok()?;
    stream.set_nodelay(true).ok();
    let (send, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .ok()?;
    tokio::task::spawn(async move {
        let _ = connection.await;
    });
    Some(send)
}

fn main() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("e2e bench runtime");

    let (args, report) = runtime.block_on(run());

    println!("{}", serde_json::to_string_pretty(&report).expect("report"));
    if let Some(out) = args.out {
        // Artifact writes happen ONLY when the caller asks for one (--out):
        // the default bench run touches no files — the gate stays hermetic.
        write_report(std::path::Path::new(&out), &report);
    }
}
