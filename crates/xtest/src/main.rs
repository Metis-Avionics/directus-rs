//! `xtest` — the conformance-harness binary. Invoked as
//! `cargo run -p directus-xtest -- <command>` or the `cargo xtest` alias
//! (`.cargo/config.toml`).
//!
//! Commands:
//! * `matrix [--write]`        — print (or persist) the canonical fixture matrix.
//! * `boot`                    — boot/bootstrap/seed the reference per the runbook.
//! * `capture`                 — golden capture (boot first unless up).
//! * `shadow --rust-url <U>`   — full matrix shadow-diff vs the candidate.
//! * `negative [--rust-url <U>]`— quirk-ledger error-envelope parity suite.
//! * `soak [--secs <N>]`       — duration-bounded capture+diff drift loop.
//!
//! Environment (all optional):
//! * `XTEST_REFERENCE_PORT` (default 8056) + `XTEST_REFERENCE_DIR` (default
//!   /home/mint/directus) + `XTEST_REFERENCE_URL` (default http://127.0.0.1:8056)
//! * `XTEST_SOAK_SECS` (default 10) — soak budget for tests/driver
//! * `ADMIN_EMAIL` / `ADMIN_PASSWORD` — fork bootstrap env (runbook defaults)

use directus_xtest::{
    boot::{BootConfig, ReferenceBoot},
    capture, matrix, negative, shadow, soak,
};
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => {}
        Err(error) => {
            eprintln!("[xtest] {error}");
            std::process::exit(1);
        }
    }
}

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn fixtures_dir() -> PathBuf {
    crate_dir().join("fixtures")
}

fn goldens_dir() -> PathBuf {
    crate_dir().join("goldens")
}

fn reference_url() -> String {
    std::env::var("XTEST_REFERENCE_URL").unwrap_or_else(|_| {
        let port = std::env::var("XTEST_REFERENCE_PORT").unwrap_or_else(|_| "8056".to_owned());
        format!("http://127.0.0.1:{port}")
    })
}

fn arg_value(args: &[String], name: &str) -> Option<String> {
    let pos = args.iter().position(|a| a == name)?;
    args.get(pos + 1).cloned()
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn admin_login(config: &BootConfig) -> String {
    // When the reference was reused (already up), we still need a token.
    let body = serde_json::json!({
        "email": config.admin_email, "password": config.admin_password
    })
    .to_string();
    let response = directus_xtest::http::dispatch(
        reference_url().trim_start_matches("http://"),
        &directus_xtest::http::RequestFrame::post_json("/auth/login", body),
        directus_xtest::http::DEFAULT_TIMEOUT_SECS,
    )
    .map_err(|error| {
        eprintln!("[xtest] {error}");
        std::process::exit(1)
    })
    .unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&response.body)
        .map_err(|error| {
            eprintln!("[xtest] login response not JSON: {error}");
            std::process::exit(1)
        })
        .unwrap();
    parsed
        .get("data")
        .and_then(|data| data.get("access_token"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| {
            eprintln!("[xtest] login response missing data.access_token");
            std::process::exit(1)
        })
        .unwrap()
}

fn run(args: &[String]) -> Result<(), directus_xtest::HarnessError> {
    let Some(command) = args.first() else {
        return Err(directus_xtest::HarnessError::Config(USAGE.to_owned()));
    };
    let rest = &args[1..];
    match command.as_str() {
        "matrix" => {
            if has_flag(rest, "--write") {
                let count = matrix::persist(&fixtures_dir())?;
                println!(
                    "[xtest] matrix persisted: {count} fixtures in {}",
                    fixtures_dir().display()
                );
            } else {
                for fixture in matrix::canonical() {
                    println!(
                        "{:>32}  {} {}",
                        fixture.id,
                        fixture.method,
                        fixture.target()
                    );
                }
            }
            Ok(())
        }
        "boot" => {
            let mut config = BootConfig::from_env()?;
            config.fresh = true;
            if let Some(port) = arg_value(rest, "--port") {
                config.port = port.parse().map_err(|_| {
                    directus_xtest::HarnessError::Config(format!("bad --port {port:?}"))
                })?;
            }
            let boot = ReferenceBoot::start(config)?;
            eprintln!("[xtest] reference up: {}", boot.config.base_url());
            Ok(())
        }
        "capture" => {
            let mut config = BootConfig::from_env()?;
            if let Some(port) = arg_value(rest, "--port") {
                config.port = port.parse().map_err(|_| {
                    directus_xtest::HarnessError::Config(format!("bad --port {port:?}"))
                })?;
            }
            // Fresh boot by default; --keep-alive reuses a running reference.
            config.fresh = !has_flag(rest, "--keep-alive");
            let boot = ReferenceBoot::start(config)?;
            let stats =
                capture::capture_all(&reference_url(), Some(&boot.admin_token), &goldens_dir())?;
            println!(
                "[xtest] capture: {} fixtures → {} goldens; normalizations fired: {:?}",
                stats.0, stats.1, stats.2
            );
            Ok(())
        }
        "shadow" => {
            let rust_url = arg_value(rest, "--rust-url")
                .map(|url| url.trim_start_matches("http://").to_owned());
            let only = arg_value(rest, "--fixture");
            let rows = shadow::run(
                &fixtures_dir(),
                reference_url().trim_start_matches("http://"),
                rust_url.as_deref(),
                Some(&admin_login(&BootConfig::from_env()?)),
                only.as_deref(),
            )?;
            let failing = shadow::report(&rows);
            println!("{}", shadow::report_json(&rows));
            if failing > 0 {
                return Err(directus_xtest::HarnessError::Config(format!(
                    "{failing} shadow fixtures diverged"
                )));
            }
            Ok(())
        }
        "negative" => {
            let rust_url = arg_value(rest, "--rust-url")
                .map(|url| url.trim_start_matches("http://").to_owned());
            let rows = negative::run(
                &fixtures_dir(),
                &goldens_dir(),
                reference_url().trim_start_matches("http://"),
                rust_url.as_deref(),
                Some(&admin_login(&BootConfig::from_env()?)),
            )?;
            let failing = rows.iter().filter(|row| {
                row.replay_matches_golden == Some(false)
                    || row.rust_matches_node == Some(false)
                    || row.observed_status != row.expected_status
                    || !row.errors.is_empty()
            });
            let failures = failing.count();
            println!(
                "[xtest] negative suite: {} cases, {failures} failing",
                rows.len()
            );
            if failures > 0 {
                return Err(directus_xtest::HarnessError::Config(
                    "negative suite has failures".to_owned(),
                ));
            }
            Ok(())
        }
        "soak" => {
            let secs: u64 = arg_value(rest, "--secs")
                .and_then(|v| v.parse().ok())
                .or_else(|| {
                    std::env::var("XTEST_SOAK_SECS")
                        .ok()
                        .and_then(|v| v.parse().ok())
                })
                .unwrap_or(10);
            let mut config = BootConfig::from_env()?;
            config.fresh = false;
            let admin_token = if ReferenceBoot::already_up(&config) {
                Some(admin_login(&config))
            } else {
                None
            };
            let report = soak::run(
                &fixtures_dir(),
                reference_url().trim_start_matches("http://"),
                secs,
                2,
                admin_token.as_deref(),
            )?;
            println!(
                "[xtest] soak: {} iterations × {} fixtures in {}s — drifts {}",
                report.iterations,
                report.fixtures_per_iteration,
                report.elapsed_secs,
                report.drifts
            );
            if let Some(drift) = &report.first_drift {
                eprintln!("[xtest] FIRST DRIFT: {drift}");
            }
            if !report.is_clean() {
                return Err(directus_xtest::HarnessError::Config(
                    "soak observed drift".to_owned(),
                ));
            }
            Ok(())
        }
        other => Err(directus_xtest::HarnessError::Config(format!(
            "unknown command {other:?}\n{USAGE}"
        ))),
    }
}

const USAGE: &str = "usage: xtest <matrix [--write]|boot|capture|shadow --rust-url <base>|negative [--rust-url <base>]|soak [--secs N]>";
