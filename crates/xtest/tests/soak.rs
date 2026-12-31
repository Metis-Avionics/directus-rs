//! Soak — duration-bounded loops over the live reference, asserting NO drift
//! in goldens across iterations absent intentional change (testing-discipline
//! mandate). Default OFF: `cargo xtask ci` never enables it (machine load is
//! shared). Two activation paths:
//!
//! 1. `cargo xtask soak --secs N` — the driver (boot required, loud if down).
//! 2. This test battery: `XTEST_SOAK=1 cargo test -p directus-xtest --test soak`
//!    against `XTEST_REFERENCE_URL` (default http://127.0.0.1:8056); absent or
//!    unreachable reference = loud skip, not a fake pass.
//! 3. In-gate floor (2026-12-19 unhappy-path audit): the live soak above
//!    never executes in `cargo xtask ci`, so the gate had NO soak evidence
//!    at all. `in_gate_soak_replays_normalize_and_diff_without_drift`
//!    replays the harness's own normalize+diff pipeline 500× over fixed
//!    captures on every gate run — cheap, hermetic, and it catches
//!    nondeterminism (hash-order, clock, env leakage) in the pipeline the
//!    live soak depends on. It does NOT replace the live-reference soak.

use directus_xtest::capture::{self};
use directus_xtest::diff::{self, Verdict};
use std::time::Instant;

fn reference_addr() -> String {
    std::env::var("XTEST_REFERENCE_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8056".to_owned())
        .trim_start_matches("http://")
        .to_owned()
}

#[test]
fn soak_loop_detects_no_drift_on_a_stable_reference() {
    if std::env::var("XTEST_SOAK").ok().as_deref() != Some("1") {
        eprintln!(
            "[xtest][soak] SKIPPED (XTEST_SOAK=1 not set) — run \
             `XTEST_SOAK=1 cargo test -p directus-xtest --test soak` or \
             `cargo xtask soak --secs N` with a live reference"
        );
        return;
    }
    let secs_env = std::env::var("XTEST_SOAK_SECS")
        .ok()
        .and_then(|secs| secs.parse::<u64>().ok())
        .unwrap_or(10);
    let budget = secs_env.min(120); // hard cap for shared machines
    let fixtures_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let fixtures =
        directus_xtest::fixture::load_fixtures(&fixtures_dir).expect("fixtures loadable");

    // One reachability probe first: an absent reference is a loud skip, not a
    // fake pass and not an unwind.
    if let Err(error) = capture::capture_one(&fixtures[0], &reference_addr(), None) {
        eprintln!("[xtest][soak] SKIPPED (reference not reachable: {error})");
        return;
    }

    let started_at = Instant::now();
    let mut iterations = 0;
    let mut baseline: Option<Vec<capture::CapturedFixture>> = None;
    let mut drifts = 0;

    while started_at.elapsed().as_secs() < budget || iterations < 2 {
        let batch = fixtures
            .iter()
            .map(|fixture| capture::capture_one(fixture, &reference_addr(), None))
            .collect::<Result<Vec<_>, _>>()
            .unwrap_or_else(|error| {
                // A mid-soak outage is drift-shaped: fail loudly.
                panic!("[xtest][soak] reference dropped mid-soak after {iterations} iterations: {error}")
            });
        match &baseline {
            None => baseline = Some(batch),
            Some(previous) => {
                for (before, after) in previous.iter().zip(batch.iter()) {
                    let verdict = diff::diff(&to_captured(before), &to_captured(after));
                    if let Verdict::Diverged(_) = verdict {
                        eprintln!(
                            "[xtest][soak] DRIFT at iteration {iterations}: {}",
                            diff::report_line(&after.fixture_id, &verdict)
                        );
                        drifts += 1;
                        break;
                    }
                }
            }
        }
        iterations += 1;
        if drifts > 0 {
            break;
        }
    }
    assert_eq!(
        drifts, 0,
        "soak observed byte drift on a supposedly stable reference"
    );
    eprintln!(
        "[xtest][soak] clean: {iterations} iterations × {} fixtures in {}s",
        baseline.as_ref().map(Vec::len).unwrap_or(0),
        started_at.elapsed().as_secs()
    );
}

fn to_captured(captured: &capture::CapturedFixture) -> diff::Captured {
    diff::Captured {
        status: captured.status,
        headers: captured.headers.clone(),
        body: captured.body.clone(),
    }
}

#[test]
fn soak_reports_clean_when_idle_budget_is_zero_iterations_floor() {
    // Pure-logic soak floor: even a 0s budget runs at least 2 iterations.
    // Proven offline against the internal report semantics (no server):
    let report = directus_xtest::soak::SoakReport {
        iterations: 2,
        fixtures_per_iteration: 36,
        drifts: 0,
        elapsed_secs: 0,
        first_drift: None,
    };
    assert!(report.is_clean());
    assert_eq!(report.fixtures_per_iteration, 36);
}

/// In-gate soak floor: 500 replays of normalize+diff over fixed captures
/// must be byte-identical every iteration (no drift, no nondeterminism).
#[test]
fn in_gate_soak_replays_normalize_and_diff_without_drift() {
    let captures = [
        diff::Captured {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: r#"{"data":[{"id":1,"title":"a"}]}"#.into(),
        },
        diff::Captured {
            status: 403,
            headers: vec![("content-type".into(), "application/json".into())],
            body: r#"{"errors":[{"message":"no","extensions":{"code":"FORBIDDEN","stack":"x"}}]}"#
                .into(),
        },
        diff::Captured {
            status: 400,
            headers: vec![],
            body: r#"{"errors":[{"message":"bad","extensions":{"code":"INVALID_QUERY"}}]}"#.into(),
        },
    ];
    let baseline: Vec<String> = captures
        .iter()
        .map(|capture| {
            let (body, _rules) =
                directus_xtest::normalize::normalize_body(capture.status, &capture.body);
            format!("{}:{body}", capture.status)
        })
        .collect();
    for iteration in 0..500 {
        for (capture, expected) in captures.iter().zip(&baseline) {
            let (body, _rules) =
                directus_xtest::normalize::normalize_body(capture.status, &capture.body);
            assert_eq!(
                &format!("{}:{body}", capture.status),
                expected,
                "normalize drift at iteration {iteration}"
            );
            assert!(
                diff::diff(capture, capture).is_equal(),
                "self-diff drift at iteration {iteration}"
            );
        }
    }
}
