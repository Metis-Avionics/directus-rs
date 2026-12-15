//! Soak — the duration-bounded repetition driver.
//!
//! Mandate: soak testing asserts no drift while nothing intentional changed.
//! The soak loop re-captures the committed fixture set N times over a wall-clock
//! budget and diffs every iteration against the FIRST capture's node bytes.
//! Drift on identical fixtures against the same reference = a nondeterministic
//! reference (fixture-data-dependent ids, timestamps leaking into bodies,
//! unstable operator ordering) — a conformance problem in disguise, and exactly
//! what a soak is for.
//!
//! Default OFF in `cargo xtask ci` (machine load is shared); driven via
//! `cargo xtask soak --secs <budget>` or `cargo run -p directus-xtest -- soak`.
//! The xtest test battery has the env-gated variant (`tests/soak.rs`).

use crate::capture::{self, CapturedFixture};
use crate::error::HarnessResult;
use crate::fixture::load_fixtures;
use std::path::Path;
use std::time::{Duration, Instant};

/// Soak report: per-iteration first-drift (if any) + totals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoakReport {
    /// Completed capture+diff iterations within the budget.
    pub iterations: usize,
    /// Fixtures compared per iteration.
    pub fixtures_per_iteration: usize,
    /// Total divergences observed across the run (drift detector).
    pub drifts: usize,
    /// Wall-clock consumed (seconds).
    pub elapsed_secs: u64,
    /// First drift report, if any (fixture id + divergence line).
    pub first_drift: Option<String>,
}

impl SoakReport {
    /// A soak passes when no iteration drifted.
    pub fn is_clean(&self) -> bool {
        self.drifts == 0
    }
}

/// Loop capture+diff against `node_addr` for at most `budget_secs`, at least
/// `min_iterations` times (default 2: one baseline + one check), failing on the
/// first observed drift with the offending bytes.
pub fn run(
    matrix_dir: &Path,
    node_addr: &str,
    budget_secs: u64,
    min_iterations: usize,
    admin_token: Option<&str>,
) -> HarnessResult<SoakReport> {
    let started = Instant::now();
    let budget = Duration::from_secs(budget_secs);
    let fixtures = load_fixtures(matrix_dir)?;
    let mut iterations = 0;
    let mut drifts = 0;
    let mut first_drift: Option<String> = None;
    let mut baseline: Vec<CapturedFixture> = Vec::new();

    loop {
        let is_baseline = iterations == 0;
        let mut this_iter: Vec<CapturedFixture> = Vec::with_capacity(fixtures.len());
        for fixture in &fixtures {
            this_iter.push(capture::capture_one(fixture, node_addr, admin_token)?);
        }
        if is_baseline {
            baseline = this_iter;
        } else {
            for (baseline, live) in baseline.iter().zip(this_iter.iter()) {
                let verdict = crate::diff::diff(
                    &crate::diff::Captured {
                        status: baseline.status,
                        headers: baseline.headers.clone(),
                        body: baseline.body.clone(),
                    },
                    &crate::diff::Captured {
                        status: live.status,
                        headers: live.headers.clone(),
                        body: live.body.clone(),
                    },
                );
                if let crate::diff::Verdict::Diverged(_) = verdict {
                    drifts += 1;
                    if first_drift.is_none() {
                        first_drift = Some(format!(
                            "iteration {iterations}: {} — {}",
                            live.fixture_id,
                            crate::diff::report_line(&live.fixture_id, &verdict)
                        ));
                    }
                    break;
                }
            }
        }
        iterations += 1;
        if drifts > 0 {
            break; // one drift is a loud failure; report it immediately
        }
        if iterations >= min_iterations.max(2) && started.elapsed() >= budget {
            break;
        }
        if started.elapsed() > Duration::from_secs(budget_secs.saturating_mul(4)) {
            // Hard backstop: never soak forever on a slow-but-clean machine.
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    Ok(SoakReport {
        iterations,
        fixtures_per_iteration: fixtures.len(),
        drifts,
        elapsed_secs: started.elapsed().as_secs(),
        first_drift,
    })
}
