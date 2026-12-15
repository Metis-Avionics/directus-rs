//! Shadow-diff — dispatch the identical fixture to Node AND Rust and report
//! every byte divergence (status → selected headers → body).
//!
//! Dispatches run SEQUENTIALLY (not concurrently): the reference is a single
//! sqlite dev instance and the candidate is a stranger — determinism beats a
//! latency win. Report ORDER, though, is completion-order independent by
//! construction: results are merged sorted by fixture id (the property
//! `tests/loom.rs` models under adversarial scheduling).
//!
//! The two sides run the SAME normalizer (`normalize::`), so a route only
//! diverges when the bytes genuinely differ — ambient NODE_ENV stack content
//! must not (and does not) create noise (see lib.rs normalization rules).

use crate::capture::{self, CapturedFixture};
use crate::diff::{self, Verdict};
use crate::error::{HarnessError, HarnessResult};
use crate::fixture::load_fixtures;
use std::path::Path;

/// One fixture's shadow comparison result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowRow {
    /// The fixture's id.
    pub fixture_id: String,
    /// The surface the fixture rides (fixture's declared lane).
    pub surface: String,
    /// Node's normalized status/body size for the report line.
    pub node_status: u16,
    /// The oracle (Node) capture — kept for offense excerpts.
    pub node: Option<CapturedFixture>,
    /// The candidate (Rust) capture — kept for offense excerpts.
    pub rust: Option<CapturedFixture>,
    /// Typed dispatch errors, surfaced verbatim (never swallowed).
    pub errors: Vec<String>,
    /// Divergence verdict (None when either side failed to dispatch).
    pub verdict: Option<Verdict>,
}

/// Run the full matrix as a shadow-diff.
///
/// * `node_addr` — reference base `host:port`.
/// * `rust_addr` — candidate base (may be absent: rows then carry a loud error
///   and the caller fails; a candidate that does not exist is not "equal").
#[allow(clippy::too_many_arguments)]
pub fn run(
    matrix_dir: &Path,
    node_addr: &str,
    rust_addr: Option<&str>,
    admin_token: Option<&str>,
    only_fixture: Option<&str>,
) -> HarnessResult<Vec<ShadowRow>> {
    let mut fixtures = load_fixtures(matrix_dir)?;
    if let Some(only) = only_fixture {
        fixtures.retain(|fixture| fixture.id == only);
        if fixtures.is_empty() {
            return Err(HarnessError::Fixture {
                fixture: only.to_owned(),
                message: "no fixture with this id in the matrix".to_owned(),
            });
        }
    }
    let mut rows: Vec<ShadowRow> = Vec::with_capacity(fixtures.len());
    for fixture in &fixtures {
        let row = diff_one(fixture, node_addr, rust_addr, admin_token);
        rows.push(row);
    }
    // Completion-order independence: stable sort by id, always.
    rows.sort_by(|a, b| a.fixture_id.cmp(&b.fixture_id));
    Ok(rows)
}

/// Shadow one fixture against both bases.
pub fn diff_one(
    fixture: &crate::fixture::Fixture,
    node_addr: &str,
    rust_addr: Option<&str>,
    admin_token: Option<&str>,
) -> ShadowRow {
    let mut errors = Vec::new();
    let node = capture::capture_one(fixture, node_addr, admin_token);
    let rust = match rust_addr {
        Some(addr) => capture::capture_one(fixture, addr, admin_token),
        None => Err(HarnessError::Config(
            "--rust-url is required for a shadow run (a missing candidate is not equality)"
                .to_owned(),
        )),
    };
    let node = match node {
        Ok(captured) => Some(captured),
        Err(error) => {
            errors.push(format!("node: {error}"));
            None
        }
    };
    let rust = match rust {
        Ok(captured) => Some(captured),
        Err(error) => {
            errors.push(format!("rust: {error}"));
            None
        }
    };
    let verdict = match (&node, &rust) {
        (Some(node), Some(rust)) => {
            let oracle = crate::diff::Captured {
                status: node.status,
                headers: node.headers.clone(),
                body: node.body.clone(),
            };
            let candidate = crate::diff::Captured {
                status: rust.status,
                headers: rust.headers.clone(),
                body: rust.body.clone(),
            };
            Some(diff::diff(&oracle, &candidate))
        }
        _ => None,
    };
    ShadowRow {
        fixture_id: fixture.id.clone(),
        surface: fixture.surface.clone(),
        node_status: node.as_ref().map(|c| c.status).unwrap_or(0),
        node,
        rust,
        errors,
        verdict,
    }
}

/// Human/gate-log report; returns the number of failing rows.
pub fn report(rows: &[ShadowRow]) -> usize {
    let mut failing = 0;
    for row in rows {
        if !row.errors.is_empty() {
            for error in &row.errors {
                eprintln!("ERROR {} — {error}", row.fixture_id);
            }
        }
        match &row.verdict {
            Some(Verdict::Equal) => println!("PASS  {:<37} {}", row.fixture_id, row.node_status),
            Some(verdict) => {
                failing += 1;
                println!("{}", diff::report_line(&row.fixture_id, verdict));
            }
            None => {
                failing += 1;
                println!("ERROR {}", row.fixture_id);
            }
        }
    }
    let passed = rows
        .iter()
        .filter(|row| row.verdict.as_ref().is_some_and(Verdict::is_equal))
        .count();
    println!(
        "[xtest] shadow-diff: {passed} equal / {failing} not-equal across {} fixtures",
        rows.len()
    );
    failing
}

/// Machine-readable report (JSON array) for CI artifacts.
pub fn report_json(rows: &[ShadowRow]) -> String {
    let items: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            serde_json::json!({
                "fixture_id": row.fixture_id,
                "surface": row.surface,
                "node_status": row.node_status,
                "errors": row.errors,
                "verdict": match &row.verdict {
                    Some(Verdict::Equal) => serde_json::json!("equal"),
                    Some(Verdict::Diverged(divs)) => serde_json::json!(divs),
                    None => serde_json::json!("dispatch-failed"),
                },
            })
        })
        .collect();
    serde_json::to_string_pretty(&serde_json::Value::Array(items))
        .unwrap_or_else(|_| "[]".to_owned())
}
