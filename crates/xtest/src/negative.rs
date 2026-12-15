//! Negative-mode runner — the quirk-ledger error cases, asserting BYTE parity
//! of the error envelopes:
//!
//! * FORBIDDEN / 403 shapes: `/server/health` anonymous, `directus_users` via
//!   the items route (admin), items anonymous, m2m through-filter (admin);
//! * ROUTE_NOT_FOUND / 404 shape: the REMOVED `POST /items/:collection/query`;
//! * meta-restriction 400 shape: `?meta=count` → INVALID_QUERY;
//! * aggregate 500 shape: `aggregate[sum][views]` → INTERNAL_SERVER_ERROR
//!   (fork bug, replicated byte-exact, stack normalized away);
//! * auth 401: invalid bearer token → INVALID_CREDENTIALS.
//!
//! Two verdicts per negative fixture, both loud:
//! 1. REPLAY DRIFT — Node must still reproduce its committed golden bytes
//!    (catches reference upgrades silently changing error shapes);
//! 2. PARITY — Rust must produce the identical normalized bytes (shadow mode
//!    when a candidate is configured).

use crate::capture::{self, Golden, error_code};
use crate::diff::{self, Verdict};
use crate::error::{HarnessError, HarnessResult};
use crate::fixture::{Fixture, load_fixtures};
use std::path::Path;

/// A negative case result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegativeRow {
    /// The fixture's id.
    pub fixture_id: String,
    /// The error status the fixture declares.
    pub expected_status: u16,
    /// The error wire code the fixture declares.
    pub expected_code: String,
    /// Observed status from the live replay (0 = dispatch failed).
    pub observed_status: u16,
    /// REPLAY DRIFT verdict: live Node vs committed golden, byte parity.
    pub replay_matches_golden: Option<bool>,
    /// PARITY verdict: rust vs node normalized bytes (no candidate → None).
    pub rust_matches_node: Option<bool>,
    /// Typed failures during the replay, surfaced verbatim.
    pub errors: Vec<String>,
}

/// Identify the negative subset: fixtures declaring an ERROR expectation
/// (status ≥ 400). Fixtures may also declare positive expectations (e.g.
/// `ping_anonymous` → 200) — those are cross-checked against goldens by
/// `tests/contract.rs`, not here.
fn is_negative(fixture: &Fixture) -> bool {
    fixture
        .expect
        .as_ref()
        .is_some_and(|expect| expect.status >= 400)
}

/// Run the negative suite. Fails loud when the negative matrix is empty (the
/// suite guards the four envelope shapes; an empty suite is a broken matrix,
/// not a pass).
pub fn run(
    fixtures_dir: &Path,
    goldens_dir: &Path,
    node_addr: &str,
    rust_addr: Option<&str>,
    admin_token: Option<&str>,
) -> HarnessResult<Vec<NegativeRow>> {
    let fixtures = load_fixtures(fixtures_dir)?;
    let negatives: Vec<&Fixture> = fixtures.iter().filter(|f| is_negative(f)).collect();
    if negatives.is_empty() {
        return Err(HarnessError::Layout {
            message: "no negative fixtures (none declares an expect) — broken matrix".to_owned(),
        });
    }
    let mut rows = Vec::new();
    for fixture in negatives {
        rows.push(run_one(
            fixture,
            goldens_dir,
            node_addr,
            rust_addr,
            admin_token,
        )?);
    }
    rows.sort_by(|a, b| a.fixture_id.cmp(&b.fixture_id));
    Ok(rows)
}

/// Run one negative fixture: replay drift + candidate parity.
pub fn run_one(
    fixture: &Fixture,
    goldens_dir: &Path,
    node_addr: &str,
    rust_addr: Option<&str>,
    admin_token: Option<&str>,
) -> HarnessResult<NegativeRow> {
    let expect = fixture
        .expect
        .as_ref()
        .ok_or_else(|| HarnessError::Fixture {
            fixture: fixture.id.clone(),
            message: "negative runner reached a fixture without an expectation".to_owned(),
        })?;
    let expected_code = expect.code.clone().ok_or_else(|| HarnessError::Fixture {
        fixture: fixture.id.clone(),
        message: "negative fixture must declare expect.code".to_owned(),
    })?;

    let mut errors = Vec::new();
    let live = capture::capture_one(fixture, node_addr, admin_token);
    let golden = Golden::load(&goldens_dir.join(format!("{}.json", fixture.id)));

    let replay_matches_golden = match (&live, &golden) {
        (Ok(live), Ok(golden)) => {
            let verdict = diff::diff(
                &golden.captured(),
                &crate::diff::Captured {
                    status: live.status,
                    headers: live.headers.clone(),
                    body: live.body.clone(),
                },
            );
            match verdict {
                Verdict::Equal => Some(true),
                Verdict::Diverged(divs) => {
                    errors.push(format!(
                        "REPLAY DRIFT against committed golden — first divergence: {}",
                        diff::report_line(&fixture.id, &Verdict::Diverged(divs.clone()))
                    ));
                    Some(false)
                }
            }
        }
        (Err(error), _) | (_, Err(error)) => {
            errors.push(format!("replay: {error}"));
            None
        }
    };

    // Expectation cross-check (status + code) against the LIVE replay.
    if let Ok(live) = &live {
        if live.status != expect.status {
            errors.push(format!(
                "expectation drift: expect.status={} but reference answered {}",
                expect.status, live.status
            ));
        }
        match error_code(&live.body) {
            Some(observed_code) if observed_code == expected_code => {}
            other => errors.push(format!(
                "expectation drift: expect.code={expected_code} but errors[0].extensions.code={other:?}"
            )),
        }
    }

    let rust_matches_node = match rust_addr {
        None => None,
        Some(addr) => match capture::capture_one(fixture, addr, admin_token) {
            Ok(rust) => {
                let oracle = crate::diff::Captured {
                    status: live.as_ref().map(|c| c.status).unwrap_or(0),
                    headers: live.as_ref().map(|c| c.headers.clone()).unwrap_or_default(),
                    body: live.as_ref().map(|c| c.body.clone()).unwrap_or_default(),
                };
                Some(
                    match diff::diff(
                        &oracle,
                        &crate::diff::Captured {
                            status: rust.status,
                            headers: rust.headers.clone(),
                            body: rust.body.clone(),
                        },
                    ) {
                        Verdict::Equal => true,
                        Verdict::Diverged(divs) => {
                            errors.push(format!(
                                "PARITY divergence — {}",
                                diff::report_line(&fixture.id, &Verdict::Diverged(divs.clone()))
                            ));
                            false
                        }
                    },
                )
            }
            Err(error) => {
                errors.push(format!("rust: {error}"));
                None
            }
        },
    };

    let observed_status = live.as_ref().map(|c| c.status).unwrap_or(0);
    let ok = replay_matches_golden == Some(true)
        && rust_matches_node != Some(false)
        && observed_status == expect.status;
    println!(
        "{}  {:<37} expect {} {} replay-parity={} rust-parity={}",
        if ok { "PASS " } else { "FAIL " },
        fixture.id,
        expect.status,
        expected_code,
        replay_matches_golden.unwrap_or(false),
        rust_matches_node
            .map(|m| m.to_string())
            .unwrap_or_else(|| "n/a".to_owned()),
    );
    Ok(NegativeRow {
        fixture_id: fixture.id.clone(),
        expected_status: expect.status,
        expected_code,
        observed_status,
        replay_matches_golden,
        rust_matches_node,
        errors,
    })
}
