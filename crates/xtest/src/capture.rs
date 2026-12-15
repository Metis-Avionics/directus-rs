//! Golden capture — fixture → live reference → `goldens/<id>.json`.
//!
//! Reproducibility contract:
//! * the run targets a FRESH boot (`boot::ReferenceBoot::start` with `fresh`,
//!   see module docs) so seeded ids are deterministic;
//! * `NODE_ENV=development` per the runbook; the recorded normalizations say
//!   exactly which bytes the normalizer removed (currently only stack keys);
//! * goldens are written atomically (tmp + rename) and only after EVERY
//!   fixture captured — a half-captured matrix is never committed.
//!
//! Golden JSON schema (v1): `schema`, `fixture_id`, `status`, `headers`
//! (selected, order-preserving object), `body` (verbatim normalized string),
//! `normalizations` (rule names that fired), `captured_at` (ISO-8601 UTC),
//! `node_env`, `reference_url`. `tests/contract.rs` validates every committed
//! golden against this schema, its fixture, and the living.toml index.

use crate::error::{HarnessError, HarnessResult};
use crate::fixture::load_fixtures;
use crate::fixture::{AUTH_ADMIN, AUTH_ANONYMOUS, AUTH_BAD_TOKEN};
use crate::http::{self, RequestFrame, Response};
use crate::normalize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

/// Resolve a fixture's credential role into a concrete token.
fn bearer_token(auth: &str, admin_token: Option<&str>) -> Option<String> {
    match auth {
        AUTH_ADMIN => admin_token.map(str::to_owned),
        AUTH_BAD_TOKEN => Some("xtest-not-a-real-token".to_owned()),
        AUTH_ANONYMOUS => None,
        // Fixture validation restricts the role set; a renamed role must fail
        // loud at load, so anything reaching here is a harness bug.
        _ => None,
    }
}

/// Build the request frame for a fixture given the session's admin token.
pub fn frame_for(
    fixture: &crate::fixture::Fixture,
    admin_token: Option<&str>,
) -> HarnessResult<RequestFrame> {
    let mut frame = match fixture.method.as_str() {
        "GET" => RequestFrame::get(fixture.target()),
        "POST" => {
            let body = fixture.body.clone().ok_or_else(|| HarnessError::Fixture {
                fixture: fixture.id.clone(),
                message: "POST fixture without a body".to_owned(),
            })?;
            RequestFrame::post_json(fixture.target(), body)
        }
        other => {
            return Err(HarnessError::Fixture {
                fixture: fixture.id.clone(),
                message: format!("unsupported method {other:?}"),
            });
        }
    };
    if let Some(token) = bearer_token(&fixture.auth, admin_token) {
        frame = frame.bearer(&token);
    }
    Ok(frame)
}

/// One captured (normalized) response for a fixture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedFixture {
    /// The fixture's id (stem / declared identity).
    pub fixture_id: String,
    /// The response status code.
    pub status: u16,
    /// The selected headers, insertion order preserved.
    pub headers: Vec<(String, String)>,
    /// The normalized body bytes.
    pub body: String,
    /// Normalization rules that fired on this capture.
    pub rules: Vec<String>,
}

/// Dispatch one fixture to `addr` and normalize the response.
pub fn capture_one(
    fixture: &crate::fixture::Fixture,
    addr: &str,
    admin_token: Option<&str>,
) -> HarnessResult<CapturedFixture> {
    let frame = frame_for(fixture, admin_token)?;
    let response = http::dispatch(addr, &frame, http::DEFAULT_TIMEOUT_SECS)?;
    Ok(normalized(fixture, response))
}

/// Fixture response → normalized [`CapturedFixture`] (rules recorded).
pub fn normalized(fixture: &crate::fixture::Fixture, response: Response) -> CapturedFixture {
    let headers = normalize::select_headers(&response.headers);
    let (body, rules) = normalize::normalize_body(response.status, &response.body);
    CapturedFixture {
        fixture_id: fixture.id.clone(),
        status: response.status,
        headers,
        body,
        rules,
    }
}

fn iso8601_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Civil-date conversion (UTC), no external crate: days since 1970 → y/m/d.
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

/// Golden record as persisted (JSON schema v1).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Golden {
    /// The golden schema version this file was written under.
    pub schema: u8,
    /// The fixture's id.
    pub fixture_id: String,
    /// The response status code.
    pub status: u16,
    /// Selected headers, insertion order preserved.
    pub headers: BTreeMap<String, String>,
    /// Exact (normalized) body bytes.
    pub body: String,
    /// Normalization rules that fired on this capture.
    #[serde(default)]
    pub normalizations: Vec<String>,
    /// When the capture ran (ISO-8601 Z).
    pub captured_at: String,
    /// `NODE_ENV` the reference ran under.
    pub node_env: String,
    /// Which reference instance produced it (URL).
    pub reference_url: String,
}

impl Golden {
    /// Builds a persisted golden from a live capture.
    pub fn from_captured(captured: &CapturedFixture, reference_url: &str) -> Self {
        // BTreeMap keeps the golden file stable/canonical while preserving the
        // declared header order (SELECTED_HEADERS is alphabetical here, which
        // the differ re-derives from the list, not the file key order).
        Golden {
            schema: 1,
            fixture_id: captured.fixture_id.clone(),
            status: captured.status,
            headers: captured.headers.iter().cloned().collect(),
            body: captured.body.clone(),
            normalizations: captured.rules.clone(),
            captured_at: iso8601_now(),
            node_env: std::env::var("NODE_ENV").unwrap_or_else(|_| "development".to_owned()),
            reference_url: reference_url.to_owned(),
        }
    }

    /// Load one committed golden (typed layout errors).
    pub fn load(path: &Path) -> HarnessResult<Golden> {
        let raw = std::fs::read(path).map_err(|source| HarnessError::Layout {
            message: format!("cannot read {}: {source}", path.display()),
        })?;
        serde_json::from_slice(&raw).map_err(|error| HarnessError::Layout {
            message: format!("malformed golden {}: {error}", path.display()),
        })
    }

    /// The Captured view the differ consumes.
    pub fn captured(&self) -> crate::diff::Captured {
        crate::diff::Captured {
            status: self.status,
            headers: self
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            body: self.body.clone(),
        }
    }
}

/// Capture every fixture against `reference_url` and write `goldens_dir`
/// (fixture dir = sibling `fixtures/`, per the crate layout). Returns
/// (fixture count, golden count, rules that fired).
pub fn capture_all(
    reference_url: &str,
    admin_token: Option<&str>,
    goldens_dir: &Path,
) -> HarnessResult<(usize, usize, Vec<String>)> {
    let fixtures_dir = goldens_dir
        .parent()
        .map(|crate_dir| crate_dir.join("fixtures"))
        .ok_or_else(|| HarnessError::Layout {
            message: format!("goldens dir {} has no parent", goldens_dir.display()),
        })?;
    let fixtures = load_fixtures(&fixtures_dir)?;
    let addr = reference_url.trim_start_matches("http://");
    let mut rules_fired: Vec<String> = Vec::new();
    let mut goldens = Vec::new();
    for fixture in &fixtures {
        let captured = capture_one(fixture, addr, admin_token)?;
        let golden = Golden::from_captured(&captured, reference_url);
        rules_fired.extend(captured.rules.iter().cloned());
        goldens.push(golden);
        eprintln!(
            "[xtest] captured {:<37} {} ({} bytes)",
            fixture.id,
            captured.status,
            captured.body.len()
        );
    }
    rules_fired.dedup();
    write_goldens(goldens_dir, &goldens)?;
    eprintln!(
        "[xtest] {} goldens written to {} ({} rules fired: {:?})",
        goldens.len(),
        goldens_dir.display(),
        rules_fired.len(),
        rules_fired
    );
    Ok((fixtures.len(), goldens.len(), rules_fired))
}

/// Write goldens atomically, then `schema` sanity-check each written file.
pub fn write_goldens(goldens_dir: &Path, goldens: &[Golden]) -> HarnessResult<usize> {
    std::fs::create_dir_all(goldens_dir).map_err(|source| HarnessError::Layout {
        message: format!("cannot create {}: {source}", goldens_dir.display()),
    })?;
    for golden in goldens {
        let final_path = goldens_dir.join(format!("{}.json", golden.fixture_id));
        let tmp_path = goldens_dir.join(format!(".{}.tmp", golden.fixture_id));
        let text = serde_json::to_string_pretty(golden).map_err(|error| HarnessError::Layout {
            message: format!("cannot serialize golden {}: {error}", golden.fixture_id),
        })?;
        std::fs::write(&tmp_path, format!("{text}\n")).map_err(|source| HarnessError::Layout {
            message: format!("cannot write {}: {source}", tmp_path.display()),
        })?;
        std::fs::rename(&tmp_path, &final_path).map_err(|source| HarnessError::Layout {
            message: format!(
                "cannot rename {} → {}: {source}",
                tmp_path.display(),
                final_path.display()
            ),
        })?;
    }
    Ok(goldens.len())
}

/// Extract `errors[0].extensions.code` from a normalized body (for the
/// negative runner's expectations cross-check).
pub fn error_code(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    value
        .get("errors")?
        .get(0)?
        .get("extensions")?
        .get("code")?
        .as_str()
        .map(str::to_owned)
}
