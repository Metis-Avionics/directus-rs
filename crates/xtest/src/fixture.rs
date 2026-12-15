//! Fixture model — the persisted request grammar of the matrix.
//!
//! A fixture is one canonical request. It stores the query as the exact,
//! pre-encoded string that goes over the wire (`?` omitted): the matrix is the
//! grammar authority, not a JSON→bracket-notation translator (fewer moving
//! parts, and what you read in the file is what hits the reference).
//!
//! Storage: `crates/xtest/fixtures/<id>.json`, one file per fixture, pretty
//! JSON. The bytes on disk must equal the `matrix::canonical()` serialization —
//! `tests/contract.rs` proves that equality, so a fixture can never drift from
//! the declared matrix without a loud gate failure.

use crate::error::{HarnessError, HarnessResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Which token the fixture carries. Resolved at runtime by the runner.
pub const AUTH_ADMIN: &str = "admin";
/// The anonymous (no auth) lane the matrix always covers.
pub const AUTH_ANONYMOUS: &str = "anonymous";
/// The deliberately-invalid bearer lane (401 byte-parity).
pub const AUTH_BAD_TOKEN: &str = "bad-token";
/// The auth lanes every fixture must cover (admin + anonymous + bad token).
pub const AUTH_ROLES: [&str; 3] = [AUTH_ADMIN, AUTH_ANONYMOUS, AUTH_BAD_TOKEN];

/// Methods the matrix is allowed to express (the read surface + the removed
/// `POST /items/:collection/query` route that must 404; write methods arrive
/// with milestone writes).
pub const METHODS: [&str; 2] = ["GET", "POST"];

/// A declared error expectation, validated against recorded goldens by
/// `tests/contract.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expectation {
    /// Expected HTTP status of the reference response.
    pub status: u16,
    /// Expected fork error code inside `errors[0].extensions.code`
    /// (`packages/errors/src/codes.ts`), when the fixture expects an error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

/// One canonical request against the reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fixture {
    /// Stable id (file stem). Snake case, ASCII.
    pub id: String,
    /// Query-engine surface (see `matrix::SURFACES` doc strings).
    pub surface: String,
    /// Provenance: which fork reference/ledger row this request pins. Required
    /// — a fixture without its derivation is an unreviewable fixture.
    pub doc: String,
    /// HTTP method (`GET` | `POST`).
    pub method: String,
    /// Absolute path, leading `/` (`/items/blog_posts`, `/server/ping`, ...).
    pub path: String,
    /// Exact pre-encoded query string (no `?`, no spaces, no control bytes).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub query: String,
    /// Exact request body for POST fixtures — must be valid JSON text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// Which credential the runner attaches (`admin`/`anonymous`/`bad-token`).
    #[serde(default = "default_auth")]
    pub auth: String,
    /// Declared expectation, cross-checked against the committed golden.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<Expectation>,
}

fn default_auth() -> String {
    AUTH_ADMIN.to_owned()
}

impl Fixture {
    /// Structural validation. Loud, typed, with the fixture id in every error.
    pub fn validate(&self) -> HarnessResult<()> {
        let fail = |message: &str| HarnessError::Fixture {
            fixture: self.id.clone(),
            message: message.to_owned(),
        };

        if self.doc.trim().is_empty() {
            return Err(fail("doc must be a non-empty provenance note"));
        }
        if self.id.is_empty()
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(fail("id must be non-empty snake_case ASCII"));
        }
        if !METHODS.contains(&self.method.as_str()) {
            return Err(fail(&format!(
                "method {:?} not in {METHODS:?}",
                self.method
            )));
        }
        if !self.path.starts_with('/') || self.path.contains('?') {
            return Err(fail("path must start with '/' and must not carry a query"));
        }
        for byte in self.path.bytes() {
            if byte == b' ' || byte.is_ascii_control() {
                return Err(fail(
                    "path must be pre-encoded: spaces/control bytes forbidden",
                ));
            }
        }
        for message in [("query", self.query.as_str()), ("path", self.path.as_str())] {
            if message.1.contains(' ') || message.1.chars().any(char::is_control) {
                return Err(fail(&format!(
                    "{} must be pre-encoded: spaces/control bytes forbidden",
                    message.0
                )));
            }
        }
        if let Some(body) = &self.body {
            if self.method != "POST" {
                return Err(fail("only POST fixtures may carry a body"));
            }
            if serde_json::from_str::<Value>(body).is_err() {
                return Err(fail("body must be valid JSON text"));
            }
        } else if self.method == "POST" && self.path.ends_with("/query") {
            // The removed route needs a body to look like the upstream request
            // grammar; anything else is an authoring slip.
        }
        if !AUTH_ROLES.contains(&self.auth.as_str()) {
            return Err(fail(&format!("auth {:?} not in {AUTH_ROLES:?}", self.auth)));
        }
        if self.surface.is_empty() {
            return Err(fail("surface must be non-empty"));
        }
        if let Some(expect) = &self.expect {
            if expect.status < 100 || expect.status > 599 {
                return Err(fail(&format!(
                    "expect.status {} is not an HTTP status",
                    expect.status
                )));
            }
            let is_error = expect.status >= 400;
            if expect.code.is_some() != is_error {
                return Err(fail(
                    "expect.code is required exactly when expect.status >= 400",
                ));
            }
        }
        Ok(())
    }

    /// The request target exactly as sent: path, then `?` + query if any.
    pub fn target(&self) -> String {
        if self.query.is_empty() {
            self.path.clone()
        } else {
            format!("{}?{}", self.path, self.query)
        }
    }
}

/// Load and validate every fixture from `dir` (one `<id>.json` per fixture),
/// sorted by id, duplicate ids rejected.
pub fn load_fixtures(dir: &std::path::Path) -> HarnessResult<Vec<Fixture>> {
    let mut fixtures = Vec::new();
    let entries = std::fs::read_dir(dir).map_err(|source| HarnessError::Layout {
        message: format!("cannot read fixtures dir {}: {source}", dir.display()),
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| HarnessError::Layout {
            message: format!("fixtures dir {}: {source}", dir.display()),
        })?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let raw = std::fs::read(&path).map_err(|source| HarnessError::Layout {
            message: format!("cannot read {}: {source}", path.display()),
        })?;
        let fixture: Fixture =
            serde_json::from_slice(&raw).map_err(|error| HarnessError::Fixture {
                fixture: path.display().to_string(),
                message: format!("malformed fixture JSON: {error}"),
            })?;
        fixture.validate()?;
        fixtures.push(fixture);
    }
    if fixtures.is_empty() {
        return Err(HarnessError::Layout {
            message: format!("no fixtures found in {}", dir.display()),
        });
    }
    fixtures.sort_by(|a, b| a.id.cmp(&b.id));
    let before = fixtures.len();
    fixtures.dedup_by(|a, b| a.id == b.id);
    if fixtures.len() != before {
        return Err(HarnessError::Fixture {
            fixture: "fixtures/".to_owned(),
            message: "duplicate fixture ids on disk".to_owned(),
        });
    }
    Ok(fixtures)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Fixture {
        Fixture {
            id: "sample_surface".to_owned(),
            surface: "envelope".to_owned(),
            doc: "pins the sample surface for fixture.rs tests".to_owned(),
            method: "GET".to_owned(),
            path: "/items/blog_posts".to_owned(),
            query: String::new(),
            body: None,
            auth: AUTH_ADMIN.to_owned(),
            expect: None,
        }
    }

    #[test]
    fn accepts_a_well_formed_fixture() {
        base().validate().unwrap();
    }

    #[test]
    fn rejects_bad_ids_methods_paths_auth_and_bodies() {
        let mut f = base();
        f.id = "BadId".to_owned();
        assert!(f.validate().is_err());

        let mut f = base();
        f.doc = "  \n ".to_owned();
        assert!(f.validate().is_err(), "blank doc must be rejected");

        let mut f = base();
        f.method = "DELETE".to_owned();
        assert!(f.validate().is_err());

        let mut f = base();
        f.path = "items/blog_posts".to_owned();
        assert!(f.validate().is_err());

        let mut f = base();
        f.query = "filter[title][_eq]=parity alpha".to_owned(); // raw space
        assert!(f.validate().is_err());

        let mut f = base();
        f.auth = "root".to_owned();
        assert!(f.validate().is_err());

        let mut f = base();
        f.body = Some("{not json".to_owned());
        assert!(f.validate().is_err());

        let mut f = base();
        f.body = Some("{}".to_owned());
        assert!(f.validate().is_err(), "GET must not carry a body");
    }

    #[test]
    fn expectation_shape_follows_status() {
        let mut f = base();
        f.expect = Some(Expectation {
            status: 200,
            code: Some("ROUTE_NOT_FOUND".to_owned()),
        });
        assert!(f.validate().is_err(), "success must not carry a code");

        f.expect = Some(Expectation {
            status: 404,
            code: None,
        });
        assert!(f.validate().is_err(), "error must carry a code");

        f.expect = Some(Expectation {
            status: 404,
            code: Some("ROUTE_NOT_FOUND".to_owned()),
        });
        f.validate().unwrap();
    }

    #[test]
    fn target_renders_query_exactly() {
        let mut f = base();
        f.query = "meta=total_count".to_owned();
        assert_eq!(f.target(), "/items/blog_posts?meta=total_count");
        assert_eq!(base().target(), "/items/blog_posts");
    }
}
