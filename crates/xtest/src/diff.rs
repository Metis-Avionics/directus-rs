//! The diff model — a pure function over normalized captures.
//!
//! `diff(node, candidate)` compares status, selected headers and the
//! normalized body byte-for-byte, and returns every divergence (or
//! [`Verdict::Equal`]). Purity is the property under test:
//!
//! * same bytes in → same report out (deterministic, no clocks);
//! * identical captures → [`Verdict::Equal`] (never a spurious delta);
//! * divergences are reported at the FIRST field that differs, with the
//!   offending bytes excerpted verbatim (400-byte cap, no silent truncation
//!   markers inside JSON).
//!
//! The shadow runner merges per-route reports sorted by fixture id, so report
//! order is completion-order independent — the property `tests/loom.rs` models.

use crate::normalize;

/// Byte cap for excerpts carried in divergences.
pub const EXCERPT_MAX: usize = 400;

/// A normalized capture: what the differ sees on both sides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Captured {
    /// The response status code.
    pub status: u16,
    /// Selected headers, normalized (`normalize::select_headers`).
    pub headers: Vec<(String, String)>,
    /// Body, normalized (`normalize::normalize_body`).
    pub body: String,
}

/// Field where two captures disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    /// The status line diverged.
    Status,
    /// The named header diverged.
    Header(&'static str),
    /// The body bytes diverged.
    Body,
}

/// One divergence with the offending bytes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Divergence {
    /// Which field disagreed.
    pub field: Field,
    /// Offending bytes on the oracle (Node) side, excerpted.
    pub expected: String,
    /// Offending bytes on the candidate (Rust) side, excerpted.
    pub actual: String,
}

/// Result of diffing one fixture's two captures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Byte-equal on every selected field.
    Equal,
    /// The named divergences (excerpts included).
    Diverged(Vec<Divergence>),
}

impl Verdict {
    /// True when both sides converged.
    pub fn is_equal(&self) -> bool {
        matches!(self, Verdict::Equal)
    }
}

/// Verbatim excerpt of offending bytes (plain truncation, no embellishment).
pub fn excerpt(bytes: &str) -> String {
    let as_bytes = bytes.as_bytes();
    if as_bytes.len() <= EXCERPT_MAX {
        return bytes.to_owned();
    }
    // Cut on a char boundary; UTF-8 bodies must stay valid when excerpted.
    let mut cut = EXCERPT_MAX;
    while cut > 0 && !bytes.is_char_boundary(cut) {
        cut -= 1;
    }
    bytes[..cut].to_owned()
}

/// Diff two captures. First divergence is the earliest field in the order:
/// status → headers (declared order) → body. All divergences are reported;
/// the "first" one for a route is the first element of the vector.
pub fn diff(oracle: &Captured, candidate: &Captured) -> Verdict {
    let mut divergences = Vec::new();
    if oracle.status != candidate.status {
        divergences.push(Divergence {
            field: Field::Status,
            expected: oracle.status.to_string(),
            actual: candidate.status.to_string(),
        });
    }
    for name in normalize::SELECTED_HEADERS {
        let expected_value = oracle
            .headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone());
        let actual = candidate
            .headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone());
        if expected_value != actual {
            divergences.push(Divergence {
                field: Field::Header(name),
                expected: excerpt(expected_value.as_deref().unwrap_or("<absent>")),
                actual: excerpt(actual.as_deref().unwrap_or("<absent>")),
            });
        }
    }
    if oracle.body != candidate.body {
        divergences.push(Divergence {
            field: Field::Body,
            expected: excerpt(&oracle.body),
            actual: excerpt(&candidate.body),
        });
    }
    if divergences.is_empty() {
        Verdict::Equal
    } else {
        Verdict::Diverged(divergences)
    }
}

/// Per-fixture report line, ready for gate logs.
pub fn report_line(fixture_id: &str, verdict: &Verdict) -> String {
    match verdict {
        Verdict::Equal => format!("PASS  {fixture_id}"),
        Verdict::Diverged(divs) => {
            let first = &divs[0];
            format!(
                "FAIL  {fixture_id} — first divergence {:?}: expected {:?} got {:?}",
                first.field, first.expected, first.actual
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn captured(status: u16, body: &str) -> Captured {
        Captured {
            status,
            headers: vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("x-powered-by".to_owned(), "Express".to_owned()),
            ],
            body: body.to_owned(),
        }
    }

    #[test]
    fn identical_captures_are_equal() {
        let a = captured(200, r#"{"data":[1]}"#);
        assert_eq!(diff(&a, &a.clone()), Verdict::Equal);
    }

    #[test]
    fn reports_status_first_then_headers_then_body() {
        let oracle = Captured {
            status: 403,
            headers: vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("allow".to_owned(), "GET".to_owned()),
            ],
            body: r#"{"errors":[{"message":"a","extensions":{"code":"FORBIDDEN"}}]}"#.to_owned(),
        };
        let candidate = Captured {
            status: 500,
            headers: vec![
                ("content-type".to_owned(), "text/plain".to_owned()),
                ("allow".to_owned(), "POST".to_owned()),
            ],
            body: r#"{"errors":[{"message":"b"}]}"#.to_owned(),
        };
        match diff(&oracle, &candidate) {
            Verdict::Diverged(divs) => {
                assert!(matches!(divs[0].field, Field::Status));
                assert!(matches!(divs[1].field, Field::Header("content-type")));
                assert!(matches!(divs[2].field, Field::Header("allow")));
                assert!(matches!(divs[3].field, Field::Body));
            }
            other => panic!("expected Diverged, got {other:?}"),
        }
    }

    #[test]
    fn absent_headers_and_excerpting() {
        let oracle = Captured {
            status: 200,
            headers: vec![],
            body: "x".repeat(1000),
        };
        let candidate = Captured {
            status: 200,
            headers: vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("vary".to_owned(), "Origin".to_owned()),
            ],
            body: "y".repeat(600),
        };
        match diff(&oracle, &candidate) {
            Verdict::Diverged(divs) => {
                assert_eq!(divs[0].expected, "<absent>");
                assert_eq!(divs[0].actual, "application/json");
                assert_eq!(divs[2].expected.len(), crate::diff::EXCERPT_MAX);
                assert_eq!(divs[2].actual.len(), crate::diff::EXCERPT_MAX);
                assert!(divs[2].expected.chars().all(|c| c as u32 == 0x78));
            }
            other => panic!("expected Diverged, got {other:?}"),
        }
    }

    #[test]
    fn excerpt_never_splits_a_char() {
        let s = "é".repeat(300); // 2 bytes each → 600 bytes
        let out = excerpt(&s);
        assert!(out.is_char_boundary(out.len()));
        assert!(out.chars().all(|c| c == 'é'));
    }
}
