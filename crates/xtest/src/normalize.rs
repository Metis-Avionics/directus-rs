//! NODE_ENV-stability normalization — the exact rules, machine-checked against
//! living.toml by `tests/contract.rs` and documented in crate docs + docs/CONFORMANCE.md §6.
//!
//! Two rules, applied identically to capture and shadow-diff, on both sides:
//!
//! 1. `select_headers` — only the declared header subset is recorded/compared.
//! 2. `normalize_body` — `stack_dev_redaction` on error envelopes.
//!
//! Anything not listed here is NEVER applied. The golden JSON records which
//! rules fired so a reviewer can audit every normalized byte.

use serde_json::Value;

/// Headers recorded and compared, in this declared order. Names are matched
/// case-insensitively against the wire; stored lowercase. This list is mirrored
/// in living.toml `[contract.xtest.normalizer].captured_headers` —
/// `tests/contract.rs` fails the gate on any divergence.
///
/// Rationale per header:
/// * `content-type` — envelope encoding is conformance surface.
/// * `x-powered-by` — cheap fork-fingerprint (`Express`); divergence here means
///   the wrong server answered.
/// * `cache-control` — M2 cache-header parity pre-work (fork varies by route).
/// * `vary` — fork emits `Vary: Origin, Cache-Control` shape on some routes.
/// * `allow` — 405 `MethodNotAllowedError` contract (`crates/core/envelope.rs`).
///
/// Deliberately excluded (`date`, `content-length`, `etag`, `connection`,
/// `set-cookie`, `expires`, `last-modified`): per-connection volatile, derived
/// from bytes we normalize away, or not API conformance surface at all.
pub const SELECTED_HEADERS: [&str; 5] = [
    "content-type",
    "x-powered-by",
    "cache-control",
    "vary",
    "allow",
];

/// The one body normalization rule: `NODE_ENV=development` error envelopes
/// carry `extensions.stack` with absolute host paths. The key is REMOVED from
/// every `errors[i].extensions` object. Key order is preserved
/// (`serde_json/preserve_order`), and `code` — which the fork places last —
/// stays last, because removing a middle key cannot displace it when the fork
/// ordered code last before either side serializes.
pub const RULE_STACK_REDACTION: &str = "stack_dev_redaction";

/// Select declared headers from the wire, **sorted by name** (alphabetical —
/// the canonical order used by the stored goldens' `BTreeMap`, so the differ
/// can compare positionally), lowercased names, trimmed values, first
/// occurrence wins. Which headers are compared is the declared list; their
/// WIRE order is not parity surface.
pub fn select_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut selected: Vec<(String, String)> = Vec::new();
    for wanted in SELECTED_HEADERS {
        if let Some((_, value)) = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
        {
            selected.push((wanted.to_owned(), value.trim().to_owned()));
        }
    }
    selected.sort_by(|a, b| a.0.cmp(&b.0));
    selected
}

/// Apply every body rule. Returns the normalized body text (exact bytes as a
/// JSON string, order-preserving) and the rules that fired.
///
/// Only error envelopes (status ≥ 400 whose body parses as a `{"errors": [...]}`
/// object) are touched; success bodies are returned verbatim. Bodies that fail
/// to parse as JSON are returned verbatim too — the differ compares exact
/// bytes, and a non-JSON body is evidence to copy, not to fix.
pub fn normalize_body(status: u16, body: &str) -> (String, Vec<String>) {
    if status < 400 {
        return (body.to_owned(), Vec::new());
    }
    let Ok(parsed) = serde_json::from_str::<Value>(body) else {
        return (body.to_owned(), Vec::new());
    };
    let mut value = parsed;
    let mut applied = Vec::new();
    if let Some(errors) = value.get_mut("errors").and_then(Value::as_array_mut) {
        for error in errors.iter_mut() {
            if let Some(extensions) = error.get_mut("extensions").and_then(Value::as_object_mut)
                && extensions.shift_remove("stack").is_some()
            {
                applied.push(RULE_STACK_REDACTION.to_owned());
            }
        }
    }
    applied.dedup();
    (
        serde_json::to_string(&value).unwrap_or_else(|_| body.to_owned()),
        applied,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn selects_only_declared_headers_in_declared_order() {
        let wire = vec![
            (
                "Date".to_owned(),
                "Mon, 15 Dec 2026 12:00:00 GMT".to_owned(),
            ),
            (
                "content-type".to_owned(),
                "application/json; charset=utf-8".to_owned(),
            ),
            ("Allow".to_owned(), " GET, POST ".to_owned()),
            ("vary".to_owned(), "Origin".to_owned()),
            ("set-cookie".to_owned(), "sid=1".to_owned()),
            ("Content-Length".to_owned(), "42".to_owned()),
        ];
        let selected = select_headers(&wire);
        assert_eq!(
            selected,
            vec![
                ("allow".to_owned(), "GET, POST".to_owned()),
                (
                    "content-type".to_owned(),
                    "application/json; charset=utf-8".to_owned()
                ),
                ("vary".to_owned(), "Origin".to_owned()),
            ]
        );
    }

    #[test]
    fn stack_redaction_removes_only_stack_and_keeps_code_last() {
        let body = json!({"errors":[{"message":"boom","extensions":{"stack":["/home/mint/directus/api/src/x.ts:1:1"],"code":"INTERNAL_SERVER_ERROR"}}]}).to_string();
        let (normalized, rules) = normalize_body(500, &body);
        assert_eq!(rules, vec![RULE_STACK_REDACTION]);
        let parsed: Value = serde_json::from_str(&normalized).unwrap();
        let extensions = &parsed["errors"][0]["extensions"];
        assert!(extensions.get("stack").is_none());
        let object = extensions.as_object().unwrap();
        let last = object.keys().next_back().unwrap();
        assert_eq!(
            last, "code",
            "fork places code last; redaction must keep it there"
        );
        assert_eq!(parsed["errors"][0]["message"], "boom");
    }

    #[test]
    fn success_bodies_and_non_json_are_verbatim() {
        let body = r#"{"data":[{"id":1,"title":"parity alpha"}]}"#;
        assert_eq!(normalize_body(200, body).0, body);
        assert_eq!(normalize_body(500, "plain text").0, "plain text");
    }

    #[test]
    fn error_envelope_without_stack_is_untouched_byte_for_byte() {
        let body = json!({"errors":[{"message":"forbidden","extensions":{"code":"FORBIDDEN"}}]})
            .to_string();
        let (normalized, rules) = normalize_body(403, &body);
        assert!(rules.is_empty());
        assert_eq!(normalized, body);
    }
}
