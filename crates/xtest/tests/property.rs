//! Property battery — proptest at the harness's trust boundaries
//! (testing-discipline mandate):
//!
//! P1  Differ determinism / purity: same bytes in → same diff report out.
//! P2  Reflexive equality: identical captures are always Equal.
//! P3  Normalizer robustness: arbitrary header/body byte strings never panic,
//!     and normalization is idempotent (N(N(x)) == N(x)).
//! P4  Stack redaction is scoped: it fires only on error envelopes that
//!     actually contain a `stack` key inside `errors[*].extensions`.
//! P5  Fixture mutation: arbitrary mutations of the canonical fixture queries
//!     (field grammar, filter ops, sort, meta, deep) flow through fixture
//!     validation + the differ without panicking; well-formed mutations stay
//!     valid, and any bytes at all produce a deterministic report.

use directus_xtest::diff::{self, Captured, Verdict};
use directus_xtest::fixture::{Expectation, Fixture};
use directus_xtest::normalize::{
    RULE_STACK_REDACTION, SELECTED_HEADERS, normalize_body, select_headers,
};
use proptest::prelude::*;

// ── helpers ─────────────────────────────────────────────────────

/// Arbitrary header list with names drawn from a mix of "interesting" names.
fn arbitrary_headers() -> impl Strategy<Value = Vec<(String, String)>> {
    prop::collection::vec(
        (
            prop::option::of(prop::sample::select(SELECTED_HEADERS.to_vec())),
            "[a-z-]{1,12}",
            "(?s).{0,40}",
        ),
        0..8,
    )
    .prop_map(|triples| {
        triples
            .into_iter()
            .map(|(selected, filler, value)| {
                let name = selected.map(str::to_owned).unwrap_or(filler);
                (name, value)
            })
            .collect()
    })
}

/// Arbitrary status in the HTTP range, biased toward error envelopes.
fn arbitrary_status() -> impl Strategy<Value = u16> {
    prop::sample::select(vec![
        200u16, 201, 204, 400, 401, 403, 404, 400, 422, 500, 503,
    ])
}

/// A body: sometimes an error envelope (with/without stack), sometimes JSON,
/// sometimes arbitrary bytes.
fn arbitrary_body() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => prop::collection::vec("[a-zA-Z0-9_\\-{}\\[\\]\\\"\\s,:\\.]{1,60}", 1..6)
            .prop_map(|parts| parts.join("")),
        2 => Just(r#"{"errors":[{"message":"m","extensions":{"code":"FORBIDDEN"}}"]}"#.to_owned()),
        2 => Just(r#"{"errors":[{"message":"m","extensions":{"stack":["x:1"],"code":"FORBIDDEN"}}]}"#.to_owned()),
        1 => Just(r#"{"data":[{"id":1,"published":1}]}"#.to_owned()),
        1 => "[\\x00-\\xff]{0,64}".prop_map(|s| s),
    ]
}

fn arbitrary_captured() -> impl Strategy<Value = Captured> {
    (arbitrary_status(), arbitrary_headers(), arbitrary_body()).prop_map(
        |(status, headers, body)| Captured {
            status,
            headers: select_headers(&headers),
            body,
        },
    )
}

// ── P1: differ determinism ──────────────────────────────────────

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn diff_is_pure_same_bytes_in_same_report_out(
        oracle in arbitrary_captured(),
        candidate in arbitrary_captured(),
    ) {
        let first = diff::diff(&oracle, &candidate);
        let second = diff::diff(&oracle, &candidate);
        prop_assert_eq!(first, second, "differ is impure");
    }

    #[test]
    fn identical_captures_are_always_equal(captured in arbitrary_captured()) {
        let same = captured.clone();
        prop_assert_eq!(diff::diff(&captured, &same), Verdict::Equal);
    }

    #[test]
    fn diff_is_symmetric_in_the_error_presence(
        a in arbitrary_captured(),
        b in arbitrary_captured(),
    ) {
        let forward = diff::diff(&a, &b);
        let backward = diff::diff(&b, &a);
        match (forward, backward) {
            (Verdict::Equal, Verdict::Equal) => {}
            (Verdict::Diverged(_), Verdict::Diverged(_)) => {}
            (one, other) => panic!("asymmetric diverged/equal pair: {one:?} vs {other:?}"),
        }
    }

// ── P3: normalizer robustness + idempotence ─────────────────────

    #[test]
    fn normalize_is_never_panic_and_idempotent(
        status in arbitrary_status(),
        headers in arbitrary_headers(),
        body in arbitrary_body(),
    ) {
        let (once, rules) = normalize_body(status, &body);
        let (twice, rules2) = normalize_body(status, &once);
        prop_assert_eq!(once.clone(), twice, "normalizer is not idempotent on bytes");
        // Rules are per-pass events: the second pass fires only a subset
        // (the stack is already gone after the first redaction).
        prop_assert!(
            rules2.iter().all(|rule| rules.contains(rule)),
            "second pass invented rules: {rules:?} -> {rules2:?}"
        );
        let _ = select_headers(&headers); // never panics either
    }

// ── P4: stack redaction scoped to stacks in error envelopes ─────

    #[test]
    fn stack_redaction_fires_exactly_when_a_stack_exists_in_errors(
        status in arbitrary_status(),
        body in arbitrary_body(),
    ) {
        let (_, rules) = normalize_body(status, &body);
        let envelope_has_stack = status >= 400
            && serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .map(|value| {
                    value
                        .get("errors")
                        .map(serde_json::Value::is_array)
                        .unwrap_or(false)
                        && body.contains("\"stack\"")
                })
                .unwrap_or(false);
        if envelope_has_stack {
            prop_assert!(
                rules.iter().any(|rule| rule == RULE_STACK_REDACTION),
                "stack present in error envelope but rule not applied: {rules:?}"
            );
        } else {
            prop_assert!(
                !rules.iter().any(|rule| rule == RULE_STACK_REDACTION),
                "rule applied without a stack in an error envelope: {rules:?}"
            );
        }
    }

// ── P5: fixture mutation through validation + differ ────────────

    #[test]
    fn mutated_fixture_queries_never_panic_and_stay_deterministic(
        base_fixture in proptest::sample::select(vec!["fields", "filter_ops", "sort", "meta"]),
        mutation in "[()\\[\\]\\._a-zA-Z0-9%,\\*=\\-]{0,48}",
    ) {
        let mut fixture = Fixture {
            id: "mutation".to_owned(),
            surface: base_fixture.to_owned(),
            doc: "proptest mutation payload".to_owned(),
            method: "GET".to_owned(),
            path: "/items/blog_posts".to_owned(),
            query: mutation.clone(),
            body: None,
            auth: "admin".to_owned(),
            expect: Some(Expectation { status: 403, code: Some("FORBIDDEN".to_owned()) }),
        };
        // Validation may reject broken mutations — loudly, never by panic.
        let validation = fixture
            .validate()
            .map_err(|error| error.to_string());
        if validation.is_ok() {
            let target = fixture.target();
            prop_assert!(target.starts_with("/items/blog_posts"));
        }
        // The same mutation applied to the differ, twice, is deterministic.
        let oracle = Captured { status: 500, headers: vec![], body: format!("{{\"errors\":[]}}{mutation}") };
        let candidate = Captured { status: 200, headers: vec![], body: mutation };
        let first = diff::diff(&oracle, &candidate);
        let second = diff::diff(&oracle, &candidate);
        prop_assert_eq!(first, second);
        let _ = &mut fixture;
    }
}
