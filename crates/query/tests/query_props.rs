//! Property tests at the trust boundaries (program mandate):
//!
//! 1. the qs grammar — arbitrary query strings parse without panic; invalid
//!    shapes normalize to maps instead of erroring,
//! 2. the filter validation — arbitrary fork-shaped filter objects validate to
//!    Ok or a typed `InvalidQuery`, never panic,
//! 3. sanitize → flatten_filter stability — validated filters flatten to
//!    non-empty paths, and re-sanitizing the sanitized filter is stable.
//! 4. sort sanitization — arbitrary sort shapes are total and idempotent.
//!
//! NOT feature-gated (unhappy-path audit 2026-12-19): this battery sat
//! behind `loom-tests` — a heavy-integration flag it has nothing to do
//! with — so `cargo test --workspace` (the gate) compiled it empty and
//! the qs/filter properties never executed in the gate. Bounded cases
//! keep it cheap enough to ride every gate run.

use directus_query::params::sanitize_sort;
use directus_query::{QueryLimits, flatten_filter, sanitize_query};
use proptest::prelude::*;
use serde_json::Value;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Arbitrary query strings: the parser never panics and returns a map.
    #[test]
    fn qs_never_panics_and_returns_object(raw in any_query_string()) {
        let parsed = directus_query::parse_qs(&raw);
        let value = serde_json::Value::Object(parsed);
        prop_assert!(value.is_object());
    }

    /// Arbitrary filter JSON: validation returns Ok or typed `InvalidQuery` —
    /// no panics across the walk (fork `validateFilter` port).
    #[test]
    fn filter_validation_is_typed(raw in any_simple_filter()) {
        let sanitized = sanitize_query(
            &directus_query::qs::parse_qs(&format!("filter={}", urlencode(&raw))),
            &QueryLimits::default(),
        );

        match sanitized {
            Ok(query) => {
                if let Some(filter) = &query.filter {
                    // Validated filters flatten without panicking.
                    let paths = flatten_filter(filter);
                    prop_assert!(paths.iter().all(|path| !path.is_empty()));
                }
            }
            Err(error) => {
                prop_assert_eq!(error.status(), 400, "filter rejections are 400 InvalidQuery");
            }
        }
    }

    /// Sort sanitization is total over arbitrary JSON shapes and
    /// idempotent: re-sanitizing the sanitized list (comma-joined, the
    /// wire form) yields the same entries, none containing a comma.
    #[test]
    fn sort_sanitize_is_total_and_idempotent(raw in any_sort_shape()) {
        let once = sanitize_sort(&raw);
        prop_assert!(once.iter().all(|entry| !entry.contains(',')));
        let rejoined = Value::String(once.join(","));
        // Empty list rejoins to "" which sanitizes to [""] upstream-shape;
        // only non-empty lists are a fixed point.
        if !once.is_empty() {
            prop_assert_eq!(sanitize_sort(&rejoined), once);
        }
    }

    /// Deep bracket nesting collapses fail-closed: over-deep keys never
    /// build a deep structure (stack-exhaustion guard), at any depth.
    #[test]
    fn over_deep_bracket_keys_collapse(depth in 33usize..200) {
        let key = format!("a{}", "[a]".repeat(depth));
        let parsed = directus_query::parse_qs(&format!("{key}=x"));
        prop_assert_eq!(parsed.len(), 1);
        prop_assert!(parsed.values().all(|value| value.is_string()));
    }

    /// Sanitize stability: parsing the serialized sanitized filter again
    /// yields the same tree (idempotent lowering input).
    #[test]
    fn filter_sanitize_round_trip_is_stable(raw in any_simple_filter()) {
        if let Ok(first) = sanitize_query(
            &directus_query::qs::parse_qs(&format!("filter={}", urlencode(&raw))),
            &QueryLimits::default(),
        ) && let Some(filter) = &first.filter
            && let Ok(again) = sanitize_query(
                &directus_query::qs::parse_qs(&format!(
                    "filter={}",
                    urlencode(&filter.to_string())
                )),
                &QueryLimits::default(),
            )
            && let Some(again_filter) = again.filter
        {
            prop_assert_eq!(&again_filter, filter, "second sanitize normalizes");
        }
    }
}

fn urlencode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());

    for byte in input.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }

    out
}

fn any_query_string() -> impl proptest::strategy::Strategy<Value = String> {
    // Bracket grammar fragments (the qs surface) + arbitrary noise.
    prop_oneof![
        3 => "[a-z]{1,12}".prop_map(|name| format!("filter[{name}][_eq]=x")),
        2 => "[a-z]{1,12}".prop_map(|name| format!("fields={name},*")),
        2 => "[01]{1,2}".prop_map(|digits| format!("filter[_or][{digits}][a][_eq]=1")),
        1 => "[a-zA-Z0-9=&%\\[\\]+]{0,40}".prop_map(|noise| noise),
    ]
    .no_shrink()
}

fn any_simple_filter() -> impl proptest::strategy::Strategy<Value = String> {
    // Fork-shaped filter objects in the sanitizer's accepted subset.
    prop_oneof![
        2 => "[a-z]{1,10}".prop_map(|field| format!(r#"{{"{field}":{{"_eq":"x"}}}}"#)),
        2 => "[a-z]{1,10}".prop_map(|field| format!(r#"{{"{field}":{{"_in":["a","b"]}}}}"#)),
        1 => "[a-z]{1,10}".prop_map(|field| format!(r#"{{"{field}":{{"_null":true}}}}"#)),
        1 => "[a-z]{1,10}".prop_map(|field| format!(r#"{{"_or":[{{"{field}":{{"_eq":1}}}}]}}"#)),
        1 => Just(r#"{"views":{"_in":"10,30"}}"#.to_owned()),
    ]
    .no_shrink()
}

fn any_sort_shape() -> impl proptest::strategy::Strategy<Value = Value> {
    prop_oneof![
        3 => "[a-z_,\\- ]{0,40}".prop_map(Value::String),
        2 => prop::collection::vec("[a-z_,\\- ]{0,20}", 0..6)
            .prop_map(|items| Value::Array(items.into_iter().map(Value::String).collect())),
        1 => prop::collection::vec(any::<i64>(), 0..4)
            .prop_map(|items| Value::Array(items.into_iter().map(Value::from).collect())),
        1 => Just(Value::Null),
        1 => any::<bool>().prop_map(Value::Bool),
    ]
    .no_shrink()
}
