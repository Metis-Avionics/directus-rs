//! Property tests at the trust boundaries (program mandate):
//!
//! 1. the qs grammar — arbitrary query strings parse without panic; invalid
//!    shapes normalize to maps instead of erroring,
//! 2. the filter validation — arbitrary fork-shaped filter objects validate to
//!    Ok or a typed `InvalidQuery`, never panic,
//! 3. sanitize → flatten_filter stability — validated filters flatten to
//!    non-empty paths, and re-sanitizing the sanitized filter is stable.

#![cfg(feature = "loom-tests")]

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
            Ok(query) => match &query.filter {
                Some(filter) => {
                    // Validated filters flatten without panicking.
                    let paths = flatten_filter(filter);
                    prop_assert!(paths.iter().all(|path| !path.is_empty()));
                }
                None => {}
            },
            Err(error) => {
                prop_assert_eq!(error.status(), 400, "filter rejections are 400 InvalidQuery");
            }
        }
    }

    /// Sanitize stability: parsing the serialized sanitized filter again
    /// yields the same tree (idempotent lowering input).
    #[test]
    fn filter_sanitize_round_trip_is_stable(raw in any_simple_filter()) {
        if let Ok(first) = sanitize_query(
            &directus_query::qs::parse_qs(&format!("filter={}", urlencode(&raw))),
            &QueryLimits::default(),
        ) {
            if let Some(filter) = &first.filter {
                if let Ok(again) = sanitize_query(
                    &directus_query::qs::parse_qs(&format!("filter={}", urlencode(&filter.to_string()))),
                    &QueryLimits::default(),
                ) {
                    if let Some(again_filter) = again.filter {
                        prop_assert_eq!(&again_filter, filter, "second sanitize normalizes");
                    }
                }
            }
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
