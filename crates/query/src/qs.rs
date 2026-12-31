//! Express `qs` (extended, default options) subset — the query-string parser
//! the fork receives its parameters through (`filter[a][b][_eq]=…`,
//! `aggregate[sum]=views`, repeated keys, numeric arrays, `[]` appends).
//!
//! Scoped to the shapes the items read engine serves; a property suite in
//! `tests/` holds the no-panic guarantee.

use serde_json::{Map, Value};

/// Bracket-nesting cap (dogfood 2026-12-18): the recursive descent below
/// (and every later filter walk) must not be stack-exhaustible by a key
/// like `a[a][a][a]…`. Legitimate Directus shapes nest a handful of
/// segments (filter → relation → field → operator, deep → field →
/// _filter → field → operator); 32 is generous headroom. Over-deep keys
/// collapse to one literal top-level key, which no parameter reader
/// recognises — fail closed, never a deep structure.
const MAX_KEY_SEGMENTS: usize = 32;

/// Parse a raw query string (without the leading `?`) into the nested map
/// express delivers as `req.query`. `+` decodes to a space (qs default);
/// invalid percent sequences stay literal (qs decode fallback).
pub fn parse_qs(input: &str) -> Map<String, Value> {
    let mut root = Map::new();

    for pair in input.split('&') {
        if pair.is_empty() {
            continue;
        }

        let (key, value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };

        let segments = split_key(key);
        if segments.len() > MAX_KEY_SEGMENTS {
            root.insert(decode(key), Value::String(decode(value)));
            continue;
        }
        insert_path(&mut root, &segments, Value::String(decode(value)));
    }

    root
}

fn decode(input: &str) -> String {
    // '+' → ' ' (qs), then percent-decode; malformed sequences stay literal.
    let spaced = input.replace('+', " ");
    let bytes = spaced.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'%' => match bytes
                .get(i + 1..i + 3)
                .and_then(|slice| std::str::from_utf8(slice).ok())
                .and_then(|slice| u8::from_str_radix(slice, 16).ok())
            {
                Some(byte) => {
                    out.push(byte);
                    i += 3;
                }
                None => {
                    out.push(b'%');
                    i += 1;
                }
            },
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }

    String::from_utf8_lossy(&out).into_owned()
}

/// Split a qs key into path segments: `filter[a][b][]` →
/// `["filter", "a", "b", ""]` (trailing empty bracket = array append marker).
fn split_key(key: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut in_bracket = false;

    for ch in key.chars() {
        match ch {
            '[' if !in_bracket => {
                in_bracket = true;
                if !current.is_empty() || segments.is_empty() {
                    segments.push(std::mem::take(&mut current));
                }
            }
            ']' if in_bracket => {
                in_bracket = false;
                segments.push(std::mem::take(&mut current));
            }
            other => current.push(other),
        }
    }

    if in_bracket {
        // Unterminated bracket: the remainder is a plain segment.
        segments.push(current);
    } else if !current.is_empty() || segments.is_empty() {
        segments.push(current);
    }

    segments
}

fn is_index(segment: &str) -> Option<usize> {
    // qs arrayLimit: indices 0..=19 build arrays.
    segment.parse::<usize>().ok().filter(|index| *index < 20)
}

/// Recursive descent: `head` names the container; the NEXT segment decides
/// whether it holds an object (plain key), an array (numeric index or the
/// `[]` append marker), or the leaf value.
fn insert_path(root: &mut Map<String, Value>, segments: &[String], value: Value) {
    if segments.is_empty() {
        return;
    }

    insert_value(root, segments, value);
}

fn insert_value(node: &mut Map<String, Value>, segments: &[String], value: Value) {
    let head = &segments[0];

    if segments.len() == 1 {
        // Leaf.
        if head.is_empty() {
            return; // `[]=x` with no parent array marker: out of the qs subset
        }

        if !node.contains_key(head) {
            node.insert(head.clone(), value);
        } else {
            let entry = node.get_mut(head).expect("contains key");

            match entry {
                Value::Array(items) => items.push(value),
                _ => {
                    let previous = entry.take();
                    *entry = Value::Array(vec![previous, value]);
                }
            }
        }
        return;
    }

    let next = &segments[1];

    if next.is_empty() {
        // `head[]` — append marker on an array container.
        let entry = node.entry(head.clone()).or_insert(Value::Array(Vec::new()));

        let Value::Array(items) = entry else { return };

        if segments.len() == 2 {
            items.push(value);
        } else {
            items.push(Value::Object(Map::new()));
            let Some(Value::Object(obj)) = items.last_mut() else {
                return;
            };
            insert_value(obj, &segments[2..], value);
        }

        return;
    }

    if let Some(index) = is_index(next) {
        // `head[N]` — array with index addressing (qs arrayLimit: N < 20).
        let entry = node.entry(head.clone()).or_insert(Value::Array(Vec::new()));

        let Value::Array(items) = entry else { return };

        while items.len() <= index {
            items.push(Value::Null); // qs pads sparse indices
        }

        if segments.len() == 2 {
            match &mut items[index] {
                Value::Null => items[index] = value,
                Value::Array(repeated) => repeated.push(value),
                existing => {
                    let previous = existing.take();
                    *existing = Value::Array(vec![previous, value]);
                }
            }
        } else {
            if items[index].is_null() {
                items[index] = Value::Object(Map::new());
            }

            if let Value::Object(obj) = &mut items[index] {
                insert_value(obj, &segments[2..], value);
            }
        }

        return;
    }

    // Object descent.
    let entry = node
        .entry(head.clone())
        .or_insert(Value::Object(Map::new()));

    match entry {
        Value::Object(map) => insert_value(map, &segments[1..], value),
        Value::Array(items) => {
            // Array-ified container from repeat keys: descend into the tail.
            if items.last().is_none_or(|last| !last.is_object()) {
                items.push(Value::Object(Map::new()));
            }

            let Some(Value::Object(obj)) = items.last_mut() else {
                return;
            };
            insert_value(obj, &segments[1..], value);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(input: &str) -> Value {
        Value::Object(parse_qs(input))
    }

    #[test]
    fn bracket_nesting_matches_express_qs() {
        assert_eq!(
            parse("filter[title][_eq]=parity alpha"),
            json!({ "filter": { "title": { "_eq": "parity alpha" } } })
        );
        assert_eq!(
            parse("aggregate[sum]=views"),
            json!({ "aggregate": { "sum": "views" } })
        );
        assert_eq!(
            parse("aggregate[sum][views]=x"),
            json!({ "aggregate": { "sum": { "views": "x" } } })
        );
    }

    #[test]
    fn numeric_segments_build_arrays() {
        assert_eq!(
            parse("filter[_or][0][title][_eq]=a&filter[_or][1][title][_eq]=b"),
            json!({ "filter": {
                "_or": [
                    { "title": { "_eq": "a" } },
                    { "title": { "_eq": "b" } },
                ]
            } })
        );
        assert_eq!(parse("x[0]=1&x[1]=2"), json!({ "x": ["1", "2"] }));
    }

    #[test]
    fn repeated_keys_and_empty_brackets_build_arrays() {
        assert_eq!(
            parse("filter[views][_nin][]=10&filter[views][_nin][]=20"),
            json!({ "filter": { "views": { "_nin": ["10", "20"] } } })
        );
        assert_eq!(parse("x=1&x=2"), json!({ "x": ["1", "2"] }));
        assert_eq!(parse("x[]=a&x[]=b"), json!({ "x": ["a", "b"] }));
    }

    #[test]
    fn plus_decodes_to_space_and_malformed_percents_stay() {
        assert_eq!(parse("q=parity+alpha")["q"], json!("parity alpha"));
        assert_eq!(parse("q=50%")["q"], json!("50%"));
        assert_eq!(parse("q=%zz")["q"], json!("%zz"));
        assert_eq!(parse("q=a%2Fb")["q"], json!("a/b"));
    }

    #[test]
    fn bare_keys_and_empty_input() {
        assert_eq!(parse_qs(""), Map::new());
        assert_eq!(parse("flag"), json!({ "flag": "" }));
        assert_eq!(
            parse("meta=total_count&fields=id")["meta"],
            json!("total_count")
        );
    }

    #[test]
    fn dotted_keys_stay_single_segments() {
        assert_eq!(
            parse("filter[tags.tag][_in]=[rust]"),
            json!({ "filter": { "tags.tag": { "_in": "[rust]" } } })
        );
    }
    #[test]
    fn over_deep_bracket_nesting_collapses_to_a_literal_key() {
        let mut key = String::from("filter");
        for _ in 0..5000 {
            key.push_str("[a]");
        }
        let parsed = parse_qs(&format!("{key}=x&fields=id"));
        assert!(!parsed.contains_key("filter"), "no deep filter structure");
        assert_eq!(parsed["fields"], Value::String("id".into()));
    }

    #[test]
    fn legitimate_deep_filter_shape_still_parses() {
        let parsed = parse_qs("deep[author][_filter][name][_eq]=Ada");
        assert_eq!(
            parsed["deep"]["author"]["_filter"]["name"]["_eq"],
            Value::String("Ada".into())
        );
    }
}
