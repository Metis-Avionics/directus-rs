//! The chain-JSON helper set the ops share — byte-exact ports of the fork's
//! `packages/utils/shared` surface slices the ops touch.
//!
//! Fork references (each probe-verified against the fork's built dist on the
//! day of porting; see CONTRACT.toml `[ops.divergences]` for the corners):
//!
//! * `optionToString` — `typeof option === 'object' ? JSON.stringify(option) :
//!   String(option)` (`apply-options-data.ts`): objects, arrays AND `null`
//!   stringify; absent options ride `String(undefined)` → the text
//!   `"undefined"`.
//! * `parseJSON` — `JSON.parse` with the `__proto__`-reviver guard
//!   (`parse-json.ts`): a `__proto__` key at ANY object level is dropped. It
//!   throws on invalid JSON (`SyntaxError`) — the fork's op handlers let that
//!   surface.
//! * `isValidJSON` — parseability probe (`is-valid-json.ts`).
//! * `toArray` — `string → split(',')`, arrays pass, anything else wraps
//!   (`to-array.ts`).
//! * npm `encodeurl@2.0.0` — non-URL code points percent-encoded, valid `%HH`
//!   escapes left as-is (fork: `api/src/operations/request/index.ts`).

use serde_json::Value as Json;

/// Fork `optionToString` over an ABSENT-option option (`None` renders the
/// text `"undefined"` — `String(undefined)`).
pub fn option_to_string(value: Option<&Json>) -> String {
    match value {
        // typeof 'object' covers null too → JSON.stringify(null) = "null".
        Some(item @ (Json::Object(_) | Json::Array(_) | Json::Null)) => item.to_string(),
        Some(Json::String(text)) => text.clone(),
        Some(Json::Bool(flag)) => flag.to_string(),
        Some(Json::Number(number)) => number.to_string(),
        None => "undefined".to_string(),
    }
}

/// fork `optionToObject`: strings JSON-parse (invalid text rides back as
/// the string — the throwing surface is the transform op's class), every
/// other value passes through verbatim.
pub fn option_to_object(value: &Json) -> Json {
    match value {
        Json::String(text) => {
            if is_valid_json(value) {
                parse_json(value)
            } else {
                Json::String(text.clone())
            }
        }
        other => other.clone(),
    }
}

/// Fork `parseJSON` with the noproto reviver: JSON text parses (invalid → the
/// `SyntaxError` fault class), `__proto__` keys drop at every object level.
pub fn parse_json(input: &Json) -> Json {
    match input {
        Json::String(text) => match serde_json::from_str::<Json>(text) {
            Ok(parsed) => drop_proto(parsed),
            Err(_) => drop_proto(input.clone()),
        },
        // The fork only ever JSON.parses strings; other types ride back.
        _ => drop_proto(input.clone()),
    }
}

/// Fork `isValidJSON(input: string)`: parseability probe (non-string input
/// parses as JSON.parse-coerce garbage → `false` for objects/numbers alike,
/// mirroring `JSON.parse({})` throwing).
pub fn is_valid_json(input: &Json) -> bool {
    let Json::String(text) = input else {
        return false;
    };
    serde_json::from_str::<Json>(text).is_ok()
}

/// Removes every `__proto__` key from nested objects (the fork's noproto
/// reviver returns `undefined` for that key → the key is dropped by
/// `JSON.parse`).
fn drop_proto(value: Json) -> Json {
    match value {
        Json::Object(entries) => {
            let mut map = serde_json::Map::new();
            for (key, member) in entries {
                if key == "__proto__" {
                    continue;
                }
                map.insert(key, drop_proto(member));
            }
            Json::Object(map)
        }
        Json::Array(items) => Json::Array(items.into_iter().map(drop_proto).collect()),
        other => other,
    }
}

/// Fork `toArray`: comma-split strings, arrays pass, scalars wrap.
pub fn to_array(value: &Json) -> Vec<Json> {
    match value {
        Json::String(text) => text
            .split(',')
            .map(|part| Json::String(part.to_string()))
            .collect(),
        Json::Array(items) => items.clone(),
        other => vec![other.clone()],
    }
}

/// JS truthiness over JSON (the fork's `option ? ... : null` gates): `null`,
/// `false`, `0`, `""` are falsy; empty arrays/objects are truthy.
pub fn is_truthy(value: &Json) -> bool {
    match value {
        Json::Null | Json::Bool(false) => false,
        Json::Bool(true) => true,
        Json::Number(number) => number.as_f64().is_some_and(|n| n != 0.0),
        Json::String(text) => !text.is_empty(),
        Json::Array(_) | Json::Object(_) => true,
    }
}

/// fork `String(value)` over JSON numbers diverges on exotic float formats —
/// the chain carries exact integers and common decimals, where serde and JS
/// print identically (quirk-ledgered: CONTRACT.toml `[ops.divergences]`
/// `number_string_format`).
pub fn js_string(value: &Json) -> String {
    match value {
        Json::String(text) => text.clone(),
        Json::Bool(flag) => flag.to_string(),
        // JS String(5.0) prints "5" — serde's Number Display would print
        // "5.0"; the integral form wins when the chain carries it.
        Json::Number(number) => match (number.as_f64(), number.as_i64()) {
            (Some(_value), Some(_)) => number.to_string(),
            (Some(value), None) if value.fract() == 0.0 && value.abs() < 9.0e15 => {
                format!("{}", value as i64)
            }
            _ => number.to_string(),
        },
        Json::Null => "null".to_string(),
        // fork String([a, b]) → "a,b" (Array toString joins); plain objects
        // render "[object Object]" — both pinned on the condition rows.
        Json::Array(items) => items.iter().map(js_string).collect::<Vec<_>>().join(","),
        Json::Object(_) => "[object Object]".to_string(),
    }
}

const HEX: &[u8] = b"0123456789ABCDEF";

/// npm `encodeurl@2.0.0` port (fork: `request/index.ts` `url: encodeUrl(url)`).
///
/// Safe sets per the module regex: `!`, `#`..`;`, `=`, `?`..`_`, `a`..`z`,
/// `|`, `~` pass; a `%` passes ONLY as part of a full `%HH` escape pair
/// (including the module's own quirk that a lone trailing `%H` — one hex
/// digit at end-of-string — is LEFT AS-IS, because the npm regex's escape
/// alternatives never match one-hex-at-end). The unmatched-surrogate
/// substitution is structurally a no-op here: Rust `&str` cannot hold unpaired
/// surrogates. Every unsafe run percent-encodes its UTF-8 bytes.
pub fn encode_url(url: &str) -> String {
    let bytes = url.as_bytes();
    let mut out = String::with_capacity(url.len());
    let mut run: Vec<u8> = Vec::new();

    let good = |index: usize| -> bool {
        let byte = bytes[index];
        if byte == b'%' {
            // npm exactness: [^hex] or hex+[non-hex] or end-after-% mark the
            // % bad; one hex digit followed by end does NOT.
            match (bytes.get(index + 1), bytes.get(index + 2)) {
                // %H<end>: neither escape alternative matches → good.
                (Some(&b1), None) if b1.is_ascii_hexdigit() => true,
                (Some(&b1), Some(&b2)) => b1.is_ascii_hexdigit() && b2.is_ascii_hexdigit(),
                _ => false,
            }
        } else {
            matches!(
                byte,
                0x21 | 0x23..=0x3B | 0x3D | 0x3F..=0x5F | 0x61..=0x7A | 0x7C | 0x7E
            )
        }
    };

    for (index, &byte) in bytes.iter().enumerate() {
        if good(index) {
            if !run.is_empty() {
                percent_encode_bytes(&run, &mut out);
                run.clear();
            }
            out.push(byte as char);
        } else {
            run.push(byte);
        }
    }
    if !run.is_empty() {
        percent_encode_bytes(&run, &mut out);
    }
    debug_assert!(
        !out.contains('\u{FFFD}'),
        "replacement chars only ride the fork's surrogate path"
    );
    out
}

/// Percent-encode every byte (encodeURI semantics over an already-bad run).
fn percent_encode_bytes(bytes: &[u8], out: &mut String) {
    // The run may span multi-byte UTF-8 characters; percent-encoding rides
    // the raw UTF-8 bytes (what encodeURI emits).
    let text = std::str::from_utf8(bytes).unwrap_or("");
    for character in text.chars() {
        let mut buffer = [0u8; 4];
        for byte in character.encode_utf8(&mut buffer).as_bytes() {
            if matches!(byte, 0x21 | 0x23..=0x3B | 0x3D | 0x3F..=0x5F | 0x61..=0x7A | 0x7C | 0x7E)
                && *byte != b'%'
            {
                out.push(*byte as char);
            } else {
                let high = HEX[((*byte >> 4) & 0x0F) as usize];
                let low = HEX[(*byte & 0x0F) as usize];
                out.push('%');
                out.push(high as char);
                out.push(low as char);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Fork probe: objects/arrays/null stringify, scalars print, absent
    /// renders "undefined".
    #[test]
    fn option_to_string_matches_the_fork() {
        assert_eq!(option_to_string(Some(&json!({"a": 1}))), r#"{"a":1}"#);
        assert_eq!(option_to_string(Some(&json!([1, 2]))), "[1,2]");
        assert_eq!(option_to_string(Some(&json!(null))), "null");
        assert_eq!(option_to_string(Some(&json!("plain"))), "plain");
        assert_eq!(option_to_string(Some(&json!(true))), "true");
        assert_eq!(option_to_string(Some(&json!(1.5))), "1.5");
        assert_eq!(option_to_string(None), "undefined");
    }

    /// Fork: invalid JSON text → the string passes through (optionToObject's
    /// parseJSON throw class is the transform op's, not here).
    #[test]
    fn parse_json_wraps_and_guards_proto() {
        assert_eq!(parse_json(&json!("\"x\"")), json!("x"));
        assert_eq!(parse_json(&json!("not-json")), json!("not-json"));
        let parsed = parse_json(&json!(r#"{"__proto__":{"x":1},"a":2}"#));
        assert_eq!(parsed, json!({"a": 2}));
        assert_eq!(parse_json(&json!(5)), json!(5));
    }

    /// Fork: JSON.stringify(null) → "null" but String(undefined) →
    /// "undefined".
    #[test]
    fn is_valid_json_gate() {
        assert!(is_valid_json(&json!("1")));
        assert!(!is_valid_json(&json!("not-json")));
        assert!(!is_valid_json(&json!(5)));
    }

    /// Fork: strings comma-split; arrays pass; scalars wrap.
    #[test]
    fn to_array_matches_the_fork() {
        assert_eq!(to_array(&json!("a,b")), vec![json!("a"), json!("b")]);
        assert_eq!(to_array(&json!([1])), vec![json!(1)]);
        assert_eq!(to_array(&json!(5)), vec![json!(5)]);
    }

    /// encodeurl@2.0.0 probe cases (fork package behavior).
    #[test]
    fn encode_url_matches_the_fork() {
        assert_eq!(
            encode_url("https://ex.com/a?b=c d"),
            "https://ex.com/a?b=c%20d"
        );
        // A valid %HH escape rides untouched.
        assert_eq!(encode_url("https://ex.com/%2Fx"), "https://ex.com/%2Fx");
        // A broken escape re-encodes the % too.
        assert_eq!(encode_url("https://ex.com/%2o"), "https://ex.com/%252o");
        // The npm regex's one-hex-at-end quirk leaves the bytes alone.
        assert_eq!(encode_url("https://ex.com/%2"), "https://ex.com/%2");
        assert_eq!(encode_url("https://ex.com/%3"), "https://ex.com/%3");
        // Non-ASCII rides UTF-8 percent bytes (encodeURI output shape).
        assert_eq!(encode_url("https://ex.com/é"), "https://ex.com/%C3%A9");
        assert_eq!(encode_url("a|b!c"), "a|b!c");
    }

    /// JS truthiness over JSON.
    #[test]
    fn truthiness_gates_null_and_zero() {
        assert!(!is_truthy(&json!(null)));
        assert!(!is_truthy(&json!(false)));
        assert!(!is_truthy(&json!(0)));
        assert!(!is_truthy(&json!("")));
        assert!(is_truthy(&json!([])));
        assert!(is_truthy(&json!({})));
        assert!(is_truthy(&json!("0")));
        assert!(is_truthy(&json!(true)));
    }
}
