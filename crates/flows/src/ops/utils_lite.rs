//! The option-normalization slices the item/token ops share BEYOND the
//! flow-ops merge's [`super::utils`] (that module carries the landed ops'
//! `optionToString` / `optionToObject` / `toArray` / `is_truthy` /
//! `js_string` — the item ops ride the SAME functions, never a second
//! table). What lives here: the lodash (`isEmpty` / `isNil`) + plain-throw
//! `optionToObject` shapes those landed ops did not need, byte-pin each.
//!
//! Fork/`node_modules` probes (pin day):
//! * lodash `isEmpty` — numbers, booleans, functions, `null`/`undefined`,
//!   `""` and `{}` are EMPTY (`isEmpty(5)` → true — not a collection);
//!   non-empty arrays/strings/objects are not;
//! * lodash `isNil` — `null`/`undefined` only (`isNil('')` → false);
//! * `optionToObject('not-json')` throws the fork's `JSON.parse`
//!   SyntaxError — the ITEM/token ops hit that throw at the op layer
//!   (probe 2026-12-15 over `packages/utils/dist`, `parseJSON`).

use serde_json::Value as Json;

/// lodash `isEmpty` over the normalized option (`{}[]""` are empty — AND so
/// are numbers, booleans and `null`, the fork's non-collection values).
pub fn is_empty(value: &Json) -> bool {
    match value {
        Json::Null | Json::Bool(_) => true,
        Json::Number(_) => true,
        Json::String(text) => text.is_empty(),
        Json::Array(items) => items.is_empty(),
        Json::Object(map) => map.is_empty(),
    }
}

/// lodash `isNil` (the fork's item-update/item-delete `keys` gate):
/// `null`/`undefined`; an empty STRING is not nil.
pub fn is_nil(value: Option<&Json>) -> bool {
    matches!(value, None | Some(Json::Null))
}

/// The `!text.trim()` gate (`readPrompt`'s empty check).
pub fn is_blank(text: &str) -> bool {
    text.trim().is_empty()
}

/// The optional text render: JSON strings carry their text, everything else
/// is `None` (the accountability `ip`/`role` string-field reads).
pub fn js_text(value: Option<&Json>) -> Option<String> {
    match value {
        Some(Json::String(text)) => Some(text.clone()),
        _ => None,
    }
}

/// Fork `optionToObject` AT THE OP LAYER — the throwing surface the fork's
/// item/token/ai handlers own. A string parses (the fork's `parseJSON`:
/// proto-key-free — [`super::utils::parse_json`]); an unparseable string
/// throws the fork's `SyntaxError` row at the class the reject carries; a
/// non-string passes verbatim (the fork never proto-strips objects that
/// arrive as objects — probe 2026-12-15).
///
/// The V8 message bytes are the ledgered engine-native surface
/// (`[ops.divergences] transform_syntax_bytes` — the same `SyntaxError`
/// class, our serde wording, never rewritten to V8).
pub fn option_object_throwing(value: Option<&Json>) -> Result<Json, OperationFault> {
    let Some(value) = value else {
        return Ok(Json::Null);
    };

    match value {
        Json::String(text) => {
            if serde_json::from_str::<Json>(text).is_err() {
                let message = format!("invalid JSON text: {}", serde_parse_message(text));
                return Err(OperationFault::Syntax(message));
            }
            // Same function the fork's optionToObject reaches (strings parse
            // proto-free); non-proto texts are identity-parse equal.
            Ok(super::utils::parse_json(value))
        }
        other => Ok(other.clone()),
    }
}

/// The serde detail line the invalid-text row carries (the transform op
/// pins the same wording; the parse error detail is engine-native).
fn serde_parse_message(text: &str) -> String {
    serde_json::from_str::<Json>(text).unwrap_err().to_string()
}

/// The typed throw [`option_object_throwing`] surfaces (the op's reject row).
#[derive(Debug, Clone, PartialEq)]
pub enum OperationFault {
    /// `{name:'SyntaxError', message}` — the fork's `JSON.parse` class.
    Syntax(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// lodash probe (pin day): numbers, booleans, `null`, empty strings and
    /// empty objects are "empty" collections or worse; non-empty ones aren't.
    #[test]
    fn is_empty_mirrors_lodash() {
        assert!(is_empty(&json!({})));
        assert!(is_empty(&json!([])));
        assert!(is_empty(&json!("")));
        assert!(is_empty(&json!(null)));
        assert!(is_empty(&json!(0)));
        assert!(is_empty(&json!(5)), "lodash isEmpty(5) → true (probe)");
        assert!(
            is_empty(&json!(true)),
            "lodash isEmpty(true) → true (probe)"
        );
        assert!(is_empty(&json!(false)));
        assert!(!is_empty(&json!({"a": 1})));
        assert!(!is_empty(&json!([1])));
        assert!(!is_empty(&json!("abc")));
    }

    #[test]
    fn is_nil_mirrors_lodash() {
        assert!(is_nil(None));
        assert!(is_nil(Some(&json!(null))));
        assert!(
            !is_nil(Some(&json!(""))),
            "lodash isNil('') → false (probe)"
        );
        assert!(!is_nil(Some(&json!(0))));
    }

    #[test]
    fn js_text_carries_only_strings() {
        assert_eq!(js_text(Some(&json!("role-1"))), Some("role-1".to_owned()));
        assert_eq!(js_text(Some(&json!(5))), None);
        assert_eq!(js_text(None), None);
    }

    /// The fork's optionToObject throw shape (probe: throw name/message at
    /// our byte conventions; the fork's own wording is the ledger row).
    #[test]
    fn option_object_throwing_rejects_invalid_text() {
        let error =
            option_object_throwing(Some(&json!("not-json"))).expect_err("invalid JSON text throws");
        match error {
            OperationFault::Syntax(message) => {
                assert!(message.starts_with("invalid JSON text:"), "{message}");
            }
        }

        // valid JSON text parses through (proto-free).
        assert_eq!(
            option_object_throwing(Some(&json!("\"x\""))).expect("parses"),
            json!("x")
        );
        assert!(
            option_object_throwing(Some(&json!("not-json-as-flag"))).is_err(),
            "a non-parseable non-blank text throws too"
        );
    }

    #[test]
    fn option_object_throwing_passes_non_strings_verbatim() {
        assert_eq!(
            option_object_throwing(Some(&json!({"a": 1}))).expect("object passes"),
            json!({"a": 1})
        );
        assert_eq!(
            option_object_throwing(Some(&json!(5))).expect("number passes"),
            json!(5)
        );
        assert_eq!(
            option_object_throwing(None).expect("absent rides null"),
            json!(null)
        );
    }

    /// The fork's proto stance: STRING payloads drop `__proto__` (parseJSON's
    /// noproto reviver), object payloads pass verbatim (typeof short-circuit).
    #[test]
    fn option_object_throwing_proto_stance_is_the_forks() {
        let parsed = option_object_throwing(Some(&json!("{\"__proto__\":{\"x\":1},\"a\":2}")))
            .expect("parses");
        assert!(
            parsed.get("__proto__").is_none(),
            "string payload drops proto"
        );
        assert_eq!(parsed.get("a"), Some(&json!(2)));

        let verbatim = option_object_throwing(Some(&json!({
            "__proto__": {"x": 1},
            "a": 2
        })))
        .expect("object passes");
        assert_eq!(
            verbatim.get("__proto__"),
            Some(&json!({"x": 1})),
            "object payload rides verbatim (the fork never re-parses objects)"
        );
    }
}
