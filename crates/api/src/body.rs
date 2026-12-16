//! The fork's `express.json()` body gate for the schema-apply POSTs
//! (body-parser's strict-mode + parse-error envelope, byte-families captured
//! live on :8074 — `goldens/grc/apply-path-fork-replay.json` rows 3-14, the
//! body-literal stage): a top-level object/array passes (`[]` → the items
//! createMany lane; `{}` → the service's payload checks), every OTHER valid
//! JSON literal (`null`/`true`/`false`/numbers/strings — the strict gate
//! fires on the FIRST non-whitespace character, body-parser
//! `lib/types/json.js:79-96`) renders
//! `Invalid payload. Unexpected token '<char>', "<raw body>" is not valid
//! JSON.` — the quoted body stays RAW (the fork's message embeds `""str""`,
//! not escaped JSON). An empty body parses to `{}` (the fork's empty-body
//! special case); a whitespace-only body rides the EOF family
//! (`Unexpected end of JSON input.`) exactly like a truncated `{`/`[` body —
//! body-parser 2.4.0's `firstNonWhitespaceChar` is `undefined` there and the
//! masked-string re-parse surfaces the EOF message. `{`-leading non-EOF
//! parse failures pass the V8 positioned message through the same envelope
//! (`Expected ':' after property name in JSON at position 5 (line 1 column
//! 6).` — the live capture); the rung renders serde_json's positioned text
//! for that family — the serde/V8 error-TEXT mapping is the documented
//! residual (CONTRACT, the body-adapter seam): envelope, class, status and
//! position shape verified live; message text upstream-verbatim only for the
//! strict/EOF families.

use directus_core::error::DirectusError;
use serde_json::{Map, Value};

/// The fork's POST-body gate. `Ok` when the body rides the service.
///
/// # Errors
/// The captured body-literal families above.
pub fn strict_json_body(raw: &[u8]) -> Result<Value, DirectusError> {
    let text = String::from_utf8_lossy(raw).into_owned();

    // body-parser: a TRULY empty body parses to `{}` (the service sees it).
    if text.is_empty() {
        return Ok(Value::Object(Map::new()));
    }

    // The strict gate reads the FIRST non-whitespace character (the OK path
    // always has one); an absent character = whitespace-only body (live
    // rows: the `/collections '  '` → EOF family).
    let first = text.trim_start().chars().next();

    match serde_json::from_str::<Value>(&text) {
        Ok(value) => match value {
            // The strict-mode pass set: object and array bodies only. The
            // null literal is REJECTED by the first-char gate live (the fork
            // renders `Unexpected token 'n', "null" is not valid JSON` — the
            // earlier "null passes (typeof object)" reading was the
            // no-body/GET capture misread; fixed with the replay evidence).
            Value::Object(_) | Value::Array(_) => Ok(value),
            _ => Err(strict_syntax(&text, first.unwrap_or_default())),
        },
        Err(error) => {
            // The whitespace-only body has NO first character —
            // body-parser's `firstNonWhitespaceChar` is `undefined` there and
            // its masked re-parse surfaces the EOF message (live rows 6-7).
            let Some(first) = first else {
                return Err(DirectusError::InvalidPayload {
                    reason: "Unexpected end of JSON input".to_owned(),
                });
            };

            if first == '{' || first == '[' {
                // V8's positioned pass-through, except the abrupt families it
                // renders as EOF (live rows 8-9): the bare opener (`{`) and
                // serde's `EOF while parsing a value` (the `{"a":`
                // mid-value end). Deeper structural EOFs (`[1,2` → serde
                // "EOF while parsing a list") are the positioned residual —
                // V8 renders `Expected ',' or ']' after array element in
                // JSON at position 4 (line 1 column 5).` for the same bytes
                // (live row 13) — class/status/position shape verified,
                // serde/V8 TEXT mapping documented.
                let is_bare_opener = text.trim() == "{" || text.trim() == "[";
                let is_value_eof =
                    error.is_eof() && error.to_string().starts_with("EOF while parsing a value");

                if is_bare_opener || is_value_eof {
                    return Err(DirectusError::InvalidPayload {
                        reason: "Unexpected end of JSON input".to_owned(),
                    });
                }

                return Err(DirectusError::InvalidPayload {
                    reason: error.to_string(),
                });
            }

            // Any other non-`{`/`[` body: the strict gate FABRICATES before
            // parsing (first-char violations `abc` / `5 6` / ` nul` — live
            // rows 3-5, 14); byte-exact.
            Err(strict_syntax(&text, first))
        }
    }
}

/// `body-parser createStrictSyntaxError` (the fork's envelope wraps it in the
/// `Invalid payload.` template — `packages/errors invalid-payload`).
fn strict_syntax(text: &str, first: char) -> DirectusError {
    DirectusError::InvalidPayload {
        reason: format!("Unexpected token '{first}', \"{text}\" is not valid JSON"),
    }
}

#[cfg(test)]
mod body_tests {
    use super::*;

    fn reason(raw: &str) -> String {
        match strict_json_body(raw.as_bytes()) {
            Ok(_) => panic!("expected rejection for {raw:?}"),
            Err(DirectusError::InvalidPayload { reason }) => reason,
            Err(other) => panic!("unexpected error class: {other:?}"),
        }
    }

    #[test]
    fn object_array_pass() {
        assert!(strict_json_body(br#"{"a":1}"#).is_ok());
        assert!(strict_json_body(br#"[1,2]"#).is_ok());
        assert!(strict_json_body(b"").is_ok());
    }

    #[test]
    fn null_literal_is_rejected_like_the_fork() {
        // live: POST /collections null → 400
        // `Invalid payload. Unexpected token 'n', "null" is not valid JSON.`
        assert_eq!(
            reason("null"),
            "Unexpected token 'n', \"null\" is not valid JSON"
        );
    }

    #[test]
    fn primitives_fabricate_the_token_bytes() {
        assert_eq!(reason("5"), "Unexpected token '5', \"5\" is not valid JSON");
        assert_eq!(
            reason("5 6"),
            "Unexpected token '5', \"5 6\" is not valid JSON"
        );
        assert_eq!(
            reason("true"),
            "Unexpected token 't', \"true\" is not valid JSON"
        );
        assert_eq!(
            reason("false"),
            "Unexpected token 'f', \"false\" is not valid JSON"
        );
        assert_eq!(
            reason("abc"),
            "Unexpected token 'a', \"abc\" is not valid JSON"
        );
        assert_eq!(
            reason("\"str\""),
            // The raw-quote embedding (the fork's message, NOT escaped JSON).
            "Unexpected token '\"', \"\"str\"\" is not valid JSON"
        );
        assert_eq!(
            reason("null "),
            // Raw body text (trailing whitespace included) with the token
            // from the first NON-whitespace char (live row 3's family).
            "Unexpected token 'n', \"null \" is not valid JSON"
        );
        assert_eq!(
            reason(" nul"),
            "Unexpected token 'n', \" nul\" is not valid JSON"
        );
    }

    #[test]
    fn eof_truncated_and_whitespace_bodies_render_the_end_of_input_family() {
        // Live rows 8-9 (`{"a":` / `{`) + rows 6-7 (whitespace-only bodies).
        assert_eq!(reason("{\"a\":"), "Unexpected end of JSON input");
        assert_eq!(reason("{"), "Unexpected end of JSON input");
        assert_eq!(reason("  "), "Unexpected end of JSON input");
        assert_eq!(reason("\t\n "), "Unexpected end of JSON input");
    }

    #[test]
    fn positional_failures_pass_serde_text_through_the_envelope() {
        // The documented residual: serde's positioned text (V8 renders
        // `Expected ':' after property name in JSON at position 5 (line 1
        // column 6).` for the same bytes — live row 9); the envelope/class/
        // status and the position shape are the control surface.
        assert_eq!(reason("{\"a\" 1"), "expected `:` at line 1 column 6");
        assert_eq!(
            reason("[1,2"),
            // live row 13: V8 `Expected ',' or ']' after array element in
            // JSON at position 4 (line 1 column 5)` — the structural EOF
            // rides the positioned residual, NOT the EOF family.
            "EOF while parsing a list at line 1 column 4"
        );
    }
}
