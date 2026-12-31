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
//! masked-string re-parse surfaces the EOF message. `{`/`[`-leading parse
//! failures ride the V8 positioned family through the same envelope. Two
//! positioned families are byte-mapped from serde_json's error to V8's text
//! (2026-12-18, both recorded live in the goldens): `expected \`:\`` →
//! `Expected ':' after property name in JSON at position P (line L column
//! C)` (replay row 9) and the array-element family (`expected \`,\` or
//! \`]\`` / `EOF while parsing a list`) → `Expected ',' or ']' after array
//! element in JSON at position P (line L column C)` (the `[1,2` capture).
//! Every OTHER positioned family (object EOF, `expected \`,\` or \`}\``,
//! trailing characters, string escapes, …) still renders serde_json's text
//! inside the same envelope/class/status — that remainder is the documented
//! residual (CONTRACT, the body-adapter seam), narrowed but not closed: no
//! fork bytes for those families are recorded in the goldens, and the fork
//! checkout is unavailable in this environment to capture more.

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
                // mid-value end).
                let is_bare_opener = text.trim() == "{" || text.trim() == "[";
                let is_value_eof =
                    error.is_eof() && error.to_string().starts_with("EOF while parsing a value");

                if is_bare_opener || is_value_eof {
                    return Err(DirectusError::InvalidPayload {
                        reason: "Unexpected end of JSON input".to_owned(),
                    });
                }

                // The two recorded positioned families map byte-exact onto
                // V8's text; the unrecorded remainder keeps serde's text
                // (the narrowed residual — see the module docs).
                return Err(DirectusError::InvalidPayload {
                    reason: v8_positioned_text(&text, &error).unwrap_or_else(|| error.to_string()),
                });
            }

            // Any other non-`{`/`[` body: the strict gate FABRICATES before
            // parsing (first-char violations `abc` / `5 6` / ` nul` — live
            // rows 3-5, 14); byte-exact.
            Err(strict_syntax(&text, first))
        }
    }
}

/// Map serde_json's positioned error onto V8's `JSON.parse` text for the
/// two families recorded live in the goldens; `None` for every other family
/// (the caller keeps serde's text — the narrowed residual).
///
/// V8's `position` is the 0-based character offset of the offending token
/// and its `column` is 1-based within the line; serde_json reports the same
/// line/column for the token families, so the offset is re-derived from
/// them. For the list-EOF family serde's column points at the last consumed
/// character while V8 points one past the end, so the position/line/column
/// are derived from the trimmed text length instead (`[1,2` → position 4,
/// line 1 column 5 — the capture).
fn v8_positioned_text(text: &str, error: &serde_json::Error) -> Option<String> {
    let message = error.to_string();
    let (family, _) = message.rsplit_once(" at line ")?;
    let (line, column) = (error.line(), error.column());

    // 0-based character offset of (line, column) in `text`.
    let offset_of = |line: usize, column: usize| -> usize {
        text.split_inclusive('\n')
            .take(line.saturating_sub(1))
            .map(|chunk| chunk.chars().count())
            .sum::<usize>()
            + column.saturating_sub(1)
    };

    match family {
        // Replay row 9: `{"a" 1` → position 5 (line 1 column 6).
        "expected `:`" => Some(format!(
            "Expected ':' after property name in JSON at position {} (line {line} column {column})",
            offset_of(line, column)
        )),
        // The array-element family, mid-text arm (`[1 2]`).
        "expected `,` or `]`" => Some(format!(
            "Expected ',' or ']' after array element in JSON at position {} (line {line} column {column})",
            offset_of(line, column)
        )),
        // The array-element family, EOF arm (`[1,2` → position 4, column 5).
        "EOF while parsing a list" => {
            let trimmed = text.trim_end();
            let position = trimmed.chars().count();
            let line = trimmed.matches('\n').count() + 1;
            let column = trimmed
                .rsplit('\n')
                .next()
                .map_or(1, |tail| tail.chars().count() + 1);
            Some(format!(
                "Expected ',' or ']' after array element in JSON at position {position} (line {line} column {column})"
            ))
        }
        _ => None,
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
    fn recorded_positional_families_render_v8_text() {
        // Replay row 9, byte-exact (the envelope adds the trailing period).
        assert_eq!(
            reason("{\"a\" 1"),
            "Expected ':' after property name in JSON at position 5 (line 1 column 6)"
        );
        // The same family multi-line: position counts the newline.
        assert_eq!(
            reason("{\n\"a\" 1"),
            "Expected ':' after property name in JSON at position 6 (line 2 column 5)"
        );
        // The `[1,2` capture, byte-exact: the structural list EOF rides the
        // array-element family, NOT the EOF family.
        assert_eq!(
            reason("[1,2"),
            "Expected ',' or ']' after array element in JSON at position 4 (line 1 column 5)"
        );
        // The array-element family mid-text.
        assert_eq!(
            reason("[1 2]"),
            "Expected ',' or ']' after array element in JSON at position 3 (line 1 column 4)"
        );
    }

    #[test]
    fn unrecorded_positional_families_keep_serde_text() {
        // The narrowed residual, pinned so it cannot silently widen or
        // close: no fork bytes for the object-EOF family are recorded, so
        // serde's text rides the same envelope until a capture settles it.
        assert!(
            reason("{\"a\":1").starts_with("EOF while parsing an object"),
            "object EOF stays serde-text (residual): {}",
            reason("{\"a\":1")
        );
    }
}
