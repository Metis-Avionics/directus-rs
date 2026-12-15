//! The `validatePayload`/`generateJoi` port — the fork's filter-validation
//! engine the `condition` op rides (`validatePayload(parsedFilter, data,
//! { requireAll: true })`).
//!
//! Every rule's pass/fail matrix, error classification and message bytes were
//! probe-pinned against the FORK'S OWN built `joi@18.3.1` +
//! `joiValidationErrorItemToErrorExtensions` + `FailedValidationError` chain
//! on the day of porting (the probe transcripts are cited per rule in the
//! CONTRACT). Reject rows serialize as the fork's `serializeErrors` shape:
//! `{name, message, code: 'FAILED_VALIDATION', status: 400, extensions}` —
//! the wire shape exec inputs already carry (CONTRACT `[ops.divergences]`
//! `row_shape`).
//!
//! Quirk parity is byte-exact where the oracle showed it: the array-`_contains`
//! extraction throw, the `_ends_with` empty-substring extraction bug,
//! `[object Object]` message rendering, the numeric coercion regex with its
//! `number.unsafe` shadowing, and the joi Assert/TypeError throw families.
//! The genuinely divergent corners live in CONTRACT.toml `[ops.divergences]`.

use serde_json::{Map, Value as Json};

use crate::ops::parse_filter::{RELATIONAL_FILTER_OPERATORS, iso_string, parse_filter_date};
use crate::ops::utils;

/// The fork's `Number.MAX_SAFE_INTEGER` (the numeric unsafe bound).
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// generateJoi-level faults — the throw classes that escape the validation
/// engine itself (the condition handler has no try; flows.ts classifies them
/// per the serializeErrors convention).
#[derive(Debug, Clone, PartialEq)]
pub enum ValidationFault {
    /// joi `AssertError`s (`date must have a valid date format or reference`,
    /// `limit must be a number or reference`).
    Assert {
        /// The assert message byte shape (fork `AssertError` wording).
        message: String,
    },
    /// JS `TypeError`s escaping generation (`compareValue.every is not a
    /// function` for non-array `_between`; the spread TypeError for
    /// non-iterable `_in`).
    Type {
        /// The fork's TypeError message bytes.
        message: String,
    },
    /// The extraction throw (the fork's extensions mapper refuses array-rule
    /// error items).
    Unmappable,
    /// JS `SyntaxError` classes at engine surfaces (RegExp compilation).
    Syntax {
        /// The SyntaxError message bytes (ours where the engine owns the
        /// surface — see the `regex_flavor` ledger row).
        message: String,
    },
    /// The fork's `[generateJoi]` throws for rule-less/field-less filters.
    Generate {
        /// The byte-exact `[generateJoi]` message.
        message: String,
    },
}

impl ValidationFault {
    /// The serialized reject row (fork `serializeErrors` shape).
    pub fn to_reject_value(&self) -> Json {
        match self {
            Self::Assert { message } => error_row_json("AssertError", message),
            Self::Type { message } => error_row_json("TypeError", message),
            Self::Unmappable => error_row_json(
                "Error",
                "Couldn't extract validation error type from Joi validation error item",
            ),
            Self::Syntax { message } => error_row_json("SyntaxError", message),
            Self::Generate { message } => error_row_json("Error", message),
        }
    }
}

/// The `{name, message}` row (fork `serializeErrors` output for a plain
/// `Error`-family instance — the engine convention per error.rs).
fn error_row_json(name: &str, message: &str) -> Json {
    let mut row = Map::new();
    row.insert("name".into(), Json::String(name.to_string()));
    row.insert("message".into(), Json::String(message.to_string()));
    Json::Object(row)
}

/// One `FAILED_VALIDATION` row crossing the chain (fork
/// `serializeErrors(new FailedValidationError(extensions))`).
#[derive(Debug, Clone, PartialEq)]
pub struct ValidationRow {
    /// Fork `name` (`'DirectusError'` — every createError class).
    pub name: String,
    /// Fork `message` (the byte-exact `messageConstructor` output).
    pub message: String,
    /// Fork `code` (`'FAILED_VALIDATION'`).
    pub code: String,
    /// Fork `status` (400).
    pub status: u16,
    /// Fork `extensions` (the joi-error-item mapping).
    pub extensions: Map<String, Json>,
}

impl ValidationRow {
    /// The serialized row (key order = fork `serializeErrors` insertion).
    pub fn to_value(&self) -> Json {
        let mut row = Map::new();
        row.insert("name".into(), Json::String(self.name.clone()));
        row.insert("message".into(), Json::String(self.message.clone()));
        row.insert("code".into(), Json::String(self.code.clone()));
        row.insert("status".into(), Json::Number(self.status.into()));
        row.insert("extensions".into(), Json::Object(self.extensions.clone()));
        Json::Object(row)
    }
}

/// Builds a FAILED_VALIDATION row: extensions key order = the fork mapper's
/// assignment order (`field, path, type, valid|invalid|substring`), message =
/// the fork's `messageConstructor`.
fn failed_row(
    field: &str,
    path: &[String],
    kind: &str,
    extra: Option<(&str, Json)>,
) -> ValidationRow {
    let mut extensions = Map::new();
    extensions.insert("field".into(), Json::String(field.to_string()));
    extensions.insert(
        "path".into(),
        Json::Array(path.iter().map(|part| Json::String(part.clone())).collect()),
    );
    extensions.insert("type".into(), Json::String(kind.to_string()));
    if let Some((key, value)) = extra
        && !key.is_empty()
    {
        extensions.insert(key.to_string(), value);
    }
    ValidationRow {
        name: "DirectusError".to_string(),
        message: failed_message(&extensions),
        code: "FAILED_VALIDATION".to_string(),
        status: 400,
        extensions,
    }
}

/// fork `messageConstructor(extensions)` byte-exact (the `"${value}"`
/// interpolations render via `js_string` — `"[object Object]"` for objects,
/// `null` for nulls, `true` for booleans).
fn failed_message(extensions: &Map<String, Json>) -> String {
    let field = extensions
        .get("field")
        .and_then(Json::as_str)
        .unwrap_or_default();
    let path = extensions
        .get("path")
        .and_then(Json::as_array)
        .map(|parts| {
            parts
                .iter()
                .map(|part| match part {
                    Json::String(text) => text.clone(),
                    other => other.to_string(),
                })
                .collect::<Vec<_>>()
                .join(".")
        })
        .unwrap_or_default();
    let kind = extensions
        .get("type")
        .and_then(Json::as_str)
        .unwrap_or_default();
    let mut message = if path.is_empty() {
        format!("Validation failed for field \"{field}\".")
    } else {
        format!("Validation failed for field \"{field}\" at \"{path}\".")
    };
    let quote = |value: &Json| format!("\"{}\"", utils::js_string(value));
    let list = |value: &Json| -> String {
        utils::to_array(value)
            .iter()
            .map(quote)
            .collect::<Vec<_>>()
            .join(", ")
    };
    match kind {
        "eq" => message += &format!(" Value has to be {}.", quote(&extensions["valid"])),
        "ieq" => {
            message += &format!(
                " Value has to be {} (case-insensitive).",
                quote(&extensions["valid"])
            )
        }
        "lt" => {
            message += &format!(
                " Value has to be less than {}.",
                quote(&extensions["valid"])
            )
        }
        "lte" => {
            message += &format!(
                " Value has to be less than or equal to {}.",
                quote(&extensions["valid"])
            )
        }
        "gt" => {
            message += &format!(
                " Value has to be greater than {}.",
                quote(&extensions["valid"])
            )
        }
        "gte" => {
            message += &format!(
                " Value has to be greater than or equal to {}.",
                quote(&extensions["valid"])
            )
        }
        "in" => message += &format!(" Value has to be one of {}.", list(&extensions["valid"])),
        "neq" => message += &format!(" Value can't be {}.", quote(&extensions["invalid"])),
        "nieq" => {
            message += &format!(
                " Value can't be {} (case-insensitive).",
                quote(&extensions["invalid"])
            )
        }
        "nin" => message += &format!(" Value can't be one of {}.", list(&extensions["invalid"])),
        "contains" => {
            message += &format!(" Value has to contain {}.", quote(&extensions["substring"]))
        }
        "icontains" => {
            message += &format!(
                " Value has to contain {} (case-insensitive).",
                quote(&extensions["substring"])
            )
        }
        "ncontains" => {
            message += &format!(" Value can't contain {}.", quote(&extensions["substring"]))
        }
        "nicontains" => {
            message += &format!(
                " Value can't contain {} (case-insensitive).",
                quote(&extensions["substring"])
            )
        }
        "null" => message += " Value has to be null.",
        "nnull" => message += " Value can't be null.",
        "empty" => message += " Value has to be empty.",
        "nempty" => message += " Value can't be empty.",
        "required" => message += " Value is required.",
        "regex" => message += " Value doesn't have the correct format.",
        "unsafe" => message += " Value is not a safe number.",
        // starts_with family / email: no suffix text (fork).
        _ => {}
    }
    message
}

/// fork `validatePayload(filter, data, { requireAll: true })`. The flows
/// condition op always rides `requireAll` — every rule-level field key is a
/// required presence.
///
/// # Errors
/// [`ValidationFault`] for the generation-level throw classes.
pub fn validate_payload(
    filter: &Json,
    scope: &Json,
) -> Result<Vec<ValidationRow>, ValidationFault> {
    let Some((first, _)) = first_key(filter) else {
        return Err(ValidationFault::Generate {
            message: format!(
                "[generateJoi] Filter doesn't contain field key. Passed filter: {}",
                filter
            ),
        });
    };
    match first.as_str() {
        "_and" => {
            let mut rows = Vec::new();
            for branch in branches_of(filter) {
                rows.extend(validate_payload(&branch, scope)?);
            }
            Ok(rows)
        }
        "_or" => {
            let mut swallowed: Vec<ValidationRow> = Vec::new();
            for branch in branches_of(filter) {
                let branch_rows = validate_payload(&branch, scope)?;
                if branch_rows.is_empty() {
                    return Ok(Vec::new());
                }
                swallowed.extend(branch_rows);
            }
            Ok(swallowed)
        }
        _ => scan_fields(filter, scope, Vec::new()),
    }
}

fn branches_of(filter: &Json) -> Vec<Json> {
    value_of(filter).as_array().cloned().unwrap_or_default()
}

/// The per-field scan — one key + one rule per filter level (the fork's
/// `generateJoi` recursion; multi-entry values validate their FIRST key only,
/// mirroring `Object.keys(value)[0]`).
fn scan_fields(
    filter: &Json,
    scope: &Json,
    prefix: Vec<String>,
) -> Result<Vec<ValidationRow>, ValidationFault> {
    let Some((key, value)) = first_key(filter) else {
        return Err(ValidationFault::Generate {
            message: format!(
                "[generateJoi] Filter doesn't contain field key. Passed filter: {}",
                filter
            ),
        });
    };
    if !utils::is_truthy(&value) {
        // fork `if (!value)`: 0/false/''/null rule objects throw.
        return Err(ValidationFault::Generate {
            message: format!(
                "[generateJoi] Filter doesn't contain filter rule. Passed filter: {}",
                filter
            ),
        });
    }
    let mut path = prefix;
    path.push(key.clone());
    let field = path.first().cloned().unwrap_or_default();
    let suffix: Vec<String> = path.iter().skip(1).cloned().collect();

    // `Object.keys({})[0]` is undefined → the fork's else-branch treats the
    // rule as the no-op `Joi.any()` — presence only.
    let Some((operator, compare)) = first_key(&value) else {
        if scope.get(&key).is_none() {
            return Ok(vec![failed_row(&field, &suffix, "required", None)]);
        }
        return Ok(Vec::new());
    };
    if RELATIONAL_FILTER_OPERATORS.contains(&operator.as_str()) {
        // `_some`/`_none` reach generateJoi's operator branch with no
        // matching rule → any() → presence only (probe-pinned).
        if scope.get(&key).is_none() {
            return Ok(vec![failed_row(&field, &suffix, "required", None)]);
        }
        return Ok(Vec::new());
    }
    let payload = scope.get(&key);

    if !operator.starts_with('_') {
        // Nested field recursion (the value's first key is a FIELD).
        return scan_nested(&value, payload, path);
    }

    // requireAll presence: a MISSING key always errors first.
    let Some(payload) = payload else {
        return Ok(vec![failed_row(&field, &suffix, "required", None)]);
    };

    scan_rule(&operator, &compare, payload, &field, &suffix)
}

/// The nested-object leg (fork: `schema[key] = generateJoi(value)` wrapped in
/// the object schema): the payload slice must be an object, then the sub
/// filter validates against it with the same path discipline.
fn scan_nested(
    filter: &Json,
    payload: Option<&Json>,
    path: Vec<String>,
) -> Result<Vec<ValidationRow>, ValidationFault> {
    let field = path.first().cloned().unwrap_or_default();
    let suffix: Vec<String> = path.iter().skip(1).cloned().collect();
    match payload {
        // required(): a missing key stays the outer-level required row.
        None => Ok(vec![failed_row(&field, &suffix, "required", None)]),
        // Joi.object() on non-objects errors 'object.base' → mapped required.
        Some(Json::Object(entries)) => scan_fields(filter, &Json::Object(entries.clone()), path),
        Some(_) => Ok(vec![failed_row(&field, &suffix, "required", None)]),
    }
}

/// One rule evaluation — the fork's `generateJoi` operator table with joi's
/// own validation semantics (probe-matrix parity).
fn scan_rule(
    operator: &str,
    compare: &Json,
    payload: &Json,
    field: &str,
    suffix: &[String],
) -> Result<Vec<ValidationRow>, ValidationFault> {
    match operator {
        "_eq" | "_neq" => equality_rule(operator, compare, payload, field, suffix),
        // fork: `_ieq`/`_nieq` with a NON-EMPTY string compare ride the
        // string rules; other compares fall into the `_eq`/`_neq` bodies.
        "_ieq" | "_nieq" => ieq_nieq_rule(operator, compare, payload, field, suffix),
        "_in" | "_nin" => spread_rule(operator, compare, payload, field, suffix),
        "_contains" | "_icontains" | "_ncontains" | "_nicontains" => {
            contains_rule(operator, compare, payload, field, suffix)
        }
        "_starts_with" | "_nstarts_with" | "_istarts_with" | "_nistarts_with" | "_ends_with"
        | "_nends_with" | "_iends_with" | "_niends_with" => {
            anchors_rule(operator, compare, payload, field, suffix)
        }
        "_gt" | "_gte" | "_lt" | "_lte" => compare_rule(operator, compare, payload, field, suffix),
        "_between" | "_nbetween" => between_rule(operator, compare, payload, field, suffix),
        "_null" => {
            if payload.is_null() {
                Ok(Vec::new())
            } else {
                Ok(vec![failed_row(field, suffix, "null", None)])
            }
        }
        "_nnull" => {
            if payload.is_null() {
                Ok(vec![failed_row(field, suffix, "nnull", None)])
            } else {
                Ok(Vec::new())
            }
        }
        "_empty" => {
            if payload.as_str() == Some("") {
                Ok(Vec::new())
            } else {
                Ok(vec![failed_row(field, suffix, "empty", None)])
            }
        }
        "_nempty" => {
            if payload.as_str() == Some("") {
                Ok(vec![failed_row(field, suffix, "nempty", None)])
            } else {
                Ok(Vec::new())
            }
        }
        "_submitted" => Ok(Vec::new()), // presence already checked
        "_regex" => regex_rule(compare, payload, field, suffix),
        // Unknown operators (`_and`/`_or` nested under fields, `_bogus`, ...)
        // ride the fork's `Joi.any()` fallback: they pass.
        _ => Ok(Vec::new()),
    }
}

/// The equality family (`_eq`/`_neq`): the compare set = `[compare]` or
/// `[compare, typecast]` per the fork's typecast (numbers typecast to their
/// `String` form, number-shaped strings to their value, everything else
/// single), matching via strict equality; fail rows classify
/// `in|eq|null|empty` / `nin|neq|nnull|nempty`.
fn equality_rule(
    operator: &str,
    compare: &Json,
    payload: &Json,
    field: &str,
    suffix: &[String],
) -> Result<Vec<ValidationRow>, ValidationFault> {
    // fork joi-18: `.equal(<array>)` asserts at schema creation.
    if matches!(compare, Json::Array(_)) {
        return Err(ValidationFault::Assert {
            message: "Method no longer accepts array arguments: valid".to_string(),
        });
    }
    let typecast: Option<Json> = match compare {
        // fork: numbers typecast to their STRING form; strings Number()-
        // parse; the literal `null`/`''`/`true`/`false` and everything else
        // rides single-valued (the includes-check short-circuits to NaN).
        Json::Number(_) => Some(Json::String(utils::js_string(compare))),
        // fork: `''` sits in the includes-list → NaN → single-valued.
        Json::String(text) if !text.is_empty() => parse_js_number(text).map(Json::from),
        _ => None,
    };
    let values: Vec<Json> = match typecast {
        Some(cast) => vec![compare.clone(), cast],
        None => vec![compare.clone()],
    };
    let is_not = operator == "_neq";
    let matched = values
        .iter()
        .any(|member| json_strict_equal(member, payload));
    if matched != is_not {
        return Ok(Vec::new());
    }
    let (kind, extra_key, extra_value) = classify_valid_or_invalid(is_not, &values);
    Ok(vec![failed_row(
        field,
        suffix,
        kind,
        Some((extra_key, extra_value)),
    )])
}

/// fork `_ieq`/`_nieq` with a non-empty string compare: the string-rule path
/// (`string.ieq` / alternatives-conditional `string.nieq`).
fn ieq_nieq_rule(
    operator: &str,
    compare: &Json,
    payload: &Json,
    field: &str,
    suffix: &[String],
) -> Result<Vec<ValidationRow>, ValidationFault> {
    let can_ignore_case = compare.as_str().is_some_and(|text| !text.is_empty());
    if !can_ignore_case {
        // Falls into the `_eq`/`_neq` body (fork assignment order).
        let fallback = if operator == "_ieq" { "_eq" } else { "_neq" };
        return equality_rule(fallback, compare, payload, field, suffix);
    }
    match (operator, payload) {
        ("_ieq", Json::String(text)) => {
            let case_insensitive_eq =
                text.to_lowercase() == compare.as_str().unwrap_or_default().to_lowercase();
            if case_insensitive_eq {
                Ok(Vec::new())
            } else {
                Ok(vec![failed_row(
                    field,
                    suffix,
                    "ieq",
                    Some(("valid", compare.clone())),
                )])
            }
        }
        // string.base on a non-string → mapped required.
        ("_ieq", _) => Ok(vec![failed_row(field, suffix, "required", None)]),
        ("_nieq", Json::String(text)) => {
            let case_insensitive_eq =
                text.to_lowercase() == compare.as_str().unwrap_or_default().to_lowercase();
            if case_insensitive_eq {
                Ok(vec![failed_row(
                    field,
                    suffix,
                    "nieq",
                    Some(("invalid", compare.clone())),
                )])
            } else {
                Ok(Vec::new())
            }
        }
        // The fork's alternatives-conditional: non-strings pass.
        ("_nieq", _) => Ok(Vec::new()),
        _ => Ok(Vec::new()),
    }
}

/// fork `_in`/`_nin` — the ES spread semantics: arrays spread as-is, strings
/// spread into chars, everything else throws the spread TypeError.
fn spread_rule(
    operator: &str,
    compare: &Json,
    payload: &Json,
    field: &str,
    suffix: &[String],
) -> Result<Vec<ValidationRow>, ValidationFault> {
    let values: Vec<Json> = match compare {
        Json::Array(items) => items.clone(),
        Json::String(text) => text
            .chars()
            .map(|character| Json::String(character.to_string()))
            .collect(),
        _ => {
            return Err(ValidationFault::Type {
                message: "Spread syntax requires ...iterable[Symbol.iterator] to be function"
                    .to_string(),
            });
        }
    };
    let is_not = operator == "_nin";
    let matched = values
        .iter()
        .any(|member| json_strict_equal(member, payload));
    if matched != is_not {
        return Ok(Vec::new());
    }
    let (kind, extra_key, extra_value) = classify_valid_or_invalid(is_not, &values);
    Ok(vec![failed_row(
        field,
        suffix,
        kind,
        Some((extra_key, extra_value)),
    )])
}

/// Classifies a failing equality set: >1 members → `in`/`nin` with the full
/// list; otherwise the single value decides eq/null/empty (or neq family).
fn classify_valid_or_invalid(is_not: bool, values: &[Json]) -> (&'static str, &'static str, Json) {
    // (kind, extra key, extra value — the empty key = no tail field)
    if values.len() > 1 {
        let value = Json::Array(values.to_vec());
        if is_not {
            ("nin", "invalid", value)
        } else {
            ("in", "valid", value)
        }
    } else {
        let value = values.first().cloned().unwrap_or(Json::Null);
        match (&value, is_not) {
            // fork: the nullity classes carry NO valid/invalid field.
            (Json::Null, false) => ("null", "", Json::Null),
            (Json::Null, true) => ("nnull", "", Json::Null),
            (Json::String(text), false) if text.is_empty() => ("empty", "", Json::Null),
            (Json::String(text), true) if text.is_empty() => ("nempty", "", Json::Null),
            (_, false) => ("eq", "valid", value),
            (_, true) => ("neq", "invalid", value),
        }
    }
}

/// The contains family: string payloads ride substring matching; array
/// payloads ride the fork's array alternative (contains: ≥1 item must match —
/// failure is the extraction throw; ncontains: NO item may match); non-string
/// compares flip to `equal(true)`.
fn contains_rule(
    operator: &str,
    compare: &Json,
    payload: &Json,
    field: &str,
    suffix: &[String],
) -> Result<Vec<ValidationRow>, ValidationFault> {
    let insensitive = matches!(operator, "_icontains" | "_nicontains");
    let negate = matches!(operator, "_ncontains" | "_nicontains");
    let Some(needle) = compare.as_str() else {
        // fork `Joi.any().equal(true)`: the payload must BE true.
        return if payload == &Json::Bool(true) {
            Ok(Vec::new())
        } else {
            Ok(vec![failed_row(
                field,
                suffix,
                "eq",
                Some(("valid", Json::Bool(true))),
            )])
        };
    };
    let kind = match (negate, insensitive) {
        (false, false) => "contains",
        (false, true) => "icontains",
        (true, false) => "ncontains",
        (true, true) => "nicontains",
    };
    let substring_row = || failed_row(field, suffix, kind, Some(("substring", compare.clone())));
    match payload {
        Json::String(text) => {
            let contains = if insensitive {
                text.to_lowercase().contains(&needle.to_lowercase())
            } else {
                text.contains(needle)
            };
            if contains != negate {
                Ok(Vec::new())
            } else {
                Ok(vec![substring_row()])
            }
        }
        Json::Array(items) => {
            let any_contains = items.iter().any(|item| match item {
                Json::String(text) => {
                    if insensitive {
                        text.to_lowercase().contains(&needle.to_lowercase())
                    } else {
                        text.contains(needle)
                    }
                }
                _ => false,
            });
            if negate {
                // Every item must NOT contain; one match → the fork's
                // array.excludes row — unmappable (probe-pinned throw).
                if any_contains {
                    Err(ValidationFault::Unmappable)
                } else {
                    Ok(Vec::new())
                }
            } else {
                // ≥1 item must contain (items-required semantics); else the
                // fork's array.includesRequiredUnknowns — unmappable.
                if any_contains {
                    Ok(Vec::new())
                } else {
                    Err(ValidationFault::Unmappable)
                }
            }
        }
        // string.base on a non-string → mapped required row.
        _ => Ok(vec![failed_row(field, suffix, "required", None)]),
    }
}

/// The prefix/suffix family — pure string predicates (the fork's regexes are
/// exactly `^escaped.*` / `escaped$`).
/// Substring bytes: starts-family = the compare text; ends-family = `''`
/// (the fork's extraction bug — probe-pinned).
fn anchors_rule(
    operator: &str,
    compare: &Json,
    payload: &Json,
    field: &str,
    suffix: &[String],
) -> Result<Vec<ValidationRow>, ValidationFault> {
    let Some(anchor) = compare.as_str() else {
        return if payload == &Json::Bool(true) {
            Ok(Vec::new())
        } else {
            Ok(vec![failed_row(
                field,
                suffix,
                "eq",
                Some(("valid", Json::Bool(true))),
            )])
        };
    };
    let kind = operator.trim_start_matches('_');
    let is_not = kind.starts_with('n');
    let insensitive = kind.starts_with('i') || kind.starts_with("ni");
    let substring = if kind.ends_with("ends_with") {
        ""
    } else {
        anchor
    };
    let matched = match payload {
        Json::String(text) => {
            let (haystack, needle) = if insensitive {
                (text.to_lowercase(), anchor.to_lowercase())
            } else {
                (text.clone(), anchor.to_string())
            };
            if kind.ends_with("starts_with") {
                haystack.starts_with(&needle)
            } else {
                haystack.ends_with(&needle)
            }
        }
        // string.base → mapped required.
        _ => return Ok(vec![failed_row(field, suffix, "required", None)]),
    };
    if matched == is_not {
        Ok(vec![failed_row(
            field,
            suffix,
            kind,
            Some(("substring", Json::String(substring.to_string()))),
        )])
    } else {
        Ok(Vec::new())
    }
}

/// `_gt`/`_gte`/`_lt`/`_lte`: the number path when `Number(compare)` parses,
/// the date path otherwise (fork `instanceof Date || Number.isNaN(Number)`).
fn compare_rule(
    operator: &str,
    compare: &Json,
    payload: &Json,
    field: &str,
    suffix: &[String],
) -> Result<Vec<ValidationRow>, ValidationFault> {
    let kind = operator.trim_start_matches('_');
    match js_number(compare) {
        // Date path: a NaN (or absent) Number() value.
        Some(limit) if !limit.is_nan() => {
            let Some(value) = typed_number(payload) else {
                return Ok(vec![failed_row(field, suffix, "required", None)]);
            };
            match value {
                PayloadNumber::Unsafe => Ok(vec![failed_row(field, suffix, "unsafe", None)]),
                PayloadNumber::Value(value) => {
                    let ok = match kind {
                        "gt" => value > limit,
                        "gte" => value >= limit,
                        "lt" => value < limit,
                        _ => value <= limit,
                    };
                    if ok {
                        Ok(Vec::new())
                    } else {
                        Ok(vec![failed_row(
                            field,
                            suffix,
                            kind,
                            Some(("valid", number_json_or_null(limit))),
                        )])
                    }
                }
            }
        }
        _ => {
            let Some(limit_ms) = date_limit(compare) else {
                return Err(ValidationFault::Assert {
                    message: "date must have a valid date format or reference".to_string(),
                });
            };
            let Some(payload_ms) = parse_filter_date(payload) else {
                // Empty/unparseable payloads ride the required row (fork
                // `date.base` mapping OR the empty-presence short-circuit).
                return Ok(vec![failed_row(field, suffix, "required", None)]);
            };
            let ok = match kind {
                "gt" => payload_ms > limit_ms,
                "gte" => payload_ms >= limit_ms,
                "lt" => payload_ms < limit_ms,
                _ => payload_ms <= limit_ms,
            };
            if ok {
                Ok(Vec::new())
            } else {
                Ok(vec![failed_row(
                    field,
                    suffix,
                    kind,
                    Some(("valid", Json::String(iso_string(limit_ms)))),
                )])
            }
        }
    }
}

/// `_between`/`_nbetween`: number path when every bound `Number()`s inside
/// MAX_SAFE_INTEGER, date path otherwise (fork `.every` TypeError on
/// non-arrays). `_nbetween` may emit BOTH rows (probe-pinned: the fork's
/// `less(min).greater(max)` composes two independent rules); an unsafe
/// payload shadows the rule rows (probe-pinned).
fn between_rule(
    operator: &str,
    compare: &Json,
    payload: &Json,
    field: &str,
    suffix: &[String],
) -> Result<Vec<ValidationRow>, ValidationFault> {
    let Json::Array(bounds) = compare else {
        return Err(ValidationFault::Type {
            message: "compareValue.every is not a function".to_string(),
        });
    };
    let is_not = operator == "_nbetween";
    let numeric = bounds.iter().all(|bound| {
        js_number(bound)
            .is_some_and(|number| number.is_finite() && number.abs() <= MAX_SAFE_INTEGER)
    });
    if numeric {
        // The fork reads values[0]/values[1]; a thin/malformed array leaves
        // the missing bound undefined → joi's assert.
        let Some(low) = bounds.first().and_then(js_number) else {
            return Err(ValidationFault::Assert {
                message: "limit must be a number or reference".to_string(),
            });
        };
        let Some(high) = bounds.get(1).and_then(js_number) else {
            return Err(ValidationFault::Assert {
                message: "limit must be a number or reference".to_string(),
            });
        };
        let Some(payload_number) = typed_number(payload) else {
            return Ok(vec![failed_row(field, suffix, "required", None)]);
        };
        let PayloadNumber::Value(value) = payload_number else {
            return Ok(vec![failed_row(field, suffix, "unsafe", None)]);
        };
        let low_json = number_json_or_null(low);
        let high_json = number_json_or_null(high);
        let mut rows = Vec::new();
        if is_not {
            // fork: less(low).greater(high) — both rules report on failure.
            if value >= low {
                rows.push(failed_row(field, suffix, "lt", Some(("valid", low_json))));
            }
            if value <= high {
                rows.push(failed_row(field, suffix, "gt", Some(("valid", high_json))));
            }
        } else if value < low {
            rows.push(failed_row(field, suffix, "gte", Some(("valid", low_json))));
        } else if value > high {
            rows.push(failed_row(field, suffix, "lte", Some(("valid", high_json))));
        }
        Ok(rows)
    } else {
        // Date path: bounds must parse (joi asserts otherwise).
        let Some(low_ms) = date_limit(&bounds[0]) else {
            return Err(ValidationFault::Assert {
                message: "date must have a valid date format or reference".to_string(),
            });
        };
        let Some(high_ms) = date_limit(bounds.get(1).unwrap_or(&Json::Null)) else {
            return Err(ValidationFault::Assert {
                message: "date must have a valid date format or reference".to_string(),
            });
        };
        let Some(payload_ms) = parse_filter_date(payload) else {
            return Ok(vec![failed_row(field, suffix, "required", None)]);
        };
        let mut rows = Vec::new();
        if is_not {
            if payload_ms >= low_ms {
                rows.push(failed_row(
                    field,
                    suffix,
                    "lt",
                    Some(("valid", Json::String(iso_string(low_ms)))),
                ));
            }
            if payload_ms <= high_ms {
                rows.push(failed_row(
                    field,
                    suffix,
                    "gt",
                    Some(("valid", Json::String(iso_string(high_ms)))),
                ));
            }
        } else if payload_ms < low_ms {
            rows.push(failed_row(
                field,
                suffix,
                "gte",
                Some(("valid", Json::String(iso_string(low_ms)))),
            ));
        } else if payload_ms > high_ms {
            rows.push(failed_row(
                field,
                suffix,
                "lte",
                Some(("valid", Json::String(iso_string(high_ms)))),
            ));
        }
        Ok(rows)
    }
}

/// `_regex`: null/absent compares flip to `equal(true)`; the wrapped `/…/`
/// form strips its slashes (inner flags stay literal — fork quirk);
/// non-strings ride the required row.
fn regex_rule(
    compare: &Json,
    payload: &Json,
    field: &str,
    suffix: &[String],
) -> Result<Vec<ValidationRow>, ValidationFault> {
    let Some(pattern) = compare.as_str() else {
        return if payload == &Json::Bool(true) {
            Ok(Vec::new())
        } else {
            Ok(vec![failed_row(
                field,
                suffix,
                "eq",
                Some(("valid", Json::Bool(true))),
            )])
        };
    };
    let body = match pattern {
        pattern if pattern.len() >= 2 && pattern.starts_with('/') && pattern.ends_with('/') => {
            &pattern[1..pattern.len() - 1]
        }
        pattern => pattern,
    };
    let compiled = regex::Regex::new(body).map_err(|error| ValidationFault::Syntax {
        message: format!("Invalid regular expression: /{body}/: {error}"),
    })?;
    match payload {
        Json::String(text) => {
            if compiled.is_match(text) {
                Ok(Vec::new())
            } else {
                Ok(vec![failed_row(
                    field,
                    suffix,
                    "regex",
                    Some(("invalid", payload.clone())),
                )])
            }
        }
        _ => Ok(vec![failed_row(field, suffix, "required", None)]),
    }
}

/// joi-style number coercion of a PAYLOAD value for the numeric rules.
enum PayloadNumber {
    /// A coerced value.
    Value(f64),
    /// The fork's `number.unsafe` row (coerce round-trip OR the
    /// MAX_SAFE_INTEGER bound) — shadows the rule rows (probe-pinned).
    Unsafe,
}

fn typed_number(payload: &Json) -> Option<PayloadNumber> {
    match payload {
        Json::Number(number) => {
            let value = number.as_f64()?;
            if !value.is_finite() || value.abs() > MAX_SAFE_INTEGER {
                return Some(PayloadNumber::Unsafe);
            }
            Some(PayloadNumber::Value(value))
        }
        Json::String(text) => coerce_number_string(text),
        _ => None,
    }
}

/// joi's number-string shape + the two `number.unsafe` rounds (probe-pinned:
/// `0x10`/`Infinity`/`5abc` reject as base; `1e300`-shaped rounds-1 rejects
/// on the significant-digit round-trip; over-MAX_SAFE rejects in validate).
fn coerce_number_string(text: &str) -> Option<PayloadNumber> {
    let trimmed = text.trim();
    if !matches_number_regex(trimmed) {
        return None;
    }
    let value: f64 = trimmed.parse().ok()?;
    if !value.is_finite() {
        return None;
    }
    // Round 1 — the coerce-stage unsafe check.
    let round_trips = if trimmed.contains(['e', 'E']) {
        significant_digits(trimmed) == significant_digits(&js_number_string(value))
    } else {
        // The fork also skips the normalize compare when String(result)
        // itself renders exponent form (giant integers).
        let rendered = js_number_string(value);
        if rendered.contains(['e', 'E']) {
            true
        } else {
            rendered == normalize_decimal(trimmed)
        }
    };
    if !round_trips {
        return Some(PayloadNumber::Unsafe);
    }
    // Round 2 — the validate-stage MAX_SAFE_INTEGER bound.
    if value.abs() > MAX_SAFE_INTEGER {
        return Some(PayloadNumber::Unsafe);
    }
    Some(PayloadNumber::Value(value))
}

/// The joi number-string regex: `^\s*[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?\s*$`
/// (rejects hex/oct/bin/Infinity — probe-pinned).
fn matches_number_regex(trimmed: &str) -> bool {
    let body = trimmed.strip_prefix(['+', '-']).unwrap_or(trimmed);
    let (mantissa, exponent) = match body.split_once(['e', 'E']) {
        Some((head, tail)) => (head, Some(tail)),
        None => (body, None),
    };
    let mantissa_ok = match mantissa.split_once('.') {
        Some((head, tail)) => {
            let head_ok = head.is_empty() || head.bytes().all(|byte| byte.is_ascii_digit());
            // joi: `\d+(\.\d*)?` (head + optional tail) or `\.\d+` (dot + tail).
            let tail_ok = tail.bytes().all(|byte| byte.is_ascii_digit());
            (head_ok && !tail.is_empty() && tail_ok) || (!head.is_empty() && head_ok && tail_ok)
        }
        None => !mantissa.is_empty() && mantissa.bytes().all(|byte| byte.is_ascii_digit()),
    };
    if !mantissa_ok {
        return false;
    }
    match exponent {
        Some(exponent) => {
            let exponent = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
            !exponent.is_empty() && exponent.bytes().all(|byte| byte.is_ascii_digit())
        }
        None => true,
    }
}

/// fork `extractSignificantDigits`: strip the exponent part, dots, trailing
/// zeros, then the leading sign+zeros.
fn significant_digits(value: &str) -> String {
    let without_exponent = match value.rfind(['e', 'E']) {
        Some(index) if value[index..].len() > 1 && is_exponent(&value[index + 1..]) => {
            &value[..index]
        }
        _ => value,
    };
    let without_dots = without_exponent.replace('.', "");
    let without_trailing_zeros = without_dots.trim_end_matches('0');
    let without_leading = without_trailing_zeros
        .trim_start_matches(['+'])
        .trim_start_matches('-');
    without_leading.trim_start_matches('0').to_string()
}

/// Checks a trailing exponent shape (`+300`, `-2`, `10`).
fn is_exponent(text: &str) -> bool {
    let body = text.strip_prefix(['+', '-']).unwrap_or(text);
    !body.is_empty() && body.bytes().all(|byte| byte.is_ascii_digit())
}

/// fork `normalizeDecimal`: strip the plus sign, `.0`-only fraction tails,
/// insert the leading 0 after a bare-sign dot, strip leading zeros, then
/// trim trailing fraction zeros.
fn normalize_decimal(value: &str) -> String {
    let body = value.strip_prefix('+').unwrap_or(value);
    let negative = body.starts_with('-');
    let body = body.trim_start_matches('-');
    let body = match body.find('.') {
        Some(dot_index) if body[dot_index..].trim_end_matches(['0', '.']).is_empty() => {
            // `.0*`-shaped fraction tail: strip the dot and its zeros.
            body[..dot_index].to_string()
        }
        _ => {
            let body = if let Some(stripped) = body.strip_prefix('.') {
                format!("0.{stripped}")
            } else {
                body.to_string()
            };
            let body = strip_leading_zeroes(&body);
            if body.contains('.') && body.ends_with('0') {
                body.trim_end_matches('0').trim_end_matches('.').to_string()
            } else {
                body
            }
        }
    };
    if body == "0" || body.is_empty() {
        return "0".to_string();
    }
    if body.ends_with('.') || body.ends_with("0.") {
        return format!("{}{}", if negative { "-" } else { "" }, body);
    }
    format!("{}{}", if negative { "-" } else { "" }, body)
}

/// `.replace(/^(-?)0+([0-9])/, '$1$2')`.
fn strip_leading_zeroes(body: &str) -> String {
    let (sign, rest) = match body.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", body),
    };
    let trimmed = rest.trim_start_matches('0');
    if trimmed.is_empty() || trimmed == rest {
        format!("{sign}{rest}")
    } else {
        format!("{sign}{trimmed}")
    }
}

/// `Number(compareValue)` — the fork's JS `Number` semantics for limits
/// (null/''/bool → 0/1; hex/oct/bin parse; objects NaN; single-element
/// arrays coerce as JS does).
fn js_number(compare: &Json) -> Option<f64> {
    match compare {
        Json::Number(number) => number.as_f64(),
        Json::String(text) => js_number_string_value(text),
        Json::Bool(flag) => Some(if *flag { 1.0 } else { 0.0 }),
        // typeof null === 'object' → Number(null) === 0 (fork quirk).
        Json::Null => Some(0.0),
        Json::Array(items) if items.len() == 1 => items.first().and_then(js_number),
        _ => None,
    }
}

fn js_number_string_value(text: &str) -> Option<f64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Some(0.0);
    }
    if let Some(hex) = trimmed.strip_prefix("0x") {
        return i64::from_str_radix(hex, 16).ok().map(|value| value as f64);
    }
    if let Some(binary) = trimmed.strip_prefix("0b") {
        return i64::from_str_radix(binary, 2)
            .ok()
            .map(|value| value as f64);
    }
    if let Some(octal) = trimmed.strip_prefix("0o") {
        return i64::from_str_radix(octal, 8).ok().map(|value| value as f64);
    }
    if trimmed == "Infinity" || trimmed == "+Infinity" {
        return Some(f64::INFINITY);
    }
    if trimmed == "-Infinity" {
        return Some(f64::NEG_INFINITY);
    }
    // JS Number(string): full-string parse (no partials).
    trimmed.parse::<f64>().ok()
}

/// `Number(string)` for the fork's `_eq` typecast — finite values only.
fn parse_js_number(text: &str) -> Option<f64> {
    js_number_string_value(text).filter(|value| value.is_finite())
}

/// JS `String(number)` for limit rows: exact integers and common decimals
/// print identically to serde; non-finite limits render their JS name.
fn js_number_string(value: f64) -> String {
    if value.is_infinite() {
        return if value.is_sign_negative() {
            "-Infinity".to_string()
        } else {
            "Infinity".to_string()
        };
    }
    let rendered = format!("{value}");
    if rendered.ends_with(".0") {
        rendered[..rendered.len() - 2].to_string()
    } else {
        rendered
    }
}

/// The row's `valid` payload: JSON numbers are finite-only (the fork's
/// `Infinity` valids stringify to `null` — ledgered).
fn number_json_or_null(value: f64) -> Json {
    if value.is_finite() {
        // Integral values render as the fork's integer Numbers (JS String(5)
        // = "5" — the float Display would print "5.0").
        if value.fract() == 0.0 && value.abs() < 9.0e15 {
            return Json::Number(serde_json::Number::from(value as i64));
        }
        Json::Number(
            serde_json::Number::from_f64(value).unwrap_or_else(|| serde_json::Number::from(0)),
        )
    } else {
        Json::Null
    }
}

/// The fork's date-limit resolution for compare rules.
fn date_limit(compare: &Json) -> Option<i64> {
    match compare {
        Json::Object(_) | Json::Array(_) => None,
        other => parse_filter_date(other),
    }
}

/// JS `===` over JSON (deep for objects/arrays — joi convert's deep compare).
fn json_strict_equal(a: &Json, b: &Json) -> bool {
    match (a, b) {
        (Json::Number(left), Json::Number(right)) => {
            // The fork compares primitives with ===: -0 equals 0, NaN equals
            // nothing; serde numbers compare numerically the same way.
            left.as_f64()
                .zip(right.as_f64())
                .is_some_and(|(left, right)| left == right)
        }
        (left, right) => left == right,
    }
}

fn first_key(filter: &Json) -> Option<(String, Json)> {
    filter
        .as_object()
        .and_then(|entries| entries.iter().next())
        .map(|(key, value)| (key.clone(), value.clone()))
}

fn value_of(filter: &Json) -> Json {
    first_key(filter)
        .map(|(_, value)| value)
        .unwrap_or(Json::Null)
}
