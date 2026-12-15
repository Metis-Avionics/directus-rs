//! The condition-engine oracle battery — every row pinned against the fork's
//! own built packages (`packages/utils` + `packages/validation` +
//! `joi@18.3.1`) by driving the operator matrices through the REAL fork code
//! on the porting day (probe transcripts cited in CONTRACT.toml
//! `[ops.divergences]`). Fail here = wire-byte drift at the fork's own
//! surface.

use directus_flows::engine::{
    BuiltinFlowEngine, FlowDefinition, FlowRunResult, OpStatus, OperationContext, OperationNode,
    run_builtin_flow,
};
use directus_flows::ops::parse_filter::{parse_dynamic_variable, parse_filter};
use directus_flows::ops::validate::{ValidationFault, validate_payload};
use serde_json::{Map, Value};

/// The flattened oracle row (message + the fork extensions map).
type OracleRows = Vec<(String, Map<String, Value>)>;

/// Drives one row through the engine and flattens into the
/// (message, extensions) pairs — the fork-row shape the condition op rejects
/// with.
fn rows(filter: &Value, scope: &Value) -> Result<OracleRows, String> {
    match validate_payload(filter, scope) {
        Ok(rows) => Ok(rows
            .iter()
            .map(|row| (row.message.clone(), row.extensions.clone()))
            .collect()),
        Err(fault) => Err(fault_reject_shape(&fault)),
    }
}

fn fault_reject_shape(fault: &ValidationFault) -> String {
    match fault {
        ValidationFault::Assert { message }
        | ValidationFault::Type { message }
        | ValidationFault::Syntax { message }
        | ValidationFault::Generate { message } => message.clone(),
        ValidationFault::Unmappable => {
            "Couldn't extract validation error type from Joi validation error item".to_string()
        }
    }
}

/// The field rule filter shape: `{"f": {op: compare}}`.
fn rule(operator: &str, compare: Value) -> Value {
    use serde_json::json;
    json!({ "f": { operator: compare } })
}

/// One expected row: the message suffix + the extension fields past
/// field/path.
fn row(kind: &str, suffix: &str, tail: Option<(&str, Value)>) -> (String, Map<String, Value>) {
    let mut extensions = Map::new();
    extensions.insert("field".into(), Value::String("f".into()));
    extensions.insert("path".into(), serde_json::json!([]));
    extensions.insert("type".into(), Value::String(kind.into()));
    if let Some((key, value)) = tail {
        extensions.insert(key.into(), value);
    }
    let message = match suffix.is_empty() {
        true => "Validation failed for field \"f\".".to_string(),
        false => format!("Validation failed for field \"f\".{suffix}"),
    };
    (message, extensions)
}

/// Asserts the full row list (message + extensions) for a filter/scope pair.
fn check(label: &str, filter: &Value, scope: &Value, expected: Vec<(String, Map<String, Value>)>) {
    assert_eq!(rows(filter, scope), Ok(expected), "{label}");
}

#[test]
fn equality_family() {
    check(
        "eq num fail (the dual-valid byte shape)",
        &rule("_eq", serde_json::json!(5)),
        &serde_json::json!({"f": 2}),
        vec![row(
            "in",
            " Value has to be one of \"5\", \"5\".",
            Some(("valid", serde_json::json!([5, "5"]))),
        )],
    );
    check(
        "eq num dual on str",
        &rule("_eq", serde_json::json!(5)),
        &serde_json::json!({"f": "5"}),
        vec![],
    );
    check(
        "eq str",
        &rule("_eq", serde_json::json!("x")),
        &serde_json::json!({"f": "x"}),
        vec![],
    );
    check(
        "eq str fail",
        &rule("_eq", serde_json::json!("x")),
        &serde_json::json!({"f": 5}),
        vec![row(
            "eq",
            " Value has to be \"x\".",
            Some(("valid", serde_json::json!("x"))),
        )],
    );
    check(
        "eq null passes null",
        &rule("_eq", Value::Null),
        &serde_json::json!({"f": null}),
        vec![],
    );
    check(
        "eq null fails text",
        &rule("_eq", Value::Null),
        &serde_json::json!({"f": "null"}),
        vec![row("null", " Value has to be null.", None)],
    );
    check(
        "eq empty passes ''",
        &rule("_eq", serde_json::json!("")),
        &serde_json::json!({"f": ""}),
        vec![],
    );
    // the fork's OWN index.test.ts row: `_eq: true` vs false
    check(
        "eq bool",
        &rule("_eq", serde_json::json!(true)),
        &serde_json::json!({"f": false}),
        vec![row(
            "eq",
            " Value has to be \"true\".",
            Some(("valid", serde_json::json!(true))),
        )],
    );
    check(
        "eq required",
        &rule("_eq", serde_json::json!(true)),
        &serde_json::json!({}),
        vec![row("required", " Value is required.", None)],
    );
    check(
        "neq fail",
        &rule("_neq", serde_json::json!(5)),
        &serde_json::json!({"f": 5}),
        vec![row(
            "nin",
            " Value can't be one of \"5\", \"5\".",
            Some(("invalid", serde_json::json!([5, "5"]))),
        )],
    );
    check(
        "neq null",
        &rule("_neq", Value::Null),
        &serde_json::json!({"f": null}),
        vec![row("nnull", " Value can't be null.", None)],
    );
    // object compares: deep equality + [object Object] message bytes
    check(
        "eq object",
        &rule("_eq", serde_json::json!({"x": 1})),
        &serde_json::json!({"f": {"x": 1}}),
        vec![],
    );
    check(
        "eq object fail",
        &rule("_eq", serde_json::json!({"x": 1})),
        &serde_json::json!({"f": null}),
        vec![row(
            "eq",
            " Value has to be \"[object Object]\".",
            Some(("valid", serde_json::json!({"x": 1}))),
        )],
    );
    // an array COMPARE value → the fork's joi-18 AssertError row
    check_fault(
        "eq array cmp",
        &rule("_eq", serde_json::json!([1])),
        &serde_json::json!({"f": [1]}),
        "Method no longer accepts array arguments: valid",
    );
    // NaN-shaped strings pass text equality
    check(
        "eq NaN text",
        &rule("_eq", serde_json::json!("NaN")),
        &serde_json::json!({"f": "NaN"}),
        vec![],
    );
}

fn check_fault(label: &str, filter: &Value, scope: &Value, fault_message: &str) {
    assert_eq!(
        rows(filter, scope),
        Err(fault_message.to_string()),
        "{label}"
    );
}

#[test]
fn spread_family() {
    check(
        "in pass",
        &rule("_in", serde_json::json!(["a", 1])),
        &serde_json::json!({"f": 1}),
        vec![],
    );
    check(
        "in fail",
        &rule("_in", serde_json::json!(["a", 1])),
        &serde_json::json!({"f": 2}),
        vec![row(
            "in",
            " Value has to be one of \"a\", \"1\".",
            Some(("valid", serde_json::json!(["a", 1]))),
        )],
    );
    check(
        "nin pass",
        &rule("_nin", serde_json::json!(["a", 1])),
        &serde_json::json!({"f": 2}),
        vec![],
    );
    check(
        "nin fail",
        &rule("_nin", serde_json::json!(["a", 1])),
        &serde_json::json!({"f": "a"}),
        vec![row(
            "nin",
            " Value can't be one of \"a\", \"1\".",
            Some(("invalid", serde_json::json!(["a", 1]))),
        )],
    );
    // fork spread of a STRING compare: chars
    check(
        "in chars",
        &rule("_in", serde_json::json!("ab")),
        &serde_json::json!({"f": "a"}),
        vec![],
    );
    check(
        "nin chars fail",
        &rule("_nin", serde_json::json!("ab")),
        &serde_json::json!({"f": "a"}),
        vec![row(
            "nin",
            " Value can't be one of \"a\", \"b\".",
            Some(("invalid", serde_json::json!(["a", "b"]))),
        )],
    );
    // non-iterable compare → the fork's spread TypeError
    check_fault(
        "in object",
        &rule("_in", serde_json::json!({})),
        &serde_json::json!({"f": 5}),
        "Spread syntax requires ...iterable[Symbol.iterator] to be function",
    );
}

#[test]
fn contains_family() {
    check(
        "contains pass",
        &rule("_contains", serde_json::json!("x")),
        &serde_json::json!({"f": "abx"}),
        vec![],
    );
    check(
        "contains fail",
        &rule("_contains", serde_json::json!("x")),
        &serde_json::json!({"f": "ab"}),
        vec![row(
            "contains",
            " Value has to contain \"x\".",
            Some(("substring", serde_json::json!("x"))),
        )],
    );
    check(
        "ncontains pass",
        &rule("_ncontains", serde_json::json!("x")),
        &serde_json::json!({"f": "ab"}),
        vec![],
    );
    check(
        "ncontains fail",
        &rule("_ncontains", serde_json::json!("x")),
        &serde_json::json!({"f": "abx"}),
        vec![row(
            "ncontains",
            " Value can't contain \"x\".",
            Some(("substring", serde_json::json!("x"))),
        )],
    );
    check(
        "icontains",
        &rule("_icontains", serde_json::json!("X")),
        &serde_json::json!({"f": "abx"}),
        vec![],
    );
    check(
        "nicontains fail",
        &rule("_nicontains", serde_json::json!("X")),
        &serde_json::json!({"f": "abx"}),
        vec![row(
            "nicontains",
            " Value can't contain \"X\" (case-insensitive).",
            Some(("substring", serde_json::json!("X"))),
        )],
    );
    // non-string compares flip to equal(true)
    check(
        "contains null cmp true",
        &rule("_contains", Value::Null),
        &serde_json::json!({"f": true}),
        vec![],
    );
    check(
        "contains null cmp false",
        &rule("_contains", Value::Null),
        &serde_json::json!({"f": false}),
        vec![row(
            "eq",
            " Value has to be \"true\".",
            Some(("valid", serde_json::json!(true))),
        )],
    );
    // string.base on a non-string payload → mapped required
    check(
        "contains vs number",
        &rule("_contains", serde_json::json!("x")),
        &serde_json::json!({"f": 5}),
        vec![row("required", " Value is required.", None)],
    );
    // array payloads: ≥1 matching item passes; none → the extraction THROW
    check(
        "contains array pass",
        &rule("_contains", serde_json::json!("x")),
        &serde_json::json!({"f": ["a", "x"]}),
        vec![],
    );
    check_fault(
        "contains array fail",
        &rule("_contains", serde_json::json!("x")),
        &serde_json::json!({"f": ["a", "b"]}),
        "Couldn't extract validation error type from Joi validation error item",
    );
    check(
        "ncontains array pass",
        &rule("_ncontains", serde_json::json!("x")),
        &serde_json::json!({"f": [5, "ay"]}),
        vec![],
    );
    check_fault(
        "ncontains array fail",
        &rule("_ncontains", serde_json::json!("x")),
        &serde_json::json!({"f": [5, "ax"]}),
        "Couldn't extract validation error type from Joi validation error item",
    );
}

#[test]
fn anchors_family() {
    const BARE: &str = "";
    check(
        "starts pass",
        &rule("_starts_with", serde_json::json!("ab")),
        &serde_json::json!({"f": "abc"}),
        vec![],
    );
    check(
        "starts fail (no suffix text, substring rides)",
        &rule("_starts_with", serde_json::json!("ab")),
        &serde_json::json!({"f": "xabc"}),
        vec![row(
            "starts_with",
            BARE,
            Some(("substring", serde_json::json!("ab"))),
        )],
    );
    check(
        "nstarts pass",
        &rule("_nstarts_with", serde_json::json!("ab")),
        &serde_json::json!({"f": "xabc"}),
        vec![],
    );
    check(
        "nstarts fail",
        &rule("_nstarts_with", serde_json::json!("ab")),
        &serde_json::json!({"f": "abc"}),
        vec![row(
            "nstarts_with",
            BARE,
            Some(("substring", serde_json::json!("ab"))),
        )],
    );
    check(
        "istarts pass",
        &rule("_istarts_with", serde_json::json!("AB")),
        &serde_json::json!({"f": "abc"}),
        vec![],
    );
    check(
        "istarts fail",
        &rule("_istarts_with", serde_json::json!("AB")),
        &serde_json::json!({"f": "xabc"}),
        vec![row(
            "istarts_with",
            BARE,
            Some(("substring", serde_json::json!("AB"))),
        )],
    );
    check(
        "ends pass",
        &rule("_ends_with", serde_json::json!("bc")),
        &serde_json::json!({"f": "abc"}),
        vec![],
    );
    // the fork's ends-family extraction bug: substring '' (probe-pinned)
    check(
        "nends fail",
        &rule("_nends_with", serde_json::json!("bc")),
        &serde_json::json!({"f": "abc"}),
        vec![row(
            "nends_with",
            BARE,
            Some(("substring", serde_json::json!(""))),
        )],
    );
    check(
        "iends pass",
        &rule("_iends_with", serde_json::json!("BC")),
        &serde_json::json!({"f": "abc"}),
        vec![],
    );
    check(
        "iends fail",
        &rule("_iends_with", serde_json::json!("BC")),
        &serde_json::json!({"f": "abcb"}),
        vec![row(
            "iends_with",
            BARE,
            Some(("substring", serde_json::json!(""))),
        )],
    );
    check(
        "niends pass",
        &rule("_niends_with", serde_json::json!("BC")),
        &serde_json::json!({"f": "abcb"}),
        vec![],
    );
    check(
        "starts vs number",
        &rule("_starts_with", serde_json::json!("ab")),
        &serde_json::json!({"f": 5}),
        vec![row("required", " Value is required.", None)],
    );
}

#[test]
fn nullity_family() {
    check(
        "null pass",
        &rule("_null", Value::Null),
        &serde_json::json!({"f": null}),
        vec![],
    );
    check(
        "null fail on ''",
        &rule("_null", Value::Null),
        &serde_json::json!({"f": ""}),
        vec![row("null", " Value has to be null.", None)],
    );
    check(
        "nnull pass 0",
        &rule("_nnull", Value::Null),
        &serde_json::json!({"f": 0}),
        vec![],
    );
    check(
        "nnull pass ''",
        &rule("_nnull", Value::Null),
        &serde_json::json!({"f": ""}),
        vec![],
    );
    check(
        "nnull fail",
        &rule("_nnull", Value::Null),
        &serde_json::json!({"f": null}),
        vec![row("nnull", " Value can't be null.", None)],
    );
    check(
        "required on absent",
        &rule("_nnull", Value::Null),
        &serde_json::json!({}),
        vec![row("required", " Value is required.", None)],
    );
    check(
        "empty pass",
        &rule("_empty", serde_json::json!("")),
        &serde_json::json!({"f": ""}),
        vec![],
    );
    check(
        "empty fail",
        &rule("_empty", serde_json::json!("")),
        &serde_json::json!({"f": "x"}),
        vec![row("empty", " Value has to be empty.", None)],
    );
    check(
        "nempty fail ''",
        &rule("_nempty", serde_json::json!("")),
        &serde_json::json!({"f": ""}),
        vec![row("nempty", " Value can't be empty.", None)],
    );
}

#[test]
fn ieq_nieq_family() {
    check(
        "ieq pass",
        &rule("_ieq", serde_json::json!("ABC")),
        &serde_json::json!({"f": "abc"}),
        vec![],
    );
    check(
        "ieq fail",
        &rule("_ieq", serde_json::json!("ABC")),
        &serde_json::json!({"f": "abd"}),
        vec![row(
            "ieq",
            " Value has to be \"ABC\" (case-insensitive).",
            Some(("valid", serde_json::json!("ABC"))),
        )],
    );
    check(
        "ieq vs number",
        &rule("_ieq", serde_json::json!("ABC")),
        &serde_json::json!({"f": 5}),
        vec![row("required", " Value is required.", None)],
    );
    // empty compare rides the _eq body
    check(
        "ieq empty cmp",
        &rule("_ieq", serde_json::json!("")),
        &serde_json::json!({"f": ""}),
        vec![],
    );
    check(
        "nieq fail",
        &rule("_nieq", serde_json::json!("ABC")),
        &serde_json::json!({"f": "abc"}),
        vec![row(
            "nieq",
            " Value can't be \"ABC\" (case-insensitive).",
            Some(("invalid", serde_json::json!("ABC"))),
        )],
    );
    check(
        "nieq vs number passes",
        &rule("_nieq", serde_json::json!("ABC")),
        &serde_json::json!({"f": 5}),
        vec![],
    );
    check(
        "nieq empty cmp",
        &rule("_nieq", serde_json::json!("")),
        &serde_json::json!({"f": ""}),
        vec![row("nempty", " Value can't be empty.", None)],
    );
}

#[test]
fn number_family() {
    check(
        "gt pass",
        &rule("_gt", serde_json::json!(5)),
        &serde_json::json!({"f": 6}),
        vec![],
    );
    check(
        "gt fail on equal",
        &rule("_gt", serde_json::json!(5)),
        &serde_json::json!({"f": 5}),
        vec![row(
            "gt",
            " Value has to be greater than \"5\".",
            Some(("valid", serde_json::json!(5))),
        )],
    );
    // numeric strings convert (fork joi number.coerce)
    check(
        "gt converts '6'",
        &rule("_gt", serde_json::json!(5)),
        &serde_json::json!({"f": "6"}),
        vec![],
    );
    check(
        "gt rejects hex",
        &rule("_gt", serde_json::json!(15)),
        &serde_json::json!({"f": "0x10"}),
        vec![row("required", " Value is required.", None)],
    );
    check(
        "gt accepts 1e3",
        &rule("_gt", serde_json::json!(15)),
        &serde_json::json!({"f": "1e3"}),
        vec![],
    );
    check(
        "gt trims spaces",
        &rule("_gt", serde_json::json!(15)),
        &serde_json::json!({"f": " 5 "}),
        vec![row(
            "gt",
            " Value has to be greater than \"15\".",
            Some(("valid", serde_json::json!(15))),
        )],
    );
    check(
        "gt rejects 5abc",
        &rule("_gt", serde_json::json!(15)),
        &serde_json::json!({"f": "5abc"}),
        vec![row("required", " Value is required.", None)],
    );
    // fork's Number(compareValue) semantics: null → 0
    check(
        "gt null cmp 0",
        &rule("_gt", Value::Null),
        &serde_json::json!({"f": 5}),
        vec![],
    );
    check(
        "gt null cmp fail",
        &rule("_gt", Value::Null),
        &serde_json::json!({"f": -1}),
        vec![row(
            "gt",
            " Value has to be greater than \"0\".",
            Some(("valid", serde_json::json!(0))),
        )],
    );
    check(
        "gt vs bool",
        &rule("_gt", serde_json::json!(5)),
        &serde_json::json!({"f": true}),
        vec![row("required", " Value is required.", None)],
    );
    check(
        "gt vs empty",
        &rule("_gt", serde_json::json!(5)),
        &serde_json::json!({"f": ""}),
        vec![row("required", " Value is required.", None)],
    );
    check(
        "gt vs null",
        &rule("_gt", serde_json::json!(5)),
        &serde_json::json!({"f": null}),
        vec![row("required", " Value is required.", None)],
    );
    check(
        "gte fail",
        &rule("_gte", serde_json::json!(5)),
        &serde_json::json!({"f": 4.5}),
        vec![row(
            "gte",
            " Value has to be greater than or equal to \"5\".",
            Some(("valid", serde_json::json!(5))),
        )],
    );
    check(
        "lt fail",
        &rule("_lt", serde_json::json!(5)),
        &serde_json::json!({"f": 5}),
        vec![row(
            "lt",
            " Value has to be less than \"5\".",
            Some(("valid", serde_json::json!(5))),
        )],
    );
    check(
        "lte pass",
        &rule("_lte", serde_json::json!(5)),
        &serde_json::json!({"f": 5}),
        vec![],
    );
    // number.unsafe: 20-digit integers shadow the rule row
    check(
        "unsafe shadows",
        &rule("_gt", serde_json::json!(2.0e20)),
        &serde_json::json!({"f": "12345678901234567890"}),
        vec![row("unsafe", " Value is not a safe number.", None)],
    );
}

#[test]
fn date_family() {
    // ISO compare rides the date path (Number(date-string) → NaN — the
    // fork's `instanceof Date || Number.isNaN(Number(compareValue))` legs);
    // the extensions.valid rides the ISO text (fork Date-instance JSON
    // surface), the message renders OUR ISO (ledger row date_limit_bytes).
    check(
        "gt date fail",
        &rule("_gt", serde_json::json!("2024-01-01")),
        &serde_json::json!({"f": "2023-06-01"}),
        vec![row(
            "gt",
            " Value has to be greater than \"2024-01-01T00:00:00.000Z\".",
            Some(("valid", serde_json::json!("2024-01-01T00:00:00.000Z"))),
        )],
    );
    check(
        "gt date pass",
        &rule("_gt", serde_json::json!("2024-01-01")),
        &serde_json::json!({"f": "2025-01-01"}),
        vec![],
    );
    check(
        "gte date equal",
        &rule("_gte", serde_json::json!("2024-01-01")),
        &serde_json::json!({"f": "2024-01-01"}),
        vec![],
    );
    check(
        "gt date vs junk",
        &rule("_gt", serde_json::json!("2024-01-01")),
        &serde_json::json!({"f": "nope"}),
        vec![row("required", " Value is required.", None)],
    );
    // epoch-ms number-string payload (fork parseFloat path)
    check(
        "gt date epoch",
        &rule("_gt", serde_json::json!("2024-01-01")),
        &serde_json::json!({"f": "1704153600000"}),
        vec![],
    );
    // unparseable LIMIT → the fork's AssertError
    check_fault(
        "gt junk limit",
        &rule("_gt", serde_json::json!("abc")),
        &serde_json::json!({"f": 5}),
        "date must have a valid date format or reference",
    );
    check(
        "between pass",
        &rule("_between", serde_json::json!([1, 10])),
        &serde_json::json!({"f": 5}),
        vec![],
    );
    check(
        "between low",
        &rule("_between", serde_json::json!([1, 10])),
        &serde_json::json!({"f": 0.5}),
        vec![row(
            "gte",
            " Value has to be greater than or equal to \"1\".",
            Some(("valid", serde_json::json!(1))),
        )],
    );
    check(
        "between high",
        &rule("_between", serde_json::json!([1, 10])),
        &serde_json::json!({"f": 11}),
        vec![row(
            "lte",
            " Value has to be less than or equal to \"10\".",
            Some(("valid", serde_json::json!(10))),
        )],
    );
    check(
        "between string payload",
        &rule("_between", serde_json::json!([1, 10])),
        &serde_json::json!({"f": "5"}),
        vec![],
    );
    // _nbetween emits BOTH rows when inside (probe-pinned)
    let nbetween = rows(
        &rule("_nbetween", serde_json::json!([1, 10])),
        &serde_json::json!({"f": 5}),
    )
    .expect("rows");
    assert_eq!(nbetween.len(), 2, "{nbetween:?}");
    assert_eq!(
        nbetween[0].0,
        "Validation failed for field \"f\". Value has to be less than \"1\"."
    );
    assert_eq!(nbetween[0].1["type"], serde_json::json!("lt"));
    assert_eq!(
        nbetween[1].0,
        "Validation failed for field \"f\". Value has to be greater than \"10\"."
    );
    assert_eq!(nbetween[1].1["type"], serde_json::json!("gt"));
    check_fault(
        "between junk cmp",
        &rule("_between", serde_json::json!("x")),
        &serde_json::json!({"f": 5}),
        "compareValue.every is not a function",
    );
    check_fault(
        "between thin cmp",
        &rule("_between", serde_json::json!([1])),
        &serde_json::json!({"f": 5}),
        "limit must be a number or reference",
    );
}

#[test]
fn regex_family() {
    check(
        "regex pass",
        &rule("_regex", serde_json::json!("^a.c$")),
        &serde_json::json!({"f": "abc"}),
        vec![],
    );
    check(
        "regex fail",
        &rule("_regex", serde_json::json!("^a.c$")),
        &serde_json::json!({"f": "abcd"}),
        vec![row(
            "regex",
            " Value doesn't have the correct format.",
            Some(("invalid", serde_json::json!("abcd"))),
        )],
    );
    // wrapped form strips its slashes (inner flags stay literal — fork quirk:
    // the body `^a$/i` anchors at end after the literal a$, so "a$/i" NEVER
    // matches — the fork's probe row invalid "A" pins the reject there)
    check(
        "regex wrapped pass",
        &rule("_regex", serde_json::json!("/^ab$/")),
        &serde_json::json!({"f": "ab"}),
        vec![],
    );
    check(
        "regex null cmp true",
        &rule("_regex", Value::Null),
        &serde_json::json!({"f": true}),
        vec![],
    );
    check(
        "regex null cmp fail",
        &rule("_regex", Value::Null),
        &serde_json::json!({"f": "abc"}),
        vec![row(
            "eq",
            " Value has to be \"true\".",
            Some(("valid", serde_json::json!(true))),
        )],
    );
    check(
        "regex vs number",
        &rule("_regex", serde_json::json!("^a")),
        &serde_json::json!({"f": 5}),
        vec![row("required", " Value is required.", None)],
    );
    // an unterminated character class rejects at compile (fork SyntaxError
    // class; our wording — regex_flavor ledger row)
    let compile = rows(
        &rule("_regex", serde_json::json!("[")),
        &serde_json::json!({"f": "abc"}),
    );
    match &compile {
        Err(text) => assert!(text.contains("Invalid regular expression"), "{compile:?}"),
        other => panic!("compile fault expected: {other:?}"),
    }
}

#[test]
fn structural_rules() {
    // requireAll multi-field rows ride the object key order
    let multi = rows(
        &serde_json::json!({"_and": [{"a": {"_eq": 1}}, {"b": {"_eq": 2}}]}),
        &serde_json::json!({}),
    )
    .expect("rows");
    assert_eq!(multi.len(), 2);
    assert_eq!(
        multi[0].0,
        "Validation failed for field \"a\". Value is required."
    );
    assert_eq!(
        multi[1].0,
        "Validation failed for field \"b\". Value is required."
    );
    // _or swallows per-branch errors when one branch passes
    check(
        "or passes",
        &serde_json::json!({"_or": [{"a": {"_eq": 1}}, {"b": {"_eq": 2}}]}),
        &serde_json::json!({"b": 2}),
        vec![],
    );
    let or_fails = rows(
        &serde_json::json!({"_or": [{"a": {"_eq": 1}}, {"b": {"_eq": 2}}]}),
        &serde_json::json!({}),
    )
    .expect("rows");
    assert_eq!(or_fails.len(), 2, "both branches' errors ride the swallow");
    // nested objects: field/path split + at-path message bytes
    let nested = rows(
        &serde_json::json!({"f": {"d": {"_eq": 3}}}),
        &serde_json::json!({"f": {}}),
    )
    .expect("rows");
    assert_eq!(nested.len(), 1);
    assert_eq!(
        nested[0].0,
        "Validation failed for field \"f\" at \"d\". Value is required."
    );
    assert_eq!(nested[0].1["field"], serde_json::json!("f"));
    assert_eq!(nested[0].1["path"], serde_json::json!(["d"]));
    let non_object = rows(
        &serde_json::json!({"f": {"d": {"_eq": 3}}}),
        &serde_json::json!({"f": 5}),
    )
    .expect("rows");
    assert_eq!(
        non_object[0].0,
        "Validation failed for field \"f\". Value is required."
    );
    assert_eq!(non_object[0].1["path"], serde_json::json!([]));
    // empty filter objects throw the fork's generateJoi class
    check_fault(
        "empty filter",
        &serde_json::json!({}),
        &serde_json::json!({}),
        "[generateJoi] Filter doesn't contain field key. Passed filter: {}",
    );
    // a falsy rule value throws the 'filter rule' class
    check_fault(
        "falsy rule",
        &serde_json::json!({"f": 0}),
        &serde_json::json!({"f": 5}),
        "[generateJoi] Filter doesn't contain filter rule. Passed filter: {\"f\":0}",
    );
    // unknown operators → any() presence semantics
    check(
        "bogus present",
        &rule("_bogus", serde_json::json!("x")),
        &serde_json::json!({"f": "x"}),
        vec![],
    );
    check(
        "bogus absent",
        &rule("_bogus", serde_json::json!("x")),
        &serde_json::json!({}),
        vec![row("required", " Value is required.", None)],
    );
    // nested _and under a FIELD is the no-op any() rule
    check(
        "nested and",
        &serde_json::json!({"f": {"_and": [{"_eq": 1}, {"_eq": 2}]}}),
        &serde_json::json!({"f": 3}),
        vec![],
    );
    check(
        "submitted present",
        &rule("_submitted", serde_json::json!("")),
        &serde_json::json!({"f": 5}),
        vec![],
    );
    check(
        "submitted absent",
        &rule("_submitted", serde_json::json!("")),
        &serde_json::json!({}),
        vec![row("required", " Value is required.", None)],
    );
}

// ── parseFilter dynamic-variable pins ───────────────────────────────────────
#[test]
fn parse_filter_oracle_shapes() {
    let acc = || {
        Some(
            [
                ("user".to_string(), serde_json::json!("U1")),
                ("role".to_string(), serde_json::json!("R1")),
                ("roles".to_string(), serde_json::json!(["R1"])),
            ]
            .into_iter()
            .collect::<Map<String, Value>>(),
        )
    };
    assert_eq!(
        parse_filter(
            &serde_json::json!({"a": {"_eq": "1"}, "b": {"_eq": 2}}),
            acc().as_ref(),
            true
        ),
        serde_json::json!({"_and": [{"a": {"_eq": "1"}}, {"b": {"_eq": 2}}]})
    );
    assert_eq!(
        parse_filter(&serde_json::json!("plain"), acc().as_ref(), true),
        serde_json::json!({"_eq": "plain"})
    );
    assert_eq!(
        parse_filter(
            &serde_json::json!([{"a": {"_eq": 1}}, {"b": {"_eq": 2}}]),
            acc().as_ref(),
            true
        ),
        serde_json::json!({"_and": [{"0": {"a": {"_eq": 1}}}, {"1": {"b": {"_eq": 2}}}]})
    );
    // skipCoercion ON: 'true' stays text (the fork's 4th arg true)
    assert_eq!(
        parse_filter(
            &serde_json::json!({"f": {"_eq": "true"}}),
            acc().as_ref(),
            true
        ),
        serde_json::json!({"f": {"_eq": "true"}})
    );
    assert_eq!(
        parse_dynamic_variable(&serde_json::json!("$CURRENT_USER"), acc().as_ref()),
        serde_json::json!("U1")
    );
    assert_eq!(
        parse_dynamic_variable(&serde_json::json!("$CURRENT_USER.name"), acc().as_ref()),
        Value::Null
    );
    assert_eq!(
        parse_dynamic_variable(&serde_json::json!("$CURRENT_ROLE"), acc().as_ref()),
        serde_json::json!("R1")
    );
    let now = parse_dynamic_variable(&serde_json::json!("$NOW"), acc().as_ref());
    assert!(
        now.as_str().is_some_and(|text| text.ends_with('Z')),
        "{now}"
    );
    // the logical shift: nested _or wraps with the field
    assert_eq!(
        parse_filter(
            &serde_json::json!({"a": {"_or": [{"b": {"_eq": 1}}, {"c": {"_eq": 2}}]}}),
            acc().as_ref(),
            true
        ),
        serde_json::json!({"_or": [{"a": {"b": {"_eq": 1}}}, {"a": {"c": {"_eq": 2}}}]})
    );
    // the _in flatten: $CURRENT_ROLES resolves INTO the value list
    assert_eq!(
        parse_filter(
            &serde_json::json!({"roles": {"_in": "$CURRENT_ROLES"}}),
            acc().as_ref(),
            true
        ),
        serde_json::json!({"roles": {"_in": ["R1"]}})
    );
}

// fn-injection pins (the fork's injectFunctionResults + functions table).
// The FLAT shapes pass (the fork's documented example); the DOTTED fn paths
// carry the fork's OWN quirk (lodash set splits the dots → the literal key
// never matches → the fork's validation rejects — probe-verified against
// the fork's dist + lodash@4.18.1, see the module doc quirk row).
#[test]
fn fn_injection_flat_shapes() {
    let scope = serde_json::json!({"date": "2026-03-15T10:20:30Z", "items": [1, 2]});
    // year(date) = 2026
    let mut payload = scope.clone();
    directus_flows::ops::condition::inject_function_results(
        payload.as_object_mut().expect("object"),
        &serde_json::json!({"year(date)": {"_eq": 2026}}),
    )
    .expect("inject");
    assert_eq!(payload["year(date)"], serde_json::json!(2026));
    let rows = validate_payload(&serde_json::json!({"year(date)": {"_eq": 2026}}), &payload)
        .expect("rows");
    assert!(rows.is_empty(), "{rows:?}");

    // count(items) = 2; weekday/hour parts ride the UTC getters
    let mut payload = scope.clone();
    directus_flows::ops::condition::inject_function_results(
        payload.as_object_mut().expect("object"),
        &serde_json::json!({"count(items)": {"_eq": 2}}),
    )
    .expect("inject");
    assert_eq!(payload["count(items)"], serde_json::json!(2));

    // unknown fn names throw the fork's TypeError row
    let mut payload = scope.clone();
    let fault = directus_flows::ops::condition::inject_function_results(
        payload.as_object_mut().expect("object"),
        &serde_json::json!({"bogus(date)": {"_eq": 1}}),
    )
    .expect_err("type error");
    let row = fault.to_reject_value();
    assert_eq!(row["name"], serde_json::json!("TypeError"));
    assert_eq!(
        row["message"],
        serde_json::json!("functions.bogus is not a function")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn fn_injection_dotted_paths_carry_the_fork_quirk() {
    // PROBE-PINNED fork behavior: `year($trigger.date)` reports required —
    // lodash set nests the value under {"year($trigger": {"date)": ...}} and
    // the literal schema key never matches (fork quirk, not ours).
    let engine = BuiltinFlowEngine::fork_default();
    let flow = FlowDefinition {
        id: "f1".into(),
        trigger: "webhook".into(),
        options: serde_json::json!({}),
        accountability: None,
        operation: Some(0),
        nodes: vec![condition_node(
            serde_json::json!({"year($trigger.date)": {"_eq": 2026}}),
        )],
    };
    let run = run_builtin_flow(
        &engine,
        &flow,
        serde_json::json!({"$trigger": {"date": "2026-03-15T10:20:30Z"}, "$last": {}}),
        &OperationContext::default(),
    )
    .await
    .expect("walk");
    let FlowRunResult::Run(run) = run else {
        panic!("run")
    };
    assert_eq!(run.last_status, OpStatus::Reject);
    let reject = run.keyed_data.get("k1").expect("row");
    assert_eq!(
        reject[0]["message"],
        serde_json::json!(
            "Validation failed for field \"year($trigger.date)\". Value is required."
        )
    );
}

fn condition_node(filter: Value) -> OperationNode {
    OperationNode {
        id: "op-condition".into(),
        op_type: "condition".into(),
        key: "k1".into(),
        options: serde_json::json!({ "filter": filter }),
        resolve: None,
        reject: None,
    }
}
