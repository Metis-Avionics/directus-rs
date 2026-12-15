//! The `condition` operation — the fork's branching op
//! (`api/src/operations/condition/index.ts`).
//!
//! Fork handler pipeline (probe-verified end-to-end against the fork's built
//! packages on the porting day):
//!
//! 1. the ENGINE already templated the options (`applyOptionsData`, the
//!    `{{ path }}` mustache across keyed data — `crates/flows/src/options.rs`
//!    is that port);
//! 2. `parseFilter(filter, accountability, undefined, true)` — the fork's
//!    dynamic-variable substitution plus the `_and`/`_or` logical-operator
//!    shift (`parse_filter.rs` here), with `skipCoercion` ON so literal
//!    `'true'` strings stay strings;
//! 3. an empty parsed filter (`!parsedFilter`, e.g. a `null` option)
//!    resolves `null`;
//! 4. `validatePayload(parsedFilter, keyedData, { requireAll: true })` — the
//!    validation engine (`validate.rs` here); validation errors REJECT with
//!    the FAILED_VALIDATION row array, a pass resolves `null`.
//!
//! The handler-context `data` is the FULL keyed data (`$trigger`, `$last`,
//! `$accountability`, `$env`, every op key ride the validation scope).
//!
//! Aggregate/function injection (`year(date)`-shaped filter keys feeding
//! `injectFunctionResults`) is ported for the fork's UTC date parts + count
//! over the bounded date subset: unparseable values inject `null` (the
//! fork's NaN JSON-stringifies to null — same wire surface); unknown function
//! names throw the fork's `functions.<name> is not a function` TypeError row.

use async_trait::async_trait;
use serde_json::{Map, Value as Json};

use crate::engine::{FlowOperation, KeyedData, OperationContext};
use crate::error::OperationError;
use crate::ops::parse_filter::{
    civil_from_epoch, days_from_civil, now_epoch_ms, parse_filter, parse_filter_date,
};
use crate::ops::validate::{self, ValidationFault};

/// The flows-op clock: `$NOW` (through `parse_filter`) and the op-level
/// function-fn stamp. The engine hands the surface's clock down; one stamp
/// per execution keeps the injected date parts coherent.
pub trait FlowClock: Send + Sync {
    /// The current wall clock in epoch milliseconds.
    fn now_epoch_ms(&self) -> i64;
}

/// The system clock (fork `new Date()` behavior).
pub struct SystemClock;

impl FlowClock for SystemClock {
    fn now_epoch_ms(&self) -> i64 {
        now_epoch_ms()
    }
}

/// A fixed clock (tests; `$NOW` values pin to the injected instant only when
/// the ops wire this in).
pub struct FixedClock {
    /// The pinned epoch milliseconds.
    pub epoch_ms: i64,
}

impl FlowClock for FixedClock {
    fn now_epoch_ms(&self) -> i64 {
        self.epoch_ms
    }
}

/// The `condition` op (the `$NOW` stamps ride `parse_filter`'s clock, the
/// same way the fork's `new Date()` does per touch).
#[derive(Default)]
pub struct ConditionOperation;

impl ConditionOperation {
    /// The condition op needs no seams beyond the parse/validate pair.
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl FlowOperation for ConditionOperation {
    fn op_type(&self) -> &'static str {
        "condition"
    }

    async fn execute(
        &self,
        options: Json,
        data: &KeyedData,
        context: &OperationContext,
    ) -> Result<Json, OperationError> {
        let Some(filter) = options.get("filter") else {
            // Destructured `filter` = undefined → parseFilter(undefined) →
            // null → the fork resolves null.
            return Ok(Json::Null);
        };
        let accountability = context.accountability.as_ref().and_then(Json::as_object);
        let parsed = parse_filter(filter, accountability, true);
        if parsed.is_null() {
            // fork `if (!parsedFilter) return null`.
            return Ok(Json::Null);
        }
        // injectFunctionResults over the keyed-data scope (the injections
        // ride a fork cloneDeep — the chain data itself never mutates).
        let mut payload = data.clone();
        if let Err(fault) = inject_function_results(&mut payload, &parsed) {
            return Err(fault_to_operation_error(&fault));
        }
        let scope = Json::Object(payload);
        match validate::validate_payload(&parsed, &scope) {
            Ok(rows) if rows.is_empty() => Ok(Json::Null),
            Ok(rows) => Err(OperationError::Fault {
                kind: "validation_errors".to_string(),
                message: rows
                    .first()
                    .map(|row| row.message.clone())
                    .unwrap_or_default(),
                data: Json::Array(
                    rows.iter()
                        .map(crate::ops::validate::ValidationRow::to_value)
                        .collect(),
                ),
            }),
            Err(fault) => Err(fault_to_operation_error(&fault)),
        }
    }
}

fn fault_to_operation_error(fault: &ValidationFault) -> OperationError {
    let kind = match fault {
        ValidationFault::Assert { .. } => "assert",
        ValidationFault::Type { .. } => "type_error",
        ValidationFault::Unmappable => "unmappable_validation",
        ValidationFault::Syntax { .. } => "syntax",
        ValidationFault::Generate { .. } => "validation_generate",
    };
    let message = match fault {
        ValidationFault::Assert { message }
        | ValidationFault::Type { message }
        | ValidationFault::Syntax { message }
        | ValidationFault::Generate { message } => message.clone(),
        ValidationFault::Unmappable => {
            "Couldn't extract validation error type from Joi validation error item".to_string()
        }
    };
    OperationError::Fault {
        kind: kind.to_string(),
        message,
        data: fault.to_reject_value(),
    }
}

/// fork `injectFunctionResults(payload, filter)` — `fn(field)`-shaped keys
/// compute their value INTO the payload copy (lodash `set` semantics: dotted
/// paths create intermediate objects; unknown fn names throw).
///
/// QUIRK (probe-verified against the fork's dist + lodash@4.18.1): lodash
/// `set` splits fn paths on DOTS — `year($trigger.date)` writes the nested
/// `{"year($trigger": {"date)": value}}` shape, which the literal schema
/// key never matches → the fork's own validation reports the field required.
/// Flat fn keys (`year(date)`) inject correctly. Both behaviors ride here.
pub fn inject_function_results(
    payload: &mut Map<String, Json>,
    filter: &Json,
) -> Result<(), ValidationFault> {
    inject_level(payload, filter, "")
}

fn inject_level(
    payload: &mut Map<String, Json>,
    filter: &Json,
    parent_path: &str,
) -> Result<(), ValidationFault> {
    let Some(entries) = filter.as_object() else {
        return Ok(());
    };
    for (key, value) in entries {
        if !key.starts_with('_') && value.is_object() {
            let nested_parent = if parent_path.is_empty() {
                key.clone()
            } else {
                format!("{parent_path}.{key}")
            };
            inject_level(payload, value, &nested_parent)?;
        }
        if !(key.contains('(') && key.contains(')')) {
            continue;
        }
        let Some((function_name, field_key)) = split_fn_key(key) else {
            continue; // fork: no between-parens match → skip
        };
        let current_path = if parent_path.is_empty() {
            field_key.clone()
        } else {
            format!("{parent_path}.{field_key}")
        };
        let current = lodash_get(payload, &current_path);
        let computed =
            compute_function(&function_name, &current).ok_or_else(|| ValidationFault::Type {
                message: format!("functions.{function_name} is not a function"),
            })?;
        let set_path = if parent_path.is_empty() {
            key.clone()
        } else {
            format!("{parent_path}.{key}")
        };
        lodash_set(payload, &set_path, computed);
    }
    Ok(())
}

/// fork: `functionName = key.split('(')[0]`; `fieldKey = key.match(
/// REGEX_BETWEEN_PARENS)?.[1]` — the FIRST `(…)` group with no nested
/// parens, scanning the whole key.
fn split_fn_key(key: &str) -> Option<(String, String)> {
    let function_name = key.split('(').next()?.to_string();
    let bytes = key.as_bytes();
    let mut open_positions: Vec<usize> = Vec::new();
    for (index, byte) in bytes.iter().enumerate() {
        match byte {
            b'(' => open_positions.push(index),
            b')' => {
                let Some(open_index) = open_positions.pop() else {
                    continue;
                };
                let content = &key[open_index + 1..index];
                // The regex's [^()]+ shape: non-empty, no parens.
                if content.is_empty() || content.contains('(') || content.contains(')') {
                    continue;
                }
                return Some((function_name, content.to_string()));
            }
            _ => {}
        }
    }
    None
}

/// The fork's `functions` table over the bounded parse subset: the UTC date
/// parts ride our ISO parser; unparseable values inject `null` (the fork's
/// NaN JSON-stringifies to null — same wire surface). Unknown names map to
/// None — the caller rejects with the fork's TypeError row.
fn compute_function(name: &str, value: &Json) -> Option<Json> {
    match name {
        "count" => {
            return Some(match value {
                Json::Array(items) => Json::from(items.len()),
                _ => Json::Null,
            });
        }
        "year" | "month" | "week" | "day" | "weekday" | "hour" | "minute" | "second" => {}
        _ => return None,
    }
    let Some(epoch_ms) = parse_filter_date(value) else {
        // fork: parseISO invalid → Invalid Date → part getters return NaN →
        // the JSON surface is null.
        return Some(Json::Null);
    };
    let (year, month, day, hour, minute, second, _) = civil_from_epoch(epoch_ms);
    Some(match name {
        "year" => Json::from(year),
        // date-fns: 1-indexed months (the DB convention).
        "month" => Json::from(month),
        "week" => Json::from(iso_week(epoch_ms)),
        "day" => Json::from(day),
        // date-fns getDay: 0 = Sunday.
        "weekday" => Json::from(civil_weekday(epoch_ms)),
        "hour" => Json::from(hour),
        "minute" => Json::from(minute),
        _ => Json::from(second),
    })
}

/// The 0-based weekday (Sunday = 0; fork `getDay`).
fn civil_weekday(epoch_ms: i64) -> u32 {
    let days = epoch_ms.div_euclid(86_400_000);
    // The epoch (1970-01-01) was a Thursday.
    days.rem_euclid(7) as u32
}

/// The ISO-8601 week number (date-fns `getWeek` default posture: weeks start
/// Monday; week 1 holds the first Thursday).
fn iso_week(epoch_ms: i64) -> u32 {
    let days = epoch_ms.div_euclid(86_400_000);
    let (year, _, _, _, _, _, _) = civil_from_epoch(epoch_ms);
    // ISO weekday: Monday = 1 … Sunday = 7 (the epoch Thursday = 4).
    let iso_weekday = (days + 3) % 7 + 1;
    let day_of_year = days - days_from_civil(year, 1, 1); // 0-based
    // Standard ISO formula over the 1-based doy: (doy - weekday + 10) / 7.
    let week = (day_of_year - iso_weekday + 11) / 7;
    if week < 1 {
        // Belongs to the last ISO week of the previous year.
        u32::try_from(iso_weeks_in_year(year - 1)).unwrap_or(52)
    } else if week > iso_weeks_in_year(year) {
        1
    } else {
        u32::try_from(week).unwrap_or(53)
    }
}

/// A year holds 53 ISO weeks when its Jan 1 is a Thursday, or it is a leap
/// year whose Jan 1 is a Wednesday.
fn iso_weeks_in_year(year: i64) -> i64 {
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let jan1_weekday = (days_from_civil(year, 1, 1) + 3) % 7 + 1;
    if jan1_weekday == 4 || (leap && jan1_weekday == 3) {
        53
    } else {
        52
    }
}

/// lodash `get` over dotted paths (the fork's fn-injection current-value
/// read; the indexed-array corner outside the fn surface is a ledger note).
fn lodash_get(payload: &Map<String, Json>, path: &str) -> Json {
    let parts: Vec<&str> = path.split('.').collect();
    let mut cursor: &Map<String, Json> = payload;
    for (index, part) in parts.iter().enumerate() {
        match cursor.get(*part) {
            Some(value) if index + 1 == parts.len() => return value.clone(),
            Some(Json::Object(nested)) => cursor = nested,
            _ => return Json::Null,
        }
    }
    Json::Null
}

/// lodash `set`: dotted paths create intermediate objects.
fn lodash_set(payload: &mut Map<String, Json>, path: &str, value: Json) {
    let parts: Vec<&str> = path.split('.').collect();
    let mut cursor: &mut Map<String, Json> = payload;
    for part in &parts[..parts.len() - 1] {
        let entry = cursor
            .entry((*part).to_string())
            .or_insert_with(|| Json::Object(Map::new()));
        if !entry.is_object() {
            *entry = Json::Object(Map::new());
        }
        cursor = entry.as_object_mut().expect("just ensured an object");
    }
    let last = *parts.last().expect("a split path has a part");
    cursor.insert(last.to_string(), value);
}
