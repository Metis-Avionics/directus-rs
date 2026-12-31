//! Query parameters — the `sanitize-query.ts` + `validate-query.ts` port for
//! the items read engine, carrying the fork's byte-exact `InvalidQuery`
//! reasons (captured against the :8061 reference).
//!
//! Structure notes:
//! * `raw` map = the express `req.query` map (crates/query::qs),
//! * filter values stay fork-shaped JSON trees (`{field: {_eq: value}}`),
//!   dotted keys preserved flat — the fork's parse does **not** split dotted
//!   filter keys,
//! * aggregate operations keep the pre-validation shapes; the non-iterable
//!   object form is the fork's path-extractor crash trigger (parity-mode
//!   handled by the gate, permissions crate).

use directus_core::error::DirectusError;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Fork env defaults (`packages/env/src/constants/defaults.ts`).
pub const QUERY_LIMIT_DEFAULT: i64 = 100;
/// `packages/constants`: `QUERY_LIMIT_MAX` default -1?? — unset in the fork
/// defaults; `undefined` disables the cap (sanitize-query `hasMaxLimit`).
pub const QUERY_LIMIT_MAX_UNSET: bool = true;

/// `Aggregate` input: `{ operation: fields }` with the sanitizer's value
/// shapes preserved. Strings are split to CSV arrays; arrays pass; objects are
/// the crash trigger.
/// Aggregate entries in REQUEST order (fork: `Object.entries(aggregate)`
/// preserves the JSON/qs insertion order — captured `min` before `max`).
pub type Aggregate = Vec<(String, AggregateValue)>;

#[derive(Debug, Clone, PartialEq)]
/// One aggregate value: the executable shape, or the fork's crash shape.
pub enum AggregateValue {
    /// The executable shape: field names.
    Fields(Vec<String>),
    /// A non-array object — retained as the fork's crash trigger shape.
    InvalidObject(Value),
}

impl AggregateValue {
    /// `sanitizeAggregate` entry normalization: strings → CSV array, arrays →
    /// verbatim, everything else → retained as the fork's crash shape.
    pub fn sanitize(value: &Value) -> Self {
        match value {
            Value::String(text) => {
                Self::Fields(text.split(',').map(|part| part.trim().to_owned()).collect())
            }
            Value::Array(items) => Self::Fields(
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect(),
            ),
            other => Self::InvalidObject(other.clone()),
        }
    }
}

/// The typed, validated query (`packages/types` Query subset the read engine
/// serves; byte-invisible values stay fork-shaped).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ItemsQuery {
    /// Requested fields (`fields` param, split to arrays).
    pub fields: Option<Vec<String>>,
    /// The sort list (sanitized, each parsed to a SortItem downstream).
    pub sort: Option<Vec<String>>,
    /// The filter JSON, after validation.
    pub filter: Option<Value>,
    /// Raw limit (`-1` = unlimited per the fork).
    pub limit: Option<i64>,
    /// Raw offset.
    pub offset: Option<i64>,
    /// The page sugar, when `offset` is absent.
    pub page: Option<i64>,
    /// Validated meta subset — the fork accepts ONLY total_count/filter_count.
    pub meta: Option<Vec<String>>,
    /// The validated `search` term, when present.
    pub search: Option<String>,
    /// Group-by field names.
    pub group: Option<Vec<String>>,
    /// Aggregate entries in request order.
    pub aggregate: Option<Aggregate>,
    /// Deep tree, sanitizer-shaped (sub-params under `_`-keys).
    pub deep: Option<Value>,
    /// Requested aliases (`alias` param), keyed by field.
    pub alias: Option<BTreeMap<String, String>>,
}

impl ItemsQuery {
    /// `page` sugar (fork: apply-query pagination): page N with limit L →
    /// offset (N-1)*L when offset is absent.
    pub fn effective_offset(&self) -> i64 {
        if let Some(offset) = self.offset {
            return offset.max(0);
        }

        match (self.page, self.limit) {
            (Some(page), Some(limit)) if page > 0 && limit > 0 => {
                // Saturating: huge page/limit query values must not
                // overflow-panic (debug) or wrap to a small offset
                // (release) — 2026-12-19 sweep.
                (page - 1).saturating_mul(limit)
            }
            _ => 0,
        }
    }

    /// Limit resolution (fork get-db-query): absent → `QUERY_LIMIT_DEFAULT`,
    /// `Some(-1)` → unlimited.
    pub fn effective_limit(&self) -> Option<i64> {
        match self.limit {
            Some(-1) => None,
            Some(limit) => Some(limit),
            None => Some(QUERY_LIMIT_DEFAULT),
        }
    }
}

/// Hard row cap for one read (threat hunt lane A, 2026-12-25): the
/// fork leaves `QUERY_LIMIT_MAX` unset (unbounded, `limit=-1` dumps a
/// whole permission-filtered table into one materialised response).
/// Bounded-gate posture, explicitly NOT fork parity (same class as
/// the item-writer gate): explicit limits above the cap and `limit=-1`
/// refuse typed instead of materialising unbounded rows.
pub const QUERY_LIMIT_HARD_MAX: i64 = 10_000;

/// Query-complexity caps (lane A): breadth/depth bounds the fork does
/// not impose. Generous vs legitimate shapes (a handful of fields,
/// filter branches in the tens); they exist so one request cannot
/// mint an unbounded SQL fragment/bind list or recursion walk.
pub const MAX_QUERY_FIELDS: usize = 256;
/// Sort terms per query.
pub const MAX_QUERY_SORT: usize = 64;
/// Group-by fields per query.
pub const MAX_QUERY_GROUP: usize = 64;
/// Aggregate operations + fields per query.
pub const MAX_QUERY_AGGREGATE: usize = 128;
/// Alias entries per query.
pub const MAX_QUERY_ALIAS: usize = 128;
/// Search term length (chars).
pub const MAX_QUERY_SEARCH_CHARS: usize = 1024;
/// Filter/deep tree node budget (objects + arrays + scalars).
pub const MAX_QUERY_TREE_NODES: usize = 2048;
/// Filter/deep tree depth budget.
pub const MAX_QUERY_TREE_DEPTH: usize = 32;

/// The env-derived limits the sanitizer validates against (`query-limits.ts`).
#[derive(Debug, Clone, Copy)]
pub struct QueryLimits {
    /// `QUERY_LIMIT_MAX` — `None` disables the cap. The default is the
    /// hard cap above, not the fork's unset/unbounded.
    pub max_limit: Option<i64>,
}

impl Default for QueryLimits {
    fn default() -> Self {
        Self {
            max_limit: Some(QUERY_LIMIT_HARD_MAX),
        }
    }
}

/// Iterative node/depth budget over a JSON tree (no recursion: the
/// tree being measured is attacker-shaped).
fn check_tree_budget(value: &Value, what: &str) -> Result<(), DirectusError> {
    let mut nodes = 0usize;
    let mut stack: Vec<(&Value, usize)> = vec![(value, 1)];
    while let Some((node, depth)) = stack.pop() {
        nodes += 1;
        if nodes > MAX_QUERY_TREE_NODES || depth > MAX_QUERY_TREE_DEPTH {
            return Err(invalid_query(&format!(
                "\"{what}\" is too complex (max {MAX_QUERY_TREE_NODES} nodes, depth {MAX_QUERY_TREE_DEPTH})"
            )));
        }
        match node {
            Value::Object(map) => stack.extend(map.values().map(|v| (v, depth + 1))),
            Value::Array(items) => stack.extend(items.iter().map(|v| (v, depth + 1))),
            _ => {}
        }
    }
    Ok(())
}

fn check_count(count: usize, max: usize, what: &str) -> Result<(), DirectusError> {
    if count > max {
        return Err(invalid_query(&format!(
            "\"{what}\" is too complex (max {max} entries)"
        )));
    }
    Ok(())
}

/// Sort item (`-field` → desc), fork `sanitizeSort` accepts any strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortItem {
    /// The field the sort names.
    pub field: String,
    /// Whether `-field` (descending) was requested.
    pub desc: bool,
}

/// The trust-boundary entry point: raw `req.query` map → [`ItemsQuery`] with
/// the fork's validation order and byte-exact reasons.
pub fn sanitize_query(
    raw: &Map<String, Value>,
    limits: &QueryLimits,
) -> Result<ItemsQuery, DirectusError> {
    let mut query = ItemsQuery::default();

    // limit
    if let Some(raw_limit) = raw.get("limit") {
        let parsed = sanitize_number(raw_limit);
        query.limit = apply_limit_validation(parsed, limits)?;
    }

    if let Some(raw_fields) = raw.get("fields").filter(|value| !is_nullish(value)) {
        let fields = sanitize_fields(quote_param(raw_fields)?)?;
        check_count(fields.len(), MAX_QUERY_FIELDS, "fields")?;
        query.fields = Some(fields);
    }

    if let Some(raw_group) = raw.get("groupBy").filter(|value| !is_nullish(value)) {
        let group = sanitize_fields(quote_param(raw_group)?)?;
        check_count(group.len(), MAX_QUERY_GROUP, "groupBy")?;
        query.group = Some(group);
    }

    if let Some(raw_aggregate) = raw.get("aggregate").filter(|value| !is_nullish(value)) {
        let aggregate = sanitize_aggregate(raw_aggregate);
        let total: usize = aggregate
            .iter()
            .map(|(_, value)| match value {
                AggregateValue::Fields(fields) => 1 + fields.len(),
                AggregateValue::InvalidObject(_) => 1,
            })
            .sum();
        check_count(total, MAX_QUERY_AGGREGATE, "aggregate")?;
        query.aggregate = Some(aggregate);
    }

    if let Some(raw_sort) = raw.get("sort").filter(|value| !is_nullish(value)) {
        if !is_string_or_string_array(raw_sort) {
            return Err(invalid_query("\"sort\" must be a string or array"));
        }
        let sort = sanitize_sort(raw_sort);
        check_count(sort.len(), MAX_QUERY_SORT, "sort")?;
        query.sort = Some(sort);
    }

    if let Some(raw_filter) = raw.get("filter").filter(|value| !is_nullish(value)) {
        let filters = match raw_filter {
            Value::String(text) => serde_json::from_str::<Value>(text)
                .map_err(|_| invalid_query("Invalid JSON for filter object"))?,
            other => other.clone(),
        };

        check_tree_budget(&filters, "filter")?;
        // fork: parseFilter (deepMap coercion + parseFilterEntry list
        // normalization) runs before validation
        let coerced = parse_filter_port(filters);
        validate_filter(&coerced)?;
        query.filter = Some(coerced);
    }

    if let Some(raw_offset) = raw.get("offset") {
        let parsed = sanitize_number(raw_offset);
        if let Some(offset) = parsed {
            if offset.is_sign_negative() || offset % 1.0 != 0.0 {
                return Err(invalid_query(
                    "\"offset\" must be greater than or equal to 0",
                ));
            }
            query.offset = Some(offset as i64);
        } else {
            // Type-confused offset (object/array/bool) refuses
            // (fail-open hunt 2026-12-26): previously ignored,
            // silently serving page 0. `page` already refused.
            return Err(invalid_query("\"offset\" must be a number"));
        }
    }

    if let Some(raw_page) = raw.get("page").filter(|value| !is_nullish(value)) {
        let parsed = sanitize_number(raw_page);
        if let Some(page) = parsed {
            if page.is_sign_negative() || page % 1.0 != 0.0 {
                return Err(invalid_query("\"page\" must be greater than or equal to 0"));
            }
            query.page = Some(page as i64);
        } else {
            return Err(invalid_query("\"page\" must be a number"));
        }
    }

    if let Some(raw_meta) = raw.get("meta").filter(|value| !is_nullish(value)) {
        if !is_string_or_string_array(raw_meta) {
            return Err(invalid_query("\"meta\" must be a string or array"));
        }
        query.meta = Some(sanitize_meta(raw_meta)?);
    }

    if let Some(raw_search_value) = raw.get("search").filter(|v| !is_nullish(v))
        && !raw_search_value.is_string()
    {
        // Type-confused search refuses: ignoring it served the
        // unfiltered (permission-scoped) set the caller believed
        // was narrowed.
        return Err(invalid_query("\"search\" must be a string"));
    }
    if let Some(raw_search) = raw.get("search").and_then(Value::as_str) {
        check_count(raw_search.chars().count(), MAX_QUERY_SEARCH_CHARS, "search")?;
        let trimmed = raw_search.trim();

        if trimmed.is_empty() {
            query.search = Some(raw_search.to_owned());
        } else {
            query.search = Some(trimmed.to_owned());
        }
    }

    if let Some(raw_deep) = raw.get("deep").filter(|value| !is_nullish(value)) {
        let deep = sanitize_deep(raw_deep, limits)?;
        check_tree_budget(&deep, "deep")?;
        query.deep = Some(deep);
    }

    if let Some(raw_alias) = raw.get("alias").filter(|value| !is_nullish(value)) {
        let alias = sanitize_alias(raw_alias)?;
        check_count(alias.len(), MAX_QUERY_ALIAS, "alias")?;
        query.alias = Some(alias);
    }

    Ok(query)
}

fn invalid_query(reason: &str) -> DirectusError {
    DirectusError::InvalidQuery {
        reason: reason.to_owned(),
    }
}

fn quote_param(value: &Value) -> Result<String, DirectusError> {
    match value {
        Value::String(text) => Ok(text.clone()),
        Value::Array(items) => {
            let mut entries = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::String(text) => entries.push(text.clone()),
                    _ => return Err(invalid_query("\"fields\" must be a string or array")),
                }
            }
            Ok(entries.join(","))
        }
        _ => Err(invalid_query("\"fields\" must be a string or array")),
    }
}

fn is_nullish(value: &Value) -> bool {
    matches!(value, Value::Null)
}

/// `Number(rawLimit)` semantics: numeric strings parse; non-numbers surface
/// as NaN (None) → validated into the fork's `"limit" must be a number`.
fn sanitize_number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => text.trim().parse::<f64>().ok(),
        Value::Bool(_) => None,
        Value::Null => None,
        _ => None,
    }
}

fn apply_limit_validation(
    parsed: Option<f64>,
    _limits: &QueryLimits,
) -> Result<Option<i64>, DirectusError> {
    let Some(value) = parsed else {
        return Err(invalid_query("\"limit\" must be a number"));
    };

    if value % 1.0 != 0.0 {
        return Err(invalid_query("\"limit\" must be an integer"));
    }

    if value < -1.0 {
        return Err(invalid_query(
            "\"limit\" must be greater than or equal to -1",
        ));
    }

    // Reconciled A+B (2026-12-25): lane A's hard cap is the ceiling
    // an operator QUERY_LIMIT_MAX (DOS-B-10) may only lower, never
    // raise or remove — absent/-1 config still refuses limit=-1
    // and over-hard-max values (fail-closed, not fork parity).
    let max = _limits
        .max_limit
        .unwrap_or(QUERY_LIMIT_HARD_MAX)
        .min(QUERY_LIMIT_HARD_MAX);
    if value > max as f64 || value == -1.0 {
        return Err(invalid_query(&format!(
            "\"limit\" must be less than or equal to {max}"
        )));
    }

    Ok(Some(value as i64))
}

/// `sanitizeFields` + `splitFields` (paren-aware CSV).
pub fn sanitize_fields(raw: String) -> Result<Vec<String>, DirectusError> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;

    for ch in raw.chars() {
        match ch {
            '(' => {
                depth += 1;

                if depth > 1 {
                    return Err(invalid_query(
                        "Nested functions are not supported in \"fields\"",
                    ));
                }
                current.push(ch);
            }
            ')' => {
                depth = depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if depth == 0 => fields.push(std::mem::take(&mut current)),
            other => current.push(other),
        }
    }

    if depth != 0 {
        return Err(invalid_query("Missing closing parenthesis in \"fields\""));
    }

    fields.push(current);
    Ok(fields
        .into_iter()
        .map(|field| field.trim().to_owned())
        .collect())
}

/// `sanitizeSort` — strings split on commas (no paren semantics upstream);
/// entries trimmed. `-` handled by the sort lowering.
pub fn sanitize_sort(raw: &Value) -> Vec<String> {
    match raw {
        Value::String(text) => text.split(',').map(|part| part.trim().to_owned()).collect(),
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .flat_map(|text| text.split(','))
            .map(|part| part.trim().to_owned())
            .collect(),
        _ => Vec::new(),
    }
}

/// Whether a sort/meta raw value is a shape the sanitizer accepts
/// (string or array of strings); anything else is type confusion
/// the caller refuses instead of silently dropping the parameter.
fn is_string_or_string_array(raw: &Value) -> bool {
    match raw {
        Value::String(_) => true,
        Value::Array(items) => items.iter().all(Value::is_string),
        _ => false,
    }
}

/// `sanitizeAggregate` port: string → parseJSON (unparseable: fork logs a
/// warning and moves on — the value then flows into Object.entries as chars;
/// reproduced here so query shapes never diverge silently), then per-entry
/// string-split/arrays.
pub fn sanitize_aggregate(raw: &Value) -> Aggregate {
    let aggregate = match raw {
        Value::String(text) => serde_json::from_str::<Value>(text)
            .ok()
            .unwrap_or(Value::Object({
                let mut map = Map::new();
                for (index, ch) in text.chars().enumerate() {
                    map.insert(index.to_string(), Value::String(ch.to_string()));
                }
                map
            })),
        Value::Object(map) => Value::Object(map.clone()),
        Value::Null => Value::Object(Map::new()),
        other => other.clone(),
    };

    let mut result = Aggregate::new();

    if let Value::Object(map) = aggregate {
        for (operation, value) in map {
            result.push((operation, AggregateValue::sanitize(&value)));
        }
    }

    result
}

/// `sanitizeMeta` + the fork's `validate-query` meta allowlist: ONLY
/// `total_count` and `filter_count` (capture: `?meta=count` → 400).
pub fn sanitize_meta(raw: &Value) -> Result<Vec<String>, DirectusError> {
    let entries: Vec<String> = match raw {
        Value::String(text) => {
            if text == "*" {
                // Fork: meta '*' → Object.values(Meta) — M1 subset keeps the
                // two valid keys (the fork's Meta enum is exactly these two).
                vec!["total_count".to_owned(), "filter_count".to_owned()]
            } else if text.contains(',') {
                text.split(',').map(|part| part.trim().to_owned()).collect()
            } else {
                vec![text.clone()]
            }
        }
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    };

    for (index, entry) in entries.iter().enumerate() {
        if entry != "total_count" && entry != "filter_count" {
            return Err(invalid_query(&format!(
                "\"meta[{index}]\" must be one of [total_count, filter_count]"
            )));
        }
    }

    Ok(entries)
}

/// `sanitizeDeep` port (subset): parses the deep tree; `_`-keys become
/// sub-parameters in nested levels. Structure keeps the raw JSON shape.
pub fn sanitize_deep(raw: &Value, _limits: &QueryLimits) -> Result<Value, DirectusError> {
    let parsed = match raw {
        Value::String(text) => serde_json::from_str::<Value>(text)
            .map_err(|_| invalid_query("Invalid JSON for deep query object"))?,
        other => other.clone(),
    };

    // Non-object deep refuses (fail-open hunt 2026-12-26): an
    // array/scalar was silently ignored by apply_deep_selection,
    // serving the un-narrowed relation shape.
    if !parsed.is_object() {
        return Err(invalid_query("Invalid deep query object"));
    }
    Ok(parsed)
}

/// `sanitizeAlias` + `validateAlias` port with the fork's exact reasons.
pub fn sanitize_alias(raw: &Value) -> Result<BTreeMap<String, String>, DirectusError> {
    let parsed = match raw {
        Value::String(text) => serde_json::from_str::<Value>(text)
            .map_err(|_| invalid_query("\"alias\" has to be an object"))?,
        other => other.clone(),
    };

    let Value::Object(map) = parsed else {
        return Err(invalid_query("\"alias\" has to be an object"));
    };

    let mut alias = BTreeMap::new();

    for (key, value) in map {
        let Some(alias_value) = value.as_str().map(str::to_owned) else {
            return Err(invalid_query(&format!(
                "\"alias\" value has to be a string. \"{}\" given",
                kind_of(&value)
            )));
        };

        if key.contains('.') {
            return Err(invalid_query(
                "\"alias\" key can't contain a period character `.`",
            ));
        }

        if !is_json_function(&alias_value) && alias_value.contains('.') {
            return Err(invalid_query(
                "\"alias\" value can't contain a period character `.`",
            ));
        }

        if is_json_function(&alias_value) {
            // parseJsonFunction throws InvalidQueryError on invalid syntax
            crate::params::validate_json_function(&alias_value)?;
        }

        alias.insert(key, alias_value);
    }

    Ok(alias)
}

fn kind_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn is_json_function(value: &str) -> bool {
    value.starts_with("json(") && value.ends_with(')')
}

/// json() alias/sort validation entry (fork: validateAlias/validateSort call
/// parseJsonFunction, throwing InvalidQueryError on bad syntax).
pub fn validate_json_function(value: &str) -> Result<(), DirectusError> {
    match directus_db::parse_json_function(value) {
        Ok(_) => Ok(()),
        Err(reason) => Err(invalid_query(&reason)),
    }
}

/// `parseFilter` port (`packages/utils/shared/parse-filter.ts`), the coercion
/// subset the wire shapes depend on:
///
/// * `deepMap`: the strings `true`, `false`, `null`, `NULL` become
///   booleans/null,
/// * `parseFilterEntry` list normalization: `_in`/`_nin`/`_between`/
///   `_nbetween` — objects (qs numeric arrays) spread via `Object.values`,
///   strings CSV-split via `toArray`; scalar leaves normalize to arrays.
pub fn parse_filter_port(filter: Value) -> Value {
    match filter {
        Value::Object(map) => {
            let mut parsed = Map::with_capacity(map.len());

            for (key, value) in map {
                match key.as_str() {
                    "_in" | "_nin" | "_between" | "_nbetween" => {
                        let values = match value {
                            Value::Object(object) => {
                                let collected: Vec<Value> = object.values().cloned().collect();
                                Value::Array(collected)
                            }
                            Value::String(text) => Value::Array(
                                text.split(',')
                                    .map(|part| Value::String(part.trim().to_owned()))
                                    .collect(),
                            ),
                            Value::Array(items) => Value::Array(items),
                            other => Value::Array(vec![other]),
                        };

                        parsed.insert(key, coerce_filter_literals(values));
                    }
                    _ => {
                        parsed.insert(key, parse_filter_port(value));
                    }
                }
            }

            Value::Object(parsed)
        }
        other => coerce_filter_literals(other),
    }
}

/// `parseFilter` deepMap coercion (`packages/utils/shared/parse-filter.ts`):
/// the strings `true`, `false`, `null`, `NULL` become booleans/null — but
/// `$VARIABLE` strings and operator keys stay untouched.
fn coerce_filter_literals(filter: Value) -> Value {
    match filter {
        Value::String(text) => match text.as_str() {
            "true" | "false" => Value::Bool(text == "true"),
            "null" | "NULL" => Value::Null,
            _ => Value::String(text),
        },
        Value::Array(items) => {
            Value::Array(items.into_iter().map(coerce_filter_literals).collect())
        }
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| (key, coerce_filter_literals(value)))
                .collect(),
        ),
        other => other,
    }
}

/// `validateFilter` port (`api/src/utils/validate-query.ts`) — recursive walks
/// with the fork's exact rejection reasons.
pub fn validate_filter(filter: &Value) -> Result<(), DirectusError> {
    let Value::Object(map) = filter else {
        // Top-level non-object filters reach the primitive checks below in the
        // parent call; a bare scalar at root is invalid filter shape.
        return Err(invalid_query("Invalid filter object"));
    };

    for (key, nested) in map {
        if key == "_and" || key == "_or" {
            let Value::Array(items) = nested else {
                return Err(invalid_query("Invalid filter object"));
            };

            for item in items {
                validate_filter(item)?;
            }
        } else if key == "_none" || key == "_some" {
            validate_filter(nested)?;
        } else if key.starts_with('_') {
            validate_filter_operator(key, nested)?;
        } else if nested.is_object() {
            validate_filter(nested)?;
        } else if !nested.is_array() {
            validate_filter_primitive(nested, "_eq")?;
        } else {
            // Arrays under field keys recurse per element.
            let Value::Array(items) = nested else {
                unreachable!()
            };
            for item in items {
                validate_filter(item)?;
            }
        }
    }

    Ok(())
}

fn validate_filter_operator(key: &str, value: &Value) -> Result<(), DirectusError> {
    match key {
        "_in" | "_nin" | "_between" | "_nbetween" => validate_list(value, key),
        "_null" | "_nnull" | "_empty" | "_nempty" => validate_boolean(value, key),
        "_intersects" | "_nintersects" | "_intersects_bbox" | "_nintersects_bbox" => {
            validate_geometry(value, key)
        }
        "_json" => validate_json_filter(value),
        // scalar comparison operator family (+ anything scalar in the fork)
        _ => validate_filter_primitive(value, key),
    }
}

fn validate_filter_primitive(value: &Value, key: &str) -> Result<(), DirectusError> {
    if value.is_null() {
        return Ok(());
    }

    match value {
        Value::String(text) => {
            if text.is_empty() {
                return Err(invalid_query(&format!(
                    "You can't filter for an empty string in \"{key}\". Use \"_empty\" or \"_nempty\" instead"
                )));
            }
            Ok(())
        }
        Value::Number(number) => {
            let is_finite_plain = number.as_f64().is_some_and(|f| f.is_finite());
            let exceeds_safe_integer = number.as_f64().is_some_and(|f| f > 9_007_199_254_740_991.0);
            let not_a_number = !is_finite_plain;

            if not_a_number {
                return Err(invalid_query(&format!(
                    "The filter value for \"{key}\" is not a valid number"
                )));
            }

            if exceeds_safe_integer {
                return Err(invalid_query(&format!(
                    "The filter value for \"{key}\" is not a valid number"
                )));
            }

            Ok(())
        }
        Value::Bool(_) => Ok(()),
        _ => Err(invalid_query(&format!(
            "The filter value for \"{key}\" has to be a string, number, or boolean"
        ))),
    }
}

fn validate_list(value: &Value, key: &str) -> Result<(), DirectusError> {
    if !value.is_array() || value.as_array().is_none_or(|items| items.is_empty()) {
        return Err(invalid_query(&format!(
            "\"{key}\" has to be an array of values"
        )));
    }

    Ok(())
}

fn validate_boolean(value: &Value, key: &str) -> Result<(), DirectusError> {
    if value.is_null() || value.as_str() == Some("") {
        return Ok(());
    }

    if value.as_bool().is_none() {
        return Err(invalid_query(&format!("\"{key}\" has to be a boolean")));
    }

    Ok(())
}

fn validate_geometry(value: &Value, key: &str) -> Result<(), DirectusError> {
    if value.is_null() || value.as_str() == Some("") {
        return Ok(());
    }

    // Minimal GeoJSON object check (fork: wellknown.stringify succeeds).
    if !value.is_object() {
        return Err(invalid_query(&format!(
            "\"{key}\" has to be a valid GeoJSON object"
        )));
    }

    Ok(())
}

/// `validateJsonFilter` port: `_json` maps hold path → operator object with
/// the fork's nested-path/type rejections; JSON paths validate.
fn validate_json_filter(value: &Value) -> Result<(), DirectusError> {
    if !value.is_object() {
        return Err(invalid_query("\"_json\" filter value must be an object"));
    }

    let Value::Object(map) = value else {
        unreachable!()
    };

    for (path, inner) in map {
        if path.is_empty() {
            return Err(invalid_query(
                "\"_json\" path key must be a non-empty string",
            ));
        }

        if path == "_or" || path == "_and" {
            let Value::Array(items) = inner else {
                return Err(invalid_query(
                    "\"_json\" logical operator \"{path}\" must be an array"
                        .replace("{path}", path)
                        .as_str(),
                ));
            };

            for sub in items {
                validate_json_filter(sub)?;
            }

            continue;
        }

        // parseJsonPath throws on invalid or unsupported json paths (fork) —
        // normalized path is recomputed to keep the same reason.
        directus_db::parse_json_path(path).map_err(|reason| invalid_query(&reason))?;

        if !inner.is_object() {
            return Err(invalid_query(&format!(
                "\"_json\" inner filter for path \"{path}\" must be an object"
            )));
        }

        let Value::Object(inner_map) = inner else {
            unreachable!()
        };

        if let Some(nested_path_key) = inner_map.keys().find(|key| !key.starts_with('_')) {
            return Err(invalid_query(&format!(
                "\"_json\" path \"{path}\" cannot contain a nested path \"{nested_path_key}\"; use a single flat path like \"{path}.{nested_path_key}\""
            )));
        }

        validate_filter(inner)?;
    }

    Ok(())
}

/// Flatten a filter tree into per-path segment lists (the
/// `flatten-filter.ts` port: dotted keys stay ONE segment; operator keys end
/// the path; `_`-prefixed segments are dropped; array levels walk their items
/// without extending the path).
pub fn flatten_filter(filter: &Value) -> Vec<Vec<String>> {
    let mut paths = Vec::new();
    let mut stack = vec![(filter.clone(), Vec::<String>::new())];

    while let Some((current, path)) = stack.pop() {
        match &current {
            Value::Object(map) => {
                for (key, value) in map {
                    let is_operator = key.starts_with('_')
                        && !matches!(key.as_str(), "_and" | "_or" | "_some" | "_none");

                    if is_operator {
                        let parts: Vec<String> = path
                            .iter()
                            .filter(|part| !part.starts_with('_'))
                            .cloned()
                            .collect();

                        if !parts.is_empty() {
                            paths.push(parts);
                        }
                    } else {
                        let mut next = path.clone();
                        next.push(key.clone());
                        stack.push((value.clone(), next));
                    }
                }
            }
            Value::Array(items) => {
                // Array levels walk their items with an unchanged path.
                for item in items {
                    stack.push((item.clone(), path.clone()));
                }
            }
            _ => {
                let parts: Vec<String> = path
                    .iter()
                    .filter(|part| !part.starts_with('_'))
                    .cloned()
                    .collect();

                if !parts.is_empty() {
                    paths.push(parts);
                }
            }
        }
    }

    paths
}

#[cfg(test)]
mod failopen_tests {
    use super::*;

    fn raw(pairs: &[(&str, Value)]) -> Map<String, Value> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect()
    }

    /// Lane A: limit=-1 and over-cap limits refuse under the default
    /// hard cap; ordinary limits pass.
    #[test]
    fn limit_hard_cap_refuses_unbounded() {
        for bad in ["-1", "10001", "1000000"] {
            let q = raw(&[("limit", Value::String(bad.into()))]);
            assert!(
                sanitize_query(&q, &QueryLimits::default()).is_err(),
                "limit={bad} must refuse"
            );
        }
        let q = raw(&[("limit", Value::String("10000".into()))]);
        assert!(sanitize_query(&q, &QueryLimits::default()).is_ok());
    }

    /// Lane A: filter breadth, sort/fields breadth, search length caps.
    #[test]
    fn query_complexity_caps_refuse_breadth() {
        let branches: Vec<Value> = (0..1000)
            .map(|i| serde_json::json!({"views": {"_eq": i}}))
            .collect();
        let q = raw(&[(
            "filter",
            Value::String(serde_json::json!({"_or": branches}).to_string()),
        )]);
        assert!(sanitize_query(&q, &QueryLimits::default()).is_err());

        let q = raw(&[(
            "sort",
            Value::String(vec!["views"; MAX_QUERY_SORT + 1].join(",")),
        )]);
        assert!(sanitize_query(&q, &QueryLimits::default()).is_err());

        let q = raw(&[(
            "fields",
            Value::String(vec!["id"; MAX_QUERY_FIELDS + 1].join(",")),
        )]);
        assert!(sanitize_query(&q, &QueryLimits::default()).is_err());

        let q = raw(&[("search", Value::String("%_".repeat(MAX_QUERY_SEARCH_CHARS)))]);
        assert!(sanitize_query(&q, &QueryLimits::default()).is_err());

        // Legitimate shapes still pass.
        let q = raw(&[
            ("fields", Value::String("id,title".into())),
            ("sort", Value::String("-views".into())),
            ("limit", Value::String("25".into())),
        ]);
        assert!(sanitize_query(&q, &QueryLimits::default()).is_ok());
    }

    /// Fail-open sweep 2026-12-19: page/limit overflow saturates.
    #[test]
    fn effective_offset_saturates_on_huge_page() {
        let query = ItemsQuery {
            page: Some(i64::MAX),
            limit: Some(i64::MAX),
            ..Default::default()
        };
        assert_eq!(query.effective_offset(), i64::MAX);
    }

    /// DOS-B-10 reconciled with lane A: a configured max refuses
    /// limit=-1 and over-max values, and the default (absent
    /// operator config) refuses -1 at the hard cap too.
    #[test]
    fn configured_max_refuses_unlimited_limit() {
        let capped = QueryLimits {
            max_limit: Some(100),
        };
        assert!(apply_limit_validation(Some(-1.0), &capped).is_err());
        assert!(apply_limit_validation(Some(101.0), &capped).is_err());
        assert_eq!(apply_limit_validation(Some(100.0), &capped), Ok(Some(100)));
        assert!(apply_limit_validation(Some(-1.0), &QueryLimits::default()).is_err());
        assert!(apply_limit_validation(Some(10_001.0), &QueryLimits::default()).is_err());
        // An operator ceiling above the hard cap cannot raise it.
        let raised = QueryLimits {
            max_limit: Some(1_000_000),
        };
        assert!(apply_limit_validation(Some(10_001.0), &raised).is_err());
    }
}

#[cfg(test)]
mod failopen_hunt_tests {
    use super::*;
    use serde_json::json;

    fn raw(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    #[test]
    fn type_confused_query_params_refuse_not_silently_default() {
        for bad in [
            json!({"offset": {"x": 1}}),
            json!({"offset": true}),
            json!({"search": {"x": 1}}),
            json!({"search": ["a"]}),
            json!({"sort": {"x": 1}}),
            json!({"meta": {"x": 1}}),
            json!({"deep": [1, 2]}),
            json!({"deep": "not-json-object"}),
        ] {
            assert!(
                sanitize_query(&raw(bad.clone()), &QueryLimits::default()).is_err(),
                "must refuse {bad}"
            );
        }
        // Controls: well-typed forms still pass.
        for good in [
            json!({"offset": 5}),
            json!({"search": "abc"}),
            json!({"sort": "-id"}),
            json!({"meta": "total_count"}),
            json!({"deep": {"author": {"_limit": 5}}}),
        ] {
            assert!(
                sanitize_query(&raw(good.clone()), &QueryLimits::default()).is_ok(),
                "must accept {good}"
            );
        }
    }
}
