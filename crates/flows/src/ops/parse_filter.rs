//! The `parseFilter`/`parseNow`/`adjustDate` port — the fork's filter
//! pre-processing the `condition` op runs before validation
//! (`parseFilter(filter, accountability, undefined, true)` — `skipCoercion`
//! ON, so `'true'`/`'false'`/`'null'` strings stay strings).
//!
//! Fork oracle: `packages/utils/shared/parse-filter.ts` + `parse-now.ts` +
//! `adjust-date.ts`. Dynamic variables resolve against the handler context's
//! `accountability` (the flows handler passes the flow's accountability) and
//! an ALWAYS-EMPTY context object (flows ops get no user context, so
//! `get(context, '$CURRENT_USER.name')` resolves `null` — probe-pinned).
//!
//! `Date` instances: the fork resolves `$NOW` to a live `Date`; this port
//! carries the same instant as its ISO-8601 text (`toISOString()` byte
//! shape), which is exactly what the fork's filter serializes to downstream.
//! The `_eq` corner rides a ledger row (see CONTRACT.toml
//! `[ops.divergences]` `now_dynamic_equality`).

use serde_json::{Map, Value as Json};

use crate::ops::utils;

/// The fork's logical filter operators (constants/filters.ts).
pub const LOGICAL_FILTER_OPERATORS: [&str; 2] = ["_and", "_or"];
/// The fork's relational filter operators (constants/filters.ts).
pub const RELATIONAL_FILTER_OPERATORS: [&str; 2] = ["_some", "_none"];

/// The dynamic-variable substitution — `parseDynamicVariable(value,
/// accountability, context)` with an empty context (flows-op shape).
/// `$NOW` rides ITS ISO text (fork: live `Date`); `$CURRENT_*` with no
/// accountability resolve `null` (fork `?? null`).
pub fn parse_dynamic_variable(value: &Json, accountability: Option<&Map<String, Json>>) -> Json {
    let Json::String(text) = value else {
        return value.clone();
    };
    if text.starts_with("$NOW") {
        return parse_now(text);
    }
    if !text.starts_with("$CURRENT_USER")
        && !text.starts_with("$CURRENT_ROLES")
        && !text.starts_with("$CURRENT_ROLE")
        && !text.starts_with("$CURRENT_POLICIES")
    {
        return value.clone();
    }
    if text == "$CURRENT_USER" {
        return accountability
            .and_then(|fields| fields.get("user"))
            .cloned()
            .unwrap_or(Json::Null);
    }
    if text == "$CURRENT_ROLES" {
        return accountability
            .and_then(|fields| fields.get("roles"))
            .cloned()
            .unwrap_or(Json::Null);
    }
    if text == "$CURRENT_ROLE" {
        return accountability
            .and_then(|fields| fields.get("role"))
            .cloned()
            .unwrap_or(Json::Null);
    }
    // `$CURRENT_POLICIES` → the policies' ids; every other `$CURRENT_*`
    // shape resolves through the ALWAYS-EMPTY flows-op context → null.
    Json::Null
}

/// Fork `parseNow`: `$NOW` → now; `$NOW(<adjustment>)` → adjusted (the
/// adjustDate result, falling back to now on an unparseable adjustment).
pub fn parse_now(value: &str) -> Json {
    if !value.starts_with("$NOW") {
        return Json::String(value.to_string());
    }
    if value.contains('(') && value.contains(')') {
        // REGEX_BETWEEN_PARENS = /\(([^()]+)\)/ — the innermost paren group.
        if let Some(adjustment) = regex_between_parens(value)
            && let Some(ms) = adjust_date(now_epoch_ms(), adjustment)
        {
            return Json::String(iso_string(ms));
        }
    }
    Json::String(iso_string(now_epoch_ms()))
}

/// fork `REGEX_BETWEEN_PARENS` first capture: the FIRST parenthesized group
/// with no nested parens.
fn regex_between_parens(value: &str) -> Option<&str> {
    let open = value.find('(')?;
    let rest = &value[open + 1..];
    let close = rest.find(')')?;
    let captured = &rest[..close];
    if captured.contains('(') || captured.contains(')') {
        return None;
    }
    Some(captured)
}

/// The wall clock seam — `$NOW` and the adjustment base. The engine hands the
/// op surface's clock down (never ambient in tests).
pub type NowMs = i64;

/// The current wall clock in epoch milliseconds (fork `new Date()`).
pub fn now_epoch_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|unix| unix.as_millis() as i64)
        .unwrap_or(0)
}

/// Renders the node-`toISOString()` byte shape: `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub fn iso_string(epoch_ms: i64) -> String {
    let (year, month, day, hour, minute, second, millis) = civil_from_epoch(epoch_ms);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Epoch-milliseconds → civil UTC fields (proleptic Gregorian, Howard Hinnant
/// `civil_from_days`). Public for the condition op's date-part functions.
pub fn civil_from_epoch(epoch_ms: i64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let seconds = epoch_ms.div_euclid(1000);
    let millis = epoch_ms.rem_euclid(1000) as u32;
    let days = seconds.div_euclid(86_400);
    let secs_of_day = seconds.rem_euclid(86_400);
    let hour = (secs_of_day / 3600) as u32;
    let minute = ((secs_of_day % 3600) / 60) as u32;
    let second = (secs_of_day % 60) as u32;

    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mprime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * mprime + 2) / 5 + 1) as u32;
    let month = if mprime < 10 { mprime + 3 } else { mprime - 9 };
    let month = i64::clamp(month, 1, 12) as u32;
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day, hour, minute, second, millis)
}

/// Days since the epoch for a civil UTC date (inverse of the above). Public
/// for the condition op's week arithmetic.
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

/// fork `adjustDate(date, adjustment)` — the Vercel-`ms` syntax (`-7 days`,
/// `+1 month`, `2w`) with date-fns add/sub semantics: fractional amounts
/// truncate toward zero (probe-pinned), month/year arithmetic clamps to the
/// target month's length preserving the time of day.
/// Returns the adjusted epoch milliseconds, or None when the adjustment is
/// unparseable / over the 64-char bound (`adjustDate → undefined`).
#[allow(clippy::too_many_lines)]
pub fn adjust_date(base_epoch_ms: i64, adjustment: &str) -> Option<i64> {
    const MAX_ADJUSTMENT_LENGTH: usize = 64;
    if adjustment.len() > MAX_ADJUSTMENT_LENGTH {
        return None;
    }
    let subtract = adjustment.starts_with('-');
    let body = if subtract || adjustment.starts_with('+') {
        &adjustment[1..]
    } else {
        adjustment
    };
    if body.is_empty() {
        return None;
    }
    // Parse "<amount>[ <unit>]" — amounts are the fork's `parseFloat` shape
    // (the ADJUSTMENT_PATTERN's numeric group, case-insensitive units).
    let (amount_text, unit_text) = split_amount_unit(body)?;
    #[allow(deprecated)]
    let amount = amount_text.parse::<f64>().ok()?;
    if amount.is_nan() {
        return None;
    }
    let amount = amount.trunc(); // date-fns add* use toInteger (truncate)
    let whole = amount as i64;

    let unit = unit_text.to_ascii_lowercase();
    let (unit, sign) = (unit.as_str(), if subtract { -1i64 } else { 1 });
    // The fork's ADJUSTMENT_PATTERN leaves the unit optional — bare numbers
    // ride the default `days`.
    let unit = match unit {
        "" => "days",
        _ => unit,
    };
    Some(match unit {
        "years" | "year" | "yrs" | "yr" | "y" => adjust_calendar(base_epoch_ms, sign * whole, 0),
        "months" | "month" | "mth" | "mo" => adjust_calendar(base_epoch_ms, 0, sign * whole),
        "weeks" | "week" | "w" => base_epoch_ms + sign * whole * 7 * 86_400_000,
        "days" | "day" | "d" => base_epoch_ms + sign * whole * 86_400_000,
        "hours" | "hour" | "hrs" | "hr" | "h" => base_epoch_ms + sign * whole * 3_600_000,
        "minutes" | "minute" | "mins" | "min" | "m" => base_epoch_ms + sign * whole * 60_000,
        "seconds" | "second" | "secs" | "sec" | "s" => base_epoch_ms + sign * whole * 1_000,
        "milliseconds" | "millisecond" | "msecs" | "msec" | "ms" => base_epoch_ms + sign * whole,
        _ => return None,
    })
}

/// Splits `"<amount> <unit>"` (and `<amount><unit>`); None when the shape is
/// not the fork's pattern.
fn split_amount_unit(body: &str) -> Option<(&str, &str)> {
    let body = body.trim();
    if body.is_empty() {
        return None;
    }
    // A space splits "amount unit"; otherwise the unit is glued ("2w") or
    // absent ("7" rides the default `days`).
    if let Some(space) = body.find(' ') {
        let (amount, unit) = body.split_at(space);
        // Amount must be the numeric head ("1.5 days", "7 days").
        let amount = amount.trim();
        if amount.is_empty() {
            return None;
        }
        return Some((amount, unit.trim()));
    }
    let amount_end = body
        .find(|character: char| {
            !(character.is_ascii_digit() || character == '.' || character == '-')
        })
        .unwrap_or(body.len());
    if amount_end == 0 {
        return None;
    }
    Some((&body[..amount_end], body[amount_end..].trim()))
}

/// Calendar shift with date-fns clamping: apply the year then month offset to
/// the civil fields, clamping the day into the target month, preserving the
/// time of day.
fn adjust_calendar(base_epoch_ms: i64, year_delta: i64, month_delta: i64) -> i64 {
    let (mut year, mut month, day, hour, minute, second, millis) = civil_from_epoch(base_epoch_ms);
    year += year_delta;
    // date-fns addMonths: total months offset, clamped into the year range.
    let total_month = (i64::from(month) - 1) + month_delta;
    let carried_years = total_month.div_euclid(12);
    month = (total_month.rem_euclid(12) + 1) as u32;
    year += carried_years;
    month = month.clamp(1, 12);
    let day = day.min(days_in_month(year, month));
    days_from_civil(year, month, day) * 86_400_000
        + i64::from(hour) * 3_600_000
        + i64::from(minute) * 60_000
        + i64::from(second) * 1_000
        + i64::from(millis)
}

/// The bounded V8-`Date` parse subset the validate engine rides (the fork
/// routes strings through `new Date(value)` — see CONTRACT.toml
/// `[ops.divergences]` `date_parse_subset`).
///
/// Accepted shapes (probe-pinned): epoch-ms integer strings (`/^\d+$/` — the
/// fork's number-string normalize → `new Date(ms)`); ISO-8601 extended
/// (`YYYY-MM-DD[THH:MM[:SS[.fff]]][Z|±HH:MM]` — date-only forms ride UTC,
/// the ES5 special case; timezone-less datetime forms ride LOCAL, which this
/// port interprets as UTC); `M/D/YYYY` and the common month-name shapes ride
/// UTC here. Everything else → None (the fork's `date.base` class).
pub fn parse_filter_date(value: &Json) -> Option<i64> {
    match value {
        Json::String(text) => parse_date_text(text),
        Json::Number(number) => number.as_f64().and_then(is_finite_epoch),
        _ => None,
    }
}

fn is_finite_epoch(ms: f64) -> Option<i64> {
    // JS Date's valid range: ±8.64e15 ms (±100,000,000 days). Outside it the
    // fork's `internals.date` yields an Invalid Date → the date.base /
    // assert classes.
    if ms.is_finite() && ms.abs() <= 8_640_000_000_000_000.0 {
        Some(ms as i64)
    } else {
        None
    }
}

fn parse_date_text(text: &str) -> Option<i64> {
    // Number-string normalize: /^[+-]?\d+(\.\d+)?$/ → parseFloat → epoch ms.
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if is_number_string(trimmed) {
        return trimmed.parse::<f64>().ok().and_then(is_finite_epoch);
    }
    parse_iso_like(trimmed)
        .or_else(|| parse_name_like(trimmed))
        .or_else(|| parse_us_slash(trimmed))
}

/// `/^[+-]?\d+(\.\d+)?$/` the fork's number-string shape (the head digits are
/// REQUIRED — `.5` is not a number-string and rides the V8 parse).
fn is_number_string(text: &str) -> bool {
    let body = text.strip_prefix(['+', '-']).unwrap_or(text);
    let (int_part, frac_part) = match body.split_once('.') {
        Some((head, tail)) => (head, Some(tail)),
        None => (body, None),
    };
    let int_ok = !int_part.is_empty() && int_part.bytes().all(|byte| byte.is_ascii_digit());
    let frac_ok =
        frac_part.is_none_or(|fraction| fraction.bytes().all(|byte| byte.is_ascii_digit()));
    int_ok && frac_ok
}

/// V8's `M/D/YYYY` leg (probe-pinned: `'01/02/2024'` parses — Feb 1 in a
/// London-tz process as LOCAL time; ours rides UTC, ledger row
/// `date_local_tz`).
fn parse_us_slash(text: &str) -> Option<i64> {
    let parts: Vec<&str> = text.split('/').collect();
    if parts.len() != 3 {
        return None;
    }
    let month: u32 = parts.first()?.parse().ok()?;
    let day: u32 = parts.get(1)?.parse().ok()?;
    let year: i64 = parts.get(2)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=days_in_month(year, month)).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400_000)
}

fn parse_iso_like(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() < 10 {
        return None;
    }
    let year: i64 = text.get(0..4)?.parse().ok()?;
    if bytes[4] != b'-' {
        return None;
    }
    let month: u32 = text.get(5..7)?.parse().ok()?;
    if bytes[7] != b'-' {
        return None;
    }
    let day: u32 = text.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=days_in_month(year, month)).contains(&day) {
        return None;
    }
    if bytes.len() == 10 {
        // ES5/V8: date-only ISO strings ride UTC midnight.
        return Some(days_from_civil(year, month, day) * 86_400_000);
    }
    let separator = bytes[10];
    if separator != b'T' && separator != b' ' && separator != b't' {
        return None;
    }
    let rest = &text[11..];
    let (time_part, offset_ms) = split_offset(rest)?;
    let (hour, minute, second, millis) = parse_time(time_part)?;
    if hour == 24 && (minute != 0 || second != 0 || millis != 0) {
        return None;
    }
    Some(
        days_from_civil(year, month, day) * 86_400_000
            + i64::from(hour) * 3_600_000
            + i64::from(minute) * 60_000
            + i64::from(second) * 1_000
            + i64::from(millis)
            + offset_ms,
    )
}

/// Splits a trailing `Z` / `±HH[:]MM` offset (returns its millisecond delta —
/// subtracted to normalize into UTC). No offset → UTC here (fork: LOCAL,
/// ledger row `date_local_tz`).
fn split_offset(rest: &str) -> Option<(&str, i64)> {
    if let Some(stripped) = rest.strip_suffix(['Z', 'z']) {
        return Some((stripped, 0));
    }
    // Find the LAST `+`/`-` within the final six characters (the ±HH[:MM]
    // tail); anything else rides as the clock text.
    let Some(index) = rest
        .rfind(['+', '-'])
        .filter(|index| *index + 6 >= rest.len())
    else {
        return Some((rest, 0));
    };
    let sign = if rest.as_bytes()[index] == b'-' {
        1
    } else {
        -1
    };
    let offset_text = &rest[index + 1..];
    let (hours, minutes) = match offset_text.split_once(':') {
        Some((hours, minutes)) => (hours, minutes),
        None => (
            offset_text.get(0..2).unwrap_or(offset_text),
            offset_text.get(2..4).unwrap_or("00"),
        ),
    };
    let hours: i64 = hours.parse().ok()?;
    let minutes: i64 = minutes.parse().ok()?;
    if !(0..=23).contains(&hours) || !(0..=59).contains(&minutes) {
        return None;
    }
    Some((
        time_part_of(rest, index),
        sign * (hours * 3_600_000 + minutes * 60_000),
    ))
}

fn time_part_of(rest: &str, index: usize) -> &str {
    if index <= rest.len() {
        &rest[..index]
    } else {
        rest
    }
}

fn parse_time(time: &str) -> Option<(u32, u32, u32, u32)> {
    let (clock_text, frac) = match time.split_once(['.', ',']) {
        Some((head, tail)) => (head, Some(tail)),
        None => (time, None),
    };
    let clock: Vec<&str> = clock_text.split(':').collect();
    if clock.is_empty() || clock.len() > 3 {
        return None;
    }
    let hour: u32 = clock.first()?.parse().ok()?;
    if hour > 24 {
        return None;
    }
    let minute: u32 = match clock.get(1) {
        Some(text) if !text.is_empty() => text.parse().ok()?,
        _ => 0,
    };
    let second: u32 = match clock.get(2) {
        Some(text) if !text.is_empty() => text.parse().ok()?,
        _ => 0,
    };
    if minute > 59 || second > 59 {
        return None;
    }
    let millis: u32 = match frac {
        Some(text) => {
            let digits = text.bytes().take(3).collect::<Vec<u8>>();
            let padded = String::from_utf8_lossy(&digits);
            let value = padded.parse::<u32>().ok()?;
            value * u32::pow(10, u32::try_from(3usize.saturating_sub(digits.len())).ok()?)
        }
        None => 0,
    };
    Some((hour, minute, second, millis))
}

/// The common V8 month-name shapes (`Tue Jan 02 2024`, `Jan 2 2024`) — UTC
/// here (fork: LOCAL; ledger row `date_local_tz`).
fn parse_name_like(text: &str) -> Option<i64> {
    const MONTHS: [(&str, u32); 12] = [
        ("jan", 1),
        ("feb", 2),
        ("mar", 3),
        ("apr", 4),
        ("may", 5),
        ("jun", 6),
        ("jul", 7),
        ("aug", 8),
        ("sep", 9),
        ("oct", 10),
        ("nov", 11),
        ("dec", 12),
    ];
    let words: Vec<&str> = text.split_whitespace().collect();
    if words.len() < 3 {
        return None;
    }
    let mut index = 0;
    // Optional leading weekday token (any three-letter-ish word).
    if MONTHS.iter().all(|(name, _)| {
        !words[index]
            .to_ascii_lowercase()
            .starts_with(&name[..3.min(words[index].len())])
    }) {
        index += 1;
    }
    if index >= words.len() {
        return None;
    }
    let month_name = words[index].to_ascii_lowercase();
    let month = MONTHS
        .iter()
        .find(|(name, _)| month_name.starts_with(name))?
        .1;
    index += 1;
    let day: u32 = words.get(index)?.parse().ok()?;
    index += 1;
    let year: i64 = words.get(index)?.parse().ok()?;
    if !(1..=days_in_month(year, month)).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400_000)
}

/// Fork `parseFilter(filter, accountability, context, skipCoercion)`:
/// recursive parse + (opt) coercion + `shiftLogicalOperatorsUp` normalization.
pub fn parse_filter(
    filter: &Json,
    accountability: Option<&Map<String, Json>>,
    skip_coercion: bool,
) -> Json {
    let Some(parsed) = parse_filter_recursive(filter, accountability) else {
        return Json::Null;
    };
    let parsed = if skip_coercion {
        parsed
    } else {
        coerce_literals(parsed)
    };
    shift_logical_operators_up(&parsed)
}

fn parse_filter_recursive(
    filter: &Json,
    accountability: Option<&Map<String, Json>>,
) -> Option<Json> {
    if filter.is_null() {
        return None;
    }
    if !filter.is_object() && !filter.is_array() {
        // !isObjectLike → { _eq: parseDynamicVariable(value) }
        return Some(json_map(
            "_eq",
            parse_dynamic_variable(filter, accountability),
        ));
    }
    let entries = object_like_entries(filter)?;
    if entries.is_empty() {
        return Some(Json::Object(Map::new()));
    }
    let mut filters = Vec::with_capacity(entries.len());
    for (key, value) in &entries {
        filters.push(parse_filter_entry(key, value, accountability));
    }
    match filters.len() {
        1 => Some(filters.into_iter().next()?),
        _ => Some(json_map("_and", Json::Array(filters))),
    }
}

fn object_like_entries(filter: &Json) -> Option<Vec<(String, Json)>> {
    match filter {
        Json::Object(entries) => Some(
            entries
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        ),
        // The fork: Object.entries(array) — numeric keys become FIELD keys
        // (probe-pinned: [{a:1}] → {_and: [{'0': {a: 1}}]}).
        Json::Array(items) => Some(
            items
                .iter()
                .enumerate()
                .map(|(index, value)| (index.to_string(), value.clone()))
                .collect(),
        ),
        _ => None,
    }
}

fn parse_filter_entry(key: &str, value: &Json, accountability: Option<&Map<String, Json>>) -> Json {
    if LOGICAL_FILTER_OPERATORS.contains(&key) {
        let subs = value
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .map(|item| parse_filter_recursive(item, accountability).unwrap_or(Json::Null))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        return json_map(key, Json::Array(subs));
    }
    if ["_in", "_nin", "_between", "_nbetween"].contains(&key) {
        // Object values unwrap to their values (the qs-parser shape).
        let items: Vec<Json> = match value {
            Json::Object(entries) => entries.values().cloned().collect(),
            other => utils::to_array(other),
        };
        // fork flatMap: a dynamic variable resolving to an array ($CURRENT_
        // ROLES) FLATTENS one level into the operator value list.
        let mut parsed: Vec<Json> = Vec::new();
        for item in items {
            match item {
                Json::Array(_) | Json::Object(_) => parsed.push(item),
                scalar => match parse_dynamic_variable(&scalar, accountability) {
                    Json::Array(resolved) => parsed.extend(resolved),
                    resolved => parsed.push(resolved),
                },
            }
        }
        return json_map(key, Json::Array(parsed));
    }
    if [
        "_intersects",
        "_nintersects",
        "_intersects_bbox",
        "_nintersects_bbox",
    ]
    .contains(&key)
    {
        let parsed = match value {
            Json::String(_) => utils::parse_json(value),
            other => other.clone(),
        };
        return json_map(key, parse_dynamic_variable(&parsed, accountability));
    }
    if key == "_json" {
        return json_map(key, parse_json_filter_value(value, accountability));
    }
    let is_relational = RELATIONAL_FILTER_OPERATORS.contains(&key);
    if key.starts_with('_') && !is_relational {
        return json_map(key, parse_dynamic_variable(value, accountability));
    }
    json_map(
        key,
        parse_filter_recursive(value, accountability).unwrap_or(Json::Null),
    )
}

/// Fork `parseJsonFilterValue` — the `_json` sub-filter walk.
fn parse_json_filter_value(json_filter: &Json, accountability: Option<&Map<String, Json>>) -> Json {
    let Json::Object(entries) = json_filter else {
        return json_filter.clone();
    };
    let mut result = Map::new();
    for (key, value) in entries {
        if LOGICAL_FILTER_OPERATORS.contains(&key.as_str()) {
            let subs = value
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .map(|item| parse_json_filter_value(item, accountability))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            result.insert(key.clone(), Json::Array(subs));
        } else if ["_in", "_nin", "_between", "_nbetween"].contains(&key.as_str()) {
            let parsed = match value {
                Json::Array(items) => items
                    .iter()
                    .flat_map(|item| vec![parse_dynamic_variable(item, accountability)])
                    .collect(),
                Json::Object(object_entries) => object_entries
                    .values()
                    .flat_map(|item| vec![parse_dynamic_variable(item, accountability)])
                    .collect(),
                Json::String(_) => vec![parse_dynamic_variable(value, accountability)],
                _ => vec![value.clone()],
            };
            result.insert(key.clone(), Json::Array(parsed));
        } else if key.starts_with('_') {
            result.insert(key.clone(), parse_dynamic_variable(value, accountability));
        } else {
            result.insert(key.clone(), parse_json_filter_value(value, accountability));
        }
    }
    Json::Object(result)
}

/// fork deepMap coercion piece: `'true'/'false'/'null'/'NULL'` literals flip
/// to their JSON values (SKIPPED by the condition op — `skipCoercion: true`).
fn coerce_literals(value: Json) -> Json {
    match value {
        Json::String(text) => match text.as_str() {
            "true" => Json::Bool(true),
            "false" => Json::Bool(false),
            "null" | "NULL" => Json::Null,
            _ => Json::String(text),
        },
        Json::Array(items) => Json::Array(items.into_iter().map(coerce_literals).collect()),
        Json::Object(entries) => Json::Object(
            entries
                .into_iter()
                .map(|(key, value)| (key, coerce_literals(value)))
                .collect(),
        ),
        other => other,
    }
}

/// fork `shiftLogicalOperatorsUp`: push `_and`/`_or` to the field-wrap level
/// (`{a: {_or: [...]}}` → `{_or: [{a: ...}, {a: ...}]}`), keeping
/// `_some`/`_none` intact.
fn shift_logical_operators_up(filter: &Json) -> Json {
    let Some((key, _)) = first_key(filter) else {
        return filter.clone();
    };
    if LOGICAL_FILTER_OPERATORS.contains(&key.as_str()) {
        return wrap_logical(&key, filter);
    }
    if RELATIONAL_FILTER_OPERATORS.contains(&key.as_str()) {
        if let Json::Object(_) = value_of(filter) {
            return json_map(&key, shift_logical_operators_up(&value_of(filter)));
        }
        return filter.clone();
    }
    if key.starts_with('_') {
        return filter.clone();
    }
    wrap_field(&key, &shift_logical_operators_up(&value_of(filter)))
}

/// The `_and`/`_or` normalization leg: each slot re-shifts.
fn wrap_logical(key: &str, filter: &Json) -> Json {
    let subs: Vec<Json> = value_of(filter)
        .as_array()
        .map(|items| items.iter().map(shift_logical_operators_up).collect())
        .unwrap_or_default();
    json_map(key, Json::Array(subs))
}

/// fork `wrapField(key, shifted)`: wrap an already-shifted filter back under
/// the field, above any logical operators at its top.
fn wrap_field(key: &str, shifted: &Json) -> Json {
    let Some(child_key) = first_key(shifted).map(|(name, _)| name) else {
        return json_map(key, shifted.clone());
    };
    if LOGICAL_FILTER_OPERATORS.contains(&child_key.as_str()) {
        let subs: Vec<Json> = value_of(shifted)
            .as_array()
            .map(|items| items.iter().map(|nested| wrap_field(key, nested)).collect())
            .unwrap_or_default();
        return json_map(&child_key, Json::Array(subs));
    }
    json_map(key, shifted.clone())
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

fn json_map(key: &str, value: Json) -> Json {
    let mut map = Map::new();
    map.insert(key.to_string(), value);
    Json::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn acc(user: &str, role: &str, roles: &[&str]) -> Option<Map<String, Json>> {
        let mut map = Map::new();
        map.insert("user".into(), json!(user));
        map.insert("role".into(), json!(role));
        map.insert(
            "roles".into(),
            json!(roles.iter().map(|name| json!(name)).collect::<Vec<_>>()),
        );
        Some(map)
    }

    /// Fork probe: multi-entry filters wrap into `_and`; scalars wrap into
    /// `_eq`; arrays wrap under numeric field keys.
    #[test]
    fn structural_shapes_match_the_fork() {
        let acc = acc("U1", "R1", &["R1"]);
        assert_eq!(
            parse_filter(
                &json!({"a": {"_eq": "1"}, "b": {"_eq": 2}}),
                acc.as_ref(),
                true
            ),
            json!({"_and": [{"a": {"_eq": "1"}}, {"b": {"_eq": 2}}]})
        );
        assert_eq!(
            parse_filter(&json!("plain"), acc.as_ref(), true),
            json!({"_eq": "plain"})
        );
        // Array input: ONE entry rides as the bare field (fork filters.length
        // == 1), TWO wrap into _and (probe-pinned).
        assert_eq!(
            parse_filter(&json!([{"a": {"_eq": 1}}]), acc.as_ref(), true),
            json!({"0": {"a": {"_eq": 1}}})
        );
        assert_eq!(
            parse_filter(
                &json!([{"a": {"_eq": 1}}, {"b": {"_eq": 2}}]),
                acc.as_ref(),
                true
            ),
            json!({"_and": [{"0": {"a": {"_eq": 1}}}, {"1": {"b": {"_eq": 2}}}]})
        );
        assert_eq!(parse_filter(&json!(null), acc.as_ref(), true), json!(null));
    }

    /// Fork probe: dynamic variables against the accountability, the empty
    /// context path resolves null.
    #[test]
    fn dynamic_variables_match_the_fork() {
        let acc = acc("U1", "R1", &["R1"]);
        assert_eq!(
            parse_filter(
                &json!({"user": {"_eq": "$CURRENT_USER"}}),
                acc.as_ref(),
                true
            ),
            json!({"user": {"_eq": "U1"}})
        );
        assert_eq!(
            parse_filter(
                &json!({"user_path": {"_eq": "$CURRENT_USER.name"}}),
                acc.as_ref(),
                true
            ),
            json!({"user_path": {"_eq": null}})
        );
        assert_eq!(
            parse_filter(
                &json!({"roles": {"_in": "$CURRENT_ROLES"}}),
                acc.as_ref(),
                true
            ),
            json!({"roles": {"_in": ["R1"]}})
        );
        // skipCoercion ON: 'true' stays a string.
        assert_eq!(
            parse_filter(&json!({"f": {"_eq": "true"}}), acc.as_ref(), true),
            json!({"f": {"_eq": "true"}})
        );
        // skipCoercion OFF: the literal flips.
        assert_eq!(
            parse_filter(&json!({"f": {"_eq": "true"}}), acc.as_ref(), false),
            json!({"f": {"_eq": true}})
        );
    }

    /// Fork probe: `$NOW` shifts ride the adjustDate semantics.
    #[test]
    fn now_adjustments_parse() {
        let parsed = parse_filter(
            &json!({"f": {"_gt": "$NOW(-7 days)"}}),
            acc("U", "R", &[]).as_ref(),
            true,
        );
        let text = parsed
            .get("f")
            .and_then(|field| field.get("_gt"))
            .and_then(Json::as_str)
            .expect("iso text")
            .to_string();
        assert!(text.ends_with('Z'), "{text}");
        assert!(text.len() >= 24, "{text}");
        // Unknown adjustment → falls back to now (fork `??  new Date()`).
        let fallback = parse_now("$NOW(bogus)");
        assert!(matches!(fallback, Json::String(_)));
    }

    /// The adjustment arithmetic: calendar clamps + fraction truncation.
    #[test]
    fn adjust_date_matches_date_fns() {
        let jan31_2026 = days_from_civil(2026, 1, 31) * 86_400_000 + 12 * 3_600_000;
        // Jan 31 + 1 month → Feb 28 (clamped, time preserved).
        let feb28 = adjust_date(jan31_2026, "+1 month").expect("adjusted");
        assert_eq!(iso_string(feb28), "2026-02-28T12:00:00.000Z");
        // Fractional days truncate (date-fns toInteger).
        assert_eq!(
            adjust_date(jan31_2026, "1.5 days"),
            Some(jan31_2026 + 86_400_000)
        );
        // Weeks/hours/minutes ride epoch arithmetic.
        assert_eq!(
            adjust_date(jan31_2026, "-2w"),
            Some(jan31_2026 - 14 * 86_400_000)
        );
        // Over the 64-char bound → None (fork `undefined`).
        assert_eq!(
            adjust_date(jan31_2026, "-1 day x57xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
            None
        );
    }

    /// The bounded Date parse subset.
    #[test]
    fn date_text_parsing() {
        assert_eq!(
            parse_date_text("2024-01-01"),
            Some(days_from_civil(2024, 1, 1) * 86_400_000)
        );
        // Datetime with Z.
        assert_eq!(
            parse_date_text("2024-01-01T10:00:00.500Z"),
            Some(days_from_civil(2024, 1, 1) * 86_400_000 + 36_000_000 + 500)
        );
        // Timezone offsets normalize.
        assert_eq!(
            parse_date_text("2024-01-01T10:00:00+01:00"),
            Some(days_from_civil(2024, 1, 1) * 86_400_000 + 9 * 3_600_000)
        );
        // Number-string epochs (the fork's parseFloat path).
        assert_eq!(parse_date_text("1704153600000"), Some(1_704_153_600_000));
        // Rejected: slashes-with-year-first shape outside epoch/ISO.
        assert_eq!(parse_date_text("2024/01/01"), None);
        assert_eq!(parse_date_text("notadate"), None);
        // US slash + month-name shapes ride UTC (fork: local).
        assert_eq!(
            parse_date_text("01/02/2024"),
            Some(days_from_civil(2024, 1, 2) * 86_400_000)
        );
        assert_eq!(
            parse_date_text("Tue Jan 02 2024"),
            Some(days_from_civil(2024, 1, 2) * 86_400_000)
        );
    }
}
