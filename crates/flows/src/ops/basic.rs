//! The pure ops — `log`, `sleep`, `transform`, `throw-error`: every fork
//! handler that touches no external side-channel beyond the log sink and the
//! clock, ported byte-exact.
//!
//! Fork references (all probe-verified):
//! * `log/index.ts` — `logger.info(optionToString(message))`; ALWAYS resolves
//!   (the fork logger cannot reject here); return shape = `undefined → null`.
//! * `sleep/index.ts` — `setTimeout(Number(milliseconds))`: numeric strings
//!   parse; `NaN`/negative delays fire near-instantly (node timer floor of
//!   1 ms — modeled as 0 here); delays ≥ 2³¹ truncate to 2³¹−1 (node's
//!   TimerOverflowWarning truncation — ledger row `sleep_overflow`).
//! * `transform/index.ts` — `optionToObject(json)` = `parseJSON` for strings
//!   (the SyntaxError class rides the fork's JSON parse), everything else
//!   passes through.
//! * `throw-error/index.ts` — `createError(code, message, status)` classes
//!   throw `DirectusError`-shaped instances; the fork's enumerable surface is
//!   `{name, code, status}` plus the fork's messageConstructor bytes.

use async_trait::async_trait;
use serde_json::{Map, Value as Json};

use crate::engine::{FlowOperation, KeyedData, OperationContext};
use crate::error::OperationError;
use crate::exec::LogSink;

use super::utils;
use std::sync::Arc;

/// The `log` op — `logger.info(optionToString(message))` through the exec
/// sink seam at the info level.
pub struct LogOperation {
    sink: Arc<dyn LogSink>,
}

impl LogOperation {
    /// Builds the log op over the configured sink.
    pub fn new(sink: Arc<dyn LogSink>) -> Self {
        Self { sink }
    }
}

#[async_trait]
impl FlowOperation for LogOperation {
    fn op_type(&self) -> &'static str {
        "log"
    }

    async fn execute(
        &self,
        options: Json,
        _data: &KeyedData,
        _context: &OperationContext,
    ) -> Result<Json, OperationError> {
        // Fork: `logger.info(optionToString(message))` — the JSON wire shape
        // of the (already-templated) message value.
        self.sink.log(
            crate::exec::ConsoleLevel::Info,
            Json::String(utils::option_to_string(options.get("message"))),
        );
        Ok(Json::Null)
    }
}

/// The `sleep` op — tokio time on the fork's `setTimeout` semantics.
pub struct SleepOperation;

impl SleepOperation {
    /// The sleep op needs no seams (tokio time is ambient).
    pub fn new() -> Self {
        Self
    }
}

impl Default for SleepOperation {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl FlowOperation for SleepOperation {
    fn op_type(&self) -> &'static str {
        "sleep"
    }

    async fn execute(
        &self,
        options: Json,
        _data: &KeyedData,
        _context: &OperationContext,
    ) -> Result<Json, OperationError> {
        // Fork: `Number(milliseconds)` — strings parse, garbage → NaN → the
        // node timer floor (near-instant); ≥ 2³¹ truncates (fork
        // TimerOverflowWarning → ledger row `sleep_overflow`).
        let milliseconds = match options.get("milliseconds") {
            Some(Json::String(text)) => parse_js_number_ms(text),
            Some(Json::Number(number)) => number.as_f64(),
            _ => None, // undefined → Number(undefined) = NaN
        };
        let delay_ms = milliseconds
            .filter(|value| value.is_finite() && *value > 0.0)
            .map(|value| value.min(i32::MAX as f64) as u64)
            .unwrap_or(0);
        tokio::time::sleep(tokio::time::Duration::from_millis(delay_ms)).await;
        Ok(Json::Null)
    }
}

/// `Number(string)` for the sleep option (finite values only, else NaN →
/// the 0 floor).
fn parse_js_number_ms(text: &str) -> Option<f64> {
    text.trim()
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite())
}

/// The `transform` op — `optionToObject(json)`.
pub struct TransformOperation;

impl TransformOperation {
    /// The transform op needs no seams (pure shaping).
    pub fn new() -> Self {
        Self
    }
}

impl Default for TransformOperation {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl FlowOperation for TransformOperation {
    fn op_type(&self) -> &'static str {
        "transform"
    }

    async fn execute(
        &self,
        options: Json,
        _data: &KeyedData,
        _context: &OperationContext,
    ) -> Result<Json, OperationError> {
        let Some(value) = options.get("json") else {
            // Destructured `json` = undefined → rides undefined → null.
            return Ok(Json::Null);
        };
        match value {
            // fork: strings JSON.parse — a SyntaxError surfaces as the
            // classified reject. Engine-native wording (our serde bytes;
            // the V8 message shapes are the ledger row
            // `transform_syntax_bytes`), same `SyntaxError` class.
            Json::String(text) => match serde_json::from_str::<Json>(text) {
                Ok(parsed) => Ok(utils::parse_json(&parsed)),
                Err(parse_error) => {
                    let message = format!("invalid JSON text: {parse_error}");
                    Err(OperationError::Fault {
                        kind: "syntax".to_string(),
                        message: message.clone(),
                        data: crate::error::error_row("SyntaxError", &message),
                    })
                }
            },
            other => Ok(other.clone()),
        }
    }
}

/// The `throw-error` op — `createError(code, message, status)` throws.
pub struct ThrowErrorOperation;

impl ThrowErrorOperation {
    /// The throw-error op needs no seams (pure throw).
    pub fn new() -> Self {
        Self
    }
}

impl Default for ThrowErrorOperation {
    fn default() -> Self {
        Self::new()
    }
}

/// The fork's `FALLBACK_ERROR = new InternalServerError()`: code
/// `INTERNAL_SERVER_ERROR`, status 500, and the createError message wording.
const FALLBACK_CODE: &str = "INTERNAL_SERVER_ERROR";
/// The fork's fallback message (`InternalServerError` default bytes).
const FALLBACK_MESSAGE: &str = "An unexpected error occurred.";
/// The fork's fallback status.
const FALLBACK_STATUS: u16 = 500;

/// JS `parseInt` semantics: leading whitespace, an optional sign, leading
/// digits; everything else → None (NaN).
fn js_parse_int(text: &str) -> Option<i64> {
    let trimmed = text.trim_start();
    let (sign, body) = match trimmed.strip_prefix(['-', '+']) {
        Some(rest) => ((rest != trimmed) as usize, rest),
        None => (0usize, trimmed),
    };
    let digits: String = body.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits
        .parse::<i64>()
        .ok()
        .map(|value| if sign == 1 { -value } else { value })
}

#[async_trait]
impl FlowOperation for ThrowErrorOperation {
    fn op_type(&self) -> &'static str {
        "throw-error"
    }

    async fn execute(
        &self,
        options: Json,
        _data: &KeyedData,
        _context: &OperationContext,
    ) -> Result<Json, OperationError> {
        // fork: `const statusCode = parseInt(status)`; NaN → the fallback
        // 500 (0/−50 ride through — parseInt truth).
        let status = match options.get("status") {
            Some(Json::Number(number)) => number.as_i64(),
            Some(Json::String(text)) => js_parse_int(text),
            Some(Json::Bool(flag)) => Some(i64::from(*flag)),
            _ => None,
        }
        .unwrap_or(i64::from(FALLBACK_STATUS));
        let code = options
            .get("code")
            .and_then(Json::as_str)
            .map(str::to_uppercase)
            .unwrap_or_else(|| FALLBACK_CODE.to_string());
        let message = options
            .get("message")
            .and_then(Json::as_str)
            .unwrap_or(FALLBACK_MESSAGE)
            .to_string();
        // The fork instance's enumerable surface — `createError(code,
        // message, status)` rows carry {name: 'DirectusError', message,
        // code, status} (the serializeErrors wire shape; the fork's
        // non-enumerable message field rides our JSON row per the engine
        // convention).
        let mut row = Map::new();
        row.insert("name".into(), Json::String("DirectusError".to_string()));
        row.insert("message".into(), Json::String(message));
        row.insert("code".into(), Json::String(code));
        row.insert("status".into(), Json::Number(status.into()));
        Err(OperationError::Fault {
            kind: "thrown_error".to_string(),
            message: "the op threw a structured error".to_string(),
            data: Json::Object(row),
        })
    }
}
