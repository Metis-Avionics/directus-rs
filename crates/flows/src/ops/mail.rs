//! The `mail` op (fork `api/src/operations/mail/index.ts` + `rate-limiter.ts`)
//! riding the SUBSTRATE SEAM: the mail record dispatches as a SEALED envelope
//! on the daf-messaging `mail.send` lane (the worker-topic taxonomy's pinned
//! mapping for the fork's mailer).
//!
//! Fork behavior, byte-exact where observed:
//! * the handler NEVER rejects on a send failure — `mailService.send(...).catch
//!   ((error) => logger.error(...))` — so every dispatch failure here logs at
//!   error level AND resolves null (the fork's observable chain shape);
//! * the rate limiter (fork `useFlowsEmailRateLimiter(flow.id)`) fires BEFORE
//!   the dispatch and DOES reject: `EmailLimitExceededError` rows
//!   (`EMAIL_LIMIT_EXCEEDED` · 429 · the fork's messageConstructor bytes).
//!   The limiter is OFF unless the surface wires it (fork env knob
//!   `RATE_LIMITER_EMAIL_FLOWS_ENABLED` defaults false);
//! * `fromName` trims (`String.prototype.trim`); the `from` object sets only
//!   when the trimmed name is truthy;
//! * non-string bodies stringify (`safeBody`); `type: 'template'` rides the
//!   template name (`|| 'base'`) + data (`|| {}`); `wysiwyg` carries the body
//!   as HTML and `markdown` carries it for the RENDER lane — the fork renders
//!   `md(body)` (marked + sanitize-html) in-process pre-send; this port
//!   dispatches the RAW body + type and the mail worker renders (the
//!   substrate's queue boundary — ledger row `mail_render_lane`);
//! * the return shape is the fork's `undefined → null` resolve in every
//!   non-rate-limited outcome.
//!
//! The envelope body record mirrors the fork's `EmailOptions` shape so a
//! `mail.send` consumer reconstructs the fork's send call:

use async_trait::async_trait;
use serde_json::{Map, Value as Json};
use std::sync::Arc;

use crate::engine::{FlowOperation, KeyedData, OperationContext};
use crate::error::OperationError;

/// The failure classes a mail lane reports.
#[derive(Debug, Clone, PartialEq)]
pub enum MailLaneFailure {
    /// The lane is unwired — the fork's send-failure class (logged + resolve).
    Unwired,
    /// A substrate dispatch failure — the fork's send-failure class.
    Send {
        /// The reason (message bytes are the lane's own).
        reason: String,
    },
    /// The flow's email rate limit rejected (fork `EmailLimitExceededError`).
    RateLimited {
        /// Configured points (fork `RATE_LIMITER_EMAIL_FLOWS_POINTS`).
        points: Option<u32>,
        /// Configured duration seconds (`…_DURATION`).
        duration: Option<u32>,
        /// Configured error-message suffix (`…_ERROR_MESSAGE`).
        message: Option<String>,
    },
}

/// The async mail lane seam (the `mail.send` producer).
#[async_trait]
pub trait MailLane: Send + Sync {
    /// Dispatch one mail record as a sealed envelope.
    ///
    /// # Errors
    /// [`MailLaneFailure`] on send/rate-limit class failures.
    async fn send(&self, record: &Json, flow_id: &str) -> Result<(), MailLaneFailure>;
}

/// The `mail` op over a lane seam + the optional fork limiter config.
pub struct MailOperation {
    lane: Arc<dyn MailLane>,
    limiter: Option<Arc<EmailRateLimiter>>,
    from_address: Option<String>,
}

impl MailOperation {
    /// Builds the mail op: lane seam + the fork's limiter when the env knobs
    /// enabled it.
    pub fn new(lane: Arc<dyn MailLane>, limiter: Option<Arc<EmailRateLimiter>>) -> Self {
        Self {
            lane,
            limiter,
            from_address: None,
        }
    }

    /// Configures the `EMAIL_FROM` address the `from` object carries
    /// (fork `useEnv()` in the handler rides the surface's seam).
    pub fn with_from_address(mut self, from_address: Option<String>) -> Self {
        self.from_address = from_address;
        self
    }
}

#[async_trait]
impl FlowOperation for MailOperation {
    fn op_type(&self) -> &'static str {
        "mail"
    }

    async fn execute(
        &self,
        options: Json,
        _data: &KeyedData,
        context: &OperationContext,
    ) -> Result<Json, OperationError> {
        let Some(flow_id) = context.flow_id.as_deref() else {
            // fork `useFlowsEmailRateLimiter(flow!.id)` — the undefined flow
            // crashes the handler (`Cannot read properties of undefined
            // (reading 'id')` — the fork's TypeError row).
            return Err(OperationError::Fault {
                kind: "type_error".to_string(),
                message: "Cannot read properties of undefined (reading 'id')".to_string(),
                data: crate::error::error_row(
                    "TypeError",
                    "Cannot read properties of undefined (reading 'id')",
                ),
            });
        };
        if let Some(limiter) = &self.limiter {
            match limiter.consume(flow_id) {
                Ok(()) => {}
                Err(consumption) => {
                    let failure = MailLaneFailure::RateLimited {
                        points: consumption.points,
                        duration: consumption.duration,
                        message: consumption.message.clone(),
                    };
                    return Err(rate_limit_reject(failure));
                }
            }
        }
        let record = mail_record(&options, self.from_address.as_deref());
        match self.lane.send(&record, flow_id).await {
            Ok(()) => Ok(Json::Null),
            // fork: `mailService.send(...).catch(logger.error)` — logged,
            // resolved.
            Err(failure) => {
                let reason = match &failure {
                    MailLaneFailure::Unwired => "mail lane is not wired".to_string(),
                    MailLaneFailure::Send { reason } => reason.clone(),
                    MailLaneFailure::RateLimited { .. } => {
                        // Rate-limit failures CAN still originate from the
                        // lane contract — the fork's limiter throw maps here
                        // (typed reject, not a logged send failure).
                        return Err(rate_limit_reject(failure));
                    }
                };
                tracing::error!(reason = %reason, "Could not send mail in \"mail\" operation");
                Ok(Json::Null)
            }
        }
    }
}

/// fork `EmailLimitExceededError` reject — the createError class surface
/// (`DirectusError` name, the fork's message bytes, 429).
fn rate_limit_reject(failure: MailLaneFailure) -> OperationError {
    let MailLaneFailure::RateLimited {
        points,
        duration,
        message,
    } = failure
    else {
        return OperationError::Fault {
            kind: "email_limit".to_string(),
            message: "Email sending limit exceeded.".to_string(),
            data: crate::error::error_row("DirectusError", "Email sending limit exceeded."),
        };
    };
    let mut parts = vec!["Email sending limit exceeded.".to_string()];
    if let (Some(points), Some(duration)) = (points, duration) {
        parts.push(format!(
            "Limit of {points} email{} every {}.",
            if points == 1 { "" } else { "s" },
            ms_long_format(u64::from(duration) * 1000),
        ));
    }
    if let Some(suffix) = message.clone() {
        parts.push(suffix);
    }
    let text = parts.join(" ");
    let mut extensions = Map::new();
    if let Some(points) = points {
        extensions.insert("points".into(), Json::from(points));
    }
    if let Some(duration) = duration {
        extensions.insert("duration".into(), Json::from(duration));
    }
    if let Some(message) = message {
        extensions.insert("message".into(), Json::String(message));
    }
    let mut row = Map::new();
    row.insert("name".into(), Json::String("DirectusError".to_string()));
    row.insert("message".into(), Json::String(text.clone()));
    row.insert(
        "code".into(),
        Json::String("EMAIL_LIMIT_EXCEEDED".to_string()),
    );
    row.insert("status".into(), Json::from(429u16));
    row.insert("extensions".into(), Json::Object(extensions));
    OperationError::Fault {
        kind: "email_limit_exceeded".to_string(),
        message: text,
        data: Json::Object(row),
    }
}

/// The fork builds the mailObject in-process; the envelope carries it
/// verbatim (fork key spellings — a `mail.send` consumer reconstructs the
/// MailService.send call).
fn mail_record(options: &Json, from_address: Option<&str>) -> Json {
    let mut record = Map::new();
    record.insert(
        "to".into(),
        options.get("to").cloned().unwrap_or(Json::Null),
    );
    if let Some(subject) = options.get("subject") {
        record.insert("subject".into(), subject.clone());
    }
    for key in ["cc", "bcc", "replyTo"] {
        if let Some(value) = options.get(key) {
            record.insert(key.to_string(), value.clone());
        }
    }
    // trimmedFromName = typeof fromName === 'string' ? fromName.trim() : undefined
    let trimmed_from_name = options
        .get("fromName")
        .and_then(Json::as_str)
        .map(|text| text.trim().to_string());
    // Only set `from` when there's a name to use.
    if trimmed_from_name
        .as_deref()
        .is_some_and(|name| !name.is_empty())
    {
        record.insert(
            "from".into(),
            Json::Object({
                let mut from = Map::new();
                from.insert(
                    "name".into(),
                    Json::String(trimmed_from_name.expect("checked")),
                );
                from.insert(
                    "address".into(),
                    from_address
                        .map(|address| Json::String(address.to_string()))
                        .unwrap_or(Json::Null),
                );
                from
            }),
        );
    }
    let mail_type = options
        .get("type")
        .and_then(Json::as_str)
        .unwrap_or("markdown");
    record.insert("type".into(), Json::String(mail_type.to_string()));
    match mail_type {
        "template" => {
            record.insert(
                "template".into(),
                Json::Object({
                    let mut template = Map::new();
                    let name = options
                        .get("template")
                        .and_then(Json::as_str)
                        .filter(|name| !name.is_empty())
                        .unwrap_or("base");
                    template.insert("name".into(), Json::String(name.to_string()));
                    template.insert(
                        "data".into(),
                        options
                            .get("data")
                            .cloned()
                            .unwrap_or(Json::Object(Map::new())),
                    );
                    template
                }),
            );
        }
        _ => {
            // safeBody = typeof body !== 'string' ? JSON.stringify(body) : body
            let safe_body = match options.get("body") {
                Some(Json::String(text)) => Json::String(text.clone()),
                Some(other) => Json::String(other.to_string()),
                None => Json::String("undefined".to_string()),
            };
            record.insert("body".into(), safe_body);
        }
    }
    Json::Object(record)
}

/// The fork's `ms(number, { long: true })` byte-exact (fork package: pick
/// the largest unit the value reaches; `plural` adds the `s` only from 1.5
/// units up). Probe-pinned: 60000 → "1 minute", 90000 → "2 minutes",
/// 30000 → "30 seconds", 3600000 → "1 hour".
fn ms_long_format(millis: u64) -> String {
    const MS_SEC: u64 = 1000;
    const MS_MIN: u64 = 60_000;
    const MS_HOUR: u64 = 3_600_000;
    const MS_DAY: u64 = 86_400_000;
    if millis >= MS_DAY {
        return plural(millis, MS_DAY, "day");
    }
    if millis >= MS_HOUR {
        return plural(millis, MS_HOUR, "hour");
    }
    if millis >= MS_MIN {
        return plural(millis, MS_MIN, "minute");
    }
    if millis >= MS_SEC {
        return plural(millis, MS_SEC, "second");
    }
    format!("{millis} ms")
}

/// fork `plural(ms, msAbs, n, name)`: rounded value + the unit, plural from
/// 1.5 units up.
fn plural(millis: u64, unit_ms: u64, name: &str) -> String {
    let rounded = ((millis as f64) / (unit_ms as f64)).round() as u64;
    let is_plural = millis >= unit_ms.saturating_mul(3) / 2;
    format!("{rounded} {name}{}", if is_plural { "s" } else { "" })
}

/// The fork's per-flow email limiter (rate-limiter-flexible memory
/// semantics, continuous refill). Constructed ONLY when the surface's env
/// knobs enabled it (fork `RATE_LIMITER_EMAIL_FLOWS_ENABLED` gates).
pub struct EmailRateLimiter {
    points: u32,
    duration: u32,
    message: Option<String>,
    buckets: std::sync::Mutex<std::collections::HashMap<String, Bucket>>,
}

struct Bucket {
    tokens: f64,
    last_refill_ms: u64,
}

/// One consumption outcome: pass (`Ok`) or the fork's rejection payloads.
pub struct RateConsumption {
    /// The configured points (rides the error row).
    pub points: Option<u32>,
    /// The configured duration seconds (rides the error row).
    pub duration: Option<u32>,
    /// The configured message suffix (rides the error row).
    pub message: Option<String>,
}

impl EmailRateLimiter {
    /// Builds the limiter (fork `createRateLimiter('RATE_LIMITER_EMAIL_FLOWS')`).
    pub fn new(points: u32, duration: u32, message: Option<String>) -> Self {
        Self {
            points,
            duration,
            message,
            buckets: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// The configured points (for the error row).
    pub fn points(&self) -> Option<u32> {
        Some(self.points)
    }

    /// The configured duration seconds (for the error row).
    pub fn duration(&self) -> Option<u32> {
        Some(self.duration)
    }

    /// fork `limiter.consume(flow_id, 1)` — continuous refill
    /// `tokens += elapsed/duration * points`, capped at `points`; a failure
    /// reports `msBeforeNext` (unused by the reject row — the fork's
    /// messageConstructor only renders points/duration/message).
    ///
    /// # Errors
    /// [`RateConsumption`] when the bucket is exhausted.
    pub fn consume(&self, key: &str) -> Result<(), RateConsumption> {
        // Fail-closed zero policy (2026-12-19 sweep): duration=0 made the
        // refill division infinite, instantly refilling every bucket —
        // a limiter bypass. Zero points/duration reject everything.
        if self.points == 0 || self.duration == 0 {
            return Err(RateConsumption {
                points: self.points(),
                duration: self.duration(),
                message: self.message.clone(),
            });
        }
        let rejection = RateConsumption {
            points: self.points(),
            duration: self.duration(),
            message: self.message.clone(),
        };
        let now_ms = unix_millis();
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // DOS-B-08 (threat hunt 2026-12-25): bucket map hard cap —
        // deleted flows' buckets previously leaked for process life.
        // At the cap the oldest-refilled eighth is evicted in one
        // pass; an evicted flow re-seeds full, bounded memory wins.
        const MAX_TRACKED_FLOWS: usize = 65_536;
        if !buckets.contains_key(key) && buckets.len() >= MAX_TRACKED_FLOWS {
            let evict = (MAX_TRACKED_FLOWS / 8).max(1);
            let mut refills: Vec<u64> = buckets
                .values()
                .map(|bucket| bucket.last_refill_ms)
                .collect();
            refills.sort_unstable();
            let cutoff = refills.get(evict - 1).copied().unwrap_or(u64::MAX);
            buckets.retain(|_, bucket| bucket.last_refill_ms > cutoff);
        }
        let bucket = buckets.entry(key.to_string()).or_insert(Bucket {
            tokens: f64::from(self.points),
            last_refill_ms: now_ms,
        });
        let elapsed = now_ms.saturating_sub(bucket.last_refill_ms);
        if elapsed > 0 {
            let refill =
                (elapsed as f64) / (f64::from(self.duration) * 1000.0) * f64::from(self.points);
            bucket.tokens = (bucket.tokens + refill).min(f64::from(self.points));
            bucket.last_refill_ms = now_ms;
        }
        if bucket.tokens < 1.0 {
            return Err(rejection);
        }
        bucket.tokens -= 1.0;
        Ok(())
    }
}

/// The wall clock in unix milliseconds (the limiter's refill base).
fn unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|unix| unix.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod failopen_tests {
    use super::*;

    /// Fail-open sweep 2026-12-19: zero duration/points reject, never
    /// infinite-refill.
    #[test]
    fn zero_policy_mail_limiter_rejects_everything() {
        assert!(EmailRateLimiter::new(5, 0, None).consume("f").is_err());
        assert!(EmailRateLimiter::new(0, 60, None).consume("f").is_err());
        assert!(EmailRateLimiter::new(5, 60, None).consume("f").is_ok());
    }
}
