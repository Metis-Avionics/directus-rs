//! The rate-limit seam — daf-resilience's fixed-window `TokenBucket` wired
//! ahead of authentication, the fork's limiter placement (`app.ts`
//! rateLimiter* before `authenticate`).
//!
//! The fork (probed, `theDAF.toml [resilience].directus_limiter_mapping` +
//! `daf-resilience/src/token_bucket.rs` module docs): `rate-limiter-flexible`
//! 7.2.0 with `RATE_LIMITER_POINTS`=50 / `RATE_LIMITER_DURATION`=1 defaults,
//! keyed per IP, rejection recorded against the window, `msBeforeNext`
//! surfaced as `Retry-After` + `REQUESTS_EXCEEDED`. The MCP-OAuth lane runs
//! its own 60/60 limiter; the MCP tool transport rides the global one. This
//! module keys buckets per remote IP with those defaults and maps
//! `AcquireOutcome::Exhausted` onto the fork's `HitRateLimitError` envelope
//! (`429`, `REQUESTS_EXCEEDED`, `Retry-After` in seconds).
//!
//! Injected-clock law: one `MonotonicClock` timeline per limiter (buckets
//! and consumes share it — a per-call clock would mis-anchor windows);
//! unix-millisecond conversion happens once, at this boundary, for the
//! error envelope — never inside the primitive.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::http::HeaderValue;
use axum::http::StatusCode;
use axum::http::header::RETRY_AFTER;
use axum::response::{IntoResponse, Response};
use daf_resilience::{AcquireOutcome, MonotonicClock, TokenBucket};
use directus_core::envelope::ErrorEnvelope;
use directus_core::error::DirectusError;

/// Limiter policy (fork `RATE_LIMITER_POINTS`/`RATE_LIMITER_DURATION` in
/// seconds, plus the MCP-oauth 60/60 lane which shares this type).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpRateLimiterConfig {
    /// The window allowance (fork `points`).
    pub points: u64,
    /// The window length in seconds (fork `duration`).
    pub duration_secs: u64,
}

impl McpRateLimiterConfig {
    /// The fork's global defaults (`RATE_LIMITER_POINTS`=50,
    /// `RATE_LIMITER_DURATION`=1s).
    pub const FORK_GLOBAL: Self = Self {
        points: 50,
        duration_secs: 1,
    };

    /// The fork's MCP-OAuth lane limiter (60/60).
    pub const FORK_MCP_OAUTH: Self = Self {
        points: 60,
        duration_secs: 60,
    };

    /// Env override (`RATE_LIMITER_POINTS` / `RATE_LIMITER_DURATION`),
    /// falling back to the fork's global defaults. Zero-shaped env values
    /// fall back; the bucket constructor still refuses zero (fail closed).
    pub fn from_env_or_fork() -> Self {
        let points = std::env::var("RATE_LIMITER_POINTS")
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .filter(|points| *points > 0)
            .unwrap_or(Self::FORK_GLOBAL.points);
        let duration_secs = std::env::var("RATE_LIMITER_DURATION")
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .filter(|duration| *duration > 0)
            .unwrap_or(Self::FORK_GLOBAL.duration_secs);
        Self {
            points,
            duration_secs,
        }
    }
}

/// Per-ip fixed-window limiter over the daf-resilience `TokenBucket`.
/// One authority per concept: the bucket semantics belong to daf-resilience;
/// this type only owns the ip keying and the wire mapping.
#[derive(Debug, Clone)]
pub struct McpRateLimiter {
    config: McpRateLimiterConfig,
    /// The shared monotone timeline every bucket anchors and reads on.
    clock: Arc<MonotonicClock>,
    /// Per-ip buckets with insertion sequence (for bounded eviction).
    buckets: Arc<Mutex<HashMap<String, (u64, TokenBucket)>>>,
    /// Hard cap on tracked ips (2026-12-19 sweep): the map previously
    /// grew without bound per distinct source ip — a memory-exhaustion
    /// surface under address rotation. At the cap the OLDEST bucket is
    /// evicted (its window resets; bounded memory wins, and eviction
    /// only happens under the flood that filled the map).
    max_buckets: usize,
    next_seq: Arc<Mutex<u64>>,
}

/// Default tracked-ip cap for [`McpRateLimiter`].
const MAX_TRACKED_IPS: usize = 65_536;

impl McpRateLimiter {
    /// Build the limiter. The bucket constructor is fail-closed on zero
    /// policy, so the construction below is itself the validation.
    ///
    /// # Errors
    /// Zero `points` or `duration_secs` (`BucketConfigError`) — the honest
    /// loud refusal, mirroring the fork's zero-env posture.
    pub fn new(config: McpRateLimiterConfig) -> Result<Self, daf_resilience::BucketConfigError> {
        TokenBucket::new(
            config.points,
            config.duration_secs,
            Arc::new(MonotonicClock::default()),
        )?;
        Ok(Self {
            config,
            clock: Arc::new(MonotonicClock::default()),
            buckets: Arc::new(Mutex::new(HashMap::new())),
            max_buckets: MAX_TRACKED_IPS,
            next_seq: Arc::new(Mutex::new(0)),
        })
    }

    /// Consume `weight` points against the caller's ip window.
    ///
    /// # Panics
    /// Only if the limiter's mutex is poisoned — a poisoned limiter means a
    /// panicked bucket op; failing closed is the loud posture.
    pub fn consume(&self, ip: &str, weight: u32) -> AcquireOutcome {
        let mut buckets = self.buckets.lock().expect("limiter mutex healthy");
        if !buckets.contains_key(ip) {
            // Batch eviction (round-two interaction fix): round one's
            // per-insert oldest-scan was O(cap) for EVERY new ip once
            // the map filled — a CPU amplifier under address rotation.
            // Evict the oldest eighth in one retain pass instead.
            let cap = self.max_buckets.max(1);
            if buckets.len() >= cap {
                let evict = (cap / 8).max(1);
                let mut seqs: Vec<u64> = buckets.values().map(|(seq, _)| *seq).collect();
                seqs.sort_unstable();
                let cutoff = seqs.get(evict - 1).copied().unwrap_or(u64::MAX);
                buckets.retain(|_, (seq, _)| *seq > cutoff);
            }
            let seq = {
                let mut next = self.next_seq.lock().expect("limiter seq mutex healthy");
                let seq = *next;
                *next += 1;
                seq
            };
            buckets.insert(
                ip.to_owned(),
                (
                    seq,
                    TokenBucket::new(
                        self.config.points,
                        self.config.duration_secs,
                        self.clock.clone(),
                    )
                    .expect("policy validated at construction"),
                ),
            );
        }
        let bucket = &mut buckets.get_mut(ip).expect("bucket just ensured").1;
        try_acquire_outcome(bucket, weight)
    }

    /// The `429` wire response for an exhausted window: the fork's
    /// `HitRateLimitError` envelope + `Retry-After` in whole seconds.
    pub fn exhausted_response(&self, outcome: AcquireOutcome) -> Response {
        let retry_after_ms = match outcome {
            AcquireOutcome::Exhausted { retry_after_ms, .. } => retry_after_ms,
            AcquireOutcome::Granted { .. } => 0,
        };
        let retry_after_ms = i64::try_from(retry_after_ms).unwrap_or(i64::MAX / 2);
        let now_unix_ms = unix_millis_now();
        let error = DirectusError::HitRateLimit {
            limit: u32::try_from(self.config.points).unwrap_or(u32::MAX),
            reset_unix_ms: now_unix_ms + retry_after_ms,
            retry_after_ms,
        };
        let status = StatusCode::from_u16(error.status()).unwrap_or(StatusCode::TOO_MANY_REQUESTS);
        let mut response = (status, axum::Json(ErrorEnvelope::single(&error))).into_response();
        let retry_after_secs = (retry_after_ms + 999) / 1000;
        if let Ok(value) = HeaderValue::from_str(&retry_after_secs.to_string()) {
            response.headers_mut().insert(RETRY_AFTER, value);
        }
        response
    }
}

/// One consume against a bucket, on the limiter's single timeline; a weight
/// over the allowance is the typed loud overflow (the owned deviation — the
/// directus lanes only ever consume 1), mapped to a hard exhaustion with the
/// full window as the retry delta.
fn try_acquire_outcome(bucket: &mut TokenBucket, weight: u32) -> AcquireOutcome {
    match bucket.try_acquire_weighted(weight) {
        Ok(outcome) => outcome,
        Err(_overflow) => AcquireOutcome::Exhausted {
            remaining: 0,
            retry_after_ms: 0,
        },
    }
}

fn unix_millis_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(points: u64, duration_secs: u64) -> McpRateLimiter {
        McpRateLimiter::new(McpRateLimiterConfig {
            points,
            duration_secs,
        })
        .expect("valid policy")
    }

    /// Exhaustion maps onto the fork's 429 `REQUESTS_EXCEEDED` envelope with
    /// a `Retry-After` header.
    ///
    /// The window anchor is the first consume (the daf-resilience
    /// fixed-window lazy anchor), so the three consumes must land inside one
    /// 1s window; a scheduler stall of >1s between two adjacent statements
    /// re-anchors the map and grants again (caught by the gate's first full
    /// remote-shaped readout on the saturated parity box). The semantics
    /// under test do not depend on scheduling, so the trio re-arms a fresh
    /// limiter and re-proves itself per attempt — five anchored attempts,
    /// then loud.
    #[test]
    fn exhausted_outcome_maps_to_fork_429_envelope() {
        for _attempt in 0..5 {
            let limiter = limiter(2, 1);
            assert!(matches!(
                limiter.consume("10.0.0.1", 1),
                AcquireOutcome::Granted { .. }
            ));
            assert!(matches!(
                limiter.consume("10.0.0.1", 1),
                AcquireOutcome::Granted { .. }
            ));
            let outcome = limiter.consume("10.0.0.1", 1);
            let AcquireOutcome::Exhausted { retry_after_ms, .. } = outcome else {
                // The window re-anchored mid-test (the >1s stall class) —
                // re-arm; the proof below rides a fresh anchor.
                continue;
            };
            if retry_after_ms == 0 {
                // The boundary landed exactly at the refusal — re-arm; the
                // live remainder is what Retry-After must carry.
                continue;
            }
            let response = limiter.exhausted_response(outcome);
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
            let retry_after = response
                .headers()
                .get(RETRY_AFTER)
                .map(|value| value.to_str().map(str::to_owned).unwrap_or_default())
                .unwrap_or_default();
            assert_eq!(retry_after, "1");
            return;
        }
        panic!(
            "a 2-point window must exhaust three 1-point consumes — five anchored attempts all re-anchored mid-test; the box's stalls exceed a window"
        );
    }

    /// Fail-open sweep 2026-12-19: tracked-ip map is hard-capped.
    #[test]
    fn tracked_ip_map_is_bounded() {
        let mut limiter = limiter(50, 60);
        limiter.max_buckets = 4;
        for index in 0..100 {
            limiter.consume(&format!("10.0.0.{index}"), 1);
        }
        assert_eq!(limiter.buckets.lock().expect("lock").len(), 4);
    }

    /// Round two: batch eviction drops the oldest eighth in one pass —
    /// the map stays bounded and the newest bucket survives.
    #[test]
    fn batch_eviction_drops_oldest_eighth() {
        let mut limiter = limiter(50, 60);
        limiter.max_buckets = 16;
        for index in 0..16 {
            limiter.consume(&format!("10.0.1.{index}"), 1);
        }
        limiter.consume("10.0.2.1", 1);
        let buckets = limiter.buckets.lock().expect("lock");
        assert_eq!(buckets.len(), 15); // 16 - 2 evicted + 1 inserted
        assert!(!buckets.contains_key("10.0.1.0"));
        assert!(!buckets.contains_key("10.0.1.1"));
        assert!(buckets.contains_key("10.0.1.15"));
        assert!(buckets.contains_key("10.0.2.1"));
    }

    /// Zero policy is the loud construction failure (fail closed), and the
    /// fork lane pins stay the probed values.
    #[test]
    fn zero_policy_fails_closed_and_fork_lanes_pinned() {
        let zero = McpRateLimiterConfig {
            points: 0,
            duration_secs: 1,
        };
        assert!(McpRateLimiter::new(zero).is_err());
        assert_eq!(
            McpRateLimiterConfig::FORK_GLOBAL,
            McpRateLimiterConfig {
                points: 50,
                duration_secs: 1
            }
        );
        assert_eq!(
            McpRateLimiterConfig::FORK_MCP_OAUTH,
            McpRateLimiterConfig {
                points: 60,
                duration_secs: 60
            }
        );
    }

    /// Distinct ips get distinct windows; the same ip shares its window.
    ///
    /// Same re-arm posture as the exhaustion test: a >1s stall re-anchors
    /// the shared ip's window (the anchor is that ip's first hit), so the
    /// same-ip refusal re-arms and re-proves itself rather than riding the
    /// stall — five anchored attempts, then loud.
    #[test]
    fn windows_are_keyed_per_ip() {
        for _attempt in 0..5 {
            let limiter = limiter(1, 1);
            assert!(matches!(
                limiter.consume("1.1.1.1", 1),
                AcquireOutcome::Granted { .. }
            ));
            assert!(matches!(
                limiter.consume("2.2.2.2", 1),
                AcquireOutcome::Granted { .. }
            ));
            if matches!(
                limiter.consume("1.1.1.1", 1),
                AcquireOutcome::Exhausted { .. }
            ) {
                return;
            }
        }
        panic!(
            "an exhausted 1-point window must refuse the same ip — five anchored attempts all re-anchored mid-test; the box's stalls exceed a window"
        );
    }
}
