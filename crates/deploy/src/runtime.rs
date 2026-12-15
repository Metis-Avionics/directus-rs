//! The injection point every provider adapter runs through: the transport,
//! clock, pause, and secret seams — one value, cloned into both drivers
//! (`Arc`-backed).
//!
//! `DeployRuntime::live()` wires real clock/pause/entropy and the loud
//! [`MissingTransport`] transport (deviation D5): the TLS client is the api
//! integration rung's piece, and until then every network ask errors with the
//! operation name — never a silent fallback.

use std::sync::Arc;

use async_trait::async_trait;

use crate::error::DeployError;
use crate::transport::{HttpRequest, HttpResponse, HttpTransport};

/// Wall clock (fork `Date.now()`) — used for rate-limit math and receipt
/// plan ids; the parity tests inject a fixed clock.
pub trait Clock: Send + Sync {
    /// Now in epoch milliseconds.
    fn now_ms(&self) -> i64;
}

/// Pause (fork `setTimeout` / `await sleep(delay)`) — the retry backoffs; the
/// parity tests inject an instant sleeper and assert computed waits.
#[async_trait]
pub trait Sleeper: Send + Sync {
    /// Pause for `ms` milliseconds.
    async fn sleep_ms(&self, ms: u64);
}

/// 32 secure bytes (fork `randomBytes(32)`, `netlify.ts:391`) — the Netlify
/// webhook secret generator. Deterministic in tests, OS-backed live.
pub trait Secret32: Send + Sync {
    /// Fill 32 bytes of secure entropy. Errors are loud
    /// ([`DeployError::EntropyUnavailable`]), never zero-fill fallbacks.
    fn fill(&self) -> Result<[u8; 32], DeployError>;
}

/// The transport that always refuses, naming the operation. Deviation D5.
#[derive(Debug, Default)]
pub struct MissingTransport;

#[async_trait]
impl HttpTransport for MissingTransport {
    async fn send(&self, _request: HttpRequest) -> Result<HttpResponse, DeployError> {
        Err(DeployError::MissingTransport {
            operation: "http transport send".into(),
        })
    }
}

/// Live clock: `SystemTime` since epoch. A pre-epoch clock is impossible in
/// practice; if it ever happened it is `error!`-logged and bounded at 0 —
/// loud, not silent (AGENTS.md §5).
#[derive(Debug, Default)]
pub struct LiveClock;

impl Clock for LiveClock {
    fn now_ms(&self) -> i64 {
        match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
            Err(_) => {
                tracing::error!("clock before the Unix epoch encountered; bounding at 0");
                0
            }
        }
    }
}

/// Live pause: tokio sleep.
#[derive(Debug, Default)]
pub struct LiveSleeper;

#[async_trait]
impl Sleeper for LiveSleeper {
    async fn sleep_ms(&self, ms: u64) {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
}

/// Live entropy: `getrandom`.
#[derive(Debug, Default)]
pub struct OsSecret32;

impl Secret32 for OsSecret32 {
    fn fill(&self) -> Result<[u8; 32], DeployError> {
        let mut buf = [0u8; 32];
        getrandom::getrandom(&mut buf).map_err(|e| DeployError::EntropyUnavailable {
            reason: e.to_string(),
        })?;
        Ok(buf)
    }
}

/// The one injection point (`Arc` per seam).
#[derive(Clone)]
pub struct DeployRuntime {
    /// HTTP transport (live TLS client is the integration rung's piece).
    pub transport: Arc<dyn HttpTransport>,
    /// Wall clock.
    pub clock: Arc<dyn Clock>,
    /// Retry pause.
    pub sleeper: Arc<dyn Sleeper>,
    /// Webhook secret entropy.
    pub secret32: Arc<dyn Secret32>,
}

impl std::fmt::Debug for DeployRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeployRuntime").finish_non_exhaustive()
    }
}

impl DeployRuntime {
    /// Live runtime: real clock/pause/entropy; no TLS transport yet (D5 —
    /// every call errors `MissingTransport`).
    #[must_use]
    pub fn live() -> Self {
        Self {
            transport: Arc::new(MissingTransport),
            clock: Arc::new(LiveClock),
            sleeper: Arc::new(LiveSleeper),
            secret32: Arc::new(OsSecret32),
        }
    }

    /// Fully-injected runtime (tests, and the integration rung's constructor).
    #[must_use]
    pub fn new(
        transport: Arc<dyn HttpTransport>,
        clock: Arc<dyn Clock>,
        sleeper: Arc<dyn Sleeper>,
        secret32: Arc<dyn Secret32>,
    ) -> Self {
        Self {
            transport,
            clock,
            sleeper,
            secret32,
        }
    }
}
