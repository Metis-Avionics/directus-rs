//! The Netlify `socketeer` log protocol — the pure state machine behind the
//! fork's WebSocket log stream (`api/src/deployment/drivers/netlify.ts:46-53,
//! 288-387`).
//!
//! What is pinned here, byte-exact from the fork (and its vitest battery
//! `netlify.test.ts:443-636`):
//!
//! * the auth payload `{deploy_id, access_token}` the client sends on open
//!   (`netlify.ts:342-347`),
//! * message frames `{ts, type: 'stdout'|'report', message}` — `\r` removed
//!   first, then ANSI escape sequences stripped (`netlify.ts:355`,
//!   `/[\x1b]\[[0-9;]*m/g`),
//! * `stderr` classification: a `report` frame whose cleaned message contains
//!   `Failing build`, else `info`; every other frame is `stdout`
//!   (`netlify.ts:356-360`),
//! * a `report` frame completes the build (`resolveCompleted` +
//!   close-without-remove, `netlify.ts:368-373`),
//! * the policy constants: idle timeout 60s, connection timeout 10s
//!   (`netlify.ts:48-49`),
//! * the `since` filter is INCLUSIVE (`log.timestamp >= since`,
//!   `netlify.ts:497-499`).
//!
//! What is NOT here (deviation D3): the live WSS dial
//! (`wss://socketeer.services.netlify.com/build/logs`) and its timeout
//! scheduling — that needs a TLS WebSocket runtime and is the integration
//! rung's piece; the protocol above is complete and testable without it.

use serde_json::Value;

use crate::driver::bounds;
use crate::error::DeployError;
use crate::types::{Log, LogLevel, Ms};

/// The fork's socket URL (`netlify.ts:53`), referenced by the loud
/// [`DeployError::LogsRequireLiveSocket`].
pub const NETLIFY_BUILD_LOGS_WSS_URL: &str = "wss://socketeer.services.netlify.com/build/logs";

/// Idle timeout (fork `WS_IDLE_TIMEOUT = 60_000`).
pub const WS_IDLE_TIMEOUT_MS: u64 = 60_000;

/// Connection timeout (fork `WS_CONNECTION_TIMEOUT = 10_000`).
pub const WS_CONNECTION_TIMEOUT_MS: u64 = 10_000;

/// The auth payload sent on socket open (`netlify.ts:342-347`).
#[must_use]
pub fn open_payload(deployment_id: &str, access_token: &str) -> String {
    // Fork: `JSON.stringify({deploy_id, access_token})` — key order fixed.
    format!(
        "{{\"deploy_id\":\"{}\",\"access_token\":\"{}\"}}",
        json_escape(deployment_id),
        json_escape(access_token)
    )
}

/// Minimal JSON string escaping (the identifiers the fork interpolates are
/// opaque ids; JSON-encode anything outside the ASCII printable set).
fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Strip ANSI escape sequences (`/[\x1b]\[[0-9;]*m/g`) — the fork's exact
/// SGR-only pattern (ESC [ digits/semicolons m).
#[must_use]
pub fn strip_ansi(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            // Scan the parameter bytes ([0-9;]*) then the terminating 'm'.
            let mut j = i + 2;
            let mut matched = false;
            while j < bytes.len() {
                let b = bytes[j];
                if b == b'm' {
                    matched = true;
                    j += 1;
                    break;
                }
                if b.is_ascii_digit() || b == b';' {
                    j += 1;
                    continue;
                }
                break;
            }
            if matched {
                i = j;
                continue;
            }
        }
        // Push the char (multi-byte UTF-8 stays intact).
        let ch = &input[i..];
        let c = ch.chars().next().unwrap_or('\u{fffd}');
        out.push(c);
        i += c.len_utf8();
    }
    out
}

/// The build-log stream state (one connection's `connection.logs`).
#[derive(Debug, Clone, Default)]
pub struct LogStreamState {
    logs: Vec<Log>,
    complete: bool,
}

impl LogStreamState {
    /// Empty, in-progress stream.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingest one raw socketeer frame (the fork's `message` handler,
    /// `netlify.ts:353-374`).
    ///
    /// # Errors
    /// [`DeployError::MalformedLogFrame`] on unparseable JSON, missing
    /// non-string `message`, or an unrepresentable `ts` (deviation D6/D7 —
    /// the fork would throw inside the listener or emit Invalid Date; ours
    /// name the failure).
    pub fn push_frame(&mut self, raw: &str) -> Result<(), DeployError> {
        if raw.len() > bounds::MAX_LOG_FRAME_BYTES {
            return Err(DeployError::MalformedLogFrame {
                reason: format!("frame exceeds {} bytes", bounds::MAX_LOG_FRAME_BYTES),
            });
        }

        let frame =
            serde_json::from_str::<Value>(raw).map_err(|e| DeployError::MalformedLogFrame {
                reason: format!("not valid JSON: {e}"),
            })?;

        let Some(message) = frame.get("message").and_then(Value::as_str) else {
            return Err(DeployError::MalformedLogFrame {
                reason: "missing string message".to_string(),
            });
        };

        // Fork: `data.message.replace(/\r/g, '').replace(ANSI_REGEX, '')` —
        // \r first, then ANSI.
        let clean = strip_ansi(&message.replace('\r', ""));
        let frame_type = frame.get("type").and_then(Value::as_str).unwrap_or("");

        let log_type = if frame_type == "report" {
            if clean.contains("Failing build") {
                LogLevel::Stderr
            } else {
                LogLevel::Info
            }
        } else {
            LogLevel::Stdout
        };

        let timestamp = match self.timestamp(&frame) {
            Some(ts) => ts,
            None => {
                return Err(DeployError::MalformedLogFrame {
                    reason: "missing/unrepresentable ts".to_string(),
                });
            }
        };

        self.logs.push(Log {
            timestamp,
            log_type,
            message: clean,
        });

        // Fork: a "report"-type message means the build is complete —
        // resolve + close (without removing the logs).
        if frame_type == "report" {
            self.complete = true;
        }

        Ok(())
    }

    /// Parse `ts` (fork `new Date(data.ts)`): RFC 3339 strings and epoch-millis
    /// integers; anything else is the D6 refusal.
    fn timestamp(&self, frame: &Value) -> Option<Ms> {
        let ts = frame.get("ts")?;
        if let Some(s) = ts.as_str() {
            return Ms::from_rfc3339(s);
        }
        if let Some(n) = ts.as_i64() {
            return Some(Ms::from_unix_millis(n));
        }
        None
    }

    /// The accumulated, cleaned logs.
    #[must_use]
    pub fn logs(&self) -> &[Log] {
        &self.logs
    }

    /// Whether a `report` frame completed the build.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// The fork's `since` filter: `log.timestamp >= since` — INCLUSIVE
    /// (`netlify.test.ts:585-635` pins the boundary log included).
    #[must_use]
    pub fn logs_since(&self, since: Ms) -> Vec<Log> {
        self.logs
            .iter()
            .filter(|log| log.timestamp >= since)
            .cloned()
            .collect()
    }
}
