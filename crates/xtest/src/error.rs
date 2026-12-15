//! Typed harness errors. Loud by design: every failure crossing the xtest API
//! boundary is one of these variants — no panics, no `Option` swallowing, no
//! partial artifacts (see AGENTS.md "loud degradation").

use std::io;

/// The one error type of the harness. `Display` strings are written for a
/// human reading a gate log: they carry the artifact name wherever it exists.
#[derive(Debug, thiserror::Error)]
#[allow(variant_size_differences)] // message fields dominate; boxing would lie about the failure
pub enum HarnessError {
    /// A fixture failed validation at load. `fixture` is the file stem or id.
    #[error("fixture {fixture}: {message}")]
    Fixture { fixture: String, message: String },

    /// Harness configuration problem (bad base URL, unknown dir, bad flag).
    #[error("configuration: {0}")]
    Config(String),

    /// The reference (or candidate) could not be reached.
    #[error("connect {addr}: {source}")]
    Connect {
        addr: String,
        #[source]
        source: io::Error,
    },

    /// Socket I/O during request/response exchange.
    #[error("io to {addr}: {source}")]
    Io {
        addr: String,
        #[source]
        source: io::Error,
    },

    /// The peer answered bytes that are not a parseable HTTP/1.1 response.
    #[error("malformed HTTP response from {addr}: {message}")]
    BadResponse { addr: String, message: String },

    /// Body bytes were not UTF-8. Byte-parity requires UTF-8 JSON bodies; we
    /// refuse to guess an encoding.
    #[error("response body from {addr} is not UTF-8 ({n} bytes refused)")]
    NonUtf8Body { addr: String, n: usize },

    /// The peer did not close the connection in time (`Connection: close`).
    #[error(
        "request to {addr} timed out after {secs}s (server not honoring Connection: close, or hung)"
    )]
    Timeout { addr: String, secs: u64 },

    /// A boot/bootstrap/seed stage of the reference failed.
    #[error("reference boot failed at {stage}: {message}")]
    Boot {
        stage: &'static str,
        message: String,
    },

    /// Login against the reference failed.
    #[error("login failed (status {status}): {message}")]
    Login { status: u16, message: String },

    /// Deterministic seeding failed.
    #[error("seed failed: {message}")]
    Seed { message: String },

    /// Fixture/golden directory layout problem.
    #[error("fixture/golden layout: {message}")]
    Layout { message: String },
}

/// Result alias for the harness.
pub type HarnessResult<T> = Result<T, HarnessError>;
