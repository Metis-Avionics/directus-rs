//! Ladder valve handling for the standalone api binary.
//!
//! Contract (crates/router module docs / AGENTS.md): the
//! [`DirectusError::NotImplemented`] valve means *fall through to the next
//! rung*. This binary ships the native rung only — the proxy (M3) and Node
//! rungs belong to the external router (crates/router, merged at M2). The
//! conversion therefore mirrors the router's exhaustion posture: log loudly
//! and degrade to `ServiceUnavailable` (503 `SERVICE_UNAVAILABLE`) — the valve
//! must never serialize to clients.

use directus_core::error::DirectusError;

/// Ladder exhaustion / walk for the native-only binary: `Err(NotImplemented)`
/// degrades loudly to 503; any other error passes through.
pub fn resolve_valve(route: &str, error: DirectusError) -> DirectusError {
    if error.is_not_implemented() {
        tracing::warn!(
            route = %route,
            "route has no native implementation; no further rung is wired in this process — degrading loudly to SERVICE_UNAVAILABLE"
        );

        return DirectusError::ServiceUnavailable {
            service: "migration".into(),
            reason: format!(
                "route {route} is not implemented in the native rung and no fallback rung is reachable"
            ),
        };
    }

    error
}

/// The aggregate-crash fork bytes (PARITY_HARNESS.md §3 quirk 5, captured):
/// admin requests report the raw engine message ("fields is not iterable",
/// error-handler admin branch); non-admin requests the fallback message
/// ("An unexpected error occurred."), both 500 INTERNAL_SERVER_ERROR.
pub fn aggregate_crash_bytes(admin: bool) -> (u16, directus_core::envelope::ErrorEnvelope) {
    let message = if admin {
        "fields is not iterable"
    } else {
        "An unexpected error occurred."
    };

    let entry = directus_core::envelope::ErrorEntry {
        message: message.to_owned(),
        extensions: directus_core::envelope::ErrorEntry::from_directus(&DirectusError::Internal)
            .extensions,
    };

    (
        500,
        directus_core::envelope::ErrorEnvelope {
            errors: vec![entry],
        },
    )
}
