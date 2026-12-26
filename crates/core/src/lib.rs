//! `directus-core` — kernel crate of the **directus-rs** workspace.
//!
//! This crate owns the smallest pieces every other crate needs:
//!
//! * [`error::DirectusError`] — the Directus exception taxonomy mirrored from the
//!   Node fork (`packages/errors/src`), carrying the upstream HTTP status, wire
//!   code, and byte-exact message constructor for each exception class.
//! * [`crate::error::DirectusError::NotImplemented`] — the migration valve: the marker error that
//!   tells the router (crates/router) to fall through to the next rung of the
//!   strangler-fig ladder (native → proxy → node).
//! * [`envelope`] — wire envelopes: `{ errors: [{ message, extensions: { code, … } }] }`
//!   for failures and `{ data }` for success payloads.
//!
//! Platform integrations (theSix / daf-six / daf-crypto / daf-agents) are
//! deliberately **not** wired here yet; see `docs/PLATFORM_INTEGRATION.md`.

pub mod collection;
pub mod envelope;
pub mod error;
pub mod ip;

/// Canonical result type of the migration. The failure taxonomy is
/// [`error::DirectusError`]; crates outside this workspace should pattern-match
/// against its variants (or `code()`) rather than re-inventing error types.
pub type DirectusResult<T, E = error::DirectusError> = Result<T, E>;

#[cfg(test)]
mod tests {
    use crate::envelope::ErrorEnvelope;
    use crate::error::DirectusError;
    use directus_testkit::{Fault, FaultInjector};

    /// Cross-check that the fault vocabulary stays useful for the taxonomy:
    /// an armed upstream-status fault maps onto the wire shape the proxy rung
    /// must emit when Node's cache service is unreachable.
    #[test]
    fn testkit_fault_drives_wire_shape() {
        let mut injector = FaultInjector::armed();
        injector.arm(Fault::UpstreamStatus(503));

        let fault = injector.hit().expect("fault armed");
        let error = match fault {
            Fault::UpstreamStatus(503) => DirectusError::ServiceUnavailable {
                service: "node".into(),
                reason: "upstream answered 503 during fallback".into(),
            },
            other => panic!("unexpected fault: {other:?}"),
        };

        let wire = serde_json::to_value(ErrorEnvelope::single(&error)).unwrap();
        assert_eq!(
            wire["errors"][0]["extensions"]["code"],
            "SERVICE_UNAVAILABLE"
        );
        assert_eq!(wire["errors"][0]["extensions"]["service"], "node");
        assert!(!injector.has_faults());
    }
}
