//! `directus:evidence` — the GRC/ontology record surface. Writes ride
//! **directus-store's [`DataAccess`] repositories** behind the permission
//! gate — never a DB client, never a repository handle broadened to the
//! caller (the agents invariant, hard-quoted in CONTRACT invariant
//! `platform-sdk-no-db`). This is the same rule the extension host applies:
//! a `directus:evidence` op is accountability-carrying record work, not a
//! database escape hatch.
//!
//! GRC/ontology note (per the wave order): the per-collection failure-matrix
//! policy rows ([`crate::event::CollectionFailureMatrix`], doctrine Q2=C)
//! and the ontology record shapes land WITH the GRC port; this module fixes
//! the transport — record bytes under caller accountability via
//! [`DataAccess::persist`], reads via [`DataAccess::fetch_projection`] (the
//! store alone may decide visibility between "missing" and "forbidden").

use directus_core::DirectusResult;
use directus_store::store_identity::Caller;
use directus_store::{DataAccess, Digest, RecordRef};

/// The evidence SDK over any gated [`DataAccess`] implementation.
#[derive(Debug)]
pub struct EvidenceSdk<D: DataAccess> {
    access: D,
}

impl<D: DataAccess> EvidenceSdk<D> {
    /// Bind to the caller's gated data access (the permission gate is part
    /// of the store implementation, never of this caller).
    pub fn new(access: D) -> Self {
        Self { access }
    }

    /// Persist a GRC/ontology record under caller accountability; returns
    /// the CAS digest of the stored bytes.
    ///
    /// # Errors
    /// The store's typed surface ([`directus_core::DirectusResult`]) — the
    /// migration valve (`NotImplemented`) on the placeholder chain.
    pub fn record_write(
        &self,
        caller: &Caller,
        record: RecordRef,
        payload: &[u8],
    ) -> DirectusResult<Digest> {
        self.access.persist(caller, &record, payload)
    }

    /// Fetch the projection visible to the caller (None = invisible to this
    /// caller, per the store's visibility contract).
    ///
    /// # Errors
    /// The store's typed surface.
    pub fn record_read(
        &self,
        caller: &Caller,
        record: &RecordRef,
    ) -> DirectusResult<Option<Vec<u8>>> {
        self.access.fetch_projection(caller, record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use directus_core::error::DirectusError;

    #[test]
    fn placeholder_chain_reports_the_valve_not_fake_success() {
        // The placeholder DataAccess is the honest M0/M4-w1 authority: every
        // call is the NotImplemented valve — no direct DB was ever touched.
        let sdk = EvidenceSdk::new(directus_store::PlaceholderDataAccess);
        let caller = Caller {
            accountability_json: "{}".to_string(),
        };
        let record = RecordRef::new("grc_findings", "1");
        let read = sdk.record_read(&caller, &record).expect_err("valve");
        let write = sdk
            .record_write(&caller, record.clone(), b"payload")
            .expect_err("valve");
        assert_eq!(write, DirectusError::NotImplemented);
        assert_eq!(read, DirectusError::NotImplemented);
    }
}
