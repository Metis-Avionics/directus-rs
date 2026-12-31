//! `directus-store` — the single data-access seam of the migration.
//!
//! ## Intended seams (built out at M1/M4, docs/PLATFORM_INTEGRATION.md)
//!
//! Both traits below are the **daf-repository semantics** seams:
//!
//! * [`DataAccess`] — the only way agent/tool code (crates/agents) and route
//!   handlers touch business data. Reads return the permission-gated projection
//!   *and* nothing else: there is no "fetch then filter" path through this
//!   trait. Implementations must resolve the caller's accountability (the
//!   `directus-permissions` crate owns that vocabulary) — concretely, the
//!   permission gate lives *behind* this trait, enforced by the store, not
//!   by callers.
//! * [`CasRepository`] — content-addressed chunks for assets and derived
//!   artifacts (`put_if_absent(..., digest)`), the contract `daf-crypto`
//!   digests plug into (`sha3-256:` prefix today).
//!
//! The real implementations arrive with `daf-six` + `daf-repository` wiring
//! (path deps pending the platform wave). Until then, [`PlaceholderDataAccess`]
//! honestly reports the migration valve: every call returns
//! [`DirectusError::NotImplemented`], so the router falls back to the Node
//! rung instead of pretending data access works.
//!
//! ## Scaffold disposition (2026-12-19 audit: built, discarded, or valved)
//!
//! * `DataAccess` / [`PlaceholderDataAccess`] — **fail-closed valve, kept.**
//!   Building a "minimal real" store here without the permission gate behind
//!   it would break the crate's core invariant (gate inside the store, never
//!   fetch-then-filter) and could serve ungated projections. The valve is
//!   the safe disposition until the platform wave wires the gated
//!   implementation; callers (mcp, ext-host evidence, flows) already handle
//!   `NotImplemented` as ladder control flow.
//! * [`CasRepository`] — **fail-closed valve added**
//!   ([`UnavailableCasRepository`]). The trait previously had no
//!   implementation at all (trait-only scaffold). An in-memory CAS that
//!   trusts a caller-supplied digest would be poisonable (first writer wins
//!   under any digest, bytes never verified), so a fake-real CAS is worse
//!   than the valve; the real CAS must verify `digest == hash(bytes)` with
//!   the `daf-crypto` digest contract before `put_if_absent` can succeed.

use directus_core::DirectusResult;
use directus_core::error::DirectusError;

/// Identity of a record within the API's own addressing scheme.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RecordRef {
    /// Table/collection name (e.g. `articles`, or any user schema).
    pub collection: String,
    /// Primary key as a string; engines cast per schema type.
    pub id: String,
}

impl RecordRef {
    /// Names one stored object by its collection and id.
    pub fn new(collection: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            collection: collection.into(),
            id: id.into(),
        }
    }
}

/// A content digest, namespaced by algorithm (`sha3-256:<hex>`), matching the
/// `daf-crypto` digest shape that lands with the platform wave.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Digest(String);

impl Digest {
    /// Builds a digest record from the algorithm name and its hex body.
    pub fn new(algorithm: &str, hex: &str) -> Self {
        Self(format!("{algorithm}:{hex}"))
    }

    /// The digest body (hex), without the algorithm prefix.
    pub fn as_raw(&self) -> &str {
        &self.0
    }

    /// Algorithm prefix, e.g. `sha3-256`.
    pub fn algorithm(&self) -> &str {
        self.0.split(':').next().unwrap_or_default()
    }

    /// Hex payload after the algorithm prefix.
    pub fn hex(&self) -> &str {
        self.0.split(':').nth(1).unwrap_or_default()
    }
}

/// The permission-gated data-access facade (`daf-repository` semantics).
///
/// Invariant (see crates/agents): tools access data ONLY through this trait,
/// and the permission gate is part of the implementation, not the caller.
pub trait DataAccess {
    /// Fetch the projection visible to `caller`. `None` when the record does
    /// not exist *or* the caller cannot see it — the store decides visibility,
    /// callers never observe the difference between "missing" and "forbidden".
    fn fetch_projection(
        &self,
        caller: &crate::store_identity::Caller,
        record: &RecordRef,
    ) -> DirectusResult<Option<Vec<u8>>>;

    /// Store or update a record under `caller`'s accountability. Returns the
    /// persisted bytes' CAS digest.
    fn persist(
        &self,
        caller: &crate::store_identity::Caller,
        record: &RecordRef,
        payload: &[u8],
    ) -> DirectusResult<Digest>;
}

/// Content-addressed storage (`daf-repository` CAS semantics): bytes addressed
/// by digest, immutable, `put_if_absent` makes concurrent writers converge.
pub trait CasRepository {
    /// Store `bytes` under `digest` unless already present. `Ok(false)` means
    /// the content was already stored (not a failure).
    fn put_if_absent(&self, digest: &Digest, bytes: &[u8]) -> DirectusResult<bool>;

    /// Read the bytes stored under `digest`, if any.
    fn read(&self, digest: &Digest) -> DirectusResult<Option<Vec<u8>>>;
}

/// M0 stand-in for the real repository. Every operation reports the
/// migration valve so the router falls back to the Node rung rather than
/// faking success.
#[derive(Debug, Default, Clone, Copy)]
pub struct PlaceholderDataAccess;

/// Internal caller identity module — placeholder until the permission engine
/// (M1) provides the typed principal. Kept module-local so callers cannot
/// forge it by accident once it becomes a newtype.
pub mod store_identity {
    /// The caller whose accountability gates a store call. M1 turns this into
    /// an opaque principal minted by the auth engine only.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Caller {
        /// Accountability snapshot used for the gate decision.
        pub accountability_json: String,
    }
}

impl DataAccess for PlaceholderDataAccess {
    fn fetch_projection(
        &self,
        _caller: &store_identity::Caller,
        _record: &RecordRef,
    ) -> DirectusResult<Option<Vec<u8>>> {
        Err(DirectusError::NotImplemented)
    }

    fn persist(
        &self,
        _caller: &store_identity::Caller,
        _record: &RecordRef,
        _payload: &[u8],
    ) -> DirectusResult<Digest> {
        Err(DirectusError::NotImplemented)
    }
}

/// Fail-closed [`CasRepository`] valve: the CAS counterpart of
/// [`PlaceholderDataAccess`]. Every operation reports
/// [`DirectusError::NotImplemented`] until a digest-verifying CAS lands;
/// it never stores bytes under an unverified digest and never reports a
/// miss (`Ok(None)`) for content it cannot know about.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableCasRepository;

impl CasRepository for UnavailableCasRepository {
    fn put_if_absent(&self, _digest: &Digest, _bytes: &[u8]) -> DirectusResult<bool> {
        Err(DirectusError::NotImplemented)
    }

    fn read(&self, _digest: &Digest) -> DirectusResult<Option<Vec<u8>>> {
        Err(DirectusError::NotImplemented)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_roundtrip_algorithm_and_payload() {
        let digest = Digest::new("sha3-256", "deadbeef");
        assert_eq!(digest.algorithm(), "sha3-256");
        assert_eq!(digest.hex(), "deadbeef");
        assert_eq!(digest.as_raw(), "sha3-256:deadbeef");
    }

    #[test]
    fn placeholder_is_an_explicit_migration_valve() {
        let caller = store_identity::Caller {
            accountability_json: "{}".to_owned(),
        };
        let access = PlaceholderDataAccess;
        let error = access
            .fetch_projection(&caller, &RecordRef::new("articles", "1"))
            .expect_err("M0 store never serves data");
        assert!(error.is_not_implemented());

        let error = access
            .persist(&caller, &RecordRef::new("articles", "1"), b"{}")
            .expect_err("M0 store never persists");
        assert_eq!(error.code(), "NOT_IMPLEMENTED");
    }

    #[test]
    fn unavailable_cas_is_a_fail_closed_valve_not_a_fake_miss() {
        let cas = UnavailableCasRepository;
        let digest = Digest::new("sha3-256", "deadbeef");
        let error = cas
            .put_if_absent(&digest, b"bytes")
            .expect_err("valve CAS never stores under an unverified digest");
        assert!(error.is_not_implemented());
        let error = cas
            .read(&digest)
            .expect_err("valve CAS never fabricates a miss");
        assert_eq!(error.code(), "NOT_IMPLEMENTED");
    }

    #[test]
    fn record_refs_are_structured_not_strings() {
        let record = RecordRef::new("articles", "42");
        assert_eq!(record.collection, "articles");
        assert_eq!(record.id, "42");
    }
}
