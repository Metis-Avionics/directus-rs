//! `directus-schema` — shape of the Directus schema over any SQL database.
//!
//! Mirrors `packages/types/src/schema.ts` of the reference fork:
//! `SchemaOverview = { collections: CollectionsOverview, relations: Relation[] }`,
//! where each collection carries its `directus_*` meta, raw SQL schema, and a
//! map of fields. The schema registry (`get-schema.ts` port) lives in
//! [`registry`]: per-dialect introspection, `directus_*` metadata readers and
//! the generation-sealed cache seam (theSix/daf-six integration documented
//! there, implementation deferred to wave 3).
//!
//! [`interchange_live`] is the live-database bridge to the [`interchange`]
//! hypergraph emitter: resolve the registry snapshot + governance rows
//! straight from a `Db` connection (no api boot) and emit the
//! `mitred.interchange.v1` document — the entry the xtask
//! `emit-interchange` task and the watch CI jobs drive.

pub mod interchange;
pub mod interchange_live;
pub mod introspect;
pub mod local_type;
pub mod meta;
pub mod registry;
pub mod system_data;

/// Include the machine-checked contract so drift (the interchange version
/// pin, the no-secrets envelope, emitter determinism, the fan-bound
/// fail-closed rows) fails the test suite, not a consumer. See
/// `CONTRACT.toml`.
pub const CONTRACT_TOML: &str = include_str!("../CONTRACT.toml");

pub use interchange::{
    ContractLimits, GovernanceMetadata, INTERCHANGE_CONTRACT, INTERCHANGE_LICENSE,
    InterchangeDocument, InterchangeEdge, InterchangeEdgeKind, InterchangeError, InterchangeNode,
    InterchangeNodeKind,
};
pub use interchange_live::{
    LiveEmitError, emit_interchange_from_live_db, emits_as_surface, overview_field_type,
    registry_to_overview, snapshot_from_db,
};
pub use registry::{
    RegistryCollection, RegistryField, RegistryRelation, RegistrySchema, SchemaRegistry,
    build_schema, is_system_collection,
};

/// `CollectionsOverview` — collections keyed by name.
pub type CollectionsMap = overview::CollectionsMap;

/// `FieldsOverview`-shaped map: fields keyed by field name within a collection.
pub type FieldsMap = overview::FieldsMap;

mod overview;

pub use overview::{
    AliasType, Collection, Field, FieldType, KnownType, RelationsMap, SchemaOverview,
};

/// The raw relational overview type as the fork passes it around
/// (`packages/types/src/schema.ts`). Registry-level resolution is
/// [`registry::RegistrySchema`]; this alias keeps the wire-shape types for the
/// snapshot endpoints.
pub use overview::Relation;

/// CONTRACT.toml machine-check (crates/db convention): the contract file
/// parses as TOML and its invariants name the evidence that proves them.
#[cfg(test)]
mod contract {
    /// The hypergraph-emitter contract is valid TOML and every invariant
    /// pins the interchange version, the no-secrets envelope, determinism,
    /// the fan-bound fail-closed posture and the round-trip gate.
    #[test]
    fn contract_is_valid_and_names_its_proofs() {
        let contract: toml::Value =
            toml::from_str(super::CONTRACT_TOML).expect("CONTRACT.toml parses");

        let invariants = contract
            .get("invariants")
            .and_then(toml::Value::as_array)
            .expect("invariants array");
        assert!(!invariants.is_empty(), "the contract carries invariants");

        // The emitter wave's rows — every claim machine-checked by a named
        // test below or in src/interchange.rs / src/interchange_live.rs.
        let expected_ids = [
            "interchange-version-pin-v1",
            "emitter-determinism",
            "no-secrets",
            "fan-bounds-fail-closed",
            "round-trip-gate",
            "live-emission-graduates-against-the-golden",
        ];
        for id in expected_ids {
            assert!(
                invariants
                    .iter()
                    .any(|invariant| invariant.get("id").and_then(toml::Value::as_str) == Some(id)),
                "CONTRACT.toml drift: missing invariant {id}"
            );
        }
        assert_eq!(
            contract
                .get("crate")
                .and_then(|crate_table| crate_table.get("name"))
                .and_then(toml::Value::as_str),
            Some("directus-schema"),
        );
        // The interchange version pin lives verbatim in the contract.
        assert!(
            super::CONTRACT_TOML.contains("mitred.interchange.v1"),
            "the contract names the emitted contract string"
        );
    }
}
