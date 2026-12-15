//! `directus-schema` — shape of the Directus schema over any SQL database.
//!
//! Mirrors `packages/types/src/schema.ts` of the reference fork:
//! `SchemaOverview = { collections: CollectionsOverview, relations: Relation[] }`,
//! where each collection carries its `directus_*` meta, raw SQL schema, and a
//! map of fields. The schema registry (`get-schema.ts` port) lives in
//! [`registry`]: per-dialect introspection, `directus_*` metadata readers and
//! the generation-sealed cache seam (theSix/daf-six integration documented
//! there, implementation deferred to wave 3).

pub mod introspect;
pub mod local_type;
pub mod meta;
pub mod registry;
pub mod system_data;

pub use registry::{
    RegistryCollection, RegistryField, RegistryRelation, RegistrySchema, SchemaRegistry,
    build_schema, is_system_collection,
};

/// `CollectionsOverview` — collections keyed by name.
pub type CollectionsMap = overview::CollectionsMap;

/// `FieldsOverview`-shaped map: fields keyed by field name within a collection.
pub type FieldsMap = overview::FieldsMap;

mod overview;

pub use overview::{Collection, Field, FieldType, RelationsMap, SchemaOverview};

/// The raw relational overview type as the fork passes it around
/// (`packages/types/src/schema.ts`). Registry-level resolution is
/// [`registry::RegistrySchema`]; this alias keeps the wire-shape types for the
/// snapshot endpoints.
pub use overview::Relation;
