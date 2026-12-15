//! `directus-schema` — shape of the Directus schema over any SQL database.
//!
//! Mirrors `packages/types/src/schema.ts` of the reference fork:
//! `SchemaOverview = { collections: CollectionsOverview, relations: Relation[] }`,
//! where each collection carries its `directus_*` meta, raw SQL schema, and a
//! map of fields. In M1 this becomes the cache-adjacent read model for the
//! items-read engine; the `directus_collections`/`directus_fields`/… system
//! tables are its only upstream source (no DB access happens in this crate).
//!
//! Meta/schema payloads are kept as raw [`serde_json::Map`] on purpose — they
//! pass through API responses verbatim today and are typed only when the M1
//! engine actually needs a column.

mod overview;

pub use overview::{Collection, Field, FieldType, RelationsMap, SchemaOverview};

/// `CollectionsOverview` — collections keyed by name.
pub type CollectionsMap = overview::CollectionsMap;

/// `FieldsOverview`-shaped map: fields keyed by field name within a collection.
pub type FieldsMap = overview::FieldsMap;
