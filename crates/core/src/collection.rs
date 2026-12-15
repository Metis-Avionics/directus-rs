//! The schema-management wire payloads — fork `packages/types`:
//! `RawCollection` / `RawField` (the `POST /collections` body) and the
//! relation payload (`POST /relations`). Deliberately in the kernel crate:
//! every crate that parses these payloads (api controllers, snapshot apply)
//! shares them, and the kernel carries no db dependency — exactly like the
//! fork keeping the raw shapes in `packages/types` and the db-facing services
//! in `api/src/services`.
//!
//! The fork types `meta`/`schema` loosely (`FieldMeta`/`RawColumn`) — both
//! ride open JSON objects here, because the fork's items services insert the
//! payload objects' keys **picked down to the physical table's columns**
//! (`ItemsService createOne` → `pick(payload, fields)`), which the apply
//! services reproduce against the fixture table shapes.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Fork `RawField` (`packages/types/src/fields.ts`): one field of a
/// `POST /collections` payload — the node type vocabulary, an optional meta
/// object (inserted into `directus_fields` picked to its columns) and an
/// optional schema object (the DDL facts: `is_primary_key`,
/// `has_auto_increment`, `is_nullable`, `default_value`, `max_length`, …).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawField {
    /// The field name.
    pub field: String,
    /// The directus node type (`integer`, `string`, `timestamp`, `alias`, …).
    #[serde(rename = "type", default)]
    pub r#type: Option<String>,
    /// The `directus_fields` meta payload (open object, fork `FieldMeta`).
    #[serde(default)]
    pub meta: Option<Value>,
    /// The DDL facts (open object, fork `RawColumn`).
    #[serde(default)]
    pub schema: Option<Value>,
}

/// Fork `RawCollection` (`packages/types/src/collections.ts`): the
/// `POST /collections` body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawCollection {
    /// The new collection name.
    #[serde(default)]
    pub collection: Option<String>,
    /// The `directus_collections` meta payload (fork `BaseCollectionMeta`).
    #[serde(default)]
    pub meta: Option<Value>,
    /// Fork `RawTable | { fields: RawColumn[] } | null` — its mere presence
    /// toggles the physical-table branch; the column facts live on the
    /// payload's `fields`.
    #[serde(default)]
    pub schema: Option<Value>,
    /// The payload fields (fork `RawField[]` — the schema builder's columns).
    pub fields: Option<Vec<RawField>>,
}

/// Fork `Partial<Relation>` (`packages/types/src/relations.ts`): the
/// `POST /relations` body. `meta`/`schema` ride open objects exactly as in
/// the fork (meta inserts into `directus_relations` picked to its columns;
/// schema carries only `on_delete`/`on_update` via the controller's Joi
/// restriction).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawRelation {
    /// The many-side collection.
    #[serde(default)]
    pub collection: Option<String>,
    /// The many-side field.
    #[serde(default)]
    pub field: Option<String>,
    /// The one-side collection (`null` for meta-only relations).
    #[serde(default)]
    pub related_collection: Option<String>,
    #[serde(default)]
    /// The relation's `directus_relations` meta payload.
    pub meta: Option<Value>,
    /// The FK constraint facts (`on_delete`/`on_update`).
    #[serde(default)]
    pub schema: Option<Value>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fork's payload shapes parse leniently — the pack snapshot's
    /// collection entry is a `RawCollection` verbatim.
    #[test]
    fn raw_collection_parses_the_pack_snapshot_shape() {
        let payload: RawCollection = serde_json::from_str(
            r#"{
                "collection": "grc_assets",
                "meta": {"collection": "grc_assets", "note": "assets", "hidden": false,
                          "singleton": false, "accountability": "all", "sort_field": null,
                          "status": "active"},
                "schema": {},
                "fields": [
                    {"field": "id", "type": "integer", "meta": {"hidden": true},
                     "schema": {"is_primary_key": true, "has_auto_increment": true}},
                    {"field": "name", "type": "string", "meta": null, "schema": null}
                ]
            }"#,
        )
        .expect("pack entry");

        assert_eq!(payload.collection.as_deref(), Some("grc_assets"));
        assert_eq!(payload.fields.as_ref().map(Vec::len), Some(2));

        let first = payload
            .fields
            .as_ref()
            .and_then(|fields| fields.first())
            .expect("two fields");
        assert_eq!(
            first
                .schema
                .as_ref()
                .and_then(|schema| schema.get("is_primary_key"))
                .and_then(Value::as_bool),
            Some(true)
        );
    }

    /// The relation payload shape (`POST /relations`): collection/field/
    /// related_collection + optional meta/schema.
    #[test]
    fn raw_relation_parses_the_controller_body() {
        let payload: RawRelation = serde_json::from_str(
            r#"{"collection": "grc_risks", "field": "asset",
                "related_collection": "grc_assets",
                "schema": {"on_delete": "SET NULL"},
                "meta": {"one_field": null, "junction_field": null}}"#,
        )
        .expect("relation body");

        assert_eq!(payload.collection.as_deref(), Some("grc_risks"));
        assert_eq!(
            payload
                .schema
                .as_ref()
                .and_then(|schema| schema.get("on_delete"))
                .and_then(Value::as_str),
            Some("SET NULL")
        );
    }
}
