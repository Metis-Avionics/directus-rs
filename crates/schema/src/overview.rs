//! [`SchemaOverview`] and friends, mirroring `packages/types/src/schema.ts`.
//!
//! Upstream shape (excerpt):
//! ```ts
//! export type SchemaOverview = {
//!   collections: CollectionsOverview;   // { [collection: string]: Collection }
//!   relations: Relation[];
//! };
//! ```

use serde::{Deserialize, Serialize};
use serde_json::Map;
use std::collections::BTreeMap;

/// Collections keyed by collection name.
pub type CollectionsMap = BTreeMap<String, Collection>;

/// Fields keyed by field name (within one collection).
pub type FieldsMap = BTreeMap<String, Field>;

/// Relations keyed by their owning path (`"<collection>.<field>"`); the
/// canonical upstream list form lives in [`SchemaOverview::relations`].
pub type RelationsMap = BTreeMap<String, Relation>;

/// One column definition of a collection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Field {
    /// The collection the field belongs to.
    pub collection: String,
    /// The field's name.
    pub field: String,
    /// Upstream `type` — the `NodeType` union. Kept as a validated-at-use
    /// newtype until the M1 engine narrows it.
    #[serde(rename = "type")]
    pub field_type: FieldType,
    /// The `directus_fields` meta JSON, when the raw API carries one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, serde_json::Value>>,
    /// The physical schema JSON, when the raw API carries one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<Map<String, serde_json::Value>>,
}

/// A collection in the overview: meta, raw SQL schema, and its fields.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Collection {
    /// The collection's name.
    pub collection: String,
    /// The `directus_collections` meta JSON, when carried.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, serde_json::Value>>,
    /// The physical schema JSON, when carried.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<Map<String, serde_json::Value>>,
    /// The collection's fields, keyed by name.
    pub fields: FieldsMap,
}

/// A relationship edge between collections.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Relation {
    /// The many-side collection.
    pub collection: String,
    /// The many-side field.
    pub field: String,
    /// The one-side collection, when the edge names one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub related_collection: Option<String>,
    /// The `directus_relations` meta JSON, when carried.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, serde_json::Value>>,
    /// The physical schema JSON, when carried.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<Map<String, serde_json::Value>>,
}

/// Upstream `SchemaOverview`: what every request resolves its AST against.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SchemaOverview {
    /// Collections keyed by name.
    pub collections: CollectionsMap,
    /// The canonical relation list, in upstream order.
    pub relations: Vec<Relation>,
}

/// `NodeTypes`-shaped column type. Open union: unknown upstream additions
/// ride along as `Other` rather than being dropped.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum FieldType {
    /// Multi-relation / presentation markers (`m2o`, `o2m`, …).
    Alias(AliasType),
    /// A known singular column type (`string`, `integer`, `json`, …).
    Known(KnownType),
    /// An unexpected upstream value — carried, never silently normalized.
    Other(String),
}

/// Relational / alias node types.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AliasType {
    /// Many-to-one (`m2o`).
    #[serde(rename = "m2o")]
    ManyToOne,
    /// One-to-many (`o2m`).
    #[serde(rename = "o2m")]
    OneToMany,
    /// Many-to-many (`m2m`).
    #[serde(rename = "m2m")]
    ManyToMany,
    /// Many-to-any (`m2a`).
    #[serde(rename = "m2a")]
    ManyToAny,
    /// Files marker type.
    #[serde(rename = "files")]
    Files,
    /// Translations marker type.
    #[serde(rename = "translations")]
    Translations,
    /// Group marker type.
    #[serde(rename = "group")]
    Group,
    /// Presentation marker type.
    #[serde(rename = "presentation")]
    Presentation,
    /// Divider marker type.
    #[serde(rename = "divider")]
    Divider,
    /// Plain alias.
    #[serde(rename = "alias")]
    Alias,
}

/// Core scalar column types used by the read engine today.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum KnownType {
    /// `string`.
    String,
    /// `text`.
    Text,
    /// `integer`.
    Integer,
    /// `bigInteger`.
    BigInteger,
    /// `float`.
    Float,
    /// `boolean`.
    Boolean,
    /// `json`.
    Json,
    /// `csv`.
    Csv,
    /// `uuid`.
    Uuid,
    /// `date`.
    Date,
    /// `dateTime`.
    DateTime,
    /// `time`.
    Time,
    /// `timestamp`.
    Timestamp,
}

impl SchemaOverview {
    /// Look up a collection by name.
    pub fn collection(&self, name: &str) -> Option<&Collection> {
        self.collections.get(name)
    }

    /// Count of collections — smoke metric for cache invalidation logging.
    pub fn collection_count(&self) -> usize {
        self.collections.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The overview parses the shape Node services pass around
    /// (`packages/types/src/schema.ts`) and re-serializes losslessly.
    #[test]
    fn overview_roundtrip_with_fork_shape() {
        let body = json!({
            "collections": {
                "articles": {
                    "collection": "articles",
                    "meta": { "collection": "articles", "icon": "article" },
                    "schema": { "name": "articles" },
                    "fields": {
                        "id": {
                            "collection": "articles",
                            "field": "id",
                            "type": "integer",
                            "meta": { "field": "id", "primary_key": true },
                            "schema": { "is_primary_key": true }
                        },
                        "author": {
                            "collection": "articles",
                            "field": "author",
                            "type": "m2o",
                            "meta": { "field": "author", "special": ["m2o"] }
                        },
                        "status": {
                            "collection": "articles",
                            "field": "status",
                            "type": "custom-weird-type",
                            "meta": null
                        }
                    }
                }
            },
            "relations": [
                {
                    "collection": "articles",
                    "field": "author",
                    "related_collection": "directus_users",
                    "meta": { "many_collection": "articles" }
                }
            ]
        });

        let overview: SchemaOverview = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(overview.collection_count(), 1);
        let articles = overview.collection("articles").unwrap();
        assert!(matches!(
            articles.fields["id"].field_type,
            FieldType::Known(KnownType::Integer)
        ));
        assert!(matches!(
            articles.fields["author"].field_type,
            FieldType::Alias(AliasType::ManyToOne)
        ));
        // Unknown upstream type rides along instead of being dropped.
        assert_eq!(
            articles.fields["status"].field_type,
            FieldType::Other("custom-weird-type".to_owned())
        );
        assert_eq!(overview.relations.len(), 1);
        assert_eq!(
            overview.relations[0].related_collection.as_deref(),
            Some("directus_users")
        );

        // Lossless re-serialization.
        let round: SchemaOverview =
            serde_json::from_value(serde_json::to_value(&overview).unwrap()).unwrap();
        assert_eq!(round, overview);
    }
}
