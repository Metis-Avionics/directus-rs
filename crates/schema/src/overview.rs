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
    pub collection: String,
    pub field: String,
    /// Upstream `type` — the `NodeType` union. Kept as a validated-at-use
    /// newtype until the M1 engine narrows it.
    #[serde(rename = "type")]
    pub field_type: FieldType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<Map<String, serde_json::Value>>,
}

/// A collection in the overview: meta, raw SQL schema, and its fields.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Collection {
    pub collection: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<Map<String, serde_json::Value>>,
    pub fields: FieldsMap,
}

/// A relationship edge between collections.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Relation {
    pub collection: String,
    pub field: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub related_collection: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<Map<String, serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<Map<String, serde_json::Value>>,
}

/// Upstream `SchemaOverview`: what every request resolves its AST against.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SchemaOverview {
    pub collections: CollectionsMap,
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
    #[serde(rename = "m2o")]
    ManyToOne,
    #[serde(rename = "o2m")]
    OneToMany,
    #[serde(rename = "m2m")]
    ManyToMany,
    #[serde(rename = "m2a")]
    ManyToAny,
    #[serde(rename = "files")]
    Files,
    #[serde(rename = "translations")]
    Translations,
    #[serde(rename = "group")]
    Group,
    #[serde(rename = "presentation")]
    Presentation,
    #[serde(rename = "divider")]
    Divider,
    #[serde(rename = "alias")]
    Alias,
}

/// Core scalar column types used by the read engine today.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum KnownType {
    String,
    Text,
    Integer,
    BigInteger,
    Float,
    Boolean,
    Json,
    Csv,
    Uuid,
    Date,
    DateTime,
    Time,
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
