//! Live-database interchange emission — the bridge from a running (or
//! directly-opened) database to the [`crate::interchange`] emitter.
//!
//! [`emit_hypergraph`] is pure: a resolved snapshot in, byte-stable
//! interchange JSON out. This module is the one engine-side entry that
//! produces that snapshot FROM THE DATABASE, so a consumer (the xtask
//! `emit-interchange` task, CI watch jobs, future bins) can emit the
//! attack-surface hypergraph of a live registry **without booting the
//! api**: the per-dialect introspection ([`crate::registry::build_schema`])
//! reads the same SQL catalog the api's registry reads — only the HTTP
//! layer is absent.
//!
//! ## Surface scope (what the emitted graph carries)
//!
//! The graph is the **user-land attack surface**: every collection that is
//! not a `directus_*` system collection ([`crate::registry::is_system_collection`]
//! plus the fork's own prefix). The system tables are the registry's
//! machinery and are *governed by* policy rows — they are not the surface a
//! scanner attacks; the fixture-schema golden
//! (`crates/schema/tests/goldens/interchange/fixture-schema.v1.json`) is
//! exactly the filtered shape (the shadow_selftest fixture seed's four user
//! tables + the seeded bootstrap policy). Filtering is loud-by-construction:
//! a governance row that references a system collection is an
//! [`InterchangeError::UnresolvedReference`] — the emit refuses, the caller
//! sees it — never a silent drop.
//!
//! ## Governance metadata
//!
//! Policies come from `directus_policies` (ids), permissions from
//! `directus_permissions` (id/policy/collection/action) — the same
//! `directus_*` tables the scan-target fixture seed writes. The
//! no-secrets rule of the parent module holds verbatim: only ids and the
//! action verb leave the database; permission filter JSON, ip_access and
//! every other value-bearing column never serialize.
//!
//! ## Determinism
//!
//! [`emit_interchange_from_live_db`] is byte-stable for a given database
//! state: the registry merge is deterministic (fork order, module docs) and
//! the emitter canonicalizes whatever row order a dialect returns, so the
//! re-emit of an unchanged database is byte-identical — the property the
//! watch CI jobs (and their goldens) rely on.

use crate::interchange::{
    ContractLimits, GovernanceMetadata, InterchangeError, PermissionNode, PolicyNode,
    emit_hypergraph,
};
use crate::overview::{
    AliasType, Collection, Field, FieldType, KnownType, Relation, SchemaOverview,
};
use crate::registry::{RegistrySchema, build_schema, is_system_collection};
use directus_db::{Db, DbError, RowMap, SqlDialect};
use serde_json::Value;

/// Live-emit failures: the database read fails (`Db`), or the resolved
/// snapshot fails the emitter's fail-closed contract classes (`Interchange`).
#[derive(Debug)]
pub enum LiveEmitError {
    /// The introspection/registry merge or the governance reads failed at
    /// the database layer (sqlx/pool errors, missing tables).
    Db(DbError),
    /// The resolved snapshot did not satisfy the interchange contract —
    /// the typed fail-closed classes the mitred validator enforces.
    Interchange(InterchangeError),
}

impl std::fmt::Display for LiveEmitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Db(error) => write!(f, "interchange live-emit: database read failed: {error}"),
            Self::Interchange(error) => {
                write!(
                    f,
                    "interchange live-emit: emitter refused the snapshot: {error}"
                )
            }
        }
    }
}

impl std::error::Error for LiveEmitError {}

impl From<DbError> for LiveEmitError {
    fn from(error: DbError) -> Self {
        Self::Db(error)
    }
}

impl From<InterchangeError> for LiveEmitError {
    fn from(error: InterchangeError) -> Self {
        Self::Interchange(error)
    }
}

/// Is this collection part of the emitted user-land surface? System
/// collections (`directus_*` — the fork's own machinery, incl. the 33
/// static `@directus/system-data` rows) are excluded; everything else
/// (the app's own tables) is the attack surface.
pub fn emits_as_surface(collection: &str) -> bool {
    // The prefix is the mirror of `isSystemCollection`'s spirit for
    // physical tables: every system collection is `directus_`-prefixed,
    // and `is_system_collection` carries the exact static registry list
    // (both checks agree on the fixture seed's tables by construction).
    !collection.starts_with("directus_") && !is_system_collection(collection)
}

/// Map the registry's fork node-type string onto the overview's
/// validated enum vocabulary (`registry` carries `r#type` as the fork's
/// open-union string; the overview enum is the emitter's input format).
/// Unmapped types ride through as [`FieldType::Other`] — carried, never
/// silently normalized (the same posture the overview type pins).
pub fn overview_field_type(r#type: &str) -> FieldType {
    match r#type {
        // Known scalar column types (the fork's localTypeMap output).
        "string" => FieldType::Known(KnownType::String),
        "text" => FieldType::Known(KnownType::Text),
        "integer" => FieldType::Known(KnownType::Integer),
        "bigInteger" => FieldType::Known(KnownType::BigInteger),
        "float" => FieldType::Known(KnownType::Float),
        "boolean" => FieldType::Known(KnownType::Boolean),
        "json" => FieldType::Known(KnownType::Json),
        "csv" => FieldType::Known(KnownType::Csv),
        "uuid" => FieldType::Known(KnownType::Uuid),
        "date" => FieldType::Known(KnownType::Date),
        "dateTime" => FieldType::Known(KnownType::DateTime),
        "time" => FieldType::Known(KnownType::Time),
        "timestamp" => FieldType::Known(KnownType::Timestamp),
        // Registry-resolved alias types (meta-only relational/UI pointers).
        "m2o" => FieldType::Alias(AliasType::ManyToOne),
        "o2m" => FieldType::Alias(AliasType::OneToMany),
        "m2m" => FieldType::Alias(AliasType::ManyToMany),
        "m2a" => FieldType::Alias(AliasType::ManyToAny),
        "files" => FieldType::Alias(AliasType::Files),
        "translations" => FieldType::Alias(AliasType::Translations),
        "group" => FieldType::Alias(AliasType::Group),
        "presentation" => FieldType::Alias(AliasType::Presentation),
        "divider" => FieldType::Alias(AliasType::Divider),
        "alias" => FieldType::Alias(AliasType::Alias),
        // Anything else (unknown sentinels, geometry paths, custom types)
        // rides through verbatim.
        other => FieldType::Other(other.to_owned()),
    }
}

/// Convert the resolved registry snapshot into the emitter's overview
/// input, filtered to the emitted user-land surface (module docs).
///
/// `meta`/`schema` free-form maps stay `None`: the overview types carry
/// them as an *optional* raw-API passthrough, and the no-secrets envelope
/// makes the registry-side raw maps irrelevant here — the emitter's input
/// vocabulary consumes structure only.
pub fn registry_to_overview(schema: &RegistrySchema) -> SchemaOverview {
    let collections = schema
        .collections
        .values()
        .filter(|collection| emits_as_surface(&collection.collection))
        .map(|collection| {
            let fields = collection
                .fields
                .values()
                .map(|field| {
                    (
                        field.field.clone(),
                        Field {
                            collection: collection.collection.clone(),
                            field: field.field.clone(),
                            field_type: overview_field_type(&field.r#type),
                            meta: None,
                            schema: None,
                        },
                    )
                })
                .collect();
            (
                collection.collection.clone(),
                Collection {
                    collection: collection.collection.clone(),
                    meta: None,
                    schema: None,
                    fields,
                },
            )
        })
        .collect();
    let relations = schema
        .relations
        .iter()
        .map(|relation| Relation {
            collection: relation.collection.clone(),
            field: relation.field.clone(),
            // An unresolved one-side (`NULL`/empty — o2m pointer rows whose
            // m2o twin is the resolving row) maps to `None`: the emitter
            // skips such rows instead of failing on an empty target.
            related_collection: (!relation.related_collection.is_empty())
                .then(|| relation.related_collection.clone()),
            meta: None,
            schema: None,
        })
        .collect();
    SchemaOverview {
        collections,
        relations,
    }
}

/// Read the governance rows the directus_* seed tables carry — policies
/// (ids only) and permissions (id/policy/collection/action) — the inputs
/// the emitter's [`GovernanceMetadata`] needs. No agents and no surface
/// tags yet: the registry has no agent table and no exposure analysis
/// (the `CONTRACT.toml` \[mitred_feedback\] rows say exactly this).
///
/// Fail-closed: a governance row that names a system collection or an
/// unknown policy is NOT dropped here — the emitter refuses the whole
/// snapshot with the typed reference error, so the caller sees the
/// inconsistency instead of reporting a filtered graph.
pub async fn snapshot_from_db(
    db: &Db,
) -> Result<(SchemaOverview, GovernanceMetadata), LiveEmitError> {
    let registry = build_schema(db).await?;
    let schema = registry_to_overview(&registry);

    let policies_table = db.dialect().quote_identifier("directus_policies");
    let permissions_table = db.dialect().quote_identifier("directus_permissions");

    let mut governance = GovernanceMetadata::default();
    for row in db
        .fetch_rows(&directus_db::Sql::raw(format!(
            "SELECT id FROM {policies_table}"
        )))
        .await?
    {
        let id = governance_string(&row, "id")
            .ok_or_else(|| LiveEmitError::Interchange(InterchangeError::EmptyNodeId))?;
        governance.policies.push(PolicyNode { id });
    }
    for row in db
        .fetch_rows(&directus_db::Sql::raw(format!(
            "SELECT id, policy, collection, action FROM {permissions_table}"
        )))
        .await?
    {
        // Every column of the permission surface is contract-required; a
        // missing one is a malformed governance row and fails the read
        // (loud), never a permission node with empty parts.
        let id = governance_string(&row, "id")
            .ok_or_else(|| LiveEmitError::Interchange(InterchangeError::EmptyNodeId))?;
        let policy = governance_string(&row, "policy").ok_or_else(|| {
            LiveEmitError::Interchange(InterchangeError::UnresolvedReference {
                node: format!("perm:{id}"),
                role: "policy",
                reference: "<missing>".to_owned(),
            })
        })?;
        let collection = governance_string(&row, "collection").ok_or_else(|| {
            LiveEmitError::Interchange(InterchangeError::UnresolvedReference {
                node: format!("perm:{id}"),
                role: "collection",
                reference: "<missing>".to_owned(),
            })
        })?;
        let action = governance_string(&row, "action").ok_or_else(|| {
            LiveEmitError::Interchange(InterchangeError::UnresolvedReference {
                node: format!("perm:{id}"),
                role: "action",
                reference: "<missing>".to_owned(),
            })
        })?;
        governance.permissions.push(PermissionNode {
            id,
            policy,
            collection,
            action,
        });
    }

    Ok((schema, governance))
}

/// One governance column as a string. Integer-typed ids (sqlite's
/// `INTEGER PRIMARY KEY AUTOINCREMENT` on `directus_permissions`) ride
/// through as their decimal text; a NULL/absent cell is `None` so the
/// caller can fail the row loudly.
fn governance_string(row: &RowMap, key: &str) -> Option<String> {
    match row.get(key) {
        Some(Value::String(text)) => Some(text.clone()),
        Some(Value::Number(number)) => Some(number.to_string()),
        _ => None,
    }
}

/// Emit the interchange document for a live database: resolve the
/// registry snapshot + governance rows, then run the pure emitter
/// ([`emit_hypergraph`]). Deterministic for a given database state
/// (module docs); the returned bytes are the emitted document verbatim
/// (no trailing newline) — the exact bytes a golden or a CI artifact
/// compares.
pub async fn emit_interchange_from_live_db(
    db: &Db,
    generated_by: &str,
    limits: ContractLimits,
) -> Result<String, LiveEmitError> {
    let (schema, governance) = snapshot_from_db(db).await?;
    emit_hypergraph(&schema, &governance, generated_by, limits).map_err(LiveEmitError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{RegistryCollection, RegistryField};
    use serde_json::json;
    use std::collections::BTreeMap;

    /// The registry-side field shape as `build_schema` produces it for a
    /// plain column (the fork node type as a string).
    fn registry_field(field: &str, r#type: &str) -> RegistryField {
        RegistryField {
            field: field.to_owned(),
            r#type: r#type.to_owned(),
            db_type: Some("test".to_owned()),
            default_value: Value::Null,
            nullable: false,
            generated: false,
            special: Vec::new(),
            alias: false,
            searchable: true,
        }
    }

    #[test]
    fn known_and_alias_registry_type_strings_map_onto_the_overview_vocabulary() {
        assert_eq!(
            overview_field_type("integer"),
            FieldType::Known(KnownType::Integer)
        );
        assert_eq!(
            overview_field_type("string"),
            FieldType::Known(KnownType::String)
        );
        assert_eq!(
            overview_field_type("boolean"),
            FieldType::Known(KnownType::Boolean)
        );
        assert_eq!(
            overview_field_type("bigInteger"),
            FieldType::Known(KnownType::BigInteger)
        );
        assert_eq!(
            overview_field_type("m2o"),
            FieldType::Alias(AliasType::ManyToOne)
        );
        assert_eq!(
            overview_field_type("o2m"),
            FieldType::Alias(AliasType::OneToMany)
        );
        // The fork's unmapped sentinel rides through as Other, never dropped.
        assert_eq!(
            overview_field_type("unknown"),
            FieldType::Other("unknown".to_owned())
        );
        assert_eq!(
            overview_field_type("geometry.Point"),
            FieldType::Other("geometry.Point".to_owned())
        );
    }

    #[test]
    fn system_collections_are_not_the_emitted_surface() {
        // The registry's exact static system rows are system surface…
        assert!(!emits_as_surface("directus_users"));
        assert!(!emits_as_surface("directus_collections"));
        // …and any physical directus_* table is machinery, whatever the
        // static list says.
        assert!(!emits_as_surface("directus_very_new_system_table"));
        // The fixture-seed user tables are the surface.
        assert!(emits_as_surface("authors"));
        assert!(emits_as_surface("blog_posts_tags"));
        // A user table that merely CONTAINS the prefix is not machinery.
        assert!(emits_as_surface("my_directus_notes"));
    }

    #[test]
    fn registry_snapshot_converts_to_the_emitter_input_filtered_and_typed() {
        let mut app_fields: BTreeMap<String, RegistryField> = BTreeMap::new();
        app_fields.insert("id".to_owned(), registry_field("id", "integer"));
        app_fields.insert("name".to_owned(), registry_field("name", "string"));
        let mut system_fields: BTreeMap<String, RegistryField> = BTreeMap::new();
        system_fields.insert("id".to_owned(), registry_field("id", "string"));
        let schema = RegistrySchema {
            collections: [
                (
                    "authors".to_owned(),
                    RegistryCollection {
                        collection: "authors".to_owned(),
                        primary: "id".to_owned(),
                        singleton: false,
                        note: json!("app table"),
                        sort_field: None,
                        accountability: "all".to_owned(),
                        status: "active".to_owned(),
                        fields: app_fields,
                        field_order: vec!["id".to_owned(), "name".to_owned()],
                    },
                ),
                (
                    "directus_users".to_owned(),
                    RegistryCollection {
                        collection: "directus_users".to_owned(),
                        primary: "id".to_owned(),
                        singleton: false,
                        note: Value::Null,
                        sort_field: None,
                        accountability: "all".to_owned(),
                        status: "active".to_owned(),
                        fields: system_fields,
                        field_order: vec!["id".to_owned()],
                    },
                ),
            ]
            .into_iter()
            .map(|(name, entry)| (name, std::sync::Arc::new(entry)))
            .collect(),
            relations: vec![crate::registry::RegistryRelation {
                collection: "authors".to_owned(),
                field: "editor".to_owned(),
                related_collection: String::new(), // o2m pointer with no one-side
                one_field: None,
                junction_field: None,
                meta: serde_json::Map::new(),
            }],
        };

        let overview = registry_to_overview(&schema);
        // The system collection is filtered; the app collection survives.
        assert_eq!(overview.collections.len(), 1);
        let authors = overview.collections.get("authors").expect("app collection");
        assert_eq!(authors.fields.len(), 2);
        assert!(matches!(
            authors.fields["id"].field_type,
            FieldType::Known(KnownType::Integer)
        ));
        assert!(matches!(
            authors.fields["name"].field_type,
            FieldType::Known(KnownType::String)
        ));
        // The no-secrets posture: raw meta maps never ride the conversion.
        assert!(authors.meta.is_none());
        // An o2m-style row with an unresolved one-side maps to None (the
        // emitter skips it) rather than an empty-string target it would
        // refuse.
        assert!(
            overview
                .relations
                .first()
                .expect("relation row")
                .related_collection
                .is_none()
        );
    }

    #[test]
    fn governance_cells_read_as_ids_and_missing_cells_are_none() {
        let row: RowMap = serde_json::from_value(json!({
            "id": "policy-admin",
            // Integer ids (sqlite AUTOINCREMENT) read as decimal text.
            "numeric_id": 7,
            "null_id": null
        }))
        .expect("row map");
        assert_eq!(
            governance_string(&row, "id").as_deref(),
            Some("policy-admin")
        );
        assert_eq!(governance_string(&row, "numeric_id").as_deref(), Some("7"));
        assert_eq!(governance_string(&row, "null_id"), None);
        assert_eq!(governance_string(&row, "absent"), None);
    }
}
