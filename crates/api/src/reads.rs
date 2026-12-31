//! Schema + identity read rungs (2026-12-25): `GET /collections`,
//! `/fields`, `/relations`, `/users`, `/roles`, `/policies`,
//! `/permissions`, `/access` wired in the binary.
//!
//! Privilege posture (Node 11.17.4 oracle, loopback differential in
//! the rung pack): admin reads everything; app-access reads are
//! permission-filtered subsets (12 app system collections, own
//! user/role); plain non-admin and anonymous refuse typed
//! `FORBIDDEN` with fork reason bytes, except `GET /users/me`
//! (any authenticated, field subset by privilege; anon 401).
//! Policies/permissions/access are admin-only. Custom permission
//! rows widening non-admin reads beyond app-access defaults ride
//! the system-collection permission-gate integration — recorded
//! divergence, never silently granted here.
//!
//! Shaping: raw meta/identity rows shaped by registry field type
//! (boolean/json/csv), passwords masked, `tfa_secret` never served,
//! roles/policies carry their joined id arrays.

use crate::items::error_response;
use crate::state::AppState;
use crate::translate::translate_db_error;
use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use directus_core::error::DirectusError;
use directus_db::{Dialect, Sql, SqlDialect};
use directus_permissions::Accountability;
use serde_json::{Map, Value};

fn forbidden() -> DirectusError {
    DirectusError::Forbidden { reason: None }
}

/// App-access system collections the fork's synthesized app
/// permissions expose (oracle: 12 of 31 collections).
const APP_COLLECTIONS: &[&str] = &[
    "directus_activity",
    "directus_collections",
    "directus_comments",
    "directus_fields",
    "directus_presets",
    "directus_relations",
    "directus_roles",
    "directus_settings",
    "directus_users",
    "directus_notifications",
    "directus_shares",
    "directus_translations",
];

fn forbidden_collection(collection: &str) -> DirectusError {
    DirectusError::Forbidden {
        reason: Some(format!(
            "You don't have permission to access collection \"{collection}\" or it does not exist. Queried in root."
        )),
    }
}

fn forbidden_read(collection: &str) -> DirectusError {
    DirectusError::Forbidden {
        reason: Some(format!(
            "You don't have permission to perform \"read\" for collection \"{collection}\" or it does not exist."
        )),
    }
}

fn require_admin_or_app(accountability: &Accountability, table: &str) -> Result<(), DirectusError> {
    if accountability.admin || accountability.app {
        Ok(())
    } else {
        Err(forbidden_collection(table))
    }
}

fn data_response(data: Value) -> Response {
    Json(serde_json::json!({ "data": data })).into_response()
}

async fn fetch_all(
    state: &AppState,
    table: &str,
) -> Result<Vec<Map<String, Value>>, DirectusError> {
    let quoted = state.db.dialect().quote_identifier(table);
    state
        .db
        .fetch_rows(&Sql::raw(format!("SELECT * FROM {quoted}")))
        .await
        .map_err(translate_db_error)
}

async fn fetch_where(
    state: &AppState,
    table: &str,
    column: &str,
    value: &str,
) -> Result<Vec<Map<String, Value>>, DirectusError> {
    let dialect = state.db.dialect();
    // Postgres uuid columns refuse text binds; compare as text.
    let cast = if matches!(
        dialect,
        directus_db::Dialect::Postgres | directus_db::Dialect::CockroachDb
    ) {
        "::text"
    } else {
        ""
    };
    let mut sql = Sql::raw(format!(
        "SELECT * FROM {} WHERE {}{} = ?",
        dialect.quote_identifier(table),
        dialect.quote_identifier(column),
        cast
    ));
    sql.binds.push(Value::String(value.to_owned()));
    state.db.fetch_rows(&sql).await.map_err(translate_db_error)
}

/// N+1 fix (2026-12-26): group preloaded rows by a string key column,
/// collecting `value_column` values in row order. List handlers preload
/// the joined table once (`fetch_all`) and shape from this map instead
/// of one `fetch_where` per row.
fn group_ids(
    rows: &[Map<String, Value>],
    key_column: &str,
    value_column: &str,
) -> std::collections::HashMap<String, Vec<Value>> {
    let mut out: std::collections::HashMap<String, Vec<Value>> = std::collections::HashMap::new();
    for row in rows {
        if let (Some(key), Some(value)) = (
            row.get(key_column).and_then(Value::as_str),
            row.get(value_column),
        ) {
            out.entry(key.to_owned()).or_default().push(value.clone());
        }
    }
    out
}

fn ids_of(rows: &[Map<String, Value>], value_column: &str) -> Vec<Value> {
    rows.iter()
        .filter_map(|r| r.get(value_column).cloned())
        .collect()
}

/// Shape a raw row by registry field type: boolean columns render
/// booleans, json columns parse, csv columns split. Keys keep
/// registry field order, then any extra row keys.
pub(crate) fn shape_row(state: &AppState, table: &str, row: Map<String, Value>) -> Value {
    let (registry, _) = state.schema.schema();
    let mut keys = registry
        .collection(table)
        .map(|t| t.field_order.clone())
        .unwrap_or_default();
    for key in row.keys() {
        if !keys.contains(key) {
            keys.push(key.clone());
        }
    }
    let mut shaped = Map::new();
    for key in keys {
        let Some(mut value) = row.get(&key).cloned() else {
            continue;
        };
        let field = registry.collection(table).and_then(|t| t.fields.get(&key));
        match field.map(|f| f.r#type.as_str()) {
            Some("boolean") => {
                if let Some(n) = value.as_i64() {
                    value = Value::Bool(n != 0);
                }
            }
            Some("json") => {
                if let Value::String(text) = &value
                    && let Ok(parsed) = serde_json::from_str::<Value>(text)
                {
                    value = parsed;
                }
            }
            Some("csv") => {
                if let Value::String(text) = &value {
                    value = if text.is_empty() {
                        Value::Array(Vec::new())
                    } else {
                        Value::Array(
                            text.split(',')
                                .map(|s| Value::String(s.to_owned()))
                                .collect(),
                        )
                    };
                }
            }
            _ => {}
        }
        // cast-csv system specials the registry may type as string.
        if ((table == "directus_fields" && key == "special")
            || (table == "directus_permissions" && key == "fields"))
            && let Value::String(text) = &value
        {
            value = if text.is_empty() {
                Value::Null
            } else {
                Value::Array(
                    text.split(',')
                        .map(|s| Value::String(s.to_owned()))
                        .collect(),
                )
            };
        }
        shaped.insert(key, value);
    }
    Value::Object(shaped)
}

fn bool_or(row: &Map<String, Value>, key: &str, default: bool) -> Value {
    match row.get(key) {
        Some(Value::Bool(b)) => Value::Bool(*b),
        Some(Value::Number(n)) => Value::Bool(n.as_i64() != Some(0)),
        Some(Value::String(s)) => Value::Bool(s == "true" || s == "1"),
        _ => Value::Bool(default),
    }
}

fn get_or_null(row: &Map<String, Value>, key: &str) -> Value {
    row.get(key).cloned().unwrap_or(Value::Null)
}

/// Collection meta with fork defaults (oracle shape): every key
/// present, defaults filled where the meta row is sparse/absent.
fn collection_meta(
    name: &str,
    row: Option<&Map<String, Value>>,
    system: Option<&directus_schema::system_data::SystemCollectionRow>,
) -> Value {
    let empty = Map::new();
    let row = row.unwrap_or(&empty);
    if let Some(system) = system {
        // Oracle system meta: 9-12 keys, system:true, yaml values.
        let mut meta = Map::new();
        meta.insert("collection".into(), Value::String(name.to_owned()));
        meta.insert("hidden".into(), bool_or(row, "hidden", false));
        meta.insert("singleton".into(), Value::Bool(system.singleton));
        meta.insert("icon".into(), get_or_null(row, "icon"));
        meta.insert(
            "note".into(),
            system
                .note
                .map(|n| Value::String(n.to_owned()))
                .unwrap_or_else(|| get_or_null(row, "note")),
        );
        meta.insert("translations".into(), get_or_null(row, "translations"));
        meta.insert(
            "display_template".into(),
            get_or_null(row, "display_template"),
        );
        meta.insert(
            "accountability".into(),
            system
                .accountability
                .map(|a| Value::String(a.to_owned()))
                .unwrap_or_else(|| {
                    // System rows default accountability all in oracle
                    // except yaml null overrides already in system row.
                    Value::String("all".into())
                }),
        );
        if let Some(sort_field) = system.sort_field {
            meta.insert("sort_field".into(), Value::String(sort_field.to_owned()));
        }
        for key in ["archive_field", "archive_value", "unarchive_value"] {
            if row.get(key).is_some_and(|v| !v.is_null()) {
                meta.insert(key.into(), row[key].clone());
            }
        }
        meta.insert("system".into(), Value::Bool(true));
        return Value::Object(meta);
    }
    let mut meta = Map::new();
    meta.insert("collection".into(), Value::String(name.to_owned()));
    meta.insert("icon".into(), get_or_null(row, "icon"));
    meta.insert(
        "note".into(),
        match row.get("note") {
            Some(v) if !v.is_null() => v.clone(),
            _ => system
                .and_then(|s| s.note)
                .map(|n| Value::String(n.to_owned()))
                .unwrap_or(Value::Null),
        },
    );
    meta.insert(
        "display_template".into(),
        get_or_null(row, "display_template"),
    );
    meta.insert("hidden".into(), bool_or(row, "hidden", system.is_some()));
    meta.insert(
        "singleton".into(),
        match row.get("singleton") {
            Some(_) => bool_or(row, "singleton", false),
            None => Value::Bool(system.is_some_and(|s| s.singleton)),
        },
    );
    meta.insert("translations".into(), get_or_null(row, "translations"));
    meta.insert("archive_field".into(), get_or_null(row, "archive_field"));
    meta.insert(
        "archive_app_filter".into(),
        bool_or(row, "archive_app_filter", true),
    );
    meta.insert("archive_value".into(), get_or_null(row, "archive_value"));
    meta.insert(
        "unarchive_value".into(),
        get_or_null(row, "unarchive_value"),
    );
    meta.insert(
        "sort_field".into(),
        match row.get("sort_field") {
            Some(v) if !v.is_null() => v.clone(),
            _ => system
                .and_then(|s| s.sort_field)
                .map(|s| Value::String(s.to_owned()))
                .unwrap_or(Value::Null),
        },
    );
    meta.insert(
        "accountability".into(),
        match row.get("accountability") {
            Some(v) if !v.is_null() => v.clone(),
            _ => match system {
                Some(s) => s
                    .accountability
                    .map(|a| Value::String(a.to_owned()))
                    .unwrap_or(Value::Null),
                None => Value::String("all".into()),
            },
        },
    );
    meta.insert("color".into(), get_or_null(row, "color"));
    meta.insert(
        "item_duplication_fields".into(),
        get_or_null(row, "item_duplication_fields"),
    );
    meta.insert("sort".into(), get_or_null(row, "sort"));
    meta.insert("group".into(), get_or_null(row, "group"));
    meta.insert(
        "collapse".into(),
        match row.get("collapse") {
            Some(v) if !v.is_null() => v.clone(),
            _ => Value::String("open".into()),
        },
    );
    meta.insert("preview_url".into(), get_or_null(row, "preview_url"));
    meta.insert("versioning".into(), bool_or(row, "versioning", false));
    // Preserve any extra meta keys the row carries (status etc.).
    for (k, v) in row {
        if !meta.contains_key(k) && k != "collection" {
            meta.insert(k.clone(), v.clone());
        }
    }
    Value::Object(meta)
}

/// N+1 fix (2026-12-26): one `sqlite_master` query for every table's
/// CREATE sql, instead of one query per collection in `GET /collections`.
/// Non-SQLite dialects carry name only in this rung (ledgered divergence),
/// so the map stays empty there.
async fn collection_schemas(state: &AppState) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    if state.db.dialect() == Dialect::Sqlite {
        let sql = Sql::raw("SELECT name, sql FROM sqlite_master WHERE type = 'table'");
        if let Ok(rows) = state.db.fetch_rows(&sql).await {
            for row in rows {
                if let (Some(name), Some(text)) = (
                    row.get("name").and_then(Value::as_str),
                    row.get("sql").and_then(Value::as_str),
                ) {
                    out.insert(name.to_owned(), text.to_owned());
                }
            }
        }
    }
    out
}

fn collection_schema(
    state: &AppState,
    name: &str,
    schemas: &std::collections::HashMap<String, String>,
) -> Value {
    if state.db.dialect() == Dialect::Sqlite {
        return match schemas.get(name) {
            Some(text) => serde_json::json!({ "name": name, "sql": text }),
            None => Value::Null,
        };
    }
    serde_json::json!({ "name": name })
}

fn collection_record(
    state: &AppState,
    name: &str,
    meta_row: Option<&Map<String, Value>>,
    schemas: &std::collections::HashMap<String, String>,
) -> Value {
    let system = directus_schema::system_data::system_collection_rows()
        .iter()
        .find(|s| s.collection == name);
    serde_json::json!({
        "collection": name,
        "meta": collection_meta(name, meta_row, system),
        "schema": collection_schema(state, name, schemas),
    })
}

/// `GET /collections` — admin only.
pub async fn collections_many(
    State(state): State<AppState>,
    accountability: crate::items::Accountable,
) -> Response {
    match collections_many_inner(&state, &accountability.0).await {
        Ok(data) => data_response(data),
        Err(e) => error_response(&e),
    }
}

async fn collections_many_inner(
    state: &AppState,
    accountability: &Accountability,
) -> Result<Value, DirectusError> {
    require_admin_or_app(accountability, "directus_collections")?;
    let (registry, _) = state.schema.schema();
    let meta_rows = fetch_all(state, "directus_collections")
        .await
        .unwrap_or_default();
    let mut names: Vec<String> = registry
        .collections
        .keys()
        .filter(|n| accountability.admin || APP_COLLECTIONS.contains(&n.as_str()))
        .cloned()
        .collect();
    // Meta-only collections (folders) ride along.
    for row in &meta_rows {
        if let Some(name) = row.get("collection").and_then(Value::as_str)
            && accountability.admin
            && !names.iter().any(|n| n == name)
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    let schemas = collection_schemas(state).await;
    let mut out = Vec::new();
    for name in &names {
        let row = meta_rows
            .iter()
            .find(|r| r.get("collection").and_then(Value::as_str) == Some(name.as_str()));
        out.push(collection_record(state, name, row, &schemas));
    }
    Ok(Value::Array(out))
}

/// `GET /collections/{collection}` — admin only; unknown refuses
/// typed FORBIDDEN (fork empty-filter arm), never an existence oracle
/// beyond admin.
/// `GET /collections/{collection}`.
pub async fn collections_one(
    Path(collection): Path<String>,
    State(state): State<AppState>,
    accountability: crate::items::Accountable,
) -> Response {
    let inner = async {
        let (registry, _) = state.schema.schema();
        let rows = fetch_where(&state, "directus_collections", "collection", &collection)
            .await
            .unwrap_or_default();
        let exists = registry.collection(&collection).is_some() || !rows.is_empty();
        if !exists {
            return Err(if accountability.0.admin {
                forbidden()
            } else {
                forbidden_read(&collection)
            });
        }
        if !accountability.0.admin
            && !(accountability.0.app && APP_COLLECTIONS.contains(&collection.as_str()))
        {
            return Err(forbidden_read(&collection));
        }
        Ok(collection_record(
            &state,
            &collection,
            rows.first(),
            &collection_schemas(&state).await,
        ))
    };
    match inner.await {
        Ok(data) => data_response(data),
        Err(e) => error_response(&e),
    }
}

fn field_record(
    state: &AppState,
    collection: &str,
    field_name: &str,
    meta_row: Option<&Map<String, Value>>,
) -> Option<Value> {
    let (registry, _) = state.schema.schema();
    let coll = registry.collection(collection)?;
    let field = coll.fields.get(field_name)?;
    let meta = match meta_row {
        Some(row) => {
            let mut shaped = match shape_row(state, "directus_fields", row.clone()) {
                Value::Object(m) => m,
                _ => Map::new(),
            };
            // Fork field-meta defaults (oracle 20-key shape).
            for (key, default) in [
                ("special", Value::Null),
                ("interface", Value::Null),
                ("options", Value::Null),
                ("display", Value::Null),
                ("display_options", Value::Null),
                ("readonly", Value::Bool(false)),
                ("hidden", Value::Bool(false)),
                ("sort", Value::Null),
                ("width", Value::String("full".into())),
                ("translations", Value::Null),
                ("note", Value::Null),
                ("conditions", Value::Null),
                ("required", Value::Bool(false)),
                ("group", Value::Null),
                ("validation", Value::Null),
                ("validation_message", Value::Null),
                ("searchable", Value::Bool(field.searchable)),
            ] {
                shaped.entry(key.to_owned()).or_insert(default);
            }
            Value::Object(shaped)
        }
        None => serde_json::json!({
            "system": directus_schema::system_data::is_system_collection(collection),
            "collection": collection,
            "field": field_name,
        }),
    };
    let raw_type = field.db_type.clone().unwrap_or_default().to_lowercase();
    let (data_type, max_length) = match raw_type.split_once('(') {
        Some((base, rest)) => (
            base.trim().to_owned(),
            rest.trim_end_matches(')')
                .trim()
                .parse::<i64>()
                .map(Value::from)
                .unwrap_or(Value::Null),
        ),
        None => (raw_type, Value::Null),
    };
    let fk = registry
        .relations
        .iter()
        .find(|r| r.collection == collection && r.field == field_name);
    let schema = if field.alias {
        Value::Null
    } else {
        serde_json::json!({
            "name": field_name,
            "table": collection,
            "data_type": data_type.clone(),
            "default_value": field.default_value,
            "max_length": max_length,
            "numeric_precision": Value::Null,
            "numeric_scale": Value::Null,
            "is_generated": field.generated,
            "generation_expression": Value::Null,
            "is_nullable": field.nullable,
            "is_unique": false,
            "is_indexed": false,
            "is_primary_key": coll.primary == field_name,
            "has_auto_increment": coll.primary == field_name && data_type == "integer",
            "foreign_key_column": fk.map(|_| Value::String("id".into())).unwrap_or(Value::Null),
            "foreign_key_table": fk.map(|r| Value::String(r.related_collection.clone())).unwrap_or(Value::Null),
        })
    };
    Some(serde_json::json!({
        "collection": collection,
        "field": field_name,
        "type": field.r#type,
        "schema": schema,
        "meta": meta,
    }))
}

async fn fields_inner(
    state: &AppState,
    accountability: &Accountability,
    only_collection: Option<&str>,
    only_field: Option<&str>,
) -> Result<Value, DirectusError> {
    let (registry, _) = state.schema.schema();
    if let Some(c) = only_collection {
        if registry.collection(c).is_none() {
            return Err(forbidden_collection(c));
        }
        if !accountability.admin {
            if accountability.app && APP_COLLECTIONS.contains(&c) {
                // app reads app-system fields
            } else if accountability.app {
                return Err(if only_field.is_some() {
                    forbidden_read(c)
                } else {
                    forbidden()
                });
            } else if only_field.is_some() {
                return Err(forbidden_read(c));
            } else {
                return Err(forbidden_read("directus_fields"));
            }
        }
    } else {
        if !accountability.admin && !accountability.app {
            return Err(forbidden_read("directus_fields"));
        }
    }
    let meta_rows = fetch_all(state, "directus_fields")
        .await
        .unwrap_or_default();
    let mut out = Vec::new();
    for (name, coll) in &registry.collections {
        if only_collection.is_some_and(|c| c != name) {
            continue;
        }
        if !accountability.admin && !APP_COLLECTIONS.contains(&name.as_str()) {
            continue;
        }
        for field_name in &coll.field_order {
            if only_field.is_some_and(|f| f != field_name) {
                continue;
            }
            let row = meta_rows.iter().find(|r| {
                r.get("collection").and_then(Value::as_str) == Some(name.as_str())
                    && r.get("field").and_then(Value::as_str) == Some(field_name.as_str())
            });
            if let Some(rec) = field_record(state, name, field_name, row) {
                out.push(rec);
            }
        }
        // Alias fields not in physical order.
        for field_name in coll.fields.keys() {
            if coll.field_order.contains(field_name) {
                continue;
            }
            if only_field.is_some_and(|f| f != field_name) {
                continue;
            }
            let row = meta_rows.iter().find(|r| {
                r.get("collection").and_then(Value::as_str) == Some(name.as_str())
                    && r.get("field").and_then(Value::as_str) == Some(field_name.as_str())
            });
            if let Some(rec) = field_record(state, name, field_name, row) {
                out.push(rec);
            }
        }
    }
    if only_field.is_some() {
        return out.into_iter().next().ok_or_else(forbidden);
    }
    Ok(Value::Array(out))
}

/// `GET /fields`.
pub async fn fields_many(
    State(state): State<AppState>,
    accountability: crate::items::Accountable,
) -> Response {
    match fields_inner(&state, &accountability.0, None, None).await {
        Ok(data) => data_response(data),
        Err(e) => error_response(&e),
    }
}

/// `GET /fields/{collection}`.
pub async fn fields_for_collection(
    Path(collection): Path<String>,
    State(state): State<AppState>,
    accountability: crate::items::Accountable,
) -> Response {
    match fields_inner(&state, &accountability.0, Some(&collection), None).await {
        Ok(data) => data_response(data),
        Err(e) => error_response(&e),
    }
}

/// `GET /fields/{collection}/{field}`.
pub async fn fields_one(
    Path((collection, field)): Path<(String, String)>,
    State(state): State<AppState>,
    accountability: crate::items::Accountable,
) -> Response {
    match fields_inner(&state, &accountability.0, Some(&collection), Some(&field)).await {
        Ok(data) => data_response(data),
        Err(e) => error_response(&e),
    }
}

fn relation_record(state: &AppState, row: &Map<String, Value>) -> Value {
    let many_collection = row
        .get("many_collection")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let many_field = row
        .get("many_field")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let one_collection = row.get("one_collection").cloned().unwrap_or(Value::Null);
    serde_json::json!({
        "collection": many_collection,
        "field": many_field,
        "related_collection": one_collection.clone(),
        "schema": {
            "table": many_collection,
            "column": many_field,
            "foreign_key_table": one_collection,
            "foreign_key_column": "id",
            "on_update": "NO ACTION",
            "on_delete": "SET NULL",
            "constraint_name": Value::Null,
        },
        "meta": relation_meta(state, row),
    })
}

fn relation_meta(state: &AppState, row: &Map<String, Value>) -> Value {
    let mut meta = match shape_row(state, "directus_relations", row.clone()) {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    for key in [
        "one_collection_field",
        "one_allowed_collections",
        "junction_field",
        "sort_field",
    ] {
        meta.entry(key.to_owned()).or_insert(Value::Null);
    }
    meta.entry("one_deselect_action".to_owned())
        .or_insert(Value::String("nullify".into()));
    Value::Object(meta)
}

async fn relations_inner(
    state: &AppState,
    accountability: &Accountability,
    only_collection: Option<&str>,
    only_field: Option<&str>,
) -> Result<Value, DirectusError> {
    if !accountability.admin && !accountability.app {
        return Err(forbidden_read("directus_relations"));
    }
    let rows = fetch_all(state, "directus_relations")
        .await
        .unwrap_or_default();
    let mut out = Vec::new();
    for row in &rows {
        if !accountability.admin
            && !row
                .get("many_collection")
                .and_then(Value::as_str)
                .is_some_and(|c| APP_COLLECTIONS.contains(&c))
        {
            continue;
        }
        if only_collection
            .is_some_and(|c| row.get("many_collection").and_then(Value::as_str) != Some(c))
        {
            continue;
        }
        if only_field.is_some_and(|f| row.get("many_field").and_then(Value::as_str) != Some(f)) {
            continue;
        }
        out.push(relation_record(state, row));
    }
    if only_field.is_some() {
        return out.into_iter().next().ok_or_else(forbidden);
    }
    Ok(Value::Array(out))
}

/// `GET /relations`.
pub async fn relations_many(
    State(state): State<AppState>,
    accountability: crate::items::Accountable,
) -> Response {
    match relations_inner(&state, &accountability.0, None, None).await {
        Ok(data) => data_response(data),
        Err(e) => error_response(&e),
    }
}

/// `GET /relations/{collection}`.
pub async fn relations_for_collection(
    Path(collection): Path<String>,
    State(state): State<AppState>,
    accountability: crate::items::Accountable,
) -> Response {
    match relations_inner(&state, &accountability.0, Some(&collection), None).await {
        Ok(data) => data_response(data),
        Err(e) => error_response(&e),
    }
}

/// `GET /relations/{collection}/{field}`.
pub async fn relations_one(
    Path((collection, field)): Path<(String, String)>,
    State(state): State<AppState>,
    accountability: crate::items::Accountable,
) -> Response {
    match relations_inner(&state, &accountability.0, Some(&collection), Some(&field)).await {
        Ok(data) => data_response(data),
        Err(e) => error_response(&e),
    }
}

// ── identity ────────────────────────────────────────────────────────

async fn user_policies(state: &AppState, user_id: &str) -> Vec<Value> {
    let rows = fetch_where(state, "directus_access", "user", user_id)
        .await
        .unwrap_or_default();
    ids_of(&rows, "policy")
}

/// `policies` is preloaded by the caller (N+1 fix 2026-12-26: list
/// handlers group one `directus_access` fetch; single reads use
/// [`user_policies`]).
fn shape_user(state: &AppState, row: Map<String, Value>, policies: Vec<Value>) -> Value {
    let mut shaped = match shape_row(state, "directus_users", row) {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    // Secrets never ride a read: password masked fork-style,
    // tfa_secret and auth_data nulled.
    if shaped.contains_key("password") {
        shaped.insert("password".into(), Value::String("**********".into()));
    }
    if shaped.contains_key("tfa_secret") {
        shaped.insert("tfa_secret".into(), Value::Null);
    }
    if shaped.contains_key("auth_data") {
        shaped.insert("auth_data".into(), Value::Null);
    }
    shaped.insert("policies".into(), Value::Array(policies));
    Value::Object(shaped)
}

/// App-access user field subset + order (oracle /users + /users/me).
const APP_USER_KEYS: &[&str] = &[
    "id",
    "first_name",
    "last_name",
    "last_page",
    "email",
    "password",
    "location",
    "title",
    "description",
    "tags",
    "provider",
    "avatar",
    "language",
    "appearance",
    "theme_light",
    "theme_dark",
    "tfa_secret",
    "status",
    "role",
];

fn subset_user(full: Value) -> Value {
    let Value::Object(map) = full else {
        return full;
    };
    let mut out = Map::new();
    for key in APP_USER_KEYS {
        out.insert(
            (*key).to_owned(),
            map.get(*key).cloned().unwrap_or(Value::Null),
        );
    }
    if out.get("password").is_some_and(|v| !v.is_null()) {
        out.insert("password".into(), Value::String("**********".into()));
    }
    Value::Object(out)
}

/// `GET /users` — admin all, app self-only subset, else 403.
pub async fn users_many(
    State(state): State<AppState>,
    accountability: crate::items::Accountable,
) -> Response {
    let inner = async {
        require_admin_or_app(&accountability.0, "directus_users")?;
        let rows = fetch_all(&state, "directus_users").await?;
        let access = fetch_all(&state, "directus_access")
            .await
            .unwrap_or_default();
        let policies_by_user = group_ids(&access, "user", "policy");
        let mut out = Vec::new();
        for row in rows {
            if !accountability.0.admin
                && row.get("id").and_then(Value::as_str) != accountability.0.user.as_deref()
            {
                continue;
            }
            let policies = row
                .get("id")
                .and_then(Value::as_str)
                .and_then(|id| policies_by_user.get(id).cloned())
                .unwrap_or_default();
            let shaped = shape_user(&state, row, policies);
            out.push(if accountability.0.admin {
                shaped
            } else {
                subset_user(shaped)
            });
        }
        Ok::<_, DirectusError>(Value::Array(out))
    };
    match inner.await {
        Ok(data) => data_response(data),
        Err(e) => error_response(&e),
    }
}

/// `GET /users/me`.
pub async fn users_me(
    State(state): State<AppState>,
    accountability: crate::items::Accountable,
) -> Response {
    let inner = async {
        let Some(user_id) = accountability.0.user.clone() else {
            return Err(DirectusError::InvalidCredentials);
        };
        let rows = fetch_where(&state, "directus_users", "id", &user_id).await?;
        let row = rows.into_iter().next().ok_or_else(forbidden)?;
        if accountability.0.admin {
            Ok::<_, DirectusError>(shape_user(
                &state,
                row,
                user_policies(&state, &user_id).await,
            ))
        } else if accountability.0.app {
            Ok(subset_user(shape_user(
                &state,
                row,
                user_policies(&state, &user_id).await,
            )))
        } else {
            Ok(serde_json::json!({ "id": user_id }))
        }
    };
    match inner.await {
        Ok(data) => data_response(data),
        Err(e) => error_response(&e),
    }
}

/// `GET /users/{id}` — admin only.
pub async fn users_one(
    Path(id): Path<String>,
    State(state): State<AppState>,
    accountability: crate::items::Accountable,
) -> Response {
    // Admin, or the user themselves (own-row read).
    let inner = async {
        if !accountability.0.admin {
            return Err(if accountability.0.app {
                forbidden()
            } else {
                forbidden_collection("directus_users")
            });
        }
        let rows = fetch_where(&state, "directus_users", "id", &id).await?;
        let row = rows.into_iter().next().ok_or_else(forbidden)?;
        Ok::<_, DirectusError>(shape_user(&state, row, user_policies(&state, &id).await))
    };
    match inner.await {
        Ok(data) => data_response(data),
        Err(e) => error_response(&e),
    }
}

/// `access_ids`/`user_ids` preloaded by caller (N+1 fix 2026-12-26).
fn shape_role(
    state: &AppState,
    row: Map<String, Value>,
    all_roles: &[Map<String, Value>],
    include_policies: bool,
    access_ids: Vec<Value>,
    user_ids: Vec<Value>,
) -> Value {
    let id = row
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let mut shaped = match shape_row(state, "directus_roles", row) {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    let children: Vec<Value> = all_roles
        .iter()
        .filter(|r| r.get("parent").and_then(Value::as_str) == Some(id.as_str()))
        .filter_map(|r| r.get("id").cloned())
        .collect();
    // Oracle quirk: roles.policies carries directus_access row ids.
    let policies: Vec<Value> = access_ids;
    shaped.insert("children".into(), Value::Array(children));
    if include_policies {
        shaped.insert("policies".into(), Value::Array(policies));
    }
    shaped.insert("users".into(), Value::Array(user_ids));
    Value::Object(shaped)
}

/// `GET /roles`.
pub async fn roles_many(
    State(state): State<AppState>,
    accountability: crate::items::Accountable,
) -> Response {
    let inner = async {
        require_admin_or_app(&accountability.0, "directus_roles")?;
        let rows = fetch_all(&state, "directus_roles").await?;
        let access = fetch_all(&state, "directus_access")
            .await
            .unwrap_or_default();
        let users = fetch_all(&state, "directus_users")
            .await
            .unwrap_or_default();
        let access_by_role = group_ids(&access, "role", "id");
        let users_by_role = group_ids(&users, "role", "id");
        let mut out = Vec::new();
        for row in &rows {
            let id = row.get("id").and_then(Value::as_str).unwrap_or_default();
            if !accountability.0.admin
                && accountability.0.role.as_deref() != Some(id)
                && !accountability.0.roles.iter().any(|r| r == id)
            {
                continue;
            }
            out.push(shape_role(
                &state,
                row.clone(),
                &rows,
                accountability.0.admin,
                access_by_role.get(id).cloned().unwrap_or_default(),
                users_by_role.get(id).cloned().unwrap_or_default(),
            ));
        }
        Ok::<_, DirectusError>(Value::Array(out))
    };
    match inner.await {
        Ok(data) => data_response(data),
        Err(e) => error_response(&e),
    }
}

/// `GET /roles/{id}`.
pub async fn roles_one(
    Path(id): Path<String>,
    State(state): State<AppState>,
    accountability: crate::items::Accountable,
) -> Response {
    let inner = async {
        if !accountability.0.admin && !accountability.0.app {
            return Err(forbidden_collection("directus_roles"));
        }
        if !accountability.0.admin
            && accountability.0.role.as_deref() != Some(id.as_str())
            && !accountability.0.roles.iter().any(|r| r == &id)
        {
            return Err(forbidden());
        }
        let rows = fetch_all(&state, "directus_roles").await?;
        let row = rows
            .iter()
            .find(|r| r.get("id").and_then(Value::as_str) == Some(id.as_str()))
            .cloned()
            .ok_or_else(forbidden)?;
        let access = fetch_where(&state, "directus_access", "role", &id)
            .await
            .unwrap_or_default();
        let users = fetch_where(&state, "directus_users", "role", &id)
            .await
            .unwrap_or_default();
        Ok::<_, DirectusError>(shape_role(
            &state,
            row,
            &rows,
            accountability.0.admin,
            ids_of(&access, "id"),
            ids_of(&users, "id"),
        ))
    };
    match inner.await {
        Ok(data) => data_response(data),
        Err(e) => error_response(&e),
    }
}

/// `access_ids`/`permission_ids` preloaded by caller (N+1 fix 2026-12-26).
fn shape_policy(
    state: &AppState,
    row: Map<String, Value>,
    access_ids: Vec<Value>,
    permission_ids: Vec<Value>,
) -> Value {
    let mut shaped = match shape_row(state, "directus_policies", row) {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    // Oracle quirk: policies.users AND policies.roles both carry
    // every directus_access row id for the policy.
    let users: Vec<Value> = access_ids;
    let roles = users.clone();
    shaped.insert("users".into(), Value::Array(users));
    shaped.insert("roles".into(), Value::Array(roles));
    shaped.insert("permissions".into(), Value::Array(permission_ids));
    Value::Object(shaped)
}

/// `GET /policies` — admin only.
pub async fn policies_many(
    State(state): State<AppState>,
    accountability: crate::items::Accountable,
) -> Response {
    let inner = async {
        if !accountability.0.admin {
            return Err(forbidden_collection("directus_policies"));
        }
        let rows = fetch_all(&state, "directus_policies").await?;
        let access = fetch_all(&state, "directus_access")
            .await
            .unwrap_or_default();
        let permissions = fetch_all(&state, "directus_permissions")
            .await
            .unwrap_or_default();
        let access_by_policy = group_ids(&access, "policy", "id");
        let permissions_by_policy = group_ids(&permissions, "policy", "id");
        let mut out = Vec::new();
        for row in rows {
            let id = row
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            out.push(shape_policy(
                &state,
                row,
                access_by_policy.get(&id).cloned().unwrap_or_default(),
                permissions_by_policy.get(&id).cloned().unwrap_or_default(),
            ));
        }
        Ok::<_, DirectusError>(Value::Array(out))
    };
    match inner.await {
        Ok(data) => data_response(data),
        Err(e) => error_response(&e),
    }
}

/// `GET /policies/{id}` — admin only.
pub async fn policies_one(
    Path(id): Path<String>,
    State(state): State<AppState>,
    accountability: crate::items::Accountable,
) -> Response {
    let inner = async {
        if !accountability.0.admin {
            return Err(forbidden_collection("directus_policies"));
        }
        let rows = fetch_where(&state, "directus_policies", "id", &id).await?;
        let row = rows.into_iter().next().ok_or_else(forbidden)?;
        let access = fetch_where(&state, "directus_access", "policy", &id)
            .await
            .unwrap_or_default();
        let permissions = fetch_where(&state, "directus_permissions", "policy", &id)
            .await
            .unwrap_or_default();
        Ok::<_, DirectusError>(shape_policy(
            &state,
            row,
            ids_of(&access, "id"),
            ids_of(&permissions, "id"),
        ))
    };
    match inner.await {
        Ok(data) => data_response(data),
        Err(e) => error_response(&e),
    }
}

const SYSTEM_PERMISSIONS_JSON: &str = r#"[{"policy": null, "permissions": {}, "validation": {"comment": {"_nnull": true}}, "presets": null, "fields": ["*"], "system": true, "collection": "directus_comments", "action": "create"}, {"policy": null, "permissions": {}, "validation": {"user": {"_eq": "$CURRENT_USER"}}, "presets": null, "fields": ["*"], "system": true, "collection": "directus_presets", "action": "create"}, {"policy": null, "permissions": {}, "validation": null, "presets": null, "fields": ["*"], "system": true, "collection": "directus_comments", "action": "delete"}, {"policy": null, "permissions": {"user": {"_eq": "$CURRENT_USER"}}, "validation": null, "presets": null, "fields": ["*"], "system": true, "collection": "directus_presets", "action": "delete"}, {"policy": null, "permissions": {"user": {"_eq": "$CURRENT_USER"}}, "validation": null, "presets": null, "fields": ["*"], "system": true, "collection": "directus_activity", "action": "read"}, {"policy": null, "permissions": {}, "validation": null, "presets": null, "fields": ["*"], "system": true, "collection": "directus_collections", "action": "read"}, {"policy": null, "permissions": {}, "validation": null, "presets": null, "fields": ["*"], "system": true, "collection": "directus_comments", "action": "read"}, {"policy": null, "permissions": {}, "validation": null, "presets": null, "fields": ["*"], "system": true, "collection": "directus_fields", "action": "read"}, {"policy": null, "permissions": {"recipient": {"_eq": "$CURRENT_USER"}}, "validation": null, "presets": null, "fields": ["*"], "system": true, "collection": "directus_notifications", "action": "read"}, {"policy": null, "permissions": {"_or": [{"_and": [{"role": {"_eq": "$CURRENT_ROLE"}}, {"user": {"_null": true}}]}, {"_and": [{"role": {"_null": true}}, {"user": {"_null": true}}]}, {"user": {"_eq": "$CURRENT_USER"}}]}, "validation": null, "presets": null, "fields": ["*"], "system": true, "collection": "directus_presets", "action": "read"}, {"policy": null, "permissions": {}, "validation": null, "presets": null, "fields": ["*"], "system": true, "collection": "directus_relations", "action": "read"}, {"policy": null, "permissions": {"id": {"_in": "$CURRENT_ROLES"}}, "validation": null, "presets": null, "fields": ["*"], "system": true, "collection": "directus_roles", "action": "read"}, {"policy": null, "permissions": {}, "validation": null, "presets": null, "fields": ["*"], "system": true, "collection": "directus_settings", "action": "read"}, {"policy": null, "permissions": {}, "validation": null, "presets": null, "fields": ["*"], "system": true, "collection": "directus_shares", "action": "read"}, {"policy": null, "permissions": {}, "validation": null, "presets": null, "fields": ["*"], "system": true, "collection": "directus_translations", "action": "read"}, {"policy": null, "permissions": {}, "validation": null, "presets": null, "fields": ["*"], "system": true, "collection": "directus_translations", "action": "read"}, {"policy": null, "permissions": {"id": {"_eq": "$CURRENT_USER"}}, "validation": null, "presets": null, "fields": ["appearance", "avatar", "description", "email", "first_name", "id", "language", "last_name", "last_page", "location", "password", "preferences_divider", "provider", "role", "status", "tags", "tfa_secret", "theme_dark", "theme_light", "title"], "system": true, "collection": "directus_users", "action": "read"}, {"policy": null, "permissions": {}, "validation": null, "presets": null, "fields": ["comment"], "system": true, "collection": "directus_comments", "action": "update"}, {"policy": null, "permissions": {"recipient": {"_eq": "$CURRENT_USER"}}, "validation": null, "presets": null, "fields": ["status"], "system": true, "collection": "directus_notifications", "action": "update"}, {"policy": null, "permissions": {"user": {"_eq": "$CURRENT_USER"}}, "validation": {"user": {"_eq": "$CURRENT_USER"}}, "presets": null, "fields": ["*"], "system": true, "collection": "directus_presets", "action": "update"}]"#;

/// `GET /permissions` — admin only; synthesized app system rows
/// (oracle 20) plus stored permission rows.
pub async fn permissions_many(
    State(state): State<AppState>,
    accountability: crate::items::Accountable,
) -> Response {
    let inner = async {
        if !accountability.0.admin {
            return Err(forbidden_collection("directus_permissions"));
        }
        let mut out: Vec<Value> = serde_json::from_str(SYSTEM_PERMISSIONS_JSON).unwrap_or_default();
        let rows = fetch_all(&state, "directus_permissions").await?;
        out.extend(
            rows.into_iter()
                .map(|r| shape_row(&state, "directus_permissions", r)),
        );
        Ok::<_, DirectusError>(Value::Array(out))
    };
    match inner.await {
        Ok(data) => data_response(data),
        Err(e) => error_response(&e),
    }
}

/// `GET /access` — admin only.
pub async fn access_many(
    State(state): State<AppState>,
    accountability: crate::items::Accountable,
) -> Response {
    let inner = async {
        if !accountability.0.admin {
            return Err(forbidden_collection("directus_access"));
        }
        let rows = fetch_all(&state, "directus_access").await?;
        Ok::<_, DirectusError>(Value::Array(
            rows.into_iter()
                .map(|r| shape_row(&state, "directus_access", r))
                .collect(),
        ))
    };
    match inner.await {
        Ok(data) => data_response(data),
        Err(e) => error_response(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn seeded_state() -> AppState {
        let db = directus_db::Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
            .await
            .expect("sqlite");
        db.execute_in_transaction(&[
            Sql::raw("CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, icon VARCHAR(64), note TEXT, hidden BOOLEAN DEFAULT 0, singleton BOOLEAN DEFAULT 0, accountability VARCHAR(64), status VARCHAR(64))"),
            Sql::raw("CREATE TABLE directus_fields (id INTEGER PRIMARY KEY, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(255), interface VARCHAR(64), hidden BOOLEAN DEFAULT 0)"),
            Sql::raw("CREATE TABLE directus_relations (id INTEGER PRIMARY KEY, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64))"),
            Sql::raw("CREATE TABLE directus_roles (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), icon VARCHAR(64), description TEXT, parent VARCHAR(36))"),
            Sql::raw("CREATE TABLE directus_users (id VARCHAR(36) PRIMARY KEY, first_name VARCHAR(50), email VARCHAR(128), password VARCHAR(255), tfa_secret VARCHAR(255), status VARCHAR(64), role VARCHAR(36), token VARCHAR(255))"),
            Sql::raw("CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, name VARCHAR(100), icon VARCHAR(64), description TEXT, ip_access TEXT, enforce_tfa BOOLEAN DEFAULT 0, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0)"),
            Sql::raw("CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36), sort INTEGER)"),
            Sql::raw("CREATE TABLE directus_permissions (id INTEGER PRIMARY KEY, policy VARCHAR(36), collection VARCHAR(64), action VARCHAR(64), fields TEXT, permissions TEXT, validation TEXT, presets TEXT)"),
            Sql::raw("CREATE TABLE authors (id INTEGER PRIMARY KEY, name VARCHAR(255))"),
            Sql::raw("CREATE TABLE blog_posts (id INTEGER PRIMARY KEY, title VARCHAR(255), author INTEGER)"),
            Sql::raw("INSERT INTO directus_collections (collection, accountability, status) VALUES ('authors','all','active'),('blog_posts','all','active')"),
            Sql::raw("INSERT INTO directus_fields (collection, field, special) VALUES ('blog_posts','title',NULL),('blog_posts','author','m2o')"),
            Sql::raw("INSERT INTO directus_relations (many_collection, many_field, one_collection, one_field) VALUES ('blog_posts','author','authors',NULL)"),
            Sql::raw("INSERT INTO directus_roles (id, name, icon, description, parent) VALUES ('role-admin','Administrator','verified','$t:admin_description',NULL),('role-reader','Reader',NULL,NULL,'role-admin')"),
            Sql::raw("INSERT INTO directus_users (id, first_name, email, password, tfa_secret, status, role) VALUES ('user-admin','Admin','a@example.com','hash','secret','active','role-admin'),('user-plain','Plain','p@example.com','hash2',NULL,'active',NULL)"),
            Sql::raw("INSERT INTO directus_policies (id, name, admin_access, app_access) VALUES ('pol-admin','Administrator',1,1)"),
            Sql::raw("INSERT INTO directus_access (id, role, user, policy) VALUES ('acc-1','role-admin',NULL,'pol-admin')"),
            Sql::raw("INSERT INTO directus_permissions (policy, collection, action, fields, permissions) VALUES ('pol-admin','blog_posts','read','id,title','{}')"),
        ])
        .await
        .expect("seed");
        let schema = std::sync::Arc::new(
            directus_schema::SchemaRegistry::connect(&db)
                .await
                .expect("registry"),
        );
        AppState {
            db,
            schema,
            config: crate::state::ApiConfig::fork_login_defaults("test-secret"),
            login_attempts_limiter: directus_auth::login::LoginAttemptsLimiter::default(),
        }
    }

    fn admin() -> Accountability {
        let mut a = Accountability::public("127.0.0.1");
        a.user = Some("user-admin".into());
        a.admin = true;
        a
    }

    fn plain() -> Accountability {
        let mut a = Accountability::public("127.0.0.1");
        a.user = Some("user-plain".into());
        a
    }

    #[tokio::test]
    async fn schema_reads_admin_only_and_shaped() {
        let state = seeded_state().await;
        let cols = collections_many_inner(&state, &admin())
            .await
            .expect("cols");
        let names: Vec<&str> = cols
            .as_array()
            .expect("array")
            .iter()
            .filter_map(|c| c.get("collection").and_then(Value::as_str))
            .collect();
        assert!(names.contains(&"blog_posts") && names.contains(&"directus_users"));
        let blog = cols
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["collection"] == "blog_posts")
            .expect("blog");
        assert_eq!(blog["meta"]["accountability"], "all");
        assert_eq!(blog["meta"]["collapse"], "open");
        assert!(
            blog["schema"]["sql"]
                .as_str()
                .unwrap()
                .contains("blog_posts")
        );
        assert!(collections_many_inner(&state, &plain()).await.is_err());
        assert!(
            collections_many_inner(&state, &Accountability::public("127.0.0.1"))
                .await
                .is_err()
        );

        let fields = fields_inner(&state, &admin(), Some("blog_posts"), None)
            .await
            .expect("fields");
        assert!(
            fields
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["field"] == "title")
        );
        let one = fields_inner(&state, &admin(), Some("blog_posts"), Some("title"))
            .await
            .expect("one field");
        assert_eq!(one["type"], "string");
        assert!(
            fields_inner(&state, &admin(), Some("nope"), None)
                .await
                .is_err()
        );

        // App-access: filtered subsets, plain refused.
        let mut app = plain();
        app.app = true;
        app.role = Some("role-reader".into());
        let app_cols = collections_many_inner(&state, &app)
            .await
            .expect("app cols");
        let app_names: Vec<&str> = app_cols
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c.get("collection").and_then(Value::as_str))
            .collect();
        assert!(app_names.contains(&"directus_users"));
        assert!(!app_names.contains(&"blog_posts"));
        assert!(
            fields_inner(&state, &app, Some("blog_posts"), None)
                .await
                .is_err()
        );
        assert!(
            fields_inner(&state, &app, Some("directus_users"), None)
                .await
                .is_ok()
        );
        let app_rels = relations_inner(&state, &app, Some("blog_posts"), None)
            .await
            .expect("app relations filtered");
        assert_eq!(app_rels.as_array().unwrap().len(), 0);

        let rels = relations_inner(&state, &admin(), None, None)
            .await
            .expect("relations");
        assert_eq!(rels[0]["related_collection"], "authors");
        assert!(relations_inner(&state, &plain(), None, None).await.is_err());
    }

    #[tokio::test]
    async fn identity_reads_mask_secrets_and_join_ids() {
        let state = seeded_state().await;
        let rows = fetch_all(&state, "directus_users").await.expect("users");
        let shaped = shape_user(
            &state,
            rows[0].clone(),
            user_policies(&state, "user-admin").await,
        );
        assert_eq!(shaped["password"], "**********");
        assert!(shaped["tfa_secret"].is_null());

        let roles = fetch_all(&state, "directus_roles").await.expect("roles");
        let access = fetch_all(&state, "directus_access").await.expect("access");
        let users = fetch_all(&state, "directus_users").await.expect("users");
        let admin_role = shape_role(
            &state,
            roles[0].clone(),
            &roles,
            true,
            group_ids(&access, "role", "id")
                .get("role-admin")
                .cloned()
                .unwrap_or_default(),
            group_ids(&users, "role", "id")
                .get("role-admin")
                .cloned()
                .unwrap_or_default(),
        );
        assert_eq!(admin_role["children"][0], "role-reader");
        assert_eq!(admin_role["policies"][0], "acc-1");
        assert_eq!(admin_role["users"][0], "user-admin");

        let policies = fetch_all(&state, "directus_policies")
            .await
            .expect("policies");
        let permissions = fetch_all(&state, "directus_permissions")
            .await
            .expect("permissions");
        let policy_id = policies[0]["id"].as_str().unwrap_or_default().to_owned();
        let policy = shape_policy(
            &state,
            policies[0].clone(),
            group_ids(&access, "policy", "id")
                .get(&policy_id)
                .cloned()
                .unwrap_or_default(),
            group_ids(&permissions, "policy", "id")
                .get(&policy_id)
                .cloned()
                .unwrap_or_default(),
        );
        assert_eq!(policy["roles"][0], "acc-1");
        assert_eq!(policy["admin_access"], true);
        assert!(!policy["permissions"].as_array().unwrap().is_empty());
    }
}
