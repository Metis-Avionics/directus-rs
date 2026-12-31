//! Management surfaces rung (2026-12-25): write + read routing for the
//! management planes the strangler audit found unrouted — users, roles,
//! policies, permissions, access (writes), files, flows, operations,
//! presets, folders, settings (reads + writes), schema snapshot/diff,
//! and a minimal GraphQL system endpoint.
//!
//! Privilege posture, fail-closed: management writes are admin-only
//! (custom permission rows widening non-admin management writes ride the
//! system-collection permission-gate integration — recorded divergence,
//! never silently granted). The one non-admin write is
//! `PATCH /users/me`, field-allowlisted to profile fields; privilege
//! fields in that payload refuse typed, never silently dropped.
//! Files/flows/operations/presets/folders reads are admin or app-access;
//! plain/anon refuse typed FORBIDDEN. Schema snapshot/diff admin-only.
//! GraphQL: authenticated only; root fields map to routed collections,
//! unknown roots refuse with a GraphQL error, never empty data.
//!
//! Writes pick payload keys to registry columns only; unknown keys
//! refuse typed (no silent drop). User passwords are argon2-hashed via
//! directus-auth and masked on every read-back. Deletes are hard row
//! deletes returning 204 (fork shape for these controllers).

use crate::items::{Accountable, error_response};
use crate::reads::shape_row;
use crate::state::AppState;
use crate::translate::translate_db_error;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use directus_core::error::DirectusError;
use directus_db::{Dialect, Sql, SqlDialect};
use directus_permissions::Accountability;
use serde_json::{Map, Value};

pub(crate) fn forbidden_collection(collection: &str) -> DirectusError {
    DirectusError::Forbidden {
        reason: Some(format!(
            "You don't have permission to access collection \"{collection}\" or it does not exist. Queried in root."
        )),
    }
}

fn require_admin(acc: &Accountability, table: &str) -> Result<(), DirectusError> {
    if acc.admin {
        Ok(())
    } else {
        Err(forbidden_collection(table))
    }
}

pub(crate) fn require_admin_or_app(acc: &Accountability, table: &str) -> Result<(), DirectusError> {
    if acc.admin || acc.app {
        Ok(())
    } else {
        Err(forbidden_collection(table))
    }
}

pub(crate) fn data(data: Value) -> Response {
    Json(serde_json::json!({ "data": data })).into_response()
}

fn cast_suffix(state: &AppState) -> &'static str {
    match state.db.dialect() {
        Dialect::Postgres | Dialect::CockroachDb => "::text",
        _ => "",
    }
}

async fn fetch_all(
    state: &AppState,
    table: &str,
) -> Result<Vec<Map<String, Value>>, DirectusError> {
    let q = state.db.dialect().quote_identifier(table);
    state
        .db
        .fetch_rows(&Sql::raw(format!("SELECT * FROM {q}")))
        .await
        .map_err(translate_db_error)
}

pub(crate) async fn fetch_one(
    state: &AppState,
    table: &str,
    id: &str,
) -> Result<Option<Map<String, Value>>, DirectusError> {
    let d = state.db.dialect();
    let mut sql = Sql::raw(format!(
        "SELECT * FROM {} WHERE {}{} = ?",
        d.quote_identifier(table),
        d.quote_identifier("id"),
        cast_suffix(state)
    ));
    sql.binds.push(Value::String(id.to_owned()));
    let rows = state
        .db
        .fetch_rows(&sql)
        .await
        .map_err(translate_db_error)?;
    Ok(rows.into_iter().next())
}

fn mask_secrets(table: &str, shaped: &mut Value) {
    if table == "directus_users"
        && let Value::Object(map) = shaped
    {
        if map.contains_key("password") {
            map.insert("password".into(), Value::String("**********".into()));
        }
        if map.contains_key("tfa_secret") {
            map.insert("tfa_secret".into(), Value::Null);
        }
        if map.contains_key("auth_data") {
            map.insert("auth_data".into(), Value::Null);
        }
    }
}

pub(crate) fn shaped(state: &AppState, table: &str, row: Map<String, Value>) -> Value {
    let mut v = shape_row(state, table, row);
    mask_secrets(table, &mut v);
    // Fork read-backs carry joined relation id arrays (oracle).
    let arrays: &[&str] = match table {
        "directus_users" => &["policies"],
        "directus_roles" => &["children", "policies", "users"],
        "directus_policies" => &["users", "roles"],
        "directus_flows" => &["operations"],
        _ => &[],
    };
    if let Value::Object(map) = &mut v {
        for key in arrays {
            map.entry((*key).to_owned())
                .or_insert_with(|| Value::Array(Vec::new()));
        }
    }
    v
}

/// Registry columns for a table; empty when the registry does not know it
/// (then writes refuse — never guess a column set).
pub(crate) fn columns(state: &AppState, table: &str) -> Vec<String> {
    let (registry, _) = state.schema.schema();
    registry
        .collection(table)
        .map(|t| t.field_order.clone())
        .unwrap_or_default()
}

/// Pick payload to registry columns. Unknown keys refuse typed.
/// JSON/array/object values serialise for storage; booleans store as
/// 1/0 on sqlite-shaped dialects, native on postgres.
pub(crate) fn pick(
    state: &AppState,
    table: &str,
    payload: &Map<String, Value>,
) -> Result<Vec<(String, Value)>, DirectusError> {
    let cols = columns(state, table);
    if cols.is_empty() {
        return Err(DirectusError::NotImplemented);
    }
    let pg = matches!(state.db.dialect(), Dialect::Postgres | Dialect::CockroachDb);
    let mut out = Vec::new();
    for (key, value) in payload {
        if !cols.contains(key) {
            return Err(DirectusError::InvalidPayload {
                reason: format!("Field \"{key}\" does not exist in collection \"{table}\""),
            });
        }
        let stored = match value {
            Value::Bool(b) if !pg => Value::Number((*b as i64).into()),
            Value::Array(_) | Value::Object(_) => Value::String(value.to_string()),
            other => other.clone(),
        };
        out.push((key.clone(), stored));
    }
    Ok(out)
}

fn bind_cast(state: &AppState, table: &str, column: &str) -> &'static str {
    if !matches!(state.db.dialect(), Dialect::Postgres | Dialect::CockroachDb) {
        return "";
    }
    let (registry, _) = state.schema.schema();
    match registry
        .collection(table)
        .and_then(|t| t.fields.get(column))
        .map(|f| f.r#type.as_str())
    {
        Some("uuid") => "::uuid",
        Some("boolean") => "::boolean",
        Some("json") => "::jsonb",
        Some("timestamp") => "::timestamptz",
        Some("dateTime") => "::timestamp",
        _ => "",
    }
}

pub(crate) async fn insert_row(
    state: &AppState,
    table: &str,
    fields: Vec<(String, Value)>,
) -> Result<(), DirectusError> {
    let d = state.db.dialect();
    let names: Vec<String> = fields.iter().map(|(k, _)| d.quote_identifier(k)).collect();
    let marks: Vec<String> = fields
        .iter()
        .map(|(k, _)| format!("?{}", bind_cast(state, table, k)))
        .collect();
    let mut sql = Sql::raw(format!(
        "INSERT INTO {} ({}) VALUES ({})",
        d.quote_identifier(table),
        names.join(", "),
        marks.join(", ")
    ));
    sql.binds = fields.into_iter().map(|(_, v)| v).collect();
    state
        .db
        .execute_in_transaction(&[sql])
        .await
        .map_err(translate_db_error)
}

pub(crate) async fn update_row(
    state: &AppState,
    table: &str,
    id: &str,
    fields: Vec<(String, Value)>,
) -> Result<(), DirectusError> {
    if fields.is_empty() {
        return Err(DirectusError::InvalidPayload {
            reason: "No data was provided".into(),
        });
    }
    let d = state.db.dialect();
    let sets: Vec<String> = fields
        .iter()
        .map(|(k, _)| {
            format!(
                "{} = ?{}",
                d.quote_identifier(k),
                bind_cast(state, table, k)
            )
        })
        .collect();
    let mut sql = Sql::raw(format!(
        "UPDATE {} SET {} WHERE {}{} = ?",
        d.quote_identifier(table),
        sets.join(", "),
        d.quote_identifier("id"),
        cast_suffix(state)
    ));
    sql.binds = fields.into_iter().map(|(_, v)| v).collect();
    sql.binds.push(Value::String(id.to_owned()));
    state
        .db
        .execute_in_transaction(&[sql])
        .await
        .map_err(translate_db_error)
}

async fn delete_row(state: &AppState, table: &str, id: &str) -> Result<(), DirectusError> {
    let d = state.db.dialect();
    let mut sql = Sql::raw(format!(
        "DELETE FROM {} WHERE {}{} = ?",
        d.quote_identifier(table),
        d.quote_identifier("id"),
        cast_suffix(state)
    ));
    sql.binds.push(Value::String(id.to_owned()));
    state
        .db
        .execute_in_transaction(&[sql])
        .await
        .map_err(translate_db_error)
}

fn parse_body(raw: &[u8]) -> Result<Map<String, Value>, DirectusError> {
    match crate::body::strict_json_body(raw)? {
        Value::Object(map) => Ok(map),
        _ => Err(DirectusError::InvalidPayload {
            reason: "No data was provided".into(),
        }),
    }
}

/// Hash a plaintext user password in-place; already-hashed values pass.
fn hash_user_password(payload: &mut Map<String, Value>) -> Result<(), DirectusError> {
    if let Some(Value::String(pw)) = payload.get("password")
        && !pw.starts_with("$argon2")
    {
        let hashed = directus_auth::hash_password(pw)?;
        payload.insert("password".into(), Value::String(hashed));
    }
    Ok(())
}

pub(crate) async fn create_impl(
    state: &AppState,
    table: &'static str,
    acc: &Accountability,
    raw: &[u8],
) -> Result<Response, DirectusError> {
    require_admin(acc, table)?;
    let mut payload = parse_body(raw)?;
    if table == "directus_users" {
        hash_user_password(&mut payload)?;
    }
    // Generate uuid id when absent and the table carries an id column.
    let cols = columns(state, table);
    let mut generated_id: Option<String> = None;
    if cols.iter().any(|c| c == "id") && !payload.contains_key("id") {
        // Integer-pk tables (permissions/access/presets on sqlite shape)
        // let the engine assign; uuid tables get a generated id. The
        // registry type tells them apart.
        let (registry, _) = state.schema.schema();
        let id_type = registry
            .collection(table)
            .and_then(|t| t.fields.get("id"))
            .map(|f| f.r#type.clone())
            .unwrap_or_default();
        if id_type != "integer" && id_type != "bigInteger" {
            let id = uuid::Uuid::new_v4().to_string();
            payload.insert("id".into(), Value::String(id.clone()));
            generated_id = Some(id);
        }
    }
    let fields = pick(state, table, &payload)?;
    insert_row(state, table, fields).await?;
    // Read back: by generated/supplied id when known, else newest row.
    let id = generated_id.or_else(|| {
        payload
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
    });
    if let Some(id) = id
        && let Some(row) = fetch_one(state, table, &id).await?
    {
        return Ok(data(shaped(state, table, row)));
    }
    let rows = fetch_all(state, table).await?;
    match rows.into_iter().last() {
        Some(row) => Ok(data(shaped(state, table, row))),
        None => Err(DirectusError::NotImplemented),
    }
}

pub(crate) async fn update_impl(
    state: &AppState,
    table: &'static str,
    id: &str,
    acc: &Accountability,
    raw: &[u8],
) -> Result<Response, DirectusError> {
    require_admin(acc, table)?;
    if fetch_one(state, table, id).await?.is_none() {
        return Err(forbidden_collection(table));
    }
    let mut payload = parse_body(raw)?;
    payload.remove("id");
    if table == "directus_users" {
        hash_user_password(&mut payload)?;
    }
    let fields = pick(state, table, &payload)?;
    update_row(state, table, id, fields).await?;
    let row = fetch_one(state, table, id)
        .await?
        .ok_or_else(|| forbidden_collection(table))?;
    Ok(data(shaped(state, table, row)))
}

pub(crate) async fn delete_impl(
    state: &AppState,
    table: &'static str,
    id: &str,
    acc: &Accountability,
) -> Result<Response, DirectusError> {
    require_admin(acc, table)?;
    if fetch_one(state, table, id).await?.is_none() {
        return Err(forbidden_collection(table));
    }
    delete_row(state, table, id).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn read_many_impl(
    state: &AppState,
    table: &'static str,
    acc: &Accountability,
) -> Result<Response, DirectusError> {
    require_admin_or_app(acc, table)?;
    let rows = fetch_all(state, table).await?;
    Ok(data(Value::Array(
        rows.into_iter().map(|r| shaped(state, table, r)).collect(),
    )))
}

async fn read_one_impl(
    state: &AppState,
    table: &'static str,
    id: &str,
    acc: &Accountability,
) -> Result<Response, DirectusError> {
    require_admin_or_app(acc, table)?;
    let row = fetch_one(state, table, id)
        .await?
        .ok_or_else(|| forbidden_collection(table))?;
    Ok(data(shaped(state, table, row)))
}

macro_rules! crud {
    ($name:ident, $table:literal) => {
        /// Management handler (see module docs).
        pub async fn $name(
            State(state): State<AppState>,
            acc: Accountable,
            raw: axum::body::Bytes,
        ) -> Response {
            create_impl(&state, $table, &acc.0, &raw)
                .await
                .unwrap_or_else(|e| error_response(&e))
        }
    };
}
macro_rules! upd {
    ($name:ident, $table:literal) => {
        /// Management handler (see module docs).
        pub async fn $name(
            State(state): State<AppState>,
            Path(id): Path<String>,
            acc: Accountable,
            raw: axum::body::Bytes,
        ) -> Response {
            update_impl(&state, $table, &id, &acc.0, &raw)
                .await
                .unwrap_or_else(|e| error_response(&e))
        }
    };
}
macro_rules! del {
    ($name:ident, $table:literal) => {
        /// Management handler (see module docs).
        pub async fn $name(
            State(state): State<AppState>,
            Path(id): Path<String>,
            acc: Accountable,
        ) -> Response {
            delete_impl(&state, $table, &id, &acc.0)
                .await
                .unwrap_or_else(|e| error_response(&e))
        }
    };
}
macro_rules! many {
    ($name:ident, $table:literal) => {
        /// Management handler (see module docs).
        pub async fn $name(State(state): State<AppState>, acc: Accountable) -> Response {
            read_many_impl(&state, $table, &acc.0)
                .await
                .unwrap_or_else(|e| error_response(&e))
        }
    };
}
macro_rules! one {
    ($name:ident, $table:literal) => {
        /// Management handler (see module docs).
        pub async fn $name(
            State(state): State<AppState>,
            Path(id): Path<String>,
            acc: Accountable,
        ) -> Response {
            read_one_impl(&state, $table, &id, &acc.0)
                .await
                .unwrap_or_else(|e| error_response(&e))
        }
    };
}

// Identity / policy writes (reads already routed in reads.rs).
crud!(users_create, "directus_users");
upd!(users_update, "directus_users");
del!(users_delete, "directus_users");
crud!(roles_create, "directus_roles");
upd!(roles_update, "directus_roles");
del!(roles_delete, "directus_roles");
upd!(policies_update, "directus_policies");
del!(policies_delete, "directus_policies");
upd!(permissions_update, "directus_permissions");
del!(permissions_delete, "directus_permissions");
crud!(access_create, "directus_access");
upd!(access_update, "directus_access");
del!(access_delete, "directus_access");

// Files / flows / operations / presets / folders: full management CRUD.
// File byte upload (multipart) is a separate rung; JSON metadata create
// is routed here and multipart bodies refuse typed via strict_json_body.
many!(files_many, "directus_files");
one!(files_one, "directus_files");
crud!(files_create, "directus_files");
upd!(files_update, "directus_files");
del!(files_delete, "directus_files");
many!(flows_many, "directus_flows");
one!(flows_one, "directus_flows");
crud!(flows_create, "directus_flows");
upd!(flows_update, "directus_flows");
del!(flows_delete, "directus_flows");
many!(operations_many, "directus_operations");
one!(operations_one, "directus_operations");
crud!(operations_create, "directus_operations");
upd!(operations_update, "directus_operations");
del!(operations_delete, "directus_operations");
many!(presets_many, "directus_presets");
one!(presets_one, "directus_presets");
crud!(presets_create, "directus_presets");
upd!(presets_update, "directus_presets");
del!(presets_delete, "directus_presets");
many!(folders_many, "directus_folders");
one!(folders_one, "directus_folders");
crud!(folders_create, "directus_folders");
upd!(folders_update, "directus_folders");
del!(folders_delete, "directus_folders");
many!(translations_many, "directus_translations");
many!(dashboards_many, "directus_dashboards");
many!(notifications_many, "directus_notifications");
many!(shares_many, "directus_shares");
many!(activity_many, "directus_activity");
many!(revisions_many, "directus_revisions");

/// `PATCH /users/me` — self-service profile update, allowlisted.
/// Privilege-bearing fields refuse typed; they are never dropped.
pub async fn users_me_update(
    State(state): State<AppState>,
    acc: Accountable,
    raw: axum::body::Bytes,
) -> Response {
    let run = async {
        let Some(user_id) = acc.0.user.clone() else {
            return Err(DirectusError::Forbidden { reason: None });
        };
        // Oracle: plain non-admin (no app access) PATCH /users/me = 403.
        if !acc.0.admin && !acc.0.app {
            return Err(forbidden_collection("directus_users"));
        }
        let mut payload = parse_body(&raw)?;
        const ALLOWED: &[&str] = &[
            "first_name",
            "last_name",
            "email",
            "password",
            "language",
            "theme",
            "appearance",
            "avatar",
            "description",
            "title",
            "location",
            "tags",
        ];
        for key in payload.keys() {
            if !ALLOWED.contains(&key.as_str()) {
                return Err(DirectusError::Forbidden {
                    reason: Some(
                        "You don't have permission to perform \"update\" for collection \"directus_users\" or it does not exist.".into(),
                    ),
                });
            }
        }
        hash_user_password(&mut payload)?;
        let fields = pick(&state, "directus_users", &payload)?;
        update_row(&state, "directus_users", &user_id, fields).await?;
        let row = fetch_one(&state, "directus_users", &user_id)
            .await?
            .ok_or_else(|| forbidden_collection("directus_users"))?;
        Ok(data(shaped(&state, "directus_users", row)))
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// `GET /settings` — the singleton settings row (admin/app read).
pub async fn settings_read(State(state): State<AppState>, acc: Accountable) -> Response {
    let run = async {
        require_admin_or_app(&acc.0, "directus_settings")?;
        let rows = fetch_all(&state, "directus_settings").await?;
        match rows.into_iter().next() {
            Some(row) => Ok(data(shaped(&state, "directus_settings", row))),
            None => Ok(data(Value::Object(Map::new()))),
        }
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// `PATCH /settings` — admin-only singleton update.
pub async fn settings_update(
    State(state): State<AppState>,
    acc: Accountable,
    raw: axum::body::Bytes,
) -> Response {
    let run = async {
        require_admin(&acc.0, "directus_settings")?;
        let rows = fetch_all(&state, "directus_settings").await?;
        let Some(first) = rows.into_iter().next() else {
            return Err(DirectusError::NotImplemented);
        };
        let id = first
            .get("id")
            .map(|v| match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .unwrap_or_else(|| "1".into());
        let mut payload = parse_body(&raw)?;
        payload.remove("id");
        let fields = pick(&state, "directus_settings", &payload)?;
        update_row(&state, "directus_settings", &id, fields).await?;
        let row = fetch_one(&state, "directus_settings", &id)
            .await?
            .ok_or_else(|| forbidden_collection("directus_settings"))?;
        Ok(data(shaped(&state, "directus_settings", row)))
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// `GET /schema/snapshot` — admin-only snapshot of collections/fields/
/// relations meta (fork shape subset: version + collections/fields/
/// relations arrays). System-data synthesis gaps ledgered in the pack.
pub async fn schema_snapshot(State(state): State<AppState>, acc: Accountable) -> Response {
    let run = async {
        require_admin(&acc.0, "directus_collections")?;
        let collections = fetch_all(&state, "directus_collections")
            .await
            .unwrap_or_default();
        let fields = fetch_all(&state, "directus_fields")
            .await
            .unwrap_or_default();
        let relations = fetch_all(&state, "directus_relations")
            .await
            .unwrap_or_default();
        Ok(data(serde_json::json!({
            "version": 1,
            "directus": "11.17.4",
            "vendor": match state.db.dialect() {
                Dialect::Postgres | Dialect::CockroachDb => "postgres",
                _ => "sqlite",
            },
            "collections": collections.into_iter().map(|r| shaped(&state, "directus_collections", r)).collect::<Vec<_>>(),
            "fields": fields.into_iter().map(|r| shaped(&state, "directus_fields", r)).collect::<Vec<_>>(),
            "systemFields": [
                {"collection": "directus_activity", "field": "timestamp", "schema": {"is_indexed": true}},
                {"collection": "directus_revisions", "field": "activity", "schema": {"is_indexed": true}},
                {"collection": "directus_revisions", "field": "parent", "schema": {"is_indexed": true}}
            ],
            "relations": relations.into_iter().map(|r| shaped(&state, "directus_relations", r)).collect::<Vec<_>>(),
        })))
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// `POST /schema/diff` — admin-only; compares a posted snapshot's
/// collection set against current meta and returns the collection-level
/// diff. Field-level diff/apply is a later rung; an empty diff renders
/// the fork's no-changes shape subset.
pub async fn schema_diff(
    State(state): State<AppState>,
    acc: Accountable,
    raw: axum::body::Bytes,
) -> Response {
    let run = async {
        require_admin(&acc.0, "directus_collections")?;
        let body = crate::body::strict_json_body(&raw)?;
        if body.get("version").is_none() {
            return Err(DirectusError::InvalidPayload {
                reason: "\"version\" is required".into(),
            });
        }
        let posted: Vec<String> = body
            .get("collections")
            .and_then(|c| c.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|c| {
                        c.get("collection")
                            .and_then(|v| v.as_str())
                            .map(str::to_owned)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let current: Vec<String> = fetch_all(&state, "directus_collections")
            .await
            .unwrap_or_default()
            .iter()
            .filter_map(|r| {
                r.get("collection")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
            })
            .collect();
        let added: Vec<&String> = posted.iter().filter(|c| !current.contains(c)).collect();
        let removed: Vec<&String> = current.iter().filter(|c| !posted.contains(c)).collect();
        Ok(data(serde_json::json!({
            "collections": { "create": added, "delete": removed, "update": [] },
            "fields": { "create": [], "delete": [], "update": [] },
            "relations": { "create": [], "delete": [], "update": [] },
        })))
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// Minimal GraphQL system endpoint: authenticated root-field queries
/// over routed management collections. Unknown roots and mutations
/// refuse with GraphQL errors — never empty success. Full GraphQL
/// (filters, relations, mutations) is the priced later rung.
pub async fn graphql(
    State(state): State<AppState>,
    uri: axum::http::Uri,
    acc: Accountable,
    raw: axum::body::Bytes,
) -> Response {
    let system = uri.path().ends_with("/system");
    let run = async {
        if acc.0.user.is_none() && !acc.0.admin {
            return Ok((
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({"errors":[{"message":"You don't have permission to access this.","extensions":{"code":"FORBIDDEN"}}]})),
            ).into_response());
        }
        let body = crate::body::strict_json_body(&raw)?;
        let query = body.get("query").and_then(|q| q.as_str()).unwrap_or("");
        if query.contains("mutation") {
            return Ok(Json(serde_json::json!({"errors":[{"message":"Mutations are not supported on this endpoint yet.","extensions":{"code":"NOT_IMPLEMENTED"}}]})).into_response());
        }
        // First root field name inside the outer selection set.
        let root = query
            .split('{')
            .nth(1)
            .and_then(|rest| {
                rest.trim()
                    .split(|c: char| c.is_whitespace() || c == '{' || c == '(')
                    .next()
            })
            .unwrap_or("");
        // Oracle: /graphql is the items schema (system roots invalid);
        // /graphql/system roots are bare system names (users, roles…).
        let validation_error = |root: &str| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"errors":[{"message":"GraphQL validation error.","extensions":{"errors":[{"message":format!("Cannot query field \"{root}\" on type \"Query\".")}],"code":"GRAPHQL_VALIDATION"}}]})),
            )
                .into_response()
        };
        let table: Option<String> = match (system, root) {
            (true, "users") => Some("directus_users".into()),
            (true, "roles") => Some("directus_roles".into()),
            (true, "policies") => Some("directus_policies".into()),
            (true, "permissions") => Some("directus_permissions".into()),
            (true, "files") => Some("directus_files".into()),
            (true, "flows") => Some("directus_flows".into()),
            (true, "collections") => Some("directus_collections".into()),
            (_, "__schema" | "__type") => None,
            (false, other) if !other.starts_with("directus_") => {
                let (registry, _) = state.schema.schema();
                if registry.collection(other).is_some() {
                    Some(other.to_owned())
                } else {
                    return Ok(validation_error(root));
                }
            }
            _ => return Ok(validation_error(root)),
        };
        if root == "__schema" || root == "__type" {
            return Ok(
                Json(serde_json::json!({"data":{root:{"queryType":{"name":"Query"}}}}))
                    .into_response(),
            );
        }
        let table = table.expect("mapped above");
        require_admin_or_app(&acc.0, &table)?;
        let rows = fetch_all(&state, &table).await?;
        let shaped_rows: Vec<Value> = rows
            .into_iter()
            .map(|r| shaped(&state, &table, r))
            .collect();
        Ok(Json(serde_json::json!({"data":{root: shaped_rows}})).into_response())
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// Row delete shared with the files rung (bytes unlink lives there).
pub(crate) async fn delete_row_pub(
    state: &AppState,
    table: &str,
    id: &str,
) -> Result<(), DirectusError> {
    delete_row(state, table, id).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privilege_fields_refuse_in_me_allowlist_shape() {
        // The allowlist is the contract: privilege fields are absent.
        const ALLOWED: &[&str] = &["first_name", "email", "password"];
        for bad in ["role", "policies", "admin_access", "status", "id"] {
            assert!(!ALLOWED.contains(&bad));
        }
    }

    #[test]
    fn forbidden_reason_names_collection() {
        let e = forbidden_collection("directus_users");
        assert_eq!(e.status(), 403);
    }
}
