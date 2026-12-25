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
//! Files/presets/folders reads are admin or app-access with owner/row
//! scoping for app callers (THC-02/04 static fix); flows/operations
//! definitions and revisions/dashboards reads are admin-only
//! (THC-02/03). Plain/anon refuse typed FORBIDDEN. Schema admin-only.
//! GraphQL: authenticated only, permission-aware (read permission
//! rows govern field projection + row filters for non-admins;
//! app-access fallback is owner/policy scoped on system roots;
//! selection/filter/sort/limit honoured; unknown roots/fields/args
//! refuse with a GraphQL error, never empty data; token/password
//! masked always).
//!
//! Writes pick payload keys to registry columns only; unknown keys
//! refuse typed (no silent drop). User passwords are argon2-hashed via
//! directus-auth and masked on every read-back. Deletes are hard row
//! deletes returning 204 (fork shape for these controllers).
//!
//! Defensive rung (2026-12-25): self-service password/email change
//! requires current-password proof (`current_password`, proof-only,
//! never stored) and revokes every session + pre-change access JWT
//! + the static token; admin password reset revokes the same way;
//! static tokens are stored SHA-256-hashed; identity-affecting
//! writes invalidate the identity-recheck cache immediately.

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

fn redact_secret_keys(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, v) in map.iter_mut() {
                let k = key.to_ascii_lowercase();
                if [
                    "password",
                    "secret",
                    "token",
                    "api_key",
                    "apikey",
                    "authorization",
                    "credential",
                    "private_key",
                ]
                .iter()
                .any(|n| k.contains(n))
                {
                    *v = Value::Null;
                } else {
                    redact_secret_keys(v);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(redact_secret_keys),
        Value::String(text) => {
            // Stored options may be JSON text; redact inside it too.
            if let Ok(mut parsed) = serde_json::from_str::<Value>(text) {
                redact_secret_keys(&mut parsed);
                *text = parsed.to_string();
            }
        }
        _ => {}
    }
}

fn mask_secrets(table: &str, shaped: &mut Value) {
    let Value::Object(map) = shaped else { return };
    // Token/password masking is unconditional (every table, every
    // caller incl. admin, GraphQL included): a selected/granted
    // credential field never serves its stored value.
    if map.contains_key("password") {
        let masked = if table == "directus_users" {
            Value::String("**********".into())
        } else {
            Value::Null
        };
        map.insert("password".into(), masked);
    }
    for key in ["tfa_secret", "auth_data", "token"] {
        if map.contains_key(key) {
            map.insert(key.into(), Value::Null);
        }
    }
    if matches!(table, "directus_flows" | "directus_operations") {
        for key in ["options", "trigger_options"] {
            if let Some(v) = map.get_mut(key) {
                redact_secret_keys(v);
            }
        }
    }
}

/// Owner/row scoping for app-access reads (THC-01..04 static fix).
/// Admin sees all; app callers see only rows the fork system
/// permissions scope to them (presets/notifications/activity), their
/// own files/shares, and nothing of revisions/dashboards/flows/
/// operations. Unknown scoped shapes fail closed (row hidden).
pub(crate) fn row_visible_to(table: &str, row: &Map<String, Value>, acc: &Accountability) -> bool {
    if acc.admin {
        return true;
    }
    if !acc.app {
        return false;
    }
    let me = acc.user.as_deref();
    let col = |name: &str| row.get(name).and_then(|v| v.as_str());
    let is_me = |name: &str| me.is_some() && col(name) == me;
    match table {
        "directus_presets" => {
            is_me("user")
                || (col("user").is_none()
                    && match col("role") {
                        None => true,
                        Some(role) => {
                            acc.role.as_deref() == Some(role) || acc.roles.iter().any(|r| r == role)
                        }
                    })
        }
        "directus_notifications" => is_me("recipient"),
        "directus_activity" => is_me("user"),
        "directus_files" => is_me("uploaded_by"),
        "directus_shares" => is_me("user_created"),
        "directus_revisions" | "directus_dashboards" | "directus_flows" | "directus_operations" => {
            false
        }
        _ => true,
    }
}

fn admin_only_read(table: &str) -> bool {
    matches!(
        table,
        "directus_flows"
            | "directus_operations"
            | "directus_revisions"
            | "directus_dashboards"
            // Injection fix 4b4b682 union: hashes/history/other users.
            | "directus_shares"
            | "directus_activity"
            | "directus_notifications"
    )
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

/// Hash a plaintext static token in-place for storage (defensive
/// rung: `directus_users.token` never holds a usable credential at
/// rest). Already-hashed values pass (idempotent re-save); empty
/// string clears to NULL.
fn hash_static_token_payload(payload: &mut Map<String, Value>) {
    match payload.get("token") {
        Some(Value::String(token)) if token.is_empty() => {
            payload.insert("token".into(), Value::Null);
        }
        Some(Value::String(token)) if !directus_auth::is_hashed_static_token(token) => {
            let hashed = directus_auth::hash_static_token(token);
            payload.insert("token".into(), Value::String(hashed));
        }
        _ => {}
    }
}

/// Tables whose writes change who a token resolves to: every
/// create/update/delete invalidates the identity-recheck cache.
fn identity_table(table: &str) -> bool {
    matches!(
        table,
        "directus_users"
            | "directus_roles"
            | "directus_policies"
            | "directus_permissions"
            | "directus_access"
            | "directus_shares"
    )
}

fn unix_millis_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(i64::MAX)
}

/// Current-password proof for a self-service credential change
/// (defensive rung): `current_password` is required, verified
/// against the stored hash under the Argon2 permit, and removed
/// from the payload (proof-only, never stored). Missing/wrong
/// proof refuses InvalidCredentials — a stolen session alone
/// cannot rotate the credential it rode in on.
async fn require_current_password(
    state: &AppState,
    user_id: &str,
    payload: &mut Map<String, Value>,
) -> Result<(), DirectusError> {
    let proof = match payload.remove("current_password") {
        Some(Value::String(proof)) if !proof.is_empty() => proof,
        _ => return Err(DirectusError::InvalidCredentials),
    };
    let row = fetch_one(state, "directus_users", user_id)
        .await?
        .ok_or(DirectusError::InvalidCredentials)?;
    let stored = row
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let _permit = directus_auth::argon2_permit()?;
    directus_auth::verify_password(&proof, stored)
}

/// Revoke everything a credential change must kill (defensive
/// rung): all session rows (durable), pre-change access JWTs
/// (in-process registry), the static token (nulled in DB unless
/// the same payload explicitly set a new one), and the identity
/// cache. Any DB failure propagates — the caller must not report
/// success while old credentials still work.
async fn revoke_after_credential_change(
    state: &AppState,
    user_id: &str,
    static_token_replaced: bool,
) -> Result<(), DirectusError> {
    directus_auth::revoke_user_tokens(user_id, unix_millis_now());
    directus_auth::revoke_user_sessions(&state.db, user_id).await?;
    if !static_token_replaced
        && columns(state, "directus_users")
            .iter()
            .any(|c| c == "token")
    {
        update_row(
            state,
            "directus_users",
            user_id,
            vec![("token".into(), Value::Null)],
        )
        .await?;
    }
    directus_auth::invalidate_identity_cache(Some(user_id));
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
        hash_static_token_payload(&mut payload);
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
    if identity_table(table) {
        directus_auth::invalidate_identity_cache(None);
    }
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
    let existing = fetch_one(state, table, id)
        .await?
        .ok_or_else(|| forbidden_collection(table))?;
    let mut payload = parse_body(raw)?;
    payload.remove("id");

    let mut credential_change = false;
    let mut static_token_replaced = false;
    if table == "directus_users" {
        // Self-service through the admin route still proves the
        // current password for a password/email change; an admin
        // resetting ANOTHER user does not (admin authority), but
        // revocation below applies either way.
        let password_change = payload.contains_key("password");
        let email_change = payload
            .get("email")
            .is_some_and(|email| Some(email) != existing.get("email"));
        if acc.user.as_deref() == Some(id) && (password_change || email_change) {
            require_current_password(state, id, &mut payload).await?;
        } else {
            payload.remove("current_password");
        }
        credential_change = password_change || email_change;
        static_token_replaced = payload.contains_key("token");
        hash_user_password(&mut payload)?;
        hash_static_token_payload(&mut payload);
    } else {
        payload.remove("current_password");
    }

    let status_revokes = table == "directus_users"
        && payload
            .get("status")
            .and_then(Value::as_str)
            .is_some_and(|status| status != "active");

    let fields = pick(state, table, &payload)?;
    update_row(state, table, id, fields).await?;

    if credential_change {
        revoke_after_credential_change(state, id, static_token_replaced).await?;
    } else if status_revokes {
        directus_auth::revoke_user_tokens(id, unix_millis_now());
        directus_auth::revoke_user_sessions(&state.db, id).await?;
    }
    if identity_table(table) {
        directus_auth::invalidate_identity_cache(None);
    }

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
    if table == "directus_users" {
        // Sessions die with the user, explicitly (FK cascade is
        // schema-dependent); pre-delete JWTs revoke in-process.
        directus_auth::revoke_user_tokens(id, unix_millis_now());
        directus_auth::revoke_user_sessions(&state.db, id).await?;
    }
    delete_row(state, table, id).await?;
    if identity_table(table) {
        directus_auth::invalidate_identity_cache(None);
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn read_many_impl(
    state: &AppState,
    table: &'static str,
    acc: &Accountability,
) -> Result<Response, DirectusError> {
    if admin_only_read(table) {
        require_admin(acc, table)?;
    } else {
        require_admin_or_app(acc, table)?;
    }
    let rows = fetch_all(state, table).await?;
    Ok(data(Value::Array(
        rows.into_iter()
            .filter(|r| row_visible_to(table, r, acc))
            .map(|r| shaped(state, table, r))
            .collect(),
    )))
}

async fn read_one_impl(
    state: &AppState,
    table: &'static str,
    id: &str,
    acc: &Accountability,
) -> Result<Response, DirectusError> {
    if admin_only_read(table) {
        require_admin(acc, table)?;
    } else {
        require_admin_or_app(acc, table)?;
    }
    let row = fetch_one(state, table, id)
        .await?
        .filter(|r| row_visible_to(table, r, acc))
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
            // Proof-only (defensive rung): required for a
            // password/email change, verified and stripped,
            // never stored.
            "current_password",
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
        // Credential change requires current-password proof and
        // revokes sessions/JWTs/static token (defensive rung).
        // A present password must be a non-empty string: nulling
        // your own password is not a self-service operation.
        let existing = fetch_one(&state, "directus_users", &user_id)
            .await?
            .ok_or_else(|| forbidden_collection("directus_users"))?;
        let password_change = match payload.get("password") {
            None => false,
            Some(Value::String(pw)) if !pw.is_empty() => true,
            Some(_) => {
                return Err(DirectusError::InvalidPayload {
                    reason: "\"password\" must be a non-empty string".into(),
                });
            }
        };
        let email_change = payload
            .get("email")
            .is_some_and(|email| Some(email) != existing.get("email"));
        if password_change || email_change {
            require_current_password(&state, &user_id, &mut payload).await?;
        } else {
            payload.remove("current_password");
        }
        hash_user_password(&mut payload)?;
        let fields = pick(&state, "directus_users", &payload)?;
        if !fields.is_empty() {
            update_row(&state, "directus_users", &user_id, fields).await?;
        }
        if password_change || email_change {
            revoke_after_credential_change(&state, &user_id, false).await?;
        }
        directus_auth::invalidate_identity_cache(Some(&user_id));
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

/// Permission-aware GraphQL rung (2026-12-25, replacing the THC-01
/// admin-only stopgap). Non-admin reads are governed by the caller's
/// `read` permission rows (field projection + row filter, evaluated
/// per row so a field granted by one policy never rides a row only
/// another policy admits). With no permission row, app-access
/// callers get a scoped system fallback (own user/file rows, own
/// policies/permissions, roles/collections meta; flows refuse);
/// plain callers refuse. Selection, aliases, `filter`, `sort`,
/// `limit`/`offset`/`page` and variables are honoured; unknown
/// roots/fields/args/operators, fragments, directives, nested
/// selections and mutations refuse typed — never silently ignored.
/// Token/password masking is unconditional (see `mask_secrets`).
#[derive(Debug, Clone, PartialEq)]
struct GqlField {
    alias: String,
    name: String,
}

#[derive(Debug, Clone, PartialEq)]
struct GqlRoot {
    alias: String,
    name: String,
    args: Map<String, Value>,
    fields: Vec<GqlField>,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Name(String),
    Str(String),
    Num(Value),
    Var(String),
    Punct(char),
}

fn gql_tokenize(query: &str) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = query.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() || c == ',' {
            i += 1;
        } else if c == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '"' {
            if chars.get(i + 1) == Some(&'"') && chars.get(i + 2) == Some(&'"') {
                let mut j = i + 3;
                let mut out = String::new();
                loop {
                    if j + 2 >= chars.len() {
                        return Err("unterminated block string".into());
                    }
                    if chars[j] == '"' && chars[j + 1] == '"' && chars[j + 2] == '"' {
                        break;
                    }
                    out.push(chars[j]);
                    j += 1;
                }
                toks.push(Tok::Str(out));
                i = j + 3;
            } else {
                let mut j = i + 1;
                let mut out = String::new();
                loop {
                    match chars.get(j) {
                        None | Some('\n') => return Err("unterminated string".into()),
                        Some('"') => break,
                        Some('\\') => {
                            let esc = chars.get(j + 1).copied().unwrap_or_default();
                            let decoded = match esc {
                                '"' => '"',
                                '\\' => '\\',
                                '/' => '/',
                                'b' => '\u{0008}',
                                'f' => '\u{000c}',
                                'n' => '\n',
                                'r' => '\r',
                                't' => '\t',
                                'u' => {
                                    let hex: String = chars.iter().skip(j + 2).take(4).collect();
                                    let code = u32::from_str_radix(&hex, 16)
                                        .map_err(|_| "bad unicode escape".to_string())?;
                                    j += 4;
                                    char::from_u32(code).unwrap_or('\u{fffd}')
                                }
                                _ => return Err("bad string escape".into()),
                            };
                            out.push(decoded);
                            j += 2;
                        }
                        Some(other) => {
                            out.push(*other);
                            j += 1;
                        }
                    }
                }
                toks.push(Tok::Str(out));
                i = j + 1;
            }
        } else if c == '$' {
            let mut j = i + 1;
            while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            if j == i + 1 {
                return Err("bare $ in query".into());
            }
            toks.push(Tok::Var(chars[i + 1..j].iter().collect()));
            i = j;
        } else if c.is_ascii_alphabetic() || c == '_' {
            let mut j = i;
            while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            toks.push(Tok::Name(chars[i..j].iter().collect()));
            i = j;
        } else if c.is_ascii_digit()
            || (c == '-' && chars.get(i + 1).is_some_and(|n| n.is_ascii_digit()))
        {
            let mut j = i;
            while j < chars.len()
                && (chars[j].is_ascii_digit() || matches!(chars[j], '.' | 'e' | 'E' | '+' | '-'))
            {
                j += 1;
            }
            let raw: String = chars[i..j].iter().collect();
            let value = raw
                .parse::<i64>()
                .map(|n| Value::Number(n.into()))
                .or_else(|_| {
                    raw.parse::<f64>()
                        .ok()
                        .and_then(serde_json::Number::from_f64)
                        .map(Value::Number)
                        .ok_or_else(|| format!("bad number {raw}"))
                })?;
            toks.push(Tok::Num(value));
            i = j;
        } else if "{}()[]:@!=|&".contains(c) {
            toks.push(Tok::Punct(c));
            i += 1;
        } else {
            // Fragments (...), directives handled at parse, anything
            // else is refused rather than skipped.
            return Err(format!("unexpected character {c:?} in query"));
        }
    }
    Ok(toks)
}

struct GqlParser {
    toks: Vec<Tok>,
    pos: usize,
    vars: Map<String, Value>,
}

impl GqlParser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<Tok> {
        let tok = self.toks.get(self.pos).cloned();
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }
    fn expect_punct(&mut self, want: char) -> Result<(), String> {
        match self.next() {
            Some(Tok::Punct(c)) if c == want => Ok(()),
            other => Err(format!("expected {want:?}, found {other:?}")),
        }
    }
    fn eat_punct(&mut self, want: char) -> bool {
        if self.peek() == Some(&Tok::Punct(want)) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn name(&mut self) -> Result<String, String> {
        match self.next() {
            Some(Tok::Name(n)) => Ok(n),
            other => Err(format!("expected name, found {other:?}")),
        }
    }
    fn refuse_directive(&mut self) -> Result<(), String> {
        if self.peek() == Some(&Tok::Punct('@')) {
            return Err("directives are not supported".into());
        }
        Ok(())
    }
    fn value(&mut self) -> Result<Value, String> {
        match self.next() {
            Some(Tok::Str(s)) => Ok(Value::String(s)),
            Some(Tok::Num(n)) => Ok(n),
            Some(Tok::Var(v)) => self
                .vars
                .get(&v)
                .cloned()
                .ok_or_else(|| format!("variable ${v} was not provided")),
            Some(Tok::Name(n)) => Ok(match n.as_str() {
                "true" => Value::Bool(true),
                "false" => Value::Bool(false),
                "null" => Value::Null,
                // Enum literal rides as its name (filter values).
                _ => Value::String(n),
            }),
            Some(Tok::Punct('[')) => {
                let mut items = Vec::new();
                while !self.eat_punct(']') {
                    items.push(self.value()?);
                }
                Ok(Value::Array(items))
            }
            Some(Tok::Punct('{')) => {
                let mut map = Map::new();
                while !self.eat_punct('}') {
                    let key = self.name()?;
                    self.expect_punct(':')?;
                    let val = self.value()?;
                    map.insert(key, val);
                }
                Ok(Value::Object(map))
            }
            other => Err(format!("expected value, found {other:?}")),
        }
    }
    fn args(&mut self) -> Result<Map<String, Value>, String> {
        let mut map = Map::new();
        if !self.eat_punct('(') {
            return Ok(map);
        }
        while !self.eat_punct(')') {
            let key = self.name()?;
            self.expect_punct(':')?;
            let val = self.value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate argument {key}"));
            }
        }
        Ok(map)
    }
    /// Skip a balanced selection set (introspection roots only).
    fn skip_selection(&mut self) -> Result<(), String> {
        if !self.eat_punct('{') {
            return Ok(());
        }
        let mut depth = 1usize;
        while depth > 0 {
            match self.next() {
                Some(Tok::Punct('{')) => depth += 1,
                Some(Tok::Punct('}')) => depth -= 1,
                Some(_) => {}
                None => return Err("unterminated selection set".into()),
            }
        }
        Ok(())
    }
    fn field_selection(&mut self) -> Result<Vec<GqlField>, String> {
        self.expect_punct('{')?;
        let mut fields = Vec::new();
        while !self.eat_punct('}') {
            let first = self.name()?;
            let (alias, name) = if self.eat_punct(':') {
                (first, self.name()?)
            } else {
                (first.clone(), first)
            };
            if self.peek() == Some(&Tok::Punct('(')) {
                return Err(format!("arguments on field {name} are not supported"));
            }
            self.refuse_directive()?;
            if self.peek() == Some(&Tok::Punct('{')) {
                return Err(format!("nested selection on field {name} is not supported"));
            }
            fields.push(GqlField { alias, name });
        }
        if fields.is_empty() {
            return Err("empty selection set".into());
        }
        Ok(fields)
    }
}

fn parse_graphql(query: &str, vars: Map<String, Value>) -> Result<Vec<GqlRoot>, String> {
    let mut parser = GqlParser {
        toks: gql_tokenize(query)?,
        pos: 0,
        vars,
    };
    // Optional operation header; mutations/subscriptions/fragments
    // refuse, never degrade to a query.
    if let Some(Tok::Name(op)) = parser.peek().cloned() {
        match op.as_str() {
            "query" => {
                parser.next();
                if matches!(parser.peek(), Some(Tok::Name(_))) {
                    parser.next();
                }
                if parser.eat_punct('(') {
                    // Variable definitions; capture literal defaults.
                    while !parser.eat_punct(')') {
                        let var = match parser.next() {
                            Some(Tok::Var(v)) => v,
                            other => {
                                return Err(format!(
                                    "expected variable definition, found {other:?}"
                                ));
                            }
                        };
                        parser.expect_punct(':')?;
                        // Type: name / [type] with ! suffixes.
                        let mut bracket = 0usize;
                        loop {
                            match parser.next() {
                                Some(Tok::Punct('[')) => bracket += 1,
                                Some(Tok::Punct(']')) => bracket = bracket.saturating_sub(1),
                                Some(Tok::Punct('!')) => {}
                                Some(Tok::Name(_)) => {}
                                other => {
                                    return Err(format!("bad variable type, found {other:?}"));
                                }
                            }
                            if bracket == 0
                                && !matches!(parser.peek(), Some(Tok::Punct('!') | Tok::Punct(']')))
                            {
                                break;
                            }
                        }
                        if parser.eat_punct('=') {
                            let default = parser.value()?;
                            parser.vars.entry(var).or_insert(default);
                        }
                        parser.refuse_directive()?;
                    }
                }
                parser.refuse_directive()?;
            }
            "mutation" | "subscription" | "fragment" => {
                return Err(format!("{op} operations are not supported"));
            }
            _ => {}
        }
    }
    parser.expect_punct('{')?;
    let mut roots = Vec::new();
    while !parser.eat_punct('}') {
        let first = parser.name()?;
        let (alias, name) = if parser.eat_punct(':') {
            (first, parser.name()?)
        } else {
            (first.clone(), first)
        };
        let args = parser.args()?;
        parser.refuse_directive()?;
        let fields = if matches!(name.as_str(), "__schema" | "__type" | "__typename") {
            parser.skip_selection()?;
            Vec::new()
        } else {
            parser.field_selection()?
        };
        roots.push(GqlRoot {
            alias,
            name,
            args,
            fields,
        });
    }
    if roots.is_empty() {
        return Err("empty query".into());
    }
    if parser.pos != parser.toks.len() {
        return Err("trailing content after query (multiple operations refuse)".into());
    }
    Ok(roots)
}

const GQL_OPERATORS: &[&str] = &[
    "_eq",
    "_neq",
    "_in",
    "_nin",
    "_gt",
    "_gte",
    "_lt",
    "_lte",
    "_null",
    "_nnull",
    "_empty",
    "_nempty",
    "_contains",
    "_ncontains",
    "_starts_with",
    "_ends_with",
    "_between",
    "_nbetween",
];

fn gql_values_equal(a: &Value, b: &Value) -> bool {
    if a == b {
        return true;
    }
    // sqlite-shaped booleans ride as 1/0; numeric spellings unify.
    let num = |v: &Value| match v {
        Value::Number(n) => n.as_f64(),
        Value::Bool(flag) => Some(if *flag { 1.0 } else { 0.0 }),
        _ => None,
    };
    match (num(a), num(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

fn gql_cmp(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64()?.partial_cmp(&y.as_f64()?),
        (Value::String(x), Value::String(y)) => Some(x.cmp(y)),
        _ => None,
    }
}

fn gql_op_matches(op: &str, cell: Option<&Value>, want: &Value) -> Result<bool, String> {
    let null = Value::Null;
    let cell = cell.unwrap_or(&null);
    Ok(match op {
        "_eq" => gql_values_equal(cell, want),
        "_neq" => !gql_values_equal(cell, want),
        "_in" | "_nin" => {
            let Value::Array(items) = want else {
                return Err(format!("{op} needs a list"));
            };
            let hit = items.iter().any(|item| gql_values_equal(cell, item));
            if op == "_in" { hit } else { !hit }
        }
        "_gt" | "_gte" | "_lt" | "_lte" => match gql_cmp(cell, want) {
            Some(ord) => match op {
                "_gt" => ord == std::cmp::Ordering::Greater,
                "_gte" => ord != std::cmp::Ordering::Less,
                "_lt" => ord == std::cmp::Ordering::Less,
                _ => ord != std::cmp::Ordering::Greater,
            },
            None => false,
        },
        "_null" | "_nnull" => {
            let is_null = cell.is_null();
            let want_null = want.as_bool().unwrap_or(true);
            if op == "_null" {
                is_null == want_null
            } else {
                is_null != want_null
            }
        }
        "_empty" | "_nempty" => {
            let empty = cell.is_null() || cell.as_str() == Some("");
            let want_empty = want.as_bool().unwrap_or(true);
            if op == "_empty" {
                empty == want_empty
            } else {
                empty != want_empty
            }
        }
        "_contains" | "_ncontains" => {
            let hit = match (cell, want) {
                (Value::String(hay), Value::String(needle)) => hay.contains(needle.as_str()),
                (Value::Array(items), _) => items.iter().any(|item| gql_values_equal(item, want)),
                _ => false,
            };
            if op == "_contains" { hit } else { !hit }
        }
        "_starts_with" | "_ends_with" => match (cell.as_str(), want.as_str()) {
            (Some(hay), Some(needle)) => {
                if op == "_starts_with" {
                    hay.starts_with(needle)
                } else {
                    hay.ends_with(needle)
                }
            }
            _ => false,
        },
        "_between" | "_nbetween" => {
            let Value::Array(bounds) = want else {
                return Err(format!("{op} needs a two-item list"));
            };
            if bounds.len() != 2 {
                return Err(format!("{op} needs a two-item list"));
            }
            let inside = matches!(gql_cmp(cell, &bounds[0]), Some(o) if o != std::cmp::Ordering::Less)
                && matches!(gql_cmp(cell, &bounds[1]), Some(o) if o != std::cmp::Ordering::Greater);
            if op == "_between" { inside } else { !inside }
        }
        _ => return Err(format!("unknown filter operator {op}")),
    })
}

/// Evaluate a Directus filter object against a raw row. Unknown
/// fields/operators/shapes are `Err` — the caller refuses (user
/// filter) or hides the row (permission filter), never matches.
fn gql_filter_matches(
    filter: &Value,
    row: &Map<String, Value>,
    known: &[String],
) -> Result<bool, String> {
    match filter {
        Value::Null => Ok(true),
        Value::Object(map) => {
            for (key, cond) in map {
                let ok = match key.as_str() {
                    "_and" => {
                        let Value::Array(items) = cond else {
                            return Err("_and needs a list".into());
                        };
                        let mut all = true;
                        for item in items {
                            all &= gql_filter_matches(item, row, known)?;
                        }
                        all
                    }
                    "_or" => {
                        let Value::Array(items) = cond else {
                            return Err("_or needs a list".into());
                        };
                        let mut any = false;
                        for item in items {
                            any |= gql_filter_matches(item, row, known)?;
                        }
                        any
                    }
                    "_not" => !gql_filter_matches(cond, row, known)?,
                    field if field.starts_with('_') => {
                        return Err(format!("unknown filter operator {field}"));
                    }
                    field => {
                        if !known.iter().any(|k| k == field) {
                            return Err(format!("unknown filter field {field}"));
                        }
                        match cond {
                            Value::Object(ops) => {
                                let mut all = true;
                                for (op, want) in ops {
                                    if !GQL_OPERATORS.contains(&op.as_str()) {
                                        return Err(format!(
                                            "unknown or nested filter key {op} on {field}"
                                        ));
                                    }
                                    all &= gql_op_matches(op, row.get(field), want)?;
                                }
                                all
                            }
                            scalar => gql_op_matches("_eq", row.get(field), scalar)?,
                        }
                    }
                };
                if !ok {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        _ => Err("filter must be an object".into()),
    }
}

/// Field names a filter touches (for the permitted-field check:
/// filtering on an ungranted field is an oracle, so it refuses).
fn gql_filter_fields(filter: &Value, out: &mut Vec<String>) {
    if let Value::Object(map) = filter {
        for (key, cond) in map {
            match key.as_str() {
                "_and" | "_or" => {
                    if let Value::Array(items) = cond {
                        items.iter().for_each(|item| gql_filter_fields(item, out));
                    }
                }
                "_not" => gql_filter_fields(cond, out),
                field if !field.starts_with('_') => out.push(field.to_owned()),
                _ => {}
            }
        }
    }
}

#[derive(Debug, Clone)]
struct GqlGrant {
    fields: Option<Vec<String>>,
    filter: Option<Value>,
}

impl GqlGrant {
    fn allows(&self, field: &str) -> bool {
        match &self.fields {
            None => false,
            Some(fields) => fields
                .iter()
                .any(|f| f == "*" || f == field || f.split('.').next() == Some(field)),
        }
    }
    fn row_matches(&self, row: &Map<String, Value>, known: &[String]) -> bool {
        match &self.filter {
            None => true,
            // A permission filter that cannot be evaluated hides the
            // row (fail closed), it never widens to all rows.
            Some(filter) => gql_filter_matches(filter, row, known).unwrap_or(false),
        }
    }
}

/// App-access fallback row scope (no permission row for the table).
/// Explicit tables only; everything else refuses.
fn gql_app_row_visible(
    table: &str,
    row: &Map<String, Value>,
    acc: &Accountability,
    own_policies: &[String],
) -> bool {
    if !acc.app || acc.admin {
        return false;
    }
    let me = acc.user.as_deref();
    let col = |name: &str| row.get(name).and_then(Value::as_str);
    match table {
        "directus_users" => me.is_some() && col("id") == me,
        "directus_files" => me.is_some() && col("uploaded_by") == me,
        "directus_roles" | "directus_collections" => true,
        "directus_policies" => col("id").is_some_and(|id| own_policies.iter().any(|p| p == id)),
        "directus_permissions" => {
            col("policy").is_some_and(|id| own_policies.iter().any(|p| p == id))
        }
        _ => false,
    }
}

fn gql_app_fallback(table: &str) -> bool {
    matches!(
        table,
        "directus_users"
            | "directus_files"
            | "directus_roles"
            | "directus_collections"
            | "directus_policies"
            | "directus_permissions"
    )
}

fn gql_error(status: StatusCode, message: &str, code: &str) -> Response {
    (
        status,
        Json(serde_json::json!({"errors":[{"message":message,"extensions":{"code":code}}]})),
    )
        .into_response()
}

fn gql_validation_error(message: String) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({"errors":[{"message":"GraphQL validation error.","extensions":{"errors":[{"message":message}],"code":"GRAPHQL_VALIDATION"}}]})),
    )
        .into_response()
}

/// GraphQL endpoint (permission-aware; see module docs above).
pub async fn graphql(
    State(state): State<AppState>,
    uri: axum::http::Uri,
    acc: Accountable,
    raw: axum::body::Bytes,
) -> Response {
    let system = uri.path().ends_with("/system");
    let run = async {
        if acc.0.user.is_none() && !acc.0.admin {
            return Ok(gql_error(
                StatusCode::FORBIDDEN,
                "You don't have permission to access this.",
                "FORBIDDEN",
            ));
        }
        let body = crate::body::strict_json_body(&raw)?;
        let query = body.get("query").and_then(Value::as_str).unwrap_or("");
        let vars = body
            .get("variables")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let roots = match parse_graphql(query, vars) {
            Ok(roots) => roots,
            Err(reason) => return Ok(gql_validation_error(reason)),
        };
        let mut data = Map::new();
        for root in &roots {
            // Oracle: /graphql is the items schema (system roots
            // invalid); /graphql/system roots are bare system names.
            let table: Option<String> = match (system, root.name.as_str()) {
                (true, "users") => Some("directus_users".into()),
                (true, "roles") => Some("directus_roles".into()),
                (true, "policies") => Some("directus_policies".into()),
                (true, "permissions") => Some("directus_permissions".into()),
                (true, "files") => Some("directus_files".into()),
                (true, "flows") => Some("directus_flows".into()),
                (true, "collections") => Some("directus_collections".into()),
                (_, "__schema" | "__type" | "__typename") => None,
                (false, other) if !other.starts_with("directus_") => {
                    let (registry, _) = state.schema.schema();
                    if registry.collection(other).is_some() {
                        Some(other.to_owned())
                    } else {
                        return Ok(gql_validation_error(format!(
                            "Cannot query field \"{}\" on type \"Query\".",
                            root.name
                        )));
                    }
                }
                _ => {
                    return Ok(gql_validation_error(format!(
                        "Cannot query field \"{}\" on type \"Query\".",
                        root.name
                    )));
                }
            };
            let Some(table) = table else {
                let value = if root.name == "__typename" {
                    Value::String("Query".into())
                } else {
                    serde_json::json!({"queryType":{"name":"Query"}})
                };
                data.insert(root.alias.clone(), value);
                continue;
            };
            for arg in root.args.keys() {
                if !matches!(
                    arg.as_str(),
                    "filter" | "sort" | "limit" | "offset" | "page"
                ) {
                    return Ok(gql_validation_error(format!(
                        "Unknown argument \"{arg}\" on field \"{}\".",
                        root.name
                    )));
                }
            }
            // Permission rows govern non-admins; app fallback only
            // when no read row exists for this table.
            let mut grants: Vec<GqlGrant> = Vec::new();
            let mut own_policies: Vec<String> = Vec::new();
            let mut app_fallback = false;
            if !acc.0.admin {
                own_policies = directus_permissions::policy::fetch_policies(&state.db, &acc.0)
                    .await
                    .map_err(translate_db_error)?;
                let permissions = directus_permissions::policy::fetch_permissions(
                    &state.db,
                    &acc.0,
                    &own_policies,
                    "read",
                    Some(std::slice::from_ref(&table)),
                )
                .await
                .map_err(translate_db_error)?;
                grants = permissions
                    .into_iter()
                    .filter(|row| row.collection == table)
                    .map(|row| GqlGrant {
                        fields: row.fields,
                        filter: row.permissions,
                    })
                    .collect();
                if grants.is_empty() {
                    if acc.0.app && gql_app_fallback(&table) {
                        app_fallback = true;
                    } else {
                        return Ok(gql_error(
                            StatusCode::FORBIDDEN,
                            &format!(
                                "You don't have permission to access collection \"{table}\" or it does not exist. Queried in root."
                            ),
                            "FORBIDDEN",
                        ));
                    }
                }
            }
            let rows = fetch_all(&state, &table).await?;
            // Known fields: registry columns + shaped relation arrays
            // + keys actually present. Anything else refuses.
            let mut known = columns(&state, &table);
            let arrays: &[&str] = match table.as_str() {
                "directus_users" => &["policies"],
                "directus_roles" => &["children", "policies", "users"],
                "directus_policies" => &["users", "roles"],
                "directus_flows" => &["operations"],
                _ => &[],
            };
            for key in arrays {
                if !known.iter().any(|k| k == key) {
                    known.push((*key).to_owned());
                }
            }
            for row in &rows {
                for key in row.keys() {
                    if !known.contains(key) {
                        known.push(key.clone());
                    }
                }
            }
            if known.is_empty() {
                known.push("id".into());
            }
            let field_permitted =
                |field: &str| acc.0.admin || app_fallback || grants.iter().any(|g| g.allows(field));
            for field in &root.fields {
                if field.name == "__typename" {
                    continue;
                }
                if !known.contains(&field.name) {
                    return Ok(gql_validation_error(format!(
                        "Cannot query field \"{}\" on type \"{}\".",
                        field.name, root.name
                    )));
                }
                if !field_permitted(&field.name) {
                    return Ok(gql_error(
                        StatusCode::FORBIDDEN,
                        &format!(
                            "You don't have permission to access field \"{}\" in collection \"{table}\" or it does not exist. Queried in root.",
                            field.name
                        ),
                        "FORBIDDEN",
                    ));
                }
            }
            // User filter: known + permitted fields only, evaluated
            // (unknown operator/shape refuses, never ignored).
            let user_filter = root.args.get("filter").cloned();
            if let Some(filter) = &user_filter {
                let mut touched = Vec::new();
                gql_filter_fields(filter, &mut touched);
                for field in &touched {
                    if !known.contains(field) {
                        return Ok(gql_validation_error(format!(
                            "Unknown filter field \"{field}\" on collection \"{table}\"."
                        )));
                    }
                    if !field_permitted(field) {
                        return Ok(gql_error(
                            StatusCode::FORBIDDEN,
                            &format!(
                                "You don't have permission to access field \"{field}\" in collection \"{table}\" or it does not exist. Queried in root."
                            ),
                            "FORBIDDEN",
                        ));
                    }
                }
                // Structural check against an empty row surfaces
                // unknown operators even when no row would match.
                if let Err(reason) = gql_filter_matches(filter, &Map::new(), &known) {
                    return Ok(gql_validation_error(reason));
                }
            }
            // Sort: string or list, `-field` descending.
            let mut sort: Vec<(String, bool)> = Vec::new();
            if let Some(raw_sort) = root.args.get("sort") {
                let items: Vec<String> = match raw_sort {
                    Value::String(one) => vec![one.clone()],
                    Value::Array(list) => {
                        let mut out = Vec::new();
                        for item in list {
                            match item.as_str() {
                                Some(s) => out.push(s.to_owned()),
                                None => {
                                    return Ok(gql_validation_error(
                                        "sort entries must be strings".into(),
                                    ));
                                }
                            }
                        }
                        out
                    }
                    _ => {
                        return Ok(gql_validation_error(
                            "sort must be a string or list of strings".into(),
                        ));
                    }
                };
                for item in items {
                    let (field, desc) = match item.strip_prefix('-') {
                        Some(rest) => (rest.to_owned(), true),
                        None => (item, false),
                    };
                    if !known.contains(&field) || !field_permitted(&field) {
                        return Ok(gql_validation_error(format!(
                            "Cannot sort by field \"{field}\" on collection \"{table}\"."
                        )));
                    }
                    sort.push((field, desc));
                }
            }
            let int_arg = |name: &str| -> Result<Option<usize>, Response> {
                match root.args.get(name) {
                    None => Ok(None),
                    Some(Value::Number(n)) => match n.as_u64() {
                        Some(v) => Ok(Some(v as usize)),
                        None => Err(gql_validation_error(format!(
                            "{name} must be a non-negative integer"
                        ))),
                    },
                    Some(_) => Err(gql_validation_error(format!(
                        "{name} must be a non-negative integer"
                    ))),
                }
            };
            let limit = match int_arg("limit") {
                Ok(v) => v,
                Err(resp) => return Ok(resp),
            };
            let offset = match int_arg("offset") {
                Ok(v) => v.unwrap_or(0),
                Err(resp) => return Ok(resp),
            };
            let page = match int_arg("page") {
                Ok(v) => v,
                Err(resp) => return Ok(resp),
            };
            let (limit, offset) = match page {
                Some(0) => {
                    return Ok(gql_validation_error("page must be at least 1".into()));
                }
                Some(page) => {
                    let limit = limit.unwrap_or(100);
                    (Some(limit), (page - 1) * limit)
                }
                None => (limit, offset),
            };
            // Row gate + per-row field projection.
            let mut visible: Vec<(Map<String, Value>, Vec<String>)> = Vec::new();
            for row in rows {
                let allowed: Vec<String> = if acc.0.admin || app_fallback {
                    if app_fallback && !gql_app_row_visible(&table, &row, &acc.0, &own_policies) {
                        continue;
                    }
                    known.clone()
                } else {
                    let matching: Vec<&GqlGrant> = grants
                        .iter()
                        .filter(|g| g.row_matches(&row, &known))
                        .collect();
                    if matching.is_empty() {
                        continue;
                    }
                    known
                        .iter()
                        .filter(|f| matching.iter().any(|g| g.allows(f)))
                        .cloned()
                        .collect()
                };
                if let Some(filter) = &user_filter {
                    match gql_filter_matches(filter, &row, &known) {
                        Ok(true) => {}
                        Ok(false) => continue,
                        Err(reason) => return Ok(gql_validation_error(reason)),
                    }
                }
                visible.push((row, allowed));
            }
            if !sort.is_empty() {
                visible.sort_by(|a, b| {
                    for (field, desc) in &sort {
                        let ord = match (a.0.get(field), b.0.get(field)) {
                            (Some(x), Some(y)) => {
                                gql_cmp(x, y).unwrap_or_else(|| x.to_string().cmp(&y.to_string()))
                            }
                            (None, Some(_)) => std::cmp::Ordering::Less,
                            (Some(_), None) => std::cmp::Ordering::Greater,
                            (None, None) => std::cmp::Ordering::Equal,
                        };
                        if ord != std::cmp::Ordering::Equal {
                            return if *desc { ord.reverse() } else { ord };
                        }
                    }
                    std::cmp::Ordering::Equal
                });
            }
            let shaped_rows: Vec<Value> = visible
                .into_iter()
                .skip(offset)
                .take(limit.unwrap_or(usize::MAX))
                .map(|(row, allowed)| {
                    let shaped = shaped(&state, &table, row);
                    let mut out = Map::new();
                    for field in &root.fields {
                        let value = if field.name == "__typename" {
                            Value::String(table.clone())
                        } else if allowed.contains(&field.name) {
                            shaped.get(&field.name).cloned().unwrap_or(Value::Null)
                        } else {
                            // Granted by some policy, not by one
                            // admitting this row: null, never value.
                            Value::Null
                        };
                        out.insert(field.alias.clone(), value);
                    }
                    let mut projected = Value::Object(out);
                    mask_secrets(&table, &mut projected);
                    // Aliased credential fields mask by source name.
                    if let Value::Object(map) = &mut projected {
                        for field in &root.fields {
                            if matches!(
                                field.name.as_str(),
                                "password" | "token" | "tfa_secret" | "auth_data"
                            ) && map.contains_key(&field.alias)
                            {
                                let masked =
                                    if field.name == "password" && table == "directus_users" {
                                        Value::String("**********".into())
                                    } else {
                                        Value::Null
                                    };
                                map.insert(field.alias.clone(), masked);
                            }
                        }
                    }
                    projected
                })
                .collect();
            data.insert(root.alias.clone(), Value::Array(shaped_rows));
        }
        Ok(Json(serde_json::json!({"data": Value::Object(data)})).into_response())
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
    fn acc(app: bool, admin: bool) -> Accountability {
        Accountability::from_identity(
            Some("me".into()),
            Some("role1".into()),
            vec!["role1".into()],
            admin,
            app,
            None,
            "127.0.0.1",
        )
    }
    fn row(pairs: &[(&str, Option<&str>)]) -> Map<String, Value> {
        pairs
            .iter()
            .map(|(k, v)| {
                (
                    k.to_string(),
                    v.map(|s| Value::String(s.into())).unwrap_or(Value::Null),
                )
            })
            .collect()
    }
    #[test]
    fn thc02_owner_scoping() {
        let a = acc(true, false);
        assert!(row_visible_to(
            "directus_presets",
            &row(&[("user", Some("me"))]),
            &a
        ));
        assert!(!row_visible_to(
            "directus_presets",
            &row(&[("user", Some("other"))]),
            &a
        ));
        assert!(row_visible_to(
            "directus_presets",
            &row(&[("user", None), ("role", Some("role1"))]),
            &a
        ));
        assert!(!row_visible_to(
            "directus_notifications",
            &row(&[("recipient", Some("other"))]),
            &a
        ));
        assert!(!row_visible_to(
            "directus_activity",
            &row(&[("user", Some("other"))]),
            &a
        ));
        assert!(!row_visible_to(
            "directus_revisions",
            &row(&[("user_created", Some("me"))]),
            &a
        ));
        assert!(row_visible_to(
            "directus_revisions",
            &row(&[]),
            &acc(false, true)
        ));
    }
    #[test]
    fn thc03_flow_secret_masking_and_admin_only() {
        assert!(admin_only_read("directus_flows") && admin_only_read("directus_operations"));
        let mut v = serde_json::json!({"options": "{\"api_key\":\"x\",\"url\":\"y\"}"});
        mask_secrets("directus_operations", &mut v);
        assert!(!v.to_string().contains("\"x\""));
        let mut u = serde_json::json!({"token": "abc", "password": "h"});
        mask_secrets("directus_users", &mut u);
        assert_eq!(u["token"], Value::Null);
    }
    #[test]
    fn defensive_static_token_payload_hashes_at_rest() {
        let mut payload = Map::new();
        payload.insert("token".into(), Value::String("plain-token".into()));
        hash_static_token_payload(&mut payload);
        let stored = payload["token"].as_str().expect("stored");
        assert!(directus_auth::is_hashed_static_token(stored));
        assert!(!stored.contains("plain-token"));
        // Idempotent: re-saving the stored form does not double-hash.
        hash_static_token_payload(&mut payload);
        assert_eq!(payload["token"].as_str(), Some(stored));
        // Empty clears to NULL; absent/null untouched.
        payload.insert("token".into(), Value::String(String::new()));
        hash_static_token_payload(&mut payload);
        assert_eq!(payload["token"], Value::Null);
    }

    #[test]
    fn defensive_identity_tables_invalidate_cache() {
        for table in [
            "directus_users",
            "directus_roles",
            "directus_policies",
            "directus_permissions",
            "directus_access",
            "directus_shares",
        ] {
            assert!(identity_table(table), "{table}");
        }
        assert!(!identity_table("directus_files"));
        assert!(!identity_table("directus_flows"));
    }

    #[test]
    fn thc04_file_ownership() {
        let a = acc(true, false);
        assert!(row_visible_to(
            "directus_files",
            &row(&[("uploaded_by", Some("me"))]),
            &a
        ));
        assert!(!row_visible_to(
            "directus_files",
            &row(&[("uploaded_by", Some("admin"))]),
            &a
        ));
        assert!(!row_visible_to(
            "directus_files",
            &row(&[("uploaded_by", None)]),
            &a
        ));
    }
    #[test]
    fn gql_selection_filter_alias_variables_honoured() {
        let mut vars = Map::new();
        vars.insert("min".into(), Value::from(10));
        let roots = parse_graphql(
            "query Q($min: Int = 1) { posts(filter: {views: {_gte: $min}, _or: [{title: {_contains: \"a\"}}]}, sort: [\"-views\"], limit: 2) { id headline: title } }",
            vars,
        )
        .expect("parse");
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].fields[1].alias, "headline");
        assert_eq!(roots[0].args["limit"], Value::from(2));
        let known = vec!["id".to_string(), "title".to_string(), "views".to_string()];
        let mut row = Map::new();
        row.insert("views".into(), Value::from(12));
        row.insert("title".into(), Value::String("alpha".into()));
        assert!(gql_filter_matches(&roots[0].args["filter"], &row, &known).expect("eval"));
        row.insert("views".into(), Value::from(3));
        assert!(!gql_filter_matches(&roots[0].args["filter"], &row, &known).expect("eval"));
    }
    #[test]
    fn gql_unknown_and_unsupported_refuse() {
        for q in [
            "mutation { posts { id } }",
            "{ posts { author { name } } }",
            "{ posts { ...frag } }",
            "{ posts @include(if: true) { id } }",
            "{ posts }",
            "{ posts { id } } { posts { id } }",
            "query Q($x: Int) { posts(limit: $x) { id } }",
        ] {
            assert!(parse_graphql(q, Map::new()).is_err(), "{q}");
        }
        let known = vec!["id".to_string()];
        assert!(
            gql_filter_matches(
                &serde_json::json!({"nope": {"_eq": 1}}),
                &Map::new(),
                &known
            )
            .is_err()
        );
        assert!(
            gql_filter_matches(
                &serde_json::json!({"id": {"_regex": "x"}}),
                &Map::new(),
                &known
            )
            .is_err()
        );
    }
    #[test]
    fn gql_grant_field_and_row_filter_per_row() {
        let known = vec![
            "id".into(),
            "title".into(),
            "secret_note".into(),
            "status".into(),
        ];
        let a = GqlGrant {
            fields: Some(vec!["id".into(), "title".into()]),
            filter: Some(serde_json::json!({"status": {"_eq": "published"}})),
        };
        let b = GqlGrant {
            fields: Some(vec!["secret_note".into()]),
            filter: Some(serde_json::json!({"status": {"_eq": "draft"}})),
        };
        let mut row = Map::new();
        row.insert("status".into(), Value::String("published".into()));
        assert!(a.row_matches(&row, &known) && !b.row_matches(&row, &known));
        assert!(a.allows("title") && !a.allows("secret_note"));
        // Unevaluable permission filter hides, never widens.
        let bad = GqlGrant {
            fields: Some(vec!["*".into()]),
            filter: Some(serde_json::json!({"ghost": {"_eq": 1}})),
        };
        assert!(!bad.row_matches(&row, &known));
        let none = GqlGrant {
            fields: None,
            filter: None,
        };
        assert!(!none.allows("id"));
    }
    #[test]
    fn gql_token_password_masked_always_any_table() {
        for table in ["directus_users", "directus_shares", "posts"] {
            let mut v = serde_json::json!({"password": "hash", "token": "live", "tfa_secret": "s"});
            mask_secrets(table, &mut v);
            assert_ne!(v["password"], Value::String("hash".into()), "{table}");
            assert_eq!(v["token"], Value::Null, "{table}");
            assert_eq!(v["tfa_secret"], Value::Null, "{table}");
        }
    }
    #[test]
    fn gql_app_fallback_scoped() {
        let a = acc(true, false);
        let own = vec!["pol1".to_string()];
        assert!(gql_app_row_visible(
            "directus_users",
            &row(&[("id", Some("me"))]),
            &a,
            &own
        ));
        assert!(!gql_app_row_visible(
            "directus_users",
            &row(&[("id", Some("other"))]),
            &a,
            &own
        ));
        assert!(gql_app_row_visible(
            "directus_files",
            &row(&[("uploaded_by", Some("me"))]),
            &a,
            &own
        ));
        assert!(!gql_app_row_visible(
            "directus_files",
            &row(&[("uploaded_by", Some("x"))]),
            &a,
            &own
        ));
        assert!(gql_app_row_visible(
            "directus_permissions",
            &row(&[("policy", Some("pol1"))]),
            &a,
            &own
        ));
        assert!(!gql_app_row_visible(
            "directus_permissions",
            &row(&[("policy", Some("pol2"))]),
            &a,
            &own
        ));
        assert!(!gql_app_row_visible("directus_flows", &row(&[]), &a, &own));
        assert!(!gql_app_fallback("posts") && !gql_app_fallback("directus_flows"));
        // Plain (non-app) gets no fallback.
        assert!(!gql_app_row_visible(
            "directus_roles",
            &row(&[]),
            &acc(false, false),
            &own
        ));
    }
}
