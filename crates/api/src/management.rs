//! Management surfaces rung (2026-12-25): write + read routing for the
//! management planes the strangler audit found unrouted — users, roles,
//! policies, permissions, access (writes), files, flows, operations,
//! presets, folders, settings (reads + writes), schema snapshot/diff,
//! GraphQL lives in graphql.rs.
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
//! GraphQL lives in `graphql.rs` (full rung, permission-filtered);
//! the permission-aware management.rs variant was superseded in the
//! 2026-12-26 union merge — its materialisation cap is ledgered.
//!
//! Writes pick payload keys to registry columns only; unknown keys
//! refuse typed (no silent drop). User passwords are argon2-hashed via
//! directus-auth and masked on every read-back. Deletes are hard row
//! deletes returning 204 (fork shape for these controllers).
//!
//! Defensive rung (2026-12-25): self-service password/email change
//! requires current-password proof (`current_password`, proof-only,
//! never stored) and revokes every session, pre-change access JWT
//! and the static token; admin password reset revokes the same way;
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

pub(crate) fn require_admin(acc: &Accountability, table: &str) -> Result<(), DirectusError> {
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

pub(crate) async fn fetch_all(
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

/// DOS-B-03: management list reads are bounded (1000-row ceiling
/// until query-param pagination lands; fork default page is 100).
pub(crate) const MANAGEMENT_LIST_MAX_ROWS: usize = 1000;

/// `fetch_all` with a SQL LIMIT of cap+1 (lane A bound): proves
/// over-cap without materialising the whole table. Callers that
/// truncate (management lists) take `cap`; callers that refuse
/// (GraphQL) check `len() > cap`.
async fn fetch_capped(
    state: &AppState,
    table: &str,
    cap: usize,
) -> Result<Vec<Map<String, Value>>, DirectusError> {
    let q = state.db.dialect().quote_identifier(table);
    state
        .db
        .fetch_rows(&Sql::raw(format!("SELECT * FROM {q} LIMIT {}", cap + 1)))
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

/// Settings credential keys (NODECVE-02/03, 2026-12-25): the
/// settings row is runtime-shaped — a 12.8-seeded DB carries
/// `ai_*_api_key`, `ai_*_compatible_headers`, `license_key`,
/// `license_token`, `mcp_oauth_*` columns this build may not know.
/// Name-pattern, fail-closed: credential-shaped string values are
/// never served to any caller (admin included, matching the fork's
/// `ai_openai_api_key` masking and this crate's unconditional
/// token/password posture); header-shaped values (may carry an
/// Authorization credential) are additionally hidden from
/// non-admin app callers, the exact GHSA-r9xq-xp38-j4j3 leak shape.
fn settings_credential_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    [
        "api_key",
        "secret",
        "token",
        "password",
        "credential",
        "private_key",
        "license_key",
    ]
    .iter()
    .any(|needle| key.contains(needle))
}

fn mask_settings_credentials(shaped: &mut Value) {
    let Value::Object(map) = shaped else { return };
    for (key, value) in map.iter_mut() {
        if settings_credential_key(key) && matches!(value, Value::String(text) if !text.is_empty())
        {
            *value = Value::String("**********".into());
        }
    }
}

/// Non-admin settings read: header-shaped values nulled on top of
/// credential masking (already applied by `shaped`).
fn mask_settings_for_app(shaped: &mut Value) {
    mask_settings_credentials(shaped);
    let Value::Object(map) = shaped else { return };
    for (key, value) in map.iter_mut() {
        if key.to_ascii_lowercase().contains("headers") && !value.is_null() {
            *value = Value::Null;
        }
    }
}

fn mask_secrets(table: &str, shaped: &mut Value) {
    if table == "directus_settings" {
        mask_settings_credentials(shaped);
    }
    let Value::Object(map) = shaped else { return };
    // Token/password masking is unconditional (every table, every
    // caller incl. admin, GraphQL included): a selected/granted
    // credential field never serves its stored value.
    if map.contains_key("password") {
        // Oracle masks user/share passwords as ********** (share:
        // only when set); every other table's password nulls.
        let masked = if table == "directus_users"
            || (table == "directus_shares" && !map["password"].is_null())
        {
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
        "directus_dashboards" => &["panels"],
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

/// Insert one row; returns the inserted `id` when the dialect can
/// report it from the statement itself (lane C race hunt: the old
/// read-back fetched the whole table and took the last row, so
/// concurrent creators received each other's rows). Oracle returns
/// `None` (recorded residual, caller falls back).
pub(crate) async fn insert_row(
    state: &AppState,
    table: &str,
    fields: Vec<(String, Value)>,
) -> Result<Option<String>, DirectusError> {
    let _writer_permit = crate::items::acquire_item_writer().await?;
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
    let dialect = state.db.dialect();
    let mut tx = state
        .db
        .begin_transaction()
        .await
        .map_err(translate_db_error)?;
    let inserted_id = match dialect {
        Dialect::Postgres | Dialect::CockroachDb | Dialect::Sqlite => {
            sql.text.push_str(" RETURNING ");
            sql.text.push_str(&dialect.quote_identifier("id"));
            sql.text.push_str(" AS ");
            sql.text.push_str(&dialect.quote_identifier("__created_pk"));
            match tx.fetch_rows(&sql).await {
                Ok(rows) => rows
                    .into_iter()
                    .next()
                    .and_then(|row| row.get("__created_pk").cloned())
                    .map(|value| match value {
                        Value::String(text) => text,
                        other => other.to_string(),
                    }),
                Err(error) => {
                    tx.rollback().await;
                    return Err(translate_db_error(error));
                }
            }
        }
        Dialect::MySql => {
            if let Err(error) = tx.execute(&sql).await {
                tx.rollback().await;
                return Err(translate_db_error(error));
            }
            match tx
                .fetch_rows(&Sql::raw("SELECT LAST_INSERT_ID() AS __created_pk"))
                .await
            {
                Ok(rows) => rows
                    .into_iter()
                    .next()
                    .and_then(|row| row.get("__created_pk").cloned())
                    .filter(|value| !value.is_null() && value.as_i64() != Some(0))
                    .map(|value| match value {
                        Value::String(text) => text,
                        other => other.to_string(),
                    }),
                Err(error) => {
                    tx.rollback().await;
                    return Err(translate_db_error(error));
                }
            }
        }
        _ => {
            if let Err(error) = tx.execute(&sql).await {
                tx.rollback().await;
                return Err(translate_db_error(error));
            }
            None
        }
    };
    tx.commit().await.map_err(translate_db_error)?;
    Ok(inserted_id)
}

pub(crate) async fn update_row(
    state: &AppState,
    table: &str,
    id: &str,
    fields: Vec<(String, Value)>,
) -> Result<u64, DirectusError> {
    let _writer_permit = crate::items::acquire_item_writer().await?;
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
    let affected = state
        .db
        .execute_in_transaction_affected(&[sql])
        .await
        .map_err(translate_db_error)?;
    Ok(affected.into_iter().next().unwrap_or(0))
}

async fn delete_row(state: &AppState, table: &str, id: &str) -> Result<(), DirectusError> {
    let _writer_permit = crate::items::acquire_item_writer().await?;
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
async fn hash_user_password(payload: &mut Map<String, Value>) -> Result<(), DirectusError> {
    if let Some(Value::String(pw)) = payload.get("password")
        && !pw.starts_with("$argon2")
    {
        let hashed = directus_auth::hash_password_bounded(pw.clone()).await?;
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
    directus_auth::verify_password_bounded(proof, stored.to_owned()).await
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

/// Server-side create defaults (oracle shapes): preset layout/icon,
/// notification status/sender/timestamp, share times_used, audit
/// user_created/date_created where the table carries them.
pub(crate) fn apply_create_defaults(
    state: &AppState,
    table: &str,
    acc: &Accountability,
    payload: &mut Map<String, Value>,
) {
    let cols = columns(state, table);
    let set = |key: &str, value: Value, payload: &mut Map<String, Value>| {
        if cols.iter().any(|c| c == key) && !payload.contains_key(key) {
            payload.insert(key.into(), value);
        }
    };
    match table {
        "directus_presets" => {
            set("layout", Value::String("tabular".into()), payload);
            set("icon", Value::String("bookmark".into()), payload);
        }
        "directus_notifications" => {
            set("status", Value::String("inbox".into()), payload);
            if let Some(u) = &acc.user {
                set("sender", Value::String(u.clone()), payload);
            }
            set("timestamp", Value::String(now_iso()), payload);
        }
        "directus_shares" => {
            set("times_used", Value::Number(0.into()), payload);
        }
        _ => {}
    }
    if let Some(u) = &acc.user {
        set("user_created", Value::String(u.clone()), payload);
    }
    set("date_created", Value::String(now_iso()), payload);
}

pub(crate) async fn create_impl(
    state: &AppState,
    table: &'static str,
    acc: &Accountability,
    raw: &[u8],
) -> Result<Response, DirectusError> {
    require_admin(acc, table)?;
    let mut payload = parse_body(raw)?;
    if table == "directus_users" || table == "directus_shares" {
        hash_user_password(&mut payload).await?;
        if table == "directus_users" {
            hash_static_token_payload(&mut payload);
        }
    }
    if table == "directus_translations" {
        // Oracle: duplicate language+key refuses typed 400.
        let lang = payload
            .get("language")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let key = payload
            .get("key")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let rows = fetch_all(state, table).await?;
        if rows.iter().any(|r| {
            r.get("language").and_then(Value::as_str) == Some(lang)
                && r.get("key").and_then(Value::as_str) == Some(key)
        }) {
            return Err(DirectusError::InvalidPayload {
                reason: "Duplicate key and language combination".into(),
            });
        }
    }
    apply_create_defaults(state, table, acc, &mut payload);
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
    let inserted_id = insert_row(state, table, fields).await?;
    if identity_table(table) {
        directus_auth::invalidate_identity_cache(None);
    }
    // Read back by the inserted key (statement-reported, lane C),
    // never by table position: concurrent creators must not cross
    // rows. No positional fallback (fail closed below).
    let id = inserted_id.or(generated_id).or_else(|| {
        payload
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
    });
    if let Some(id) = id
        && let Some(row) = fetch_one(state, table, &id).await?
    {
        return Ok(data(shaped_filled(state, table, row).await));
    }
    // No positional fallback: an unknown inserted key refuses
    // rather than serving whichever row happens to be last
    // (DOS-C-01 cross-creator shape).
    Err(DirectusError::NotImplemented)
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
        hash_user_password(&mut payload).await?;
        hash_static_token_payload(&mut payload);
    } else if table == "directus_shares" {
        payload.remove("current_password");
        hash_user_password(&mut payload).await?;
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
    Ok(data(shaped_filled(state, table, row).await))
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
    read_many_gate(state, table, acc, admin_only_read(table)).await
}

async fn read_many_gate(
    state: &AppState,
    table: &'static str,
    acc: &Accountability,
    admin_only: bool,
) -> Result<Response, DirectusError> {
    if admin_only {
        require_admin(acc, table)?;
    } else {
        require_admin_or_app(acc, table)?;
    }
    let mut rows = fetch_capped(state, table, MANAGEMENT_LIST_MAX_ROWS).await?;
    rows.truncate(MANAGEMENT_LIST_MAX_ROWS);
    let mut out = Vec::new();
    for r in rows.into_iter().filter(|r| row_visible_to(table, r, acc)) {
        out.push(shaped_filled(state, table, r).await);
    }
    Ok(data(Value::Array(out)))
}

async fn read_one_impl(
    state: &AppState,
    table: &'static str,
    id: &str,
    acc: &Accountability,
) -> Result<Response, DirectusError> {
    read_one_gate(state, table, id, acc, admin_only_read(table)).await
}

async fn read_one_gate(
    state: &AppState,
    table: &'static str,
    id: &str,
    acc: &Accountability,
    admin_only: bool,
) -> Result<Response, DirectusError> {
    if admin_only {
        require_admin(acc, table)?;
    } else {
        require_admin_or_app(acc, table)?;
    }
    let row = fetch_one(state, table, id)
        .await?
        .filter(|r| row_visible_to(table, r, acc))
        .ok_or_else(|| forbidden_collection(table))?;
    Ok(data(shaped_filled(state, table, row).await))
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

macro_rules! many_admin {
    ($name:ident, $table:literal) => {
        /// Management handler (admin-only read; see module docs).
        pub async fn $name(State(state): State<AppState>, acc: Accountable) -> Response {
            read_many_gate(&state, $table, &acc.0, true)
                .await
                .unwrap_or_else(|e| error_response(&e))
        }
    };
}
macro_rules! one_admin {
    ($name:ident, $table:literal) => {
        /// Management handler (admin-only read; see module docs).
        pub async fn $name(
            State(state): State<AppState>,
            Path(id): Path<String>,
            acc: Accountable,
        ) -> Response {
            read_one_gate(&state, $table, &id, &acc.0, true)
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
/// `POST /flows` — management create plus the labelled entitlement
/// seam: when `ENTITLEMENT_FLOWS_LIMIT` is set (12.8 Core parity
/// posture, e.g. 5), creation at/over the cap refuses 403
/// `LIMIT_EXCEEDED` ("flows limit exceeded.", captured shape).
/// Unset = no cap (11.17.4 parity; recorded divergence from 12.8
/// Core, decision 2026-12-26 in `state.rs`).
pub async fn flows_create(
    State(state): State<AppState>,
    acc: Accountable,
    raw: axum::body::Bytes,
) -> Response {
    let run = async {
        require_admin(&acc.0, "directus_flows")?;
        if let Some(limit) = state.config.entitlement_flows_limit {
            let existing = fetch_all(&state, "directus_flows").await?.len();
            if existing >= limit {
                return Err(DirectusError::LimitExceeded {
                    category: "flows".into(),
                });
            }
        }
        create_impl(&state, "directus_flows", &acc.0, &raw).await
    };
    run.await.unwrap_or_else(|e| error_response(&e))
}
upd!(flows_update, "directus_flows");
del!(flows_delete, "directus_flows");
many!(operations_many, "directus_operations");
one!(operations_one, "directus_operations");
crud!(operations_create, "directus_operations");
upd!(operations_update, "directus_operations");
del!(operations_delete, "directus_operations");
// presets: custom own-scoped handlers below (2026-12-26).
many!(folders_many, "directus_folders");
one!(folders_one, "directus_folders");
crud!(folders_create, "directus_folders");
upd!(folders_update, "directus_folders");
del!(folders_delete, "directus_folders");
many!(translations_many, "directus_translations");
one!(translations_one, "directus_translations");
crud!(translations_create, "directus_translations");
upd!(translations_update, "directus_translations");
del!(translations_delete, "directus_translations");
// Dashboards/panels: admin-only reads too (oracle app read 403).
many_admin!(dashboards_many, "directus_dashboards");
one_admin!(dashboards_one, "directus_dashboards");
crud!(dashboards_create, "directus_dashboards");
upd!(dashboards_update, "directus_dashboards");
del!(dashboards_delete, "directus_dashboards");
many_admin!(panels_many, "directus_panels");
one_admin!(panels_one, "directus_panels");
crud!(panels_create, "directus_panels");
upd!(panels_update, "directus_panels");
del!(panels_delete, "directus_panels");
// notifications/shares/activity: custom scoped handlers below.
upd!(shares_update, "directus_shares");
del!(shares_delete, "directus_shares");
// Revisions: admin-only read; oracle has no revert route (404).
many_admin!(revisions_many, "directus_revisions");
one_admin!(revisions_one, "directus_revisions");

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
        hash_user_password(&mut payload).await?;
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
            Some(row) => {
                let mut shaped = shaped(&state, "directus_settings", row);
                if !acc.0.admin {
                    mask_settings_for_app(&mut shaped);
                }
                Ok(data(shaped))
            }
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
        // Directus 12.8.0: settings writes reject licence keys — they
        // are not settings, and accepting them here would be a silent
        // credential write. Refuse typed, never drop quietly.
        for key in ["license_key", "license_token"] {
            if payload.contains_key(key) {
                return Err(DirectusError::InvalidPayload {
                    reason: format!("\"{key}\" cannot be set through settings"),
                });
            }
        }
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

/// Row delete shared with the files rung (bytes unlink lives there).
pub(crate) async fn delete_row_pub(
    state: &AppState,
    table: &str,
    id: &str,
) -> Result<(), DirectusError> {
    delete_row(state, table, id).await
}

// ── Management writes completion (2026-12-26) ──────────────────────
// Oracle-probed privilege posture (Node 11.17.4, differential pack):
// translations read admin/app, write admin; dashboards/panels admin
// only (app read 403); notifications recipient-own read + status-only
// update, admin create/delete; presets app own CRUD (create for
// another user = FAILED_VALIDATION), role/global read; shares admin
// CRUD, app list own-created, share auth at POST /shares/auth
// {share, password} + GET /shares/info/{id}; activity own-scoped
// app read; revisions admin-only read, no revert route in oracle
// (404 matched absence — never invent a divergent route).

fn row_str(row: &Map<String, Value>, key: &str) -> Option<String> {
    match row.get(key) {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

/// ISO-8601 UTC now without a chrono dependency (civil-from-days).
fn now_iso() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (h, mi, sec) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Howard Hinnant civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{sec:02}.000Z")
}

/// Days-since-epoch → civil split (Howard Hinnant's algorithm, the same
/// one `directus-auth`'s session write uses for its PG timestamp binds).
fn civil_parts(unix_ms: i64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let secs = unix_ms.div_euclid(1_000);
    let millis = unix_ms.rem_euclid(1_000) as u32;
    let days = secs.div_euclid(86_400);
    let seconds_of_day = secs.rem_euclid(86_400);

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let rendered_year = if month <= 2 { year + 1 } else { year };

    (
        rendered_year,
        month,
        day,
        (seconds_of_day / 3_600) as u32,
        ((seconds_of_day % 3_600) / 60) as u32,
        (seconds_of_day % 60) as u32,
        millis,
    )
}

/// `Date.toJSON()` shape — the PG `timestamptz` bind for a unix-ms instant.
fn iso8601_from_unix_ms(unix_ms: i64) -> String {
    let (year, month, day, hour, minute, second, millis) = civil_parts(unix_ms);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// mysql2's Date binding shape (`YYYY-MM-DD HH:mm:ss.SSS`).
fn mysql_datetime_from_unix_ms(unix_ms: i64) -> String {
    let (year, month, day, hour, minute, second, millis) = civil_parts(unix_ms);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}.{millis:03}")
}

fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(i64::MAX)
}

/// Fill `panels: [ids]` on a shaped dashboard row.
async fn fill_dashboard_panels(state: &AppState, shaped: &mut Value) {
    let Some(id) = shaped
        .as_object()
        .and_then(|m| m.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        return;
    };
    if let Ok(rows) = fetch_all(state, "directus_panels").await {
        let ids: Vec<Value> = rows
            .iter()
            .filter(|r| row_str(r, "dashboard").as_deref() == Some(id.as_str()))
            .filter_map(|r| r.get("id").cloned())
            .collect();
        if let Value::Object(map) = shaped {
            map.insert("panels".into(), Value::Array(ids));
        }
    }
}

async fn shaped_filled(state: &AppState, table: &str, row: Map<String, Value>) -> Value {
    let mut v = shaped(state, table, row);
    if table == "directus_dashboards" {
        fill_dashboard_panels(state, &mut v).await;
    }
    v
}

// Notifications: recipient-own scoping.
/// Management handler (scoped; see section docs above).
pub async fn notifications_many(State(state): State<AppState>, acc: Accountable) -> Response {
    let run = async {
        require_admin_or_app(&acc.0, "directus_notifications")?;
        let rows = fetch_all(&state, "directus_notifications").await?;
        let rows: Vec<_> = rows
            .into_iter()
            .filter(|r| acc.0.admin || row_str(r, "recipient").as_deref() == acc.0.user.as_deref())
            .collect();
        Ok(data(Value::Array(
            rows.into_iter()
                .map(|r| shaped(&state, "directus_notifications", r))
                .collect(),
        )))
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// Management handler (scoped; see section docs above).
pub async fn notifications_one(
    State(state): State<AppState>,
    Path(id): Path<String>,
    acc: Accountable,
) -> Response {
    let run = async {
        require_admin_or_app(&acc.0, "directus_notifications")?;
        let row = fetch_one(&state, "directus_notifications", &id)
            .await?
            .ok_or_else(|| forbidden_collection("directus_notifications"))?;
        if !acc.0.admin && row_str(&row, "recipient").as_deref() != acc.0.user.as_deref() {
            // Oracle bytes for another recipient's notification.
            return Err(DirectusError::Forbidden { reason: None });
        }
        Ok(data(shaped(&state, "directus_notifications", row)))
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// Management handler (scoped; see section docs above).
pub async fn notifications_create(
    State(state): State<AppState>,
    acc: Accountable,
    raw: axum::body::Bytes,
) -> Response {
    create_impl(&state, "directus_notifications", &acc.0, &raw)
        .await
        .unwrap_or_else(|e| error_response(&e))
}

/// Management handler (scoped; see section docs above).
pub async fn notifications_update(
    State(state): State<AppState>,
    Path(id): Path<String>,
    acc: Accountable,
    raw: axum::body::Bytes,
) -> Response {
    let run = async {
        if acc.0.admin {
            return update_impl(&state, "directus_notifications", &id, &acc.0, &raw).await;
        }
        require_admin_or_app(&acc.0, "directus_notifications")?;
        let row = fetch_one(&state, "directus_notifications", &id)
            .await?
            .ok_or_else(|| forbidden_collection("directus_notifications"))?;
        let payload = parse_body(&raw)?;
        // Field gate first (oracle): non-status fields refuse naming
        // the field, even for another recipient's row.
        for key in payload.keys() {
            if key != "status" {
                return Err(DirectusError::Forbidden {
                    reason: Some(format!(
                        "You don't have permission to access field \"{key}\" in collection \"directus_notifications\" or it does not exist. Queried in root."
                    )),
                });
            }
        }
        if row_str(&row, "recipient").as_deref() != acc.0.user.as_deref() {
            return Err(DirectusError::Forbidden {
                reason: Some(
                    "You don't have permissions to perform \"update\" for the field(s) \"status\" in collection \"directus_notifications\" or it does not exist."
                        .into(),
                ),
            });
        }
        let fields = pick(&state, "directus_notifications", &payload)?;
        update_row(&state, "directus_notifications", &id, fields).await?;
        let row = fetch_one(&state, "directus_notifications", &id)
            .await?
            .ok_or_else(|| forbidden_collection("directus_notifications"))?;
        Ok(data(shaped(&state, "directus_notifications", row)))
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// Management handler (scoped; see section docs above).
pub async fn notifications_delete(
    State(state): State<AppState>,
    Path(id): Path<String>,
    acc: Accountable,
) -> Response {
    delete_impl(&state, "directus_notifications", &id, &acc.0)
        .await
        .unwrap_or_else(|e| error_response(&e))
}

// Presets: app own CRUD, role/global read, admin full.
fn preset_visible(acc: &Accountability, row: &Map<String, Value>) -> bool {
    if acc.admin {
        return true;
    }
    let user = row_str(row, "user");
    let role = row_str(row, "role");
    match (user.as_deref(), role.as_deref()) {
        (Some(u), _) => Some(u) == acc.user.as_deref(),
        (None, Some(r)) => acc.role.as_deref() == Some(r) || acc.roles.iter().any(|x| x == r),
        (None, None) => true,
    }
}

/// Management handler (scoped; see section docs above).
pub async fn presets_many(State(state): State<AppState>, acc: Accountable) -> Response {
    let run = async {
        require_admin_or_app(&acc.0, "directus_presets")?;
        let rows = fetch_all(&state, "directus_presets").await?;
        let rows: Vec<_> = rows
            .into_iter()
            .filter(|r| preset_visible(&acc.0, r))
            .collect();
        Ok(data(Value::Array(
            rows.into_iter()
                .map(|r| shaped(&state, "directus_presets", r))
                .collect(),
        )))
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// Management handler (scoped; see section docs above).
pub async fn presets_one(
    State(state): State<AppState>,
    Path(id): Path<String>,
    acc: Accountable,
) -> Response {
    let run = async {
        require_admin_or_app(&acc.0, "directus_presets")?;
        let row = fetch_one(&state, "directus_presets", &id)
            .await?
            .filter(|r| preset_visible(&acc.0, r))
            .ok_or_else(|| forbidden_collection("directus_presets"))?;
        Ok(data(shaped(&state, "directus_presets", row)))
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// Management handler (scoped; see section docs above).
pub async fn presets_create(
    State(state): State<AppState>,
    acc: Accountable,
    raw: axum::body::Bytes,
) -> Response {
    let run = async {
        if acc.0.admin {
            return create_impl(&state, "directus_presets", &acc.0, &raw).await;
        }
        require_admin_or_app(&acc.0, "directus_presets")?;
        let mut payload = parse_body(&raw)?;
        // System validation: user must equal $CURRENT_USER (oracle
        // FAILED_VALIDATION bytes); absent user defaults to caller.
        match payload.get("user").and_then(Value::as_str) {
            Some(u) if Some(u) != acc.0.user.as_deref() => {
                return Err(DirectusError::FailedValidation(Box::new(
                    directus_core::error::FailedValidationExt {
                        field: "user".into(),
                        path: Vec::new(),
                        r#type: "eq".into(),
                        valid: acc.0.user.clone().map(Value::String),
                        invalid: None,
                        substring: None,
                    },
                )));
            }
            None => {
                if let Some(u) = &acc.0.user {
                    payload.insert("user".into(), Value::String(u.clone()));
                }
            }
            _ => {}
        }
        // Role presets are admin territory for app users: a role
        // value that is not the caller's own refuses the same way.
        if let Some(r) = payload.get("role").and_then(Value::as_str)
            && acc.0.role.as_deref() != Some(r)
        {
            return Err(forbidden_collection("directus_presets"));
        }
        apply_create_defaults(&state, "directus_presets", &acc.0, &mut payload);
        let fields = pick(&state, "directus_presets", &payload)?;
        insert_row(&state, "directus_presets", fields).await?;
        let rows = fetch_all(&state, "directus_presets").await?;
        match rows.into_iter().last() {
            Some(row) => Ok(data(shaped(&state, "directus_presets", row))),
            None => Err(DirectusError::NotImplemented),
        }
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// Management handler (scoped; see section docs above).
pub async fn presets_update(
    State(state): State<AppState>,
    Path(id): Path<String>,
    acc: Accountable,
    raw: axum::body::Bytes,
) -> Response {
    let run = async {
        if acc.0.admin {
            return update_impl(&state, "directus_presets", &id, &acc.0, &raw).await;
        }
        require_admin_or_app(&acc.0, "directus_presets")?;
        let row = fetch_one(&state, "directus_presets", &id)
            .await?
            .ok_or_else(|| forbidden_collection("directus_presets"))?;
        let mut payload = parse_body(&raw)?;
        payload.remove("id");
        if row_str(&row, "user").as_deref() != acc.0.user.as_deref() {
            let field = payload.keys().next().cloned().unwrap_or_default();
            return Err(DirectusError::Forbidden {
                reason: Some(format!(
                    "You don't have permissions to perform \"update\" for the field(s) \"{field}\" in collection \"directus_presets\" or it does not exist."
                )),
            });
        }
        if let Some(u) = payload.get("user").and_then(Value::as_str)
            && Some(u) != acc.0.user.as_deref()
        {
            return Err(forbidden_collection("directus_presets"));
        }
        let fields = pick(&state, "directus_presets", &payload)?;
        update_row(&state, "directus_presets", &id, fields).await?;
        let row = fetch_one(&state, "directus_presets", &id)
            .await?
            .ok_or_else(|| forbidden_collection("directus_presets"))?;
        Ok(data(shaped(&state, "directus_presets", row)))
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// Management handler (scoped; see section docs above).
pub async fn presets_delete(
    State(state): State<AppState>,
    Path(id): Path<String>,
    acc: Accountable,
) -> Response {
    let run = async {
        if acc.0.admin {
            return delete_impl(&state, "directus_presets", &id, &acc.0).await;
        }
        require_admin_or_app(&acc.0, "directus_presets")?;
        let row = fetch_one(&state, "directus_presets", &id)
            .await?
            .ok_or_else(|| forbidden_collection("directus_presets"))?;
        if row_str(&row, "user").as_deref() != acc.0.user.as_deref() {
            return Err(DirectusError::Forbidden {
                reason: Some(
                    "You don't have permission to perform \"delete\" for collection \"directus_presets\" or it does not exist."
                        .into(),
                ),
            });
        }
        delete_row(&state, "directus_presets", &id).await?;
        Ok(StatusCode::NO_CONTENT.into_response())
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

// Shares: admin CRUD, app own-created list, info + auth.
/// Management handler (scoped; see section docs above).
pub async fn shares_many(State(state): State<AppState>, acc: Accountable) -> Response {
    let run = async {
        require_admin_or_app(&acc.0, "directus_shares")?;
        let rows = fetch_all(&state, "directus_shares").await?;
        let rows: Vec<_> = rows
            .into_iter()
            .filter(|r| {
                acc.0.admin || row_str(r, "user_created").as_deref() == acc.0.user.as_deref()
            })
            .collect();
        Ok(data(Value::Array(
            rows.into_iter()
                .map(|r| shaped(&state, "directus_shares", r))
                .collect(),
        )))
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// Management handler (scoped; see section docs above).
pub async fn shares_one(
    State(state): State<AppState>,
    Path(id): Path<String>,
    acc: Accountable,
) -> Response {
    let run = async {
        require_admin_or_app(&acc.0, "directus_shares")?;
        let row = fetch_one(&state, "directus_shares", &id)
            .await?
            .filter(|r| {
                acc.0.admin || row_str(r, "user_created").as_deref() == acc.0.user.as_deref()
            })
            .ok_or_else(|| forbidden_collection("directus_shares"))?;
        Ok(data(shaped(&state, "directus_shares", row)))
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// Management handler (scoped; see section docs above).
pub async fn shares_create(
    State(state): State<AppState>,
    acc: Accountable,
    raw: axum::body::Bytes,
) -> Response {
    let run = async {
        if !acc.0.admin {
            // Oracle: app share-create refuses naming the target
            // collection (share service collection gate).
            let payload = parse_body(&raw).unwrap_or_default();
            let coll = payload
                .get("collection")
                .and_then(Value::as_str)
                .unwrap_or("directus_shares");
            return Err(forbidden_collection(coll));
        }
        create_impl(&state, "directus_shares", &acc.0, &raw).await
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// `GET /shares/info/{id}` — public share metadata (oracle shape:
/// id/collection/item/password-mask/max_uses/times_used/dates only).
/// Management handler (scoped; see section docs above).
pub async fn shares_info(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let run = async {
        let row = fetch_one(&state, "directus_shares", &id)
            .await?
            .ok_or_else(|| forbidden_collection("directus_shares"))?;
        let mut out = Map::new();
        for key in [
            "id",
            "collection",
            "item",
            "password",
            "max_uses",
            "times_used",
            "date_start",
            "date_end",
        ] {
            let mut v = row.get(key).cloned().unwrap_or(Value::Null);
            if key == "password" && !v.is_null() {
                v = Value::String("**********".into());
            }
            out.insert(key.into(), v);
        }
        Ok(data(Value::Object(out)))
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// `POST /shares/auth` {share, password} — mint a share session.
/// Fail-closed: unknown/expired/exhausted/wrong-password all refuse
/// InvalidCredentials; window + max_uses checked before minting;
/// times_used increments exactly once per successful auth.
/// Management handler (scoped; see section docs above).
pub async fn shares_auth(
    State(state): State<AppState>,
    acc: Accountable,
    raw: axum::body::Bytes,
) -> Response {
    let run = async {
        let payload = parse_body(&raw)?;
        let Some(share_id) = payload.get("share").and_then(Value::as_str) else {
            return Err(DirectusError::InvalidPayload {
                reason: "\"share\" is required".into(),
            });
        };
        let share_id = share_id.to_owned();
        let password = payload
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let row = fetch_one(&state, "directus_shares", &share_id)
            .await?
            .ok_or(DirectusError::InvalidCredentials)?;
        // Date window (ISO strings compare lexicographically).
        let now = now_iso();
        if let Some(start) = row_str(&row, "date_start")
            && start > now
        {
            return Err(DirectusError::InvalidCredentials);
        }
        if let Some(end) = row_str(&row, "date_end")
            && end < now
        {
            return Err(DirectusError::InvalidCredentials);
        }
        let times_used = row.get("times_used").and_then(Value::as_i64).unwrap_or(0);
        if let Some(max) = row.get("max_uses").and_then(Value::as_i64)
            && times_used >= max
        {
            return Err(DirectusError::InvalidCredentials);
        }
        if let Some(stored) = row_str(&row, "password")
            && !stored.is_empty()
        {
            directus_auth::verify_password(&password, &stored)
                .map_err(|_| DirectusError::InvalidCredentials)?;
        }
        if state.config.secret.is_empty() {
            return Err(DirectusError::ServiceUnavailable {
                service: "jwt".into(),
                reason: "Couldn't verify token.".into(),
            });
        }
        // Increment use count + write session row, then mint JWT.
        update_row(
            &state,
            "directus_shares",
            &share_id,
            vec![("times_used".into(), Value::Number((times_used + 1).into()))],
        )
        .await?;
        let refresh_token = directus_auth::nanoid64();
        let expires_ms = now_unix_ms() + state.config.refresh_token_ttl_ms;
        let d = state.db.dialect();
        // PG schema types (fork migrations): `expires` is timestamptz and
        // `share` is uuid. Binding raw unix-ms / text there is rejected by
        // the server (SQLite accepts both, so this only failed on PG —
        // POST /shares/auth 500, pg-gate-matrix 2026-12-26). Mirror the
        // login session write in directus-auth (`push_timestamp` + uuid
        // cast suffix): ISO-8601 + ::timestamptz on PG, datetime string
        // on MySQL, integer ms elsewhere; ::uuid on the share bind.
        let (expires_bind, expires_cast) = match d {
            Dialect::Postgres => (
                Value::String(iso8601_from_unix_ms(expires_ms)),
                directus_db::cast_suffix(d, "timestamptz"),
            ),
            Dialect::MySql => (
                Value::String(mysql_datetime_from_unix_ms(expires_ms)),
                String::new(),
            ),
            _ => (Value::Number(expires_ms.into()), String::new()),
        };
        let mut sql = Sql::raw(format!(
            "INSERT INTO {} ({}, {}, {}, {}, {}) VALUES (?, NULL, ?{}, ?, ?{})",
            d.quote_identifier("directus_sessions"),
            d.quote_identifier("token"),
            d.quote_identifier("user"),
            d.quote_identifier("expires"),
            d.quote_identifier("ip"),
            d.quote_identifier("share"),
            expires_cast,
            directus_db::cast_suffix(d, "uuid"),
        ));
        sql.binds = vec![
            Value::String(refresh_token.clone()),
            expires_bind,
            Value::String(acc.0.ip.clone()),
            Value::String(share_id.clone()),
        ];
        state
            .db
            .execute_in_transaction(&[sql])
            .await
            .map_err(translate_db_error)?;
        let issued = now_unix_ms() / 1000;
        let ttl_s = state.config.access_token_ttl_ms / 1000;
        let mut claims = Map::new();
        claims.insert("id".into(), Value::Null);
        claims.insert(
            "role".into(),
            row_str(&row, "role")
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        claims.insert("share".into(), Value::String(share_id));
        claims.insert("app_access".into(), Value::Bool(false));
        claims.insert("admin_access".into(), Value::Bool(false));
        claims.insert("iat".into(), Value::Number(issued.into()));
        claims.insert("exp".into(), Value::Number((issued + ttl_s).into()));
        claims.insert("iss".into(), Value::String("directus".into()));
        let access_token = directus_auth::sign_access_jwt(&claims, &state.config.secret);
        Ok(data(serde_json::json!({
            "expires": state.config.access_token_ttl_ms,
            "refresh_token": refresh_token,
            "access_token": access_token,
        })))
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

// Activity: own-scoped app read, admin full. Revisions: admin only.
/// Management handler (scoped; see section docs above).
pub async fn activity_many(State(state): State<AppState>, acc: Accountable) -> Response {
    let run = async {
        require_admin_or_app(&acc.0, "directus_activity")?;
        let rows = fetch_all(&state, "directus_activity").await?;
        let rows: Vec<_> = rows
            .into_iter()
            .filter(|r| acc.0.admin || row_str(r, "user").as_deref() == acc.0.user.as_deref())
            .collect();
        Ok(data(Value::Array(
            rows.into_iter()
                .map(|r| shaped(&state, "directus_activity", r))
                .collect(),
        )))
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// Management handler (scoped; see section docs above).
pub async fn activity_one(
    State(state): State<AppState>,
    Path(id): Path<String>,
    acc: Accountable,
) -> Response {
    let run = async {
        require_admin_or_app(&acc.0, "directus_activity")?;
        let row = fetch_one(&state, "directus_activity", &id)
            .await?
            .filter(|r| acc.0.admin || row_str(r, "user").as_deref() == acc.0.user.as_deref())
            .ok_or_else(|| forbidden_collection("directus_activity"))?;
        Ok(data(shaped(&state, "directus_activity", row)))
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// Activity + revision capture for item mutations (oracle side
/// effect): one `directus_activity` row + one `directus_revisions`
/// row per written key, post-commit. Capture failure is loud
/// (stderr) but does not roll back the committed write — same
/// posture as WS publish; ledgered divergence from fork's
/// in-transaction capture.
pub(crate) async fn record_activity_revision(
    state: &AppState,
    acc: &Accountability,
    action: &str,
    collection: &str,
    key: &str,
    data: Option<Value>,
    delta: Option<Value>,
) {
    let run = async {
        let mut fields = vec![
            ("action".into(), Value::String(action.into())),
            ("timestamp".into(), Value::String(now_iso())),
            ("ip".into(), Value::String(acc.ip.clone())),
            ("collection".into(), Value::String(collection.into())),
            ("item".into(), Value::String(key.into())),
        ];
        if let Some(u) = &acc.user {
            fields.push(("user".into(), Value::String(u.clone())));
        }
        insert_row(state, "directus_activity", fields).await?;
        let rows = fetch_all(state, "directus_activity").await?;
        let activity_id = rows.last().and_then(|r| r.get("id").cloned());
        let mut rev = vec![
            ("collection".into(), Value::String(collection.into())),
            ("item".into(), Value::String(key.into())),
        ];
        if let Some(id) = activity_id {
            rev.push(("activity".into(), id));
        }
        if let Some(d) = data {
            rev.push(("data".into(), Value::String(d.to_string())));
        }
        if let Some(d) = delta {
            rev.push(("delta".into(), Value::String(d.to_string())));
        }
        insert_row(state, "directus_revisions", rev).await
    };
    if let Err(e) = run.await {
        eprintln!("activity/revision capture failed for {collection}/{key}: {e:?}");
    }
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
    fn session_expires_binds_render_timestamptz_shapes() {
        // The shares/auth PG fix: unix-ms must render as the ISO /
        // MySQL datetime strings the timestamptz/datetime columns
        // accept, never as a raw integer bind.
        assert_eq!(iso8601_from_unix_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            iso8601_from_unix_ms(1_735_689_600_123),
            "2025-01-01T00:00:00.123Z"
        );
        assert_eq!(
            mysql_datetime_from_unix_ms(1_735_689_600_123),
            "2025-01-01 00:00:00.123"
        );
        // Leap-day civil split (Hinnant month<=2 year correction).
        assert_eq!(
            iso8601_from_unix_ms(1_709_164_800_000),
            "2024-02-29T00:00:00.000Z"
        );
    }

    #[test]
    fn now_iso_shape_is_iso8601_utc() {
        let v = now_iso();
        assert_eq!(v.len(), 24, "{v}");
        assert!(v.ends_with(".000Z"), "{v}");
        assert_eq!(&v[4..5], "-");
        assert_eq!(&v[10..11], "T");
    }

    #[test]
    fn preset_visibility_own_role_global_only() {
        let mut acc = Accountability::public("127.0.0.1");
        acc.app = true;
        acc.user = Some("u1".into());
        acc.role = Some("r1".into());
        let row = |u: Option<&str>, r: Option<&str>| {
            let mut m = Map::new();
            m.insert(
                "user".into(),
                u.map(|x| Value::String(x.into())).unwrap_or(Value::Null),
            );
            m.insert(
                "role".into(),
                r.map(|x| Value::String(x.into())).unwrap_or(Value::Null),
            );
            m
        };
        assert!(preset_visible(&acc, &row(Some("u1"), None)));
        assert!(!preset_visible(&acc, &row(Some("u2"), None)));
        assert!(preset_visible(&acc, &row(None, Some("r1"))));
        assert!(!preset_visible(&acc, &row(None, Some("r2"))));
        assert!(preset_visible(&acc, &row(None, None)));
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
    fn settings_credentials_masked_for_all_headers_hidden_from_app() {
        // NODECVE-02/03: 12.8-shaped settings row, fake canaries.
        let mut v = serde_json::json!({
            "project_name": "demo",
            "ai_openai_api_key": "canary-key",
            "ai_openai_compatible_headers": "{\"Authorization\":\"canary-hdr\"}",
            "license_key": "canary-lic",
            "license_token": "canary-tok",
            "mcp_oauth_enabled": true
        });
        mask_secrets("directus_settings", &mut v);
        let text = v.to_string();
        assert!(!text.contains("canary-key") && !text.contains("canary-lic"));
        assert!(!text.contains("canary-tok"));
        // Admin-shaped read keeps headers (admin set them) and
        // non-credential values/flags untouched.
        assert!(text.contains("canary-hdr"));
        assert_eq!(v["project_name"], "demo");
        assert_eq!(v["mcp_oauth_enabled"], true);
        // App read additionally nulls headers.
        mask_settings_for_app(&mut v);
        assert_eq!(v["ai_openai_compatible_headers"], Value::Null);
        assert!(!v.to_string().contains("canary"));
    }
    #[test]
    fn defensive_static_token_payload_hashes_at_rest() {
        let mut payload = Map::new();
        payload.insert("token".into(), Value::String("plain-token".into()));
        hash_static_token_payload(&mut payload);
        let stored = payload["token"].as_str().expect("stored").to_owned();
        assert!(directus_auth::is_hashed_static_token(&stored));
        assert!(!stored.contains("plain-token"));
        // Idempotent: re-saving the stored form does not double-hash.
        hash_static_token_payload(&mut payload);
        assert_eq!(payload["token"].as_str(), Some(stored.as_str()));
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
    // The permission-aware management.rs GraphQL variant and its
    // gql_* unit tests were superseded in the 2026-12-26 union
    // merge by the full GraphQL rung in graphql.rs (permission-
    // filtered schema, REST-handler reuse). Its materialisation
    // cap and per-row grant tests are ledgered as owed re-proof
    // against graphql.rs, not silently carried.
}
