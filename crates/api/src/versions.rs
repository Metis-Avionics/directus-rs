//! Content versions (`/versions`, 2026-12-26 lane).
//!
//! Oracle shapes captured black-box vs Node 11.17.4 (SQLite
//! loopback): version rows `{id, key, name, collection, item,
//! hash, delta}`; creating a version on a collection without
//! `meta.versioning` refuses 422 `UNPROCESSABLE_CONTENT`
//! ("Content Versioning is not enabled for collection ...");
//! missing `key` refuses 400 `INVALID_PAYLOAD`; `delta` is not
//! directly writable via PATCH; promote requires `mainHash` and
//! refuses 422 "No changes to promote" when the delta is empty.
//! Item reads/writes ride `?version=<key>` (see `items.rs` seam:
//! versioned read merges delta over main; versioned write records
//! delta instead of touching main).
//!
//! Privilege (captured): reads admin-only in practice (app
//! without a directus_versions permission gets the collection
//! FORBIDDEN shape); creates: anon/plain generic FORBIDDEN,
//! app/admin reach the versioning gate. Custom permission rows
//! widening non-admin access are not honoured (fail-closed,
//! pre-existing ledgered posture across management surfaces).
//!
//! `hash` is SHA-1 hex of the canonical main-item JSON at version
//! creation/promote time (ours; the fork's exact hash input was
//! not captured, so hash bytes are not claimed byte-parity —
//! `mainHash` comparison is self-consistent).

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use directus_core::error::DirectusError;
use directus_db::{Sql, SqlDialect};
use serde_json::{Map, Value};
use sha1::{Digest, Sha1};

use crate::items::{Accountable, error_response};
use crate::state::AppState;

fn qid(state: &AppState, ident: &str) -> String {
    state.db.dialect().quote_identifier(ident)
}

fn forbidden_collection() -> DirectusError {
    DirectusError::Forbidden {
        reason: Some(
            "You don't have permission to access collection \"directus_versions\" or it does not exist. Queried in root."
                .to_owned(),
        ),
    }
}

fn invalid_payload(reason: &str) -> DirectusError {
    DirectusError::InvalidPayload {
        reason: reason.to_owned(),
    }
}

fn unavailable() -> DirectusError {
    DirectusError::ServiceUnavailable {
        service: "database".into(),
        reason: "versions store unavailable".into(),
    }
}

fn data(value: Value) -> Response {
    Json(serde_json::json!({ "data": value })).into_response()
}

pub(crate) async fn ensure_versions_table(state: &AppState) -> Result<(), DirectusError> {
    let sql = Sql::raw(format!(
        "CREATE TABLE IF NOT EXISTS {} ({} VARCHAR(36) PRIMARY KEY, {} VARCHAR(255) NOT NULL, {} VARCHAR(255) NULL, {} VARCHAR(64) NOT NULL, {} VARCHAR(255) NOT NULL, {} VARCHAR(255) NULL, {} JSON NULL)",
        qid(state, "directus_versions"),
        qid(state, "id"),
        qid(state, "key"),
        qid(state, "name"),
        qid(state, "collection"),
        qid(state, "item"),
        qid(state, "hash"),
        qid(state, "delta"),
    ));
    state
        .db
        .execute_in_transaction(&[sql])
        .await
        .map_err(|_| unavailable())
}

fn shape(row: &Map<String, Value>) -> Value {
    let delta = match row.get("delta") {
        Some(Value::String(text)) if !text.is_empty() => {
            serde_json::from_str::<Value>(text).unwrap_or(Value::Null)
        }
        Some(other) => other.clone(),
        None => Value::Null,
    };
    serde_json::json!({
        "id": row.get("id").cloned().unwrap_or(Value::Null),
        "key": row.get("key").cloned().unwrap_or(Value::Null),
        "name": row.get("name").cloned().unwrap_or(Value::Null),
        "collection": row.get("collection").cloned().unwrap_or(Value::Null),
        "item": row.get("item").cloned().unwrap_or(Value::Null),
        "hash": row.get("hash").cloned().unwrap_or(Value::Null),
        "delta": delta,
    })
}

async fn fetch_version(
    state: &AppState,
    id: &str,
) -> Result<Option<Map<String, Value>>, DirectusError> {
    ensure_versions_table(state).await?;
    let mut sql = Sql::raw(format!(
        "SELECT * FROM {} WHERE {} = ",
        qid(state, "directus_versions"),
        qid(state, "id")
    ));
    sql.push_bind(Value::String(id.to_owned()));
    let rows = state.db.fetch_rows(&sql).await.map_err(|_| unavailable())?;
    Ok(rows.into_iter().next())
}

/// The version row for `(collection, item, key)`, if any.
pub(crate) async fn fetch_version_by_key(
    state: &AppState,
    collection: &str,
    item: &str,
    key: &str,
) -> Result<Option<Map<String, Value>>, DirectusError> {
    ensure_versions_table(state).await?;
    let mut sql = Sql::raw(format!(
        "SELECT * FROM {} WHERE {} = ",
        qid(state, "directus_versions"),
        qid(state, "collection")
    ));
    sql.push_bind(Value::String(collection.to_owned()));
    sql.text
        .push_str(&format!(" AND {} = ", qid(state, "item")));
    sql.push_bind(Value::String(item.to_owned()));
    sql.text.push_str(&format!(" AND {} = ", qid(state, "key")));
    sql.push_bind(Value::String(key.to_owned()));
    let rows = state.db.fetch_rows(&sql).await.map_err(|_| unavailable())?;
    Ok(rows.into_iter().next())
}

pub(crate) fn delta_of(row: &Map<String, Value>) -> Map<String, Value> {
    match row.get("delta") {
        Some(Value::Object(map)) => map.clone(),
        Some(Value::String(text)) => serde_json::from_str::<Value>(text)
            .ok()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default(),
        _ => Map::new(),
    }
}

/// Record a versioned write: merge `patch` into the stored delta.
/// Returns the merged delta.
pub(crate) async fn record_delta(
    state: &AppState,
    version_id: &str,
    existing: &Map<String, Value>,
    patch: &Map<String, Value>,
) -> Result<Map<String, Value>, DirectusError> {
    let mut delta = delta_of(existing);
    for (key, value) in patch {
        delta.insert(key.clone(), value.clone());
    }
    let mut sql = Sql::raw(format!(
        "UPDATE {} SET {} = ",
        qid(state, "directus_versions"),
        qid(state, "delta")
    ));
    sql.push_bind(Value::String(Value::Object(delta.clone()).to_string()));
    sql.text
        .push_str(&format!(" WHERE {} = ", qid(state, "id")));
    sql.push_bind(Value::String(version_id.to_owned()));
    state
        .db
        .execute_in_transaction(&[sql])
        .await
        .map_err(|_| unavailable())?;
    Ok(delta)
}

async fn collection_versioning_enabled(
    state: &AppState,
    collection: &str,
) -> Result<bool, DirectusError> {
    // directus_collections.versioning may not exist on slim
    // fixtures: absence reads as disabled (fail closed).
    let mut sql = Sql::raw(format!(
        "SELECT * FROM {} WHERE {} = ",
        qid(state, "directus_collections"),
        qid(state, "collection")
    ));
    sql.push_bind(Value::String(collection.to_owned()));
    let rows = state.db.fetch_rows(&sql).await.map_err(|_| unavailable())?;
    let Some(row) = rows.into_iter().next() else {
        return Ok(false);
    };
    Ok(match row.get("versioning") {
        Some(Value::Bool(v)) => *v,
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        Some(Value::String(s)) => matches!(s.as_str(), "1" | "true" | "t"),
        _ => false,
    })
}

async fn main_item_row(
    state: &AppState,
    collection: &str,
    item: &str,
) -> Result<Option<Map<String, Value>>, DirectusError> {
    let (registry, _) = state.schema.schema();
    let Some(meta) = registry.collection(collection) else {
        return Ok(None);
    };
    let primary = meta.primary.clone();
    let mut sql = Sql::raw(format!(
        "SELECT * FROM {} WHERE {} = ",
        qid(state, collection),
        qid(state, &primary)
    ));
    // Numeric primary keys bind as numbers so sqlite/pg compare
    // against integer columns; everything else binds as text.
    match item.parse::<i64>() {
        Ok(number) if item.chars().all(|c| c.is_ascii_digit() || c == '-') => {
            sql.push_bind(Value::from(number));
        }
        _ => sql.push_bind(Value::String(item.to_owned())),
    }
    let rows = state.db.fetch_rows(&sql).await.map_err(|_| unavailable())?;
    Ok(rows.into_iter().next())
}

fn item_hash(row: &Map<String, Value>) -> String {
    let canonical = Value::Object(row.clone()).to_string();
    let digest = Sha1::digest(canonical.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn require_admin(acc: &directus_permissions::Accountability) -> Result<(), DirectusError> {
    if acc.admin {
        Ok(())
    } else {
        Err(forbidden_collection())
    }
}

/// `GET /versions` — admin only (captured).
pub async fn versions_many(
    State(state): State<AppState>,
    Accountable(acc): Accountable,
) -> Response {
    let run = async {
        require_admin(&acc)?;
        ensure_versions_table(&state).await?;
        let sql = Sql::raw(format!(
            "SELECT * FROM {}",
            qid(&state, "directus_versions")
        ));
        let rows = state.db.fetch_rows(&sql).await.map_err(|_| unavailable())?;
        Ok::<_, DirectusError>(data(Value::Array(rows.iter().map(shape).collect())))
    };
    run.await.unwrap_or_else(|e| error_response(&e))
}

/// `GET /versions/{id}` — admin only; unknown id refuses generic
/// FORBIDDEN (captured), never a 404 existence oracle.
pub async fn versions_one(
    State(state): State<AppState>,
    Accountable(acc): Accountable,
    Path(id): Path<String>,
) -> Response {
    let run = async {
        require_admin(&acc)?;
        let row = fetch_version(&state, &id)
            .await?
            .ok_or(DirectusError::Forbidden { reason: None })?;
        Ok::<_, DirectusError>(data(shape(&row)))
    };
    run.await.unwrap_or_else(|e| error_response(&e))
}

/// `POST /versions` `{key, name?, collection, item}`.
pub async fn versions_create(
    State(state): State<AppState>,
    Accountable(acc): Accountable,
    body: axum::body::Bytes,
) -> Response {
    let run = async {
        if !acc.admin && !acc.app {
            return Err(DirectusError::Forbidden { reason: None });
        }
        let body: Map<String, Value> = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        let required = |field: &str| -> Result<String, DirectusError> {
            body.get(field)
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| invalid_payload(&format!("\"{field}\" is required")))
        };
        let key = required("key")?;
        let collection = required("collection")?;
        let item = match body.get("item") {
            Some(Value::String(v)) if !v.is_empty() => v.clone(),
            Some(Value::Number(n)) => n.to_string(),
            _ => return Err(invalid_payload("\"item\" is required")),
        };
        let name = body.get("name").and_then(Value::as_str).map(str::to_owned);
        if !collection_versioning_enabled(&state, &collection).await? {
            return Err(DirectusError::UnprocessableContent {
                reason: format!(
                    "Content Versioning is not enabled for collection \"{collection}\""
                ),
            });
        }
        let main = main_item_row(&state, &collection, &item)
            .await?
            .ok_or(DirectusError::Forbidden { reason: None })?;
        let hash = item_hash(&main);
        ensure_versions_table(&state).await?;
        if fetch_version_by_key(&state, &collection, &item, &key)
            .await?
            .is_some()
        {
            return Err(invalid_payload(
                "A version with this key already exists for this item",
            ));
        }
        let id = uuid::Uuid::new_v4().to_string();
        let mut insert = Sql::raw(format!(
            "INSERT INTO {} ({}, {}, {}, {}, {}, {}, {}) VALUES (",
            qid(&state, "directus_versions"),
            qid(&state, "id"),
            qid(&state, "key"),
            qid(&state, "name"),
            qid(&state, "collection"),
            qid(&state, "item"),
            qid(&state, "hash"),
            qid(&state, "delta"),
        ));
        let binds: [Option<&str>; 6] = [
            Some(&id),
            Some(&key),
            name.as_deref(),
            Some(&collection),
            Some(&item),
            Some(&hash),
        ];
        for (i, bind) in binds.iter().enumerate() {
            if i > 0 {
                insert.text.push_str(", ");
            }
            match bind {
                Some(value) => insert.push_bind(Value::String((*value).to_owned())),
                None => insert.text.push_str("NULL"),
            }
        }
        insert.text.push_str(", NULL)");
        state
            .db
            .execute_in_transaction(&[insert])
            .await
            .map_err(|_| unavailable())?;
        let row = fetch_version(&state, &id).await?.ok_or_else(unavailable)?;
        Ok::<_, DirectusError>(data(shape(&row)))
    };
    run.await.unwrap_or_else(|e| error_response(&e))
}

/// `PATCH /versions/{id}` — `name`/`key` only; `delta` refuses
/// (captured: `"delta" is not allowed`).
pub async fn versions_update(
    State(state): State<AppState>,
    Accountable(acc): Accountable,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let run = async {
        require_admin(&acc)?;
        let body: Map<String, Value> = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        if body.contains_key("delta") {
            return Err(invalid_payload("\"delta\" is not allowed"));
        }
        let _existing = fetch_version(&state, &id)
            .await?
            .ok_or(DirectusError::Forbidden { reason: None })?;
        for field in ["name", "key"] {
            if let Some(value) = body.get(field) {
                let mut sql = Sql::raw(format!(
                    "UPDATE {} SET {} = ",
                    qid(&state, "directus_versions"),
                    qid(&state, field)
                ));
                sql.push_bind(value.clone());
                sql.text
                    .push_str(&format!(" WHERE {} = ", qid(&state, "id")));
                sql.push_bind(Value::String(id.clone()));
                state
                    .db
                    .execute_in_transaction(&[sql])
                    .await
                    .map_err(|_| unavailable())?;
            }
        }
        let row = fetch_version(&state, &id).await?.ok_or_else(unavailable)?;
        Ok::<_, DirectusError>(data(shape(&row)))
    };
    run.await.unwrap_or_else(|e| error_response(&e))
}

/// `DELETE /versions/{id}` — admin only, 204.
pub async fn versions_delete(
    State(state): State<AppState>,
    Accountable(acc): Accountable,
    Path(id): Path<String>,
) -> Response {
    let run = async {
        require_admin(&acc)?;
        let _existing = fetch_version(&state, &id)
            .await?
            .ok_or(DirectusError::Forbidden { reason: None })?;
        let mut sql = Sql::raw(format!(
            "DELETE FROM {} WHERE {} = ",
            qid(&state, "directus_versions"),
            qid(&state, "id")
        ));
        sql.push_bind(Value::String(id));
        state
            .db
            .execute_in_transaction(&[sql])
            .await
            .map_err(|_| unavailable())?;
        Ok::<_, DirectusError>(StatusCode::NO_CONTENT.into_response())
    };
    run.await.unwrap_or_else(|e| error_response(&e))
}

/// `POST /versions/{id}/promote` `{mainHash}` — apply the delta
/// to the main item. Missing `mainHash` 400 (captured); empty
/// delta 422 "No changes to promote" (captured); stale `mainHash`
/// (main moved since the version was cut) 422 conflict.
pub async fn versions_promote(
    State(state): State<AppState>,
    Accountable(acc): Accountable,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let run = async {
        require_admin(&acc)?;
        let body: Map<String, Value> = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        let main_hash = body
            .get("mainHash")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| invalid_payload("\"mainHash\" field is required"))?
            .to_owned();
        let row = fetch_version(&state, &id)
            .await?
            .ok_or(DirectusError::Forbidden { reason: None })?;
        let delta = delta_of(&row);
        if delta.is_empty() {
            return Err(DirectusError::UnprocessableContent {
                reason: "No changes to promote".to_owned(),
            });
        }
        let collection = row
            .get("collection")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let item = row
            .get("item")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let main = main_item_row(&state, &collection, &item)
            .await?
            .ok_or(DirectusError::Forbidden { reason: None })?;
        if item_hash(&main) != main_hash {
            return Err(DirectusError::UnprocessableContent {
                reason: "Main item has changed since this version was created".to_owned(),
            });
        }
        let (registry, _) = state.schema.schema();
        let primary = registry
            .collection(&collection)
            .map(|meta| meta.primary.clone())
            .unwrap_or_else(|| "id".to_owned());
        // Apply delta fields (never the primary key).
        let mut assignments = Vec::new();
        let mut sql = Sql::raw(format!("UPDATE {} SET ", qid(&state, &collection)));
        for (field, value) in &delta {
            if field == &primary {
                continue;
            }
            assignments.push(field.clone());
            if assignments.len() > 1 {
                sql.text.push_str(", ");
            }
            sql.text.push_str(&format!("{} = ", qid(&state, field)));
            sql.push_bind(value.clone());
        }
        if assignments.is_empty() {
            return Err(DirectusError::UnprocessableContent {
                reason: "No changes to promote".to_owned(),
            });
        }
        sql.text
            .push_str(&format!(" WHERE {} = ", qid(&state, &primary)));
        match item.parse::<i64>() {
            Ok(number) if item.chars().all(|c| c.is_ascii_digit() || c == '-') => {
                sql.push_bind(Value::from(number));
            }
            _ => sql.push_bind(Value::String(item.clone())),
        }
        state
            .db
            .execute_in_transaction(&[sql])
            .await
            .map_err(|_| unavailable())?;
        // Re-cut the version against the new main: fresh hash,
        // delta cleared.
        let new_main = main_item_row(&state, &collection, &item)
            .await?
            .ok_or_else(unavailable)?;
        let mut update = Sql::raw(format!(
            "UPDATE {} SET {} = ",
            qid(&state, "directus_versions"),
            qid(&state, "hash")
        ));
        update.push_bind(Value::String(item_hash(&new_main)));
        update.text.push_str(&format!(
            ", {} = NULL WHERE {} = ",
            qid(&state, "delta"),
            qid(&state, "id")
        ));
        update.push_bind(Value::String(id.clone()));
        state
            .db
            .execute_in_transaction(&[update])
            .await
            .map_err(|_| unavailable())?;
        let row = fetch_version(&state, &id).await?.ok_or_else(unavailable)?;
        Ok::<_, DirectusError>(data(shape(&row)))
    };
    run.await.unwrap_or_else(|e| error_response(&e))
}
