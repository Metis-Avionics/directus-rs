//! `POST /permissions` + `POST /policies` — the apply rung
//! (`controllers/permissions.ts` / `controllers/policies.ts` POST + the
//! `PermissionsService`/`PoliciesService` item-row writes).
//!
//! Both services are fork `ItemsService` subclasses (`PermissionsService
//! extends ItemsService` over `directus_permissions`; `PoliciesService` over
//! `directus_policies`): the create path is the payload picked to the
//! physical table's columns, the PK riding the table's own posture
//! (auto-increment on the sqlite install shape, a generated uuid when the
//! introspected pk spells `uuid`), the row read back raw after the insert
//! (`{data: item}`), all inside one insert-in-scope.
//!
//! **No permission-row gate** — fork-verbatim: the items `createOne` runs
//! `assertCollectionActive('create')` ONLY (fork `services/items.ts:123`); the
//! permission-service override adds just the entitlement check (out of this
//! rung's scope, the `ResourceRestrictedError` custom-rules license gate) and
//! the cache clears (`clearCaches`; the registry invalidate mirrors
//! `clearSystemCache`). Every accountability — admin, granted principal,
//! anonymous — writes through the same picked insert.
//!
//! The GRC pack row shapes this rung writes verbatim (frozen pack snapshot
//! `policies[].policy` and `policies[].permissions[]`):
//! * `directus_policies`: `(id, ip_access, admin_access, app_access)`,
//! * `directus_permissions`: `(id, policy, collection, action, fields,
//!   permissions, validation)`.

use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use directus_core::error::DirectusError;
use directus_db::{Sql, SqlDialect};
use directus_permissions::Accountability;
use directus_schema::RegistrySchema;
use serde_json::{Map, Value};

use crate::items;
use crate::items::error_response;
use crate::translate::translate_db_error;

/// `POST /permissions` — object bodies create one, array bodies create many
/// (fork controller: `service.createMany(req.body)`).
pub async fn create(
    State(state): State<AppState>,
    accountability: items::Accountable,
    Json(body): Json<Value>, // body-consuming extractor stays last (axum rule)
) -> Response {
    handle(&state, "directus_permissions", &body, accountability.0)
        .await
        .unwrap_or_else(|error| {
            error_response(&crate::ladder::resolve_valve("POST /permissions", error))
        })
}

/// `POST /policies` (fork `controllers/policies.ts`).
pub async fn create_policy(
    State(state): State<AppState>,
    accountability: items::Accountable,
    Json(body): Json<Value>,
) -> Response {
    handle(&state, "directus_policies", &body, accountability.0)
        .await
        .unwrap_or_else(|error| {
            error_response(&crate::ladder::resolve_valve("POST /policies", error))
        })
}

/// The items-service create shape for the two policy/permission tables.
async fn handle(
    state: &AppState,
    table: &'static str,
    body: &Value,
    accountability: Accountability,
) -> Result<Response, DirectusError> {
    let (registry_schema, _) = state.schema.schema();

    // Fork ItemsService.createOne gates through `validateAccess(action:
    // 'create', collection)` — the same `processAst` gate the items route
    // runs, against the system table itself.
    if let Some(payloads) = body.as_array() {
        let mut keys = Vec::with_capacity(payloads.len());

        for payload in payloads {
            keys.push(create_row(state, &registry_schema, table, payload, &accountability).await?);
        }

        let rows = read_rows(state, table, &keys).await;
        return Ok((StatusCode::OK, Json(serde_json::json!({ "data": rows }))).into_response());
    }

    let key = create_row(state, &registry_schema, table, body, &accountability).await?;
    let rows = read_rows(state, table, std::slice::from_ref(&key)).await;

    // Fork readOne: an empty read renders `data: null` inside the envelope
    // (the controller renders `{data: item}` — the fork keeps whatever the
    // read returned; a fresh create always reads back).
    let record = rows.into_iter().next().unwrap_or(Value::Null);

    Ok((StatusCode::OK, Json(serde_json::json!({ "data": record }))).into_response())
}

/// One `ItemsService.createOne` against the table: pick-and-insert →
/// read-back key.
async fn create_row(
    state: &AppState,
    registry_schema: &RegistrySchema,
    table: &str,
    payload: &Value,
    _accountability: &Accountability,
) -> Result<Value, DirectusError> {
    // Fork createOne opens with `assertCollectionActive('create')` — active
    // fixture system tables ride 'active' by default (no directus_collections
    // meta row); the inactive branch errors out with the fork's reasons.
    let table_meta = match registry_schema.collection(table) {
        Some(table_meta) if table_meta.status != "inactive" => table_meta,
        Some(_) => {
            // fork assertCollectionActive: the create miss renders the active
            // gate's forbidden shape.
            return Err(DirectusError::Forbidden {
                reason: Some(format!(
                    "You don't have permission to access collection \"{table}\" or it does not exist. Queried in root."
                )),
            });
        }
        // The fixture is missing the physical system table.
        None => return Err(DirectusError::Internal),
    };

    let dialect = state.db.dialect();

    let Some(object) = payload.as_object() else {
        // Fork: a non-object payload fails `No data was provided` (the shared
        // ItemsService create guard).
        return Err(DirectusError::InvalidPayload {
            reason: "No data was provided".to_owned(),
        });
    };

    let primary = table_meta.primary.clone();

    // The PK: the fork generates uuid keys (`getHelpers().generateUuid`)
    // when no value is provided and the pk spells uuid; auto-increment pks
    // omit the column and read back `max(pk)`.
    let provided_pk = object
        .get(&primary)
        .map(|value| !value.is_null())
        .unwrap_or(false);

    let mut insert = object.clone();
    let mut generated_pk: Option<String> = None;

    if !provided_pk
        && table_meta
            .fields
            .get(&primary)
            .map(|field| field.r#type == "uuid")
            .unwrap_or(false)
    {
        let key = uuid::Uuid::new_v4().to_string();
        generated_pk = Some(key.clone());
        insert.insert(primary.clone(), Value::String(key));
    }

    let statement = crate::collections::meta_row_insert(
        dialect,
        table,
        &Value::Object(insert),
        registry_schema,
    )?;

    state
        .db
        .execute_in_transaction(&[statement])
        .await
        .map_err(translate_db_error)?;

    // Fork: cache clears + action events; the registry re-seals.
    state
        .schema
        .invalidate(&state.db)
        .await
        .map_err(translate_db_error)?;

    // The read-back key: provided, generated, or the fork's max(pk) fetch.
    if let Some(pk) = generated_pk {
        return Ok(Value::String(pk));
    }

    if provided_pk {
        return Ok(object.get(&primary).cloned().unwrap_or(Value::Null));
    }

    let mut max_select = Sql::empty();
    max_select.text.push_str("SELECT max(");
    max_select
        .text
        .push_str(&dialect.quote_identifier(&primary));
    max_select.text.push_str(") AS key FROM ");
    max_select.text.push_str(&dialect.quote_identifier(table));

    let rows = state
        .db
        .fetch_rows(&max_select)
        .await
        .map_err(translate_db_error)?;

    Ok(rows
        .into_iter()
        .next()
        .and_then(|row| row.get("key").cloned())
        .unwrap_or(Value::Null))
}

/// The fork's `validateAccess` (validate-access.ts): the collection-exists
/// check → admin bypass → the non-admin collection+action rule-existence
/// check (`validateCollectionAccess`: at least one policy-visible permission
/// row). The shared shape for the relations `readOne` gate.
pub(crate) async fn validate_access(
    state: &AppState,
    registry_schema: &RegistrySchema,
    accountability: &Accountability,
    table: &str,
    action: &str,
) -> Result<(), DirectusError> {
    // skipCollectionExistsCheck default: false.
    if registry_schema.collection(table).is_none() {
        return Err(DirectusError::Forbidden {
            reason: Some(format!(
                "You don't have permission to access collection \"{table}\" or it does not exist. Queried in root."
            )),
        });
    }

    if accountability.admin {
        return Ok(());
    }

    let policies = directus_permissions::policy::fetch_policies(&state.db, accountability)
        .await
        .map_err(crate::translate::translate_db_error)?;

    let permissions = directus_permissions::policy::fetch_permissions(
        &state.db,
        accountability,
        &policies,
        action,
        Some(&[table.to_owned()]),
    )
    .await
    .map_err(crate::translate::translate_db_error)?;

    if permissions.is_empty() {
        return Err(DirectusError::Forbidden {
            reason: Some(format!(
                "You don't have permission to perform \"{action}\" for collection \"{table}\" or it does not exist."
            )),
        });
    }

    Ok(())
}

/// The batch read-back (`{data: rows}`) — fork `readMany(keys)` returns rows
/// in KEY order, shaped like `readOne` (booleans/json per the system fields).
async fn read_rows(state: &AppState, table: &str, keys: &[Value]) -> Vec<Value> {
    let dialect = state.db.dialect();
    let (registry_schema, _) = state.schema.schema();

    let Some(table_meta) = registry_schema.collection(table) else {
        return Vec::new();
    };

    if keys.is_empty() {
        return Vec::new();
    }

    let primary = &table_meta.primary;

    let mut select = Sql::empty();
    select.text.push_str("SELECT * FROM ");
    select.text.push_str(&dialect.quote_identifier(table));
    select.text.push_str(" WHERE ");
    select.text.push_str(&dialect.quote_identifier(primary));
    select.text.push_str(" IN (");

    for (index, _) in keys.iter().enumerate() {
        if index > 0 {
            select.text.push_str(", ");
        }

        select.text.push('?');
    }

    select.text.push(')');
    select.binds.extend(keys.iter().cloned());

    let rows = match state.db.fetch_rows(&select).await {
        Ok(rows) => rows,
        Err(_) => return Vec::new(),
    };

    // Fork readMany: the keys' order.
    let shaped_rows: Vec<(String, Value)> = rows
        .into_iter()
        .map(|row| {
            let key = row
                .get(primary)
                .cloned()
                .map(key_string)
                .unwrap_or_default();
            (key, Value::Object(shape_row(table_meta, row)))
        })
        .collect();

    keys.iter()
        .filter_map(|key| {
            let wanted = key_string(key.clone());
            shaped_rows
                .iter()
                .find(|(row_key, _)| *row_key == wanted)
                .map(|(_, value)| value.clone())
        })
        .collect()
}

/// The pk read-back spelling (uuid stays string; integer keys ride numbers —
/// the fork keeps the PK JS value verbatim).
fn key_string(key: Value) -> String {
    match key {
        Value::String(text) => text,
        other => other.to_string(),
    }
}

/// The row shaping shared by both read-backs (fork `processValues('read')`
/// over the system tables): booleans render true/false, json parses.
fn shape_row(
    table_meta: &directus_schema::RegistryCollection,
    row: Map<String, Value>,
) -> Map<String, Value> {
    let mut shaped = Map::new();

    for key in table_meta.field_order.iter().chain(row.keys()) {
        let Some(mut value) = row.get(key.as_str()).cloned() else {
            continue;
        };

        match table_meta
            .fields
            .get(key.as_str())
            .map(|field| field.r#type.as_str())
        {
            Some("boolean") => {
                if let Some(number) = value.as_i64() {
                    value = Value::Bool(number != 0);
                }
            }
            Some("json") => {
                if let Value::String(text) = &value
                    && let Ok(parsed) = serde_json::from_str::<Value>(text)
                {
                    value = parsed;
                }
            }
            _ => {}
        }

        shaped.insert(key.clone(), value);
    }

    shaped
}
