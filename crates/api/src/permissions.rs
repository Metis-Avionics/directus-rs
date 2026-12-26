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
//! **No admin blanket** — fork-verbatim: the fork's `PermissionsService.createOne`
//! adds only the entitlement check (the `ResourceRestrictedError`
//! custom-rules license gate — landed 2026-12-18 as the explicit
//! `custom_permission_rules_enabled` config seam, see
//! `entitlement_gate`) and then rides
//! `super.createOne` (`ItemsService`), whose non-admin authorization is the
//! **`processPayload` gate** (fork `permissions/modules/process-payload.ts`):
//! `fetchPermissions('create', [table])` non-empty or
//! `createCollectionForbiddenError`, then the fields-allowlist
//! (`fieldsAllowed` ⊇ payload keys or `createFieldsForbiddenError`). Pinned
//! live against the fork (:8070 capture, `goldens/grc/apply-path-captures.json`):
//! any non-admin without an explicit create row on the system table gets the
//! 403 `You don't have permission to access collection "directus_permissions"
//! or it does not exist. Queried in root.` envelope. The post-create read
//! backs ride the fork's `readOne`/`readMany` (the controller catches a
//! `ForbiddenError` and renders **204 no-payload**, read-gated: the live
//! 204 capture), so the read back is denial-translated under the same
//! `fetchPermissions('read')` posture.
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
use directus_core::error::{DirectusError, FailedValidationExt};
use directus_db::{Sql, SqlDialect};
use directus_permissions::Accountability;
use directus_permissions::field_map::{
    create_collection_forbidden_error, create_fields_forbidden_error,
};
use directus_schema::RegistrySchema;
use serde_json::{Map, Value};
use std::collections::HashSet;

use crate::items;
use crate::items::error_response;

/// The fork's `GENERATE_SPECIAL` markers
/// (packages/constants/src/fields.ts:115) — fields that auto-generate ride
/// `isFieldNullable`'s true arms.
const GENERATE_SPECIAL: &[&str] = &[
    "uuid",
    "date-created",
    "date-updated",
    "role-created",
    "role-updated",
    "user-created",
    "user-updated",
];
use crate::translate::translate_db_error;

/// `POST /permissions` — object bodies create one, array bodies create many
/// (fork controller: `service.createMany(req.body)`).
pub async fn create(
    State(state): State<AppState>,
    accountability: items::Accountable,
    raw: axum::body::Bytes, // body-consuming extractor stays last (axum rule)
) -> Response {
    let body = match crate::body::strict_json_body(&raw) {
        Ok(body) => body,
        Err(error) => {
            return error_response(&crate::ladder::resolve_valve("POST /permissions", error));
        }
    };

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
    raw: axum::body::Bytes,
) -> Response {
    let body = match crate::body::strict_json_body(&raw) {
        Ok(body) => body,
        Err(error) => {
            return error_response(&crate::ladder::resolve_valve("POST /policies", error));
        }
    };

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

    // The fork's post-create read back is read-gated (`readOne`/`readMany` →
    // the items read path); the controller catches the ForbiddenError and
    // renders 204 with NO payload (live capture:
    // permissions-service-204-confirmed). When the accountability carries no
    // read rows on the system table, the whole response downgrades to 204 —
    // for the batch path too (fork readMany catch).
    let read_back = !accountability.admin && !read_granted(state, table, &accountability).await?;

    // Entitlement pre-check over the WHOLE batch before any insert, so a
    // restricted member cannot leave earlier members stored (the fork's
    // createMany transaction posture). `create_row` re-checks per row.
    if table == "directus_permissions" && !state.config.custom_permission_rules_enabled {
        let payloads: Vec<&Value> = match body.as_array() {
            Some(payloads) => payloads.iter().collect(),
            None => vec![body],
        };
        for payload in payloads {
            if let Some(object) = payload.as_object()
                && let Some(error) = entitlement_gate(false, object)
            {
                return Err(error);
            }
        }
    }

    // Fork ItemsService.createOne gates through `validateAccess(action:
    // 'create', collection)` — the same `processAst` gate the items route
    // runs, against the system table itself.
    if let Some(payloads) = body.as_array() {
        // Lane A batch cap: per-row create + read-back amplification.
        if payloads.len() > crate::items::MAX_BATCH_KEYS {
            return Err(DirectusError::InvalidPayload {
                reason: format!(
                    "Batch size {} exceeds the maximum of {} items per request",
                    payloads.len(),
                    crate::items::MAX_BATCH_KEYS
                ),
            });
        }
        // Lane C race hunt: prepare (gate + validation) every row
        // first, then insert the whole batch in ONE transaction with
        // ONE schema invalidate. Previously each row committed and
        // full-invalidated separately: a later failure left earlier
        // rows stored, and N rows cost N full schema rebuilds.
        let mut prepared = Vec::with_capacity(payloads.len());
        for payload in payloads {
            prepared
                .push(prepare_row(state, &registry_schema, table, payload, &accountability).await?);
        }
        let keys = execute_prepared(state, table, prepared).await?;

        if read_back {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }

        let rows = read_rows(state, table, &keys).await;
        return Ok((StatusCode::OK, Json(serde_json::json!({ "data": rows }))).into_response());
    }

    let prepared = prepare_row(state, &registry_schema, table, body, &accountability).await?;
    let key = execute_prepared(state, table, vec![prepared])
        .await?
        .into_iter()
        .next()
        .unwrap_or(Value::Null);

    if read_back {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    let rows = read_rows(state, table, std::slice::from_ref(&key)).await;

    // Fork readOne: an empty read renders `data: null` inside the envelope
    // (the controller renders `{data: item}` — the fork keeps whatever the
    // read returned; a fresh create always reads back).
    let record = rows.into_iter().next().unwrap_or(Value::Null);

    Ok((StatusCode::OK, Json(serde_json::json!({ "data": record }))).into_response())
}

/// The `readOne`/`readMany` gate behind the create read-back: the same
/// collection-existence + non-admin rule-existence check the fork's items
/// read path runs (`validateCollectionAccess`: at least one policy-visible
/// read row). [`permissions::validate_access`] is the shared shape.
async fn read_granted(
    state: &AppState,
    table: &str,
    accountability: &Accountability,
) -> Result<bool, DirectusError> {
    validate_access(
        state,
        &state.schema.schema().0,
        accountability,
        table,
        "read",
    )
    .await
    .map(|()| true)
    .or_else(|error| match error {
        // The fork's readOne Forbidden → the controller's `next()` (204).
        DirectusError::Forbidden { .. } => Ok(false),
        error => Err(error),
    })
}

/// One prepared insert: statement plus the key when already known
/// (provided / generated uuid); otherwise the key is reported by
/// the insert statement itself at execute time.
struct PreparedRow {
    statement: Sql,
    known_key: Option<Value>,
    primary: String,
}

/// Execute prepared inserts atomically (one transaction, writer
/// gate, one schema invalidate) and return their keys in order.
/// Auto-increment keys come from RETURNING / LAST_INSERT_ID inside
/// the scope — never max(pk), which crosses concurrent creators.
async fn execute_prepared(
    state: &AppState,
    table: &str,
    prepared: Vec<PreparedRow>,
) -> Result<Vec<Value>, DirectusError> {
    let _writer_permit = crate::items::acquire_item_writer().await?;
    let dialect = state.db.dialect();
    let mut tx = state
        .db
        .begin_transaction()
        .await
        .map_err(translate_db_error)?;
    let mut keys = Vec::with_capacity(prepared.len());
    for row in prepared {
        let PreparedRow {
            mut statement,
            known_key,
            primary,
        } = row;
        let key = match known_key {
            Some(key) => {
                if let Err(error) = tx.execute(&statement).await {
                    tx.rollback().await;
                    return Err(translate_db_error(error));
                }
                key
            }
            None => match dialect {
                directus_db::Dialect::Postgres
                | directus_db::Dialect::CockroachDb
                | directus_db::Dialect::Sqlite => {
                    statement.text.push_str(" RETURNING ");
                    statement.text.push_str(&dialect.quote_identifier(&primary));
                    statement.text.push_str(" AS ");
                    statement
                        .text
                        .push_str(&dialect.quote_identifier("__created_pk"));
                    match tx.fetch_rows(&statement).await {
                        Ok(rows) => rows
                            .into_iter()
                            .next()
                            .and_then(|row| row.get("__created_pk").cloned())
                            .unwrap_or(Value::Null),
                        Err(error) => {
                            tx.rollback().await;
                            return Err(translate_db_error(error));
                        }
                    }
                }
                directus_db::Dialect::MySql => {
                    if let Err(error) = tx.execute(&statement).await {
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
                            .unwrap_or(Value::Null),
                        Err(error) => {
                            tx.rollback().await;
                            return Err(translate_db_error(error));
                        }
                    }
                }
                _ => {
                    // mssql/oracle residual: in-scope max(pk) probe.
                    if let Err(error) = tx.execute(&statement).await {
                        tx.rollback().await;
                        return Err(translate_db_error(error));
                    }
                    let mut probe = Sql::empty();
                    probe.text.push_str("SELECT max(");
                    probe.text.push_str(&dialect.quote_identifier(&primary));
                    probe.text.push_str(") AS __created_pk FROM ");
                    probe.text.push_str(&dialect.quote_identifier(table));
                    match tx.fetch_rows(&probe).await {
                        Ok(rows) => rows
                            .into_iter()
                            .next()
                            .and_then(|row| row.get("__created_pk").cloned())
                            .unwrap_or(Value::Null),
                        Err(error) => {
                            tx.rollback().await;
                            return Err(translate_db_error(error));
                        }
                    }
                }
            },
        };
        keys.push(key);
    }
    tx.commit().await.map_err(translate_db_error)?;
    // Fork: cache clears + action events; the registry re-seals —
    // once per request, not once per row.
    state
        .schema
        .invalidate(&state.db)
        .await
        .map_err(translate_db_error)?;
    Ok(keys)
}

/// One `ItemsService.createOne` against the table: gate + validation
/// + statement preparation (execution rides [`execute_prepared`]).
async fn prepare_row(
    state: &AppState,
    registry_schema: &RegistrySchema,
    table: &str,
    payload: &Value,
    accountability: &Accountability,
) -> Result<PreparedRow, DirectusError> {
    // Fork createOne opens with `assertCollectionActive('create')` — active
    // fixture system tables ride 'active' by default (no directus_collections
    // meta row); the inactive branch errors out with the fork's reasons.
    let table_meta = match registry_schema.collection(table) {
        Some(table_meta)
            if !directus_permissions::gate::collection_status_is_inactive(&table_meta.status) =>
        {
            table_meta
        }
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

    // Entitlement gate (fork PermissionsService.createOne, BEFORE
    // processPayload — captures row 87: plain + custom rule renders
    // RESOURCE_RESTRICTED, not the collection-forbidden class).
    if table == "directus_permissions"
        && let Some(error) = entitlement_gate(state.config.custom_permission_rules_enabled, object)
    {
        return Err(error);
    }

    // The fork's `processPayload` non-admin gate (process-payload.ts — the
    // create path's authorization): `fetchPolicies` → `fetchPermissions
    // (action 'create', [table])`; an EMPTY set throws
    // `createCollectionForbiddenError('', table)` — the live fork capture
    // bytes. Then the fields-allowlist: every payload key must ride the rows'
    // `fields` CSVs (a `*` anywhere opens it; the fork's `fields ?? []` maps a
    // NULL fields row to the empty list — nothing granted).
    if !accountability.admin {
        let policies = directus_permissions::policy::fetch_policies(&state.db, accountability)
            .await
            .map_err(translate_db_error)?;

        let permissions = directus_permissions::policy::fetch_permissions(
            &state.db,
            accountability,
            &policies,
            "create",
            Some(std::slice::from_ref(&table.to_owned())),
        )
        .await
        .map_err(translate_db_error)?;

        if permissions.is_empty() {
            return Err(create_collection_forbidden_error("", table));
        }

        let mut fields_allowed: HashSet<&str> = HashSet::new();

        for row in &permissions {
            if let Some(fields) = &row.fields {
                for field in fields {
                    fields_allowed.insert(field.as_str());
                }
            }
        }

        if !fields_allowed.contains("*") {
            let not_allowed: Vec<String> = object
                .keys()
                .filter(|key| !fields_allowed.contains(key.as_str()))
                .cloned()
                .collect();

            if !not_allowed.is_empty() {
                return Err(create_fields_forbidden_error("", table, &not_allowed));
            }
        }
    };

    // The fork's processPayload fieldValidationRules (the create-path
    // slice): every non-`isFieldNullable` field with a NULL default pushes
    // the `_submitted` + `_nnull` rules (`process-payload.ts`;
    // `isFieldNullable` = not nullable AND not generated AND without a
    // `GENERATE_SPECIAL` marker — packages/constants/src/fields.ts:115) and
    // Joi renders the misses typed — a MISSING key rides `required` / a NULL
    // value rides `nnull` (`joi-to-error-extensions.ts`). The rules run for
    // admins too (the gate sits OUTSIDE processPayload's admin branch —
    // live: admin `POST /policies {}` → 400 `Validation failed for field
    // "name". Value is required.`, replay row 13). The registry's
    // `field_order` pins the rule order (the fork's `Object.values`).
    // NOTE the /permissions `{}` ordering: under the unlicensed posture
    // the entitlement check above fires BEFORE this presence slice and
    // renders the restricted-resource 403 (replay row 12); under the
    // licensed posture this slice answers, as the batteries pin.
    for field_name in &table_meta.field_order {
        let Some(field) = table_meta.fields.get(field_name) else {
            continue;
        };

        let not_nullable = !field.nullable
            && !field.generated
            && !field
                .special
                .iter()
                .any(|name| GENERATE_SPECIAL.contains(&name.as_str()));

        // G4 (2026-12-25): a uuid primary key is server-generated when
        // absent (the generation below, oracle parity) — requiring it
        // here made POST /policies without a client id 400 on schemas
        // whose registry carries no GENERATE_SPECIAL marker for the pk.
        let server_generated_pk = field_name == &table_meta.primary && field.r#type == "uuid";
        if not_nullable && field.default_value.is_null() && !server_generated_pk {
            match object.get(field_name) {
                None => {
                    return Err(DirectusError::FailedValidation(Box::new(
                        FailedValidationExt::required(field_name.clone()),
                    )));
                }
                Some(Value::Null) => {
                    return Err(DirectusError::FailedValidation(Box::new(
                        FailedValidationExt::nnull(field_name.clone()),
                    )));
                }
                Some(_) => {}
            }
        }
    }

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

    let known_key = if let Some(pk) = generated_pk {
        Some(Value::String(pk))
    } else if provided_pk {
        Some(object.get(&primary).cloned().unwrap_or(Value::Null))
    } else {
        None
    };
    Ok(PreparedRow {
        statement,
        known_key,
        primary,
    })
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
        // Uuid pks: TEXT binds need the cast on postgres (G4 read-back
        // otherwise errors and renders data:null).
        if table_meta
            .fields
            .get(primary)
            .is_some_and(|field| field.r#type == "uuid")
        {
            select
                .text
                .push_str(&directus_db::cast_suffix(dialect, "uuid"));
        }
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
/// over the system tables): booleans render true/false, json parses, and the
/// `directus_permissions.fields` `cast-csv` system field renders the CSV as
/// an array (the fork's system-data special — live capture
/// `permissions-admin-get-read`: `"fields":["*"]`).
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

        // The fork's cast-csv special on `directus_permissions.fields`: the
        // CSV text renders as an array on every read (null passes through).
        if table_meta.collection == "directus_permissions"
            && key == "fields"
            && let Value::String(fields) = &value
            && !fields.is_empty()
        {
            value = Value::Array(
                fields
                    .split(',')
                    .map(|field| Value::String(field.to_owned()))
                    .collect::<Vec<Value>>(),
            );
        }

        shaped.insert(key.clone(), value);
    }

    shaped
}

/// The fork's `custom_permission_rules_enabled` entitlement gate
/// (PermissionsService.createOne), as an explicit config seam.
///
/// Recorded fork triggers (goldens/grc apply-path captures + fork replay):
/// non-null `permissions` (replay rows 48/49, captures row 87),
/// `fields != '*'` (captures row 39), and fields absent / empty body
/// (replay row 12). `validation`/`presets` triggers are register prose
/// only — unrecorded — and are gated fail-closed here (a non-null rule
/// container is a custom rule), labelled unrecorded in the register.
/// Returns `None` when licensed, or when the row is the unrestricted
/// shape (`fields: '*'`, no rule containers).
pub(crate) fn entitlement_gate(
    custom_permission_rules_enabled: bool,
    object: &Map<String, Value>,
) -> Option<DirectusError> {
    if custom_permission_rules_enabled {
        return None;
    }
    let rule_container = |name: &str| matches!(object.get(name), Some(value) if !value.is_null());
    let fields_unrestricted = match object.get("fields") {
        Some(Value::String(fields)) => fields == "*",
        Some(Value::Array(fields)) => fields.len() == 1 && fields[0].as_str() == Some("*"),
        _ => false,
    };
    if fields_unrestricted
        && !rule_container("permissions")
        && !rule_container("validation")
        && !rule_container("presets")
    {
        return None;
    }
    Some(DirectusError::ResourceRestricted {
        category: "custom_permission_rules_enabled".into(),
    })
}

#[cfg(test)]
mod entitlement_tests {
    use super::*;
    use serde_json::json;

    fn gate(enabled: bool, payload: Value) -> Option<DirectusError> {
        entitlement_gate(enabled, payload.as_object().expect("object"))
    }

    #[test]
    fn licensed_posture_never_gates() {
        assert!(gate(true, json!({"fields": "name", "permissions": {"a": 1}})).is_none());
        assert!(gate(true, json!({})).is_none());
    }

    #[test]
    fn unlicensed_recorded_triggers_render_restricted() {
        for payload in [
            json!({"fields": "*", "permissions": {"name": {"_eq": "x"}}}),
            json!({"fields": "name", "permissions": Value::Null}),
            json!({}),
            json!({"fields": Value::Null, "permissions": Value::Null}),
        ] {
            let error = gate(false, payload).expect("restricted");
            assert_eq!(error.code(), "RESOURCE_RESTRICTED");
            assert_eq!(error.status(), 403);
            assert_eq!(
                error.message(),
                "custom_permission_rules_enabled is a restricted resource."
            );
        }
    }

    #[test]
    fn unlicensed_unrestricted_shape_passes() {
        assert!(
            gate(
                false,
                json!({"fields": "*", "permissions": Value::Null, "validation": Value::Null})
            )
            .is_none()
        );
        assert!(gate(false, json!({"fields": ["*"]})).is_none());
        // Unrecorded prose triggers, gated fail-closed:
        assert!(gate(false, json!({"fields": "*", "validation": {"a": 1}})).is_some());
        assert!(gate(false, json!({"fields": "*", "presets": {"a": 1}})).is_some());
    }
}
