//! Items route handlers — the `controllers/items.ts` read/create subset.
//!
//! Fork execution order (capture-verified: global middlewares → route):
//! 1. `sanitize-query` (global middleware; 400 InvalidQuery shapes),
//! 2. `collection-exists` — unknown → the Forbidden reason bytes,
//! 3. `collection-active` — archived → `CollectionInactiveError`,
//! 4. system collections denied on the items route (controller gate,
//!    `controllers/items.ts` readHandler) → plain `ForbiddenError`,
//! 5. gate (`processAst`) → engine read,
//! 6. meta (`total_count`/`filter_count` ONLY) and the respond envelope
//!    `{"meta":…,"data":…}` — meta first, key order is wire parity.
//!
//! `POST /items/:collection/query` is NOT routed (fork removed it) — the
//! fallback handler renders the fork's `ROUTE_NOT_FOUND` bytes.

use crate::ladder::{aggregate_crash_bytes, resolve_valve};
use crate::state::AppState;
use crate::translate::translate_db_error;
use axum::Json;
use axum::extract::{FromRequestParts, Path, RawQuery, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use directus_core::envelope::ErrorEnvelope;
use directus_core::error::{DirectusError, FailedValidationExt};
use directus_permissions::Accountability;
use directus_permissions::field_map::{
    AggregateInput, AggregateValue as GateAggregateValue, FieldMapQuery, RelationResolver,
    SelectionPath, create_collection_forbidden_error,
};
use directus_permissions::gate::{AggregateParity, GateContext, GateOutcome, process_ast};
use directus_query::params::AggregateValue;
use directus_query::params::{ItemsQuery, QueryLimits, sanitize_query};
use directus_query::qs::parse_qs;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Gate actions (fork `PermissionsAction` — `read`/`create`/`update`/`delete`).
/// The read paths gate with `read`; the create path gates with `create`
/// (fork: `createOne` → `assertCollectionActive('create')`,
/// services/items.ts:123).
pub(crate) const READ_ACTION: &str = "read";
pub(crate) const CREATE_ACTION: &str = "create";
pub(crate) const UPDATE_ACTION: &str = "update";
pub(crate) const DELETE_ACTION: &str = "delete";

/// Bounded item-writer gate (Leo decision 2026-12-25: bounded gate
/// with typed shedding, explicitly NOT fork parity). Item writes
/// serialize on the sqlite single-writer lock; unbounded admission
/// lets writer bursts hold pool connections (pool = 4) and starve
/// readers. Two permits leave half the pool for reads; writers queue
/// briefly in-process (no connection held), then shed with the typed
/// `HitRateLimitError` 429 the client can retry.
const ITEM_WRITER_PERMITS: usize = 2;

/// Batch write cap (lane A): updateMany/deleteMany keys/rows per
/// request. Each key costs a gate + visibility read (and a read-back
/// on update) before the single transaction, so an unbounded batch
/// inside the 2 MiB body is a per-key amplification lane for any
/// writer/deleter, not just admin. Query-form batches resolve at
/// most cap+1 keys and refuse above the cap (fail closed, never a
/// silent partial batch).
pub(crate) const MAX_BATCH_KEYS: usize = 1000;

fn check_batch_len(len: usize) -> Result<(), DirectusError> {
    if len > MAX_BATCH_KEYS {
        return Err(DirectusError::InvalidPayload {
            reason: format!(
                "Batch size {len} exceeds the maximum of {MAX_BATCH_KEYS} items per request"
            ),
        });
    }
    Ok(())
}

/// Execute write statements in one scope, refusing (with rollback)
/// when a non-admin statement affects 0 rows: the permission
/// predicate folded into the write WHERE no longer matches, i.e.
/// the row left the caller's filter between the visibility check
/// and the write (TOCTOU). Admin 0-affected stays the oracle's
/// silent missing-row no-op.
async fn execute_writes_checked(
    state: &AppState,
    statements: &[directus_db::Sql],
    accountability: &Accountability,
    action: &str,
    collection: &str,
) -> Result<(), DirectusError> {
    let mut tx = state
        .db
        .begin_transaction()
        .await
        .map_err(translate_db_error)?;
    for statement in statements {
        match tx.execute_affected(statement).await {
            Ok(0) if !accountability.admin => {
                tx.rollback().await;
                return Err(DirectusError::Forbidden {
                    reason: Some(format!(
                        "You don't have permission to perform \"{action}\" for collection \"{collection}\" or it does not exist."
                    )),
                });
            }
            Ok(_) => {}
            Err(error) => {
                tx.rollback().await;
                return Err(translate_db_error(error));
            }
        }
    }
    tx.commit().await.map_err(translate_db_error)
}
const ITEM_WRITER_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

fn item_writer_gate() -> &'static std::sync::Arc<tokio::sync::Semaphore> {
    static GATE: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    GATE.get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(ITEM_WRITER_PERMITS)))
}

pub(crate) async fn acquire_item_writer() -> Result<tokio::sync::OwnedSemaphorePermit, DirectusError>
{
    match tokio::time::timeout(ITEM_WRITER_WAIT, item_writer_gate().clone().acquire_owned()).await {
        Ok(Ok(permit)) => Ok(permit),
        _ => {
            let reset = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or_default()
                + ITEM_WRITER_WAIT.as_millis() as i64;
            Err(DirectusError::hit_rate_limit(
                ITEM_WRITER_PERMITS as u32,
                reset,
            ))
        }
    }
}

/// The 400-500 response body for an exception: status + the same envelope the
/// fork's error handler writes.
pub fn error_response(error: &DirectusError) -> Response {
    let status = StatusCode::from_u16(error.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(ErrorEnvelope::single(error))).into_response()
}

pub(crate) fn collection_exists(
    collection: &str,
    schema: &directus_schema::RegistrySchema,
) -> Result<(), DirectusError> {
    if schema.collection(collection).is_none() {
        return Err(create_collection_forbidden_error("", collection));
    }

    Ok(())
}

pub(crate) fn assert_collection_active(
    collection: &str,
    schema: &directus_schema::RegistrySchema,
) -> Result<(), DirectusError> {
    let status = schema
        .collection(collection)
        .map(|collection| collection.status.clone());

    match status.as_deref() {
        Some(status) if !directus_permissions::gate::collection_status_is_inactive(status) => {
            Ok(())
        }
        Some(_) => Err(DirectusError::CollectionInactive {
            collection: collection.to_owned(),
        }),
        None => Err(create_collection_forbidden_error("", collection)),
    }
}

/// Controller gate: the fork denies system-table reads through the items route
/// with a plain `ForbiddenError` (capture: admin `/items/directus_users` → 403
/// FORBIDDEN "You don't have permission to access this.").
pub(crate) fn assert_not_system(collection: &str) -> Result<(), DirectusError> {
    if directus_schema::system_data::is_system_collection(collection) {
        return Err(DirectusError::Forbidden { reason: None });
    }

    Ok(())
}

/// `GET /items/:collection` — `readMany` (query read path).
#[axum::debug_handler]
pub async fn read_many(
    Path(collection): Path<String>,
    RawQuery(raw_query): RawQuery,
    state: State<AppState>,
    accountability: Accountable,
) -> Response {
    handle_read_many(
        &state,
        &collection,
        raw_query.as_deref().unwrap_or(""),
        &accountability.0,
    )
    .await
    .unwrap_or_else(|error| {
        error_response(&resolve_valve(&format!("GET /items/{collection}"), error))
    })
}

pub(crate) async fn handle_read_many(
    state: &AppState,
    collection: &str,
    raw_query: &str,
    accountability: &Accountability,
) -> Result<Response, DirectusError> {
    // Global middleware order: sanitize first (fork: sanitizeQuery mounts
    // before the items router).
    let query = sanitize_query(
        &parse_qs(raw_query),
        &QueryLimits {
            max_limit: state.config.query_limit_max,
        },
    )?;

    let (registry_schema, sealed_generation) = state.schema.schema();
    let _ = sealed_generation; // cache tier seals on this generation (wave 3)

    collection_exists(collection, &registry_schema)?;
    assert_collection_active(collection, &registry_schema)?;
    assert_not_system(collection)?;

    // Wildcards expand pre-gate; an absent fields param is Node's
    // default selection, masked to read-granted fields (writer parity
    // 2026-12-25) — explicit `fields=*` still gates ungranted fields.
    let default_selection = query.fields.is_none();
    let query = if query.fields.is_some() {
        expand_query_fields(&registry_schema, collection, query)?
    } else {
        let mut defaulted = query;
        defaulted.fields = Some(vec!["*".to_owned()]);
        expand_query_fields(&registry_schema, collection, defaulted)?
    };
    let query = if default_selection {
        mask_default_selection(state, &registry_schema, collection, accountability, query).await
    } else {
        query
    };

    // Aggregate-crash parity: the fork's path extractor crashes on the
    // bracket-nested aggregate shapes BEFORE permission fetching; the gate
    // intercepts per the parity mode (orchestrator directive 2026-12-15).
    if has_invalid_aggregate(&query)
        && state.config.aggregate_parity() == AggregateParity::ReplicateForkBytes
    {
        return Ok(aggregate_crash_response(state, accountability.admin));
    }

    let gate_outcome = run_gate(
        state,
        &registry_schema,
        collection,
        accountability,
        READ_ACTION,
        &query,
    )
    .await?;

    let engine = directus_query::engine::Engine {
        db: &state.db,
        schema: &registry_schema,
        gate_rows: gate_outcome.rows,
    };

    // Aggregate/group queries follow the fork's aggregate||group code path
    // (fields list dropped/replaced by group).
    let aggregate_present = query
        .aggregate
        .as_ref()
        .is_some_and(|aggregate| !aggregate.is_empty());
    let group_present = query.group.as_ref().is_some_and(|group| !group.is_empty());

    let items = if aggregate_present || group_present {
        engine.read_by_query(collection, &query).await?
    } else {
        // Deep sub-parameters ride the parsed selection AND the field gate
        // (dogfood 2026-12-18: deep _filter/_sort/_fields over an ungranted
        // child field refused, not an oracle over the child row).
        let selection = directus_query::parse_selection(&registry_schema, collection, &query)?;
        let Some(selection) = selection else {
            return Err(DirectusError::InvalidQuery {
                reason: "Aggregate query without selections".into(),
            });
        };

        let selection = directus_query::apply_deep_selection(selection, query.deep.as_ref());

        engine
            .read_by_query_with_selection(collection, &query, &selection)
            .await?
    };

    let meta = if query.meta.is_some() {
        engine.meta_counts(collection, &query).await?
    } else {
        Map::new()
    };

    Ok(respond_items(meta, items))
}

/// respond envelope (fork readHandler): `{"meta":…,"data":…}` — meta first;
/// without meta the object is `{"data":[…]}` (fork JSON.stringify drops the
/// undefined meta key).
fn respond_items(meta: Map<String, Value>, items: Vec<Value>) -> Response {
    let mut payload = Map::new();

    if !meta.is_empty() {
        payload.insert("meta".to_owned(), Value::Object(meta));
    }

    payload.insert("data".to_owned(), Value::Array(items));

    (StatusCode::OK, Json(payload)).into_response()
}

/// Extract `version=<key>` from a raw query string.
pub(crate) fn version_param(raw_query: &str) -> Option<String> {
    raw_query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        if key == "version" && !value.is_empty() {
            Some(value.replace("%20", " ").replace('+', " "))
        } else {
            None
        }
    })
}

/// `GET /items/:collection/:id` — `readOne`. Missing rows and malformed PKs
/// render the fork's plain `ForbiddenError` (engine readOne privacy semantics,
/// both captured).
pub async fn read_one(
    Path(path): Path<(String, String)>,
    RawQuery(raw_query): RawQuery,
    state: State<AppState>,
    accountability: Accountable,
) -> Response {
    let (collection, key) = path;

    handle_read_one(
        &state,
        &collection,
        &key,
        raw_query.as_deref().unwrap_or(""),
        &accountability.0,
    )
    .await
    .unwrap_or_else(|error| {
        error_response(&resolve_valve(
            &format!("GET /items/{collection}/:id"),
            error,
        ))
    })
}

pub(crate) async fn handle_read_one(
    state: &AppState,
    collection: &str,
    key: &str,
    raw_query: &str,
    accountability: &Accountability,
) -> Result<Response, DirectusError> {
    let query = sanitize_query(
        &parse_qs(raw_query),
        &QueryLimits {
            max_limit: state.config.query_limit_max,
        },
    )?;

    let (registry_schema, _) = state.schema.schema();

    collection_exists(collection, &registry_schema)?;
    assert_collection_active(collection, &registry_schema)?;
    assert_not_system(collection)?;

    // Absent fields = default selection, masked to read-granted
    // fields; explicit `fields=*` still gates ungranted fields.
    let default_selection = query.fields.is_none();
    let query = if query.fields.is_some() {
        expand_query_fields(&registry_schema, collection, query)?
    } else {
        let mut defaulted = query;
        defaulted.fields = Some(vec!["*".to_owned()]);
        expand_query_fields(&registry_schema, collection, defaulted)?
    };
    let query = if default_selection {
        mask_default_selection(state, &registry_schema, collection, accountability, query).await
    } else {
        query
    };

    if has_invalid_aggregate(&query)
        && state.config.aggregate_parity() == AggregateParity::ReplicateForkBytes
    {
        return Ok(aggregate_crash_response(state, accountability.admin));
    }

    let gate_outcome = run_gate(
        state,
        &registry_schema,
        collection,
        accountability,
        READ_ACTION,
        &query,
    )
    .await?;

    let engine = directus_query::engine::Engine {
        db: &state.db,
        schema: &registry_schema,
        gate_rows: gate_outcome.rows,
    };

    let mut item = engine.read_one(collection, key, &query).await?;

    // Content versioning: `?version=<key>` merges the version
    // delta over the (already permission-masked) main node.
    // Delta fields outside the selection never leak in.
    if let Some(version_key) = version_param(raw_query) {
        let version = crate::versions::fetch_version_by_key(state, collection, key, &version_key)
            .await?
            .ok_or(DirectusError::Forbidden { reason: None })?;
        if let Value::Object(node) = &mut item {
            for (field, value) in crate::versions::delta_of(&version) {
                if node.contains_key(&field) {
                    node.insert(field, value);
                }
            }
        }
    }

    let mut payload = Map::new();
    payload.insert("data".to_owned(), item);

    Ok((StatusCode::OK, Json(payload)).into_response())
}

/// `POST /items/:collection` — the minimal create path (fork createOne →
/// read-back node). Non-admin accountabilities deny at the create gate (the
/// fixture bootstrap carries no create permission rows).
#[axum::debug_handler]
pub async fn create_one(
    Path(collection): Path<String>,
    State(state): State<AppState>,
    accountability: Accountable,
    Json(body): Json<Value>, // body-consuming extractor stays last (axum rule)
) -> Response {
    handle_create_one(&state, &collection, &body, &accountability.0)
        .await
        .unwrap_or_else(|error| {
            error_response(&resolve_valve(&format!("POST /items/{collection}"), error))
        })
}

pub(crate) async fn handle_create_one(
    state: &AppState,
    collection: &str,
    body: &Value,
    accountability: &Accountability,
) -> Result<Response, DirectusError> {
    let (registry_schema, _) = state.schema.schema();

    collection_exists(collection, &registry_schema)?;
    assert_collection_active(collection, &registry_schema)?;
    assert_not_system(collection)?;

    // Gate: 'create' action — batch bodies (arrays) route through createMany
    // in the fork; the M1 minimal path serves object bodies.
    let Value::Object(payload) = body else {
        return Err(DirectusError::InvalidPayload {
            reason: "No data was provided".into(),
        });
    };

    // Nested relational payload (m2o object / o2m array): one
    // transaction tree write with per-collection gates (nested.rs).
    if crate::nested::has_nested(&registry_schema, collection, payload) {
        let node = crate::nested::create_root(
            state,
            &registry_schema,
            collection,
            payload,
            accountability,
        )
        .await?;
        // Publish root create post-commit (nested tree committed in
        // nested.rs); child-collection events are a ledgered gap.
        let primary = registry_schema
            .collection(collection)
            .map(|meta| meta.primary.clone())
            .unwrap_or_else(|| "id".to_owned());
        if let Some(key) = node.get(&primary).and_then(key_to_string) {
            crate::websocket::publish_item_event(collection, "create", vec![key.clone()]);
            crate::management::record_activity_revision(
                state,
                accountability,
                "create",
                collection,
                &key,
                Some(node.clone()),
                Some(node.clone()),
            )
            .await;
        }
        let mut payload_map = Map::new();
        payload_map.insert("data".to_owned(), node);
        return Ok((StatusCode::OK, Json(payload_map)).into_response());
    }

    let gate_query = create_gate_query(payload);
    let gate_outcome = run_gate(
        state,
        &registry_schema,
        collection,
        accountability,
        CREATE_ACTION,
        &gate_query,
    )
    .await?;

    // Validation-filter enforcement (2026-12-19 fail-open sweep): the
    // create rows' `validation` filters were fetched and then DISCARDED,
    // so a row restricted to e.g. name='ada' accepted any payload. Every
    // non-empty validation filter must now hold for the payload; a
    // malformed or unsupported filter refuses loud (valve), never passes
    // silently. Admin flows carry no rows (fork: admins bypass).
    for row in &gate_outcome.rows {
        if let Some(validation) = &row.validation
            && !validation.is_null()
        {
            enforce_validation_filter(validation, payload)?;
        }
    }

    // Writer admission AFTER authz + validation (unauthorized or
    // invalid writes never occupy the queue), before the DB write.
    let _writer_permit = acquire_item_writer().await?;

    let engine = directus_query::engine::Engine {
        db: &state.db,
        schema: &registry_schema,
        gate_rows: Vec::new(),
    };

    let node = engine.create_one(collection, body).await?;

    // WebSocket subscription event (fork bus `websocket.event`):
    // published after the write commits, key = created primary key
    // (read from the unmasked node; masking below is read-back only).
    let primary = registry_schema
        .collection(collection)
        .map(|meta| meta.primary.clone())
        .unwrap_or_else(|| "id".to_owned());
    if let Some(key) = node.get(&primary).and_then(key_to_string) {
        crate::websocket::publish_item_event(collection, "create", vec![key.clone()]);
        crate::management::record_activity_revision(
            state,
            accountability,
            "create",
            collection,
            &key,
            Some(node.clone()),
            Some(node.clone()),
        )
        .await;
    }

    // Create read-back masks to read-granted fields; no read grant
    // = key-only (stricter union posture, ledgered divergence).
    let node = match read_back_fields(state, &registry_schema, collection, accountability).await {
        Some(mask) => mask_read_back(node, &mask),
        None => {
            let primary = registry_schema
                .collection(collection)
                .map(|meta| meta.primary.clone())
                .unwrap_or_else(|| "id".to_owned());
            let mut only_key = Map::new();
            if let Some(key) = node.get(&primary).cloned() {
                only_key.insert(primary, key);
            }
            Value::Object(only_key)
        }
    };

    let mut payload_map = Map::new();
    payload_map.insert("data".to_owned(), node);

    Ok((StatusCode::OK, Json(payload_map)).into_response())
}

/// Row-level write check: the target row must be visible under the
/// write action's permission-row filters (fork updateOne/deleteOne
/// fetch the row through the permission filter; invisible = plain
/// Forbidden, same privacy bytes as a missing row). Admin rows are
/// empty, so this degrades to an existence check.
pub(crate) async fn assert_write_row_visible(
    state: &AppState,
    registry_schema: &directus_schema::RegistrySchema,
    collection: &str,
    key: &str,
    gate_rows: Vec<directus_permissions::policy::PermissionRow>,
) -> Result<Value, DirectusError> {
    let engine = directus_query::engine::Engine {
        db: &state.db,
        schema: registry_schema,
        gate_rows,
    };
    engine
        .read_one(collection, key, &ItemsQuery::default())
        .await
}

pub(crate) fn key_to_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

/// Default-selection masking: absent `fields` intersects the expanded
/// wildcard with read-granted fields (Node writer parity). No read
/// grant leaves the query untouched so the gate refuses typed.
pub(crate) async fn mask_default_selection(
    state: &AppState,
    registry_schema: &directus_schema::RegistrySchema,
    collection: &str,
    accountability: &Accountability,
    mut query: ItemsQuery,
) -> ItemsQuery {
    if accountability.admin
        || query
            .aggregate
            .as_ref()
            .is_some_and(|aggregate| !aggregate.is_empty())
        || query.group.as_ref().is_some_and(|group| !group.is_empty())
    {
        return query;
    }
    let Some(Some(allowed)) =
        read_back_fields(state, registry_schema, collection, accountability).await
    else {
        return query;
    };
    if let Some(fields) = &query.fields {
        query.fields = Some(
            fields
                .iter()
                .filter(|field| {
                    let root = field.split('.').next().unwrap_or(field);
                    allowed.contains(root)
                })
                .cloned()
                .collect(),
        );
    }
    query
}

/// Read-back permission + field masking: oracle PATCH success is
/// 200 {data} only when the caller can read the collection, and the
/// row is masked to read-granted fields; write-only principals get
/// 204 (write applied, nothing returned). `None` = no read access;
/// `Some(None)` = all fields (admin / wildcard); `Some(Some(set))`
/// = mask to set.
async fn read_back_fields(
    state: &AppState,
    registry_schema: &directus_schema::RegistrySchema,
    collection: &str,
    accountability: &Accountability,
) -> Option<Option<std::collections::BTreeSet<String>>> {
    if accountability.admin {
        return Some(None);
    }
    let query = ItemsQuery {
        fields: Some(Vec::new()),
        ..Default::default()
    };
    let outcome = run_gate(
        state,
        registry_schema,
        collection,
        accountability,
        READ_ACTION,
        &query,
    )
    .await
    .ok()?;
    let mut allowed = std::collections::BTreeSet::new();
    for row in &outcome.rows {
        if let Some(fields) = &row.fields {
            for field in fields {
                if field == "*" {
                    return Some(None);
                }
                allowed.insert(field.clone());
            }
        }
    }
    if allowed.is_empty() {
        None
    } else {
        Some(Some(allowed))
    }
}

fn mask_read_back(node: Value, fields: &Option<std::collections::BTreeSet<String>>) -> Value {
    let (Some(allowed), Value::Object(map)) = (fields, &node) else {
        return node;
    };
    Value::Object(
        map.iter()
            .filter(|(key, _)| allowed.contains(*key))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
    )
}

/// Resolve `{query: {filter: {...}}}` batch form to keys, through the
/// write action's permission-row filters (oracle query-body form).
async fn resolve_query_keys(
    state: &AppState,
    registry_schema: &directus_schema::RegistrySchema,
    collection: &str,
    query_value: &Value,
    action: &str,
    accountability: &Accountability,
) -> Result<Vec<String>, DirectusError> {
    let filter = query_value
        .get("filter")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    let primary = registry_schema
        .collection(collection)
        .map(|meta| meta.primary.clone())
        .unwrap_or_else(|| "id".to_owned());
    let query = ItemsQuery {
        fields: Some(vec![primary.clone()]),
        filter: Some(filter),
        // Cap+1: enough to prove the batch is over the cap without
        // materialising a whole-table key list (lane A).
        limit: Some((MAX_BATCH_KEYS + 1) as i64),
        ..Default::default()
    };
    let gate_query = ItemsQuery {
        fields: Some(Vec::new()),
        filter: query.filter.clone(),
        ..Default::default()
    };
    let gate_outcome = run_gate(
        state,
        registry_schema,
        collection,
        accountability,
        action,
        &gate_query,
    )
    .await
    .unwrap_or_default();
    let engine = directus_query::engine::Engine {
        db: &state.db,
        schema: registry_schema,
        gate_rows: gate_outcome.rows,
    };
    let rows = engine.read_by_query(collection, &query).await?;
    Ok(rows
        .iter()
        .filter_map(|row| row.get(&primary).and_then(key_to_string))
        .collect())
}

/// Shared update core for one/batch: gate (fields = payload keys),
/// validation filters, row visibility, then statements composed by
/// the caller into one transaction.
async fn prepare_update(
    state: &AppState,
    registry_schema: &directus_schema::RegistrySchema,
    collection: &str,
    key: &str,
    payload: &Map<String, Value>,
    accountability: &Accountability,
) -> Result<Option<directus_db::Sql>, DirectusError> {
    // Oracle: admin unknown fields are dropped silently (200, row
    // unchanged for unknown-only); non-admin unknown/ungranted fields
    // 403 at the gate. Strip unknown+alias keys for admin pre-gate.
    let payload_owned;
    let payload = if accountability.admin {
        let meta = registry_schema.collection(collection);
        payload_owned = payload
            .iter()
            .filter(|(field, _)| {
                meta.and_then(|meta| meta.fields.get(*field))
                    .is_some_and(|column| !column.alias)
            })
            .map(|(field, value)| (field.clone(), value.clone()))
            .collect::<Map<String, Value>>();
        &payload_owned
    } else {
        payload
    };
    let gate_query = create_gate_query(payload);
    let gate_outcome = run_gate(
        state,
        registry_schema,
        collection,
        accountability,
        UPDATE_ACTION,
        &gate_query,
    )
    .await?;

    // Oracle: admin PATCH of a missing row is a silent 204 no-op;
    // non-admin missing/filtered is 403 (existence not leaked).
    let statement_gate_rows = gate_outcome.rows.clone();
    let existing = match assert_write_row_visible(
        state,
        registry_schema,
        collection,
        key,
        gate_outcome.rows.clone(),
    )
    .await
    {
        Ok(row) => row,
        Err(_) if accountability.admin => return Ok(None),
        Err(_) => {
            let fields = payload
                .keys()
                .filter(|field| {
                    registry_schema
                        .collection(collection)
                        .is_none_or(|meta| **field != meta.primary)
                })
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            return Err(DirectusError::Forbidden {
                reason: Some(format!(
                    "You don't have permissions to perform \"update\" for the field(s) \"{fields}\" in collection \"{collection}\" or it does not exist."
                )),
            });
        }
    };

    // Validation evaluates the merged row (partial PATCH: absent
    // fields keep stored values; oracle title-only PATCH passes a
    // views validation).
    let mut merged = existing.as_object().cloned().unwrap_or_default();
    for (field, value) in payload {
        merged.insert(field.clone(), value.clone());
    }
    for row in &gate_outcome.rows {
        if let Some(validation) = &row.validation
            && !validation.is_null()
        {
            enforce_validation_filter(validation, &merged)?;
        }
    }

    // Empty / pk-only payload: oracle 200/204 unchanged, no write.
    let primary = registry_schema
        .collection(collection)
        .map(|meta| meta.primary.clone())
        .unwrap_or_else(|| "id".to_owned());
    if payload.keys().all(|field| field == &primary) {
        return Ok(None);
    }

    let engine = directus_query::engine::Engine {
        db: &state.db,
        schema: registry_schema,
        gate_rows: statement_gate_rows,
    };
    engine.update_statement(collection, key, payload).map(Some)
}

async fn prepare_delete(
    state: &AppState,
    registry_schema: &directus_schema::RegistrySchema,
    collection: &str,
    key: &str,
    accountability: &Accountability,
) -> Result<Option<directus_db::Sql>, DirectusError> {
    // Fieldless gate: a delete row granting something must exist
    // (validate_path_permissions C1 rule), no field projection.
    let gate_outcome = run_gate(
        state,
        registry_schema,
        collection,
        accountability,
        DELETE_ACTION,
        &ItemsQuery {
            fields: Some(Vec::new()),
            ..Default::default()
        },
    )
    .await?;

    let statement_gate_rows = gate_outcome.rows.clone();
    match assert_write_row_visible(state, registry_schema, collection, key, gate_outcome.rows).await
    {
        Ok(_) => {}
        Err(_) if accountability.admin => return Ok(None),
        Err(_) => {
            return Err(DirectusError::Forbidden {
                reason: Some(format!(
                    "You don't have permission to perform \"delete\" for collection \"{collection}\" or it does not exist."
                )),
            });
        }
    }

    let engine = directus_query::engine::Engine {
        db: &state.db,
        schema: registry_schema,
        gate_rows: statement_gate_rows,
    };
    engine.delete_statement(collection, key).map(Some)
}

/// `PATCH /items/:collection/:id` — updateOne → read-back envelope.
pub async fn update_one(
    Path(path): Path<(String, String)>,
    RawQuery(raw_query): RawQuery,
    State(state): State<AppState>,
    accountability: Accountable,
    Json(body): Json<Value>,
) -> Response {
    let (collection, key) = path;
    if let Some(version_key) = version_param(raw_query.as_deref().unwrap_or("")) {
        return handle_update_one_versioned(
            &state,
            &collection,
            &key,
            &version_key,
            &body,
            &accountability.0,
        )
        .await
        .unwrap_or_else(|error| {
            error_response(&resolve_valve(
                &format!("PATCH /items/{collection}/:id"),
                error,
            ))
        });
    }
    handle_update_one(&state, &collection, &key, &body, &accountability.0)
        .await
        .unwrap_or_else(|error| {
            error_response(&resolve_valve(
                &format!("PATCH /items/{collection}/:id"),
                error,
            ))
        })
}

/// Versioned write: record the patch into the version delta;
/// main is untouched. Admin/app only (captured posture);
/// unknown version refuses generic FORBIDDEN. Read-back is the
/// merged main+delta node under the caller's read mask.
pub(crate) async fn handle_update_one_versioned(
    state: &AppState,
    collection: &str,
    key: &str,
    version_key: &str,
    body: &Value,
    accountability: &Accountability,
) -> Result<Response, DirectusError> {
    if !accountability.admin && !accountability.app {
        return Err(DirectusError::Forbidden { reason: None });
    }
    let (registry_schema, _) = state.schema.schema();
    collection_exists(collection, &registry_schema)?;
    assert_collection_active(collection, &registry_schema)?;
    assert_not_system(collection)?;
    let Value::Object(payload) = body else {
        return Err(DirectusError::InvalidPayload {
            reason: "No data was provided".into(),
        });
    };
    let version = crate::versions::fetch_version_by_key(state, collection, key, version_key)
        .await?
        .ok_or(DirectusError::Forbidden { reason: None })?;
    let version_id = version
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let primary = registry_schema
        .collection(collection)
        .map(|meta| meta.primary.clone())
        .unwrap_or_else(|| "id".to_owned());
    let patch: Map<String, Value> = payload
        .iter()
        .filter(|(field, _)| *field != &primary)
        .map(|(field, value)| (field.clone(), value.clone()))
        .collect();
    let delta = crate::versions::record_delta(state, &version_id, &version, &patch).await?;
    let Some(mask) = read_back_fields(state, &registry_schema, collection, accountability).await
    else {
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    let engine = directus_query::engine::Engine {
        db: &state.db,
        schema: &registry_schema,
        gate_rows: Vec::new(),
    };
    let mut node = engine.read_back_by_key(collection, key).await?;
    if let Value::Object(map) = &mut node {
        for (field, value) in delta {
            if map.contains_key(&field) {
                map.insert(field, value);
            }
        }
    }
    let mut payload_map = Map::new();
    payload_map.insert("data".to_owned(), mask_read_back(node, &mask));
    Ok((StatusCode::OK, Json(payload_map)).into_response())
}

pub(crate) async fn handle_update_one(
    state: &AppState,
    collection: &str,
    key: &str,
    body: &Value,
    accountability: &Accountability,
) -> Result<Response, DirectusError> {
    let (registry_schema, _) = state.schema.schema();
    collection_exists(collection, &registry_schema)?;
    assert_collection_active(collection, &registry_schema)?;
    assert_not_system(collection)?;

    let Value::Object(payload) = body else {
        return Err(DirectusError::InvalidPayload {
            reason: "No data was provided".into(),
        });
    };

    if crate::nested::has_nested(&registry_schema, collection, payload) {
        crate::nested::update_root(
            state,
            &registry_schema,
            collection,
            key,
            payload,
            accountability,
        )
        .await?;
        crate::websocket::publish_item_event(collection, "update", vec![key.to_owned()]);
        crate::management::record_activity_revision(
            state,
            accountability,
            "update",
            collection,
            key,
            None,
            Some(Value::Object(payload.clone())),
        )
        .await;
    } else if let Some(statement) = prepare_update(
        state,
        &registry_schema,
        collection,
        key,
        payload,
        accountability,
    )
    .await?
    {
        let _writer_permit = acquire_item_writer().await?;
        execute_writes_checked(
            state,
            &[statement],
            accountability,
            UPDATE_ACTION,
            collection,
        )
        .await?;
        crate::websocket::publish_item_event(collection, "update", vec![key.to_owned()]);
        // Revision data = full row after write (oracle shape).
        let engine = directus_query::engine::Engine {
            db: &state.db,
            schema: &registry_schema,
            gate_rows: Vec::new(),
        };
        let data = engine.read_back_by_key(collection, key).await.ok();
        crate::management::record_activity_revision(
            state,
            accountability,
            "update",
            collection,
            key,
            data,
            Some(Value::Object(payload.clone())),
        )
        .await;
    }

    // Oracle: missing-row admin PATCH and write-only PATCH are 204.
    let Some(mask) = read_back_fields(state, &registry_schema, collection, accountability).await
    else {
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    let engine = directus_query::engine::Engine {
        db: &state.db,
        schema: &registry_schema,
        gate_rows: Vec::new(),
    };
    match engine.read_back_by_key(collection, key).await {
        Ok(node) => {
            let mut payload_map = Map::new();
            payload_map.insert("data".to_owned(), mask_read_back(node, &mask));
            Ok((StatusCode::OK, Json(payload_map)).into_response())
        }
        Err(_) if accountability.admin => Ok(StatusCode::NO_CONTENT.into_response()),
        Err(error) => Err(error),
    }
}

/// `PATCH /items/:collection` — updateMany: array of `{id, …}` rows,
/// or `{keys: [...], data: {...}}`. One transaction; any refusal
/// (gate/validation/visibility) happens before the write, so a
/// refused batch writes nothing.
pub async fn update_many(
    Path(collection): Path<String>,
    State(state): State<AppState>,
    accountability: Accountable,
    Json(body): Json<Value>,
) -> Response {
    handle_update_many(&state, &collection, &body, &accountability.0)
        .await
        .unwrap_or_else(|error| {
            error_response(&resolve_valve(&format!("PATCH /items/{collection}"), error))
        })
}

pub(crate) async fn handle_update_many(
    state: &AppState,
    collection: &str,
    body: &Value,
    accountability: &Accountability,
) -> Result<Response, DirectusError> {
    let (registry_schema, _) = state.schema.schema();
    collection_exists(collection, &registry_schema)?;
    assert_collection_active(collection, &registry_schema)?;
    assert_not_system(collection)?;

    let primary = registry_schema
        .collection(collection)
        .map(|meta| meta.primary.clone())
        .unwrap_or_else(|| "id".to_owned());

    let updates: Vec<(String, Map<String, Value>)> = match body {
        Value::Array(rows) => {
            let mut parsed = Vec::new();
            for row in rows {
                let Value::Object(payload) = row else {
                    return Err(DirectusError::InvalidPayload {
                        reason: "No data was provided".into(),
                    });
                };
                let Some(key) = payload.get(&primary).and_then(key_to_string) else {
                    return Err(DirectusError::InvalidPayload {
                        reason: "No data was provided".into(),
                    });
                };
                parsed.push((key, payload.clone()));
            }
            parsed
        }
        Value::Object(map) => {
            let Some(Value::Object(data)) = map.get("data") else {
                return Err(DirectusError::InvalidPayload {
                    reason: "Invalid payload. \"data\" is required.".into(),
                });
            };
            let keys: Vec<String> = if let Some(Value::Array(keys)) = map.get("keys") {
                keys.iter()
                    .map(|key| {
                        key_to_string(key).ok_or_else(|| DirectusError::InvalidPayload {
                            reason: "No data was provided".into(),
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?
            } else if let Some(query) = map.get("query") {
                resolve_query_keys(
                    state,
                    &registry_schema,
                    collection,
                    query,
                    UPDATE_ACTION,
                    accountability,
                )
                .await?
            } else {
                return Err(DirectusError::InvalidPayload {
                    reason:
                        "Invalid payload. \"value\" must contain at least one of [query, keys]."
                            .into(),
                });
            };
            keys.into_iter().map(|key| (key, data.clone())).collect()
        }
        _ => {
            return Err(DirectusError::InvalidPayload {
                reason: "No data was provided".into(),
            });
        }
    };

    check_batch_len(updates.len())?;

    let mut statements = Vec::new();
    let mut applied_keys = Vec::new();
    // Keys actually written (nested tree or batch statement) — the
    // WS publish set; applied_keys also carries read-back-only rows.
    let mut written_keys = Vec::new();
    for (key, payload) in &updates {
        if crate::nested::has_nested(&registry_schema, collection, payload) {
            // Nested rows execute as their own transaction tree each;
            // scalar rows below keep the single batch transaction.
            let applied = crate::nested::update_root(
                state,
                &registry_schema,
                collection,
                key,
                payload,
                accountability,
            )
            .await?;
            if applied {
                applied_keys.push(key.clone());
                written_keys.push(key.clone());
            }
        } else if let Some(statement) = prepare_update(
            state,
            &registry_schema,
            collection,
            key,
            payload,
            accountability,
        )
        .await?
        {
            statements.push(statement);
            applied_keys.push(key.clone());
            written_keys.push(key.clone());
        } else if accountability.admin {
            // Missing admin row skipped silently (oracle); empty-payload
            // existing rows still read back below via applied check.
            let engine = directus_query::engine::Engine {
                db: &state.db,
                schema: &registry_schema,
                gate_rows: Vec::new(),
            };
            if engine.read_back_by_key(collection, key).await.is_ok() {
                applied_keys.push(key.clone());
            }
        } else {
            applied_keys.push(key.clone());
        }
    }

    let wrote = !statements.is_empty();
    let _writer_permit = acquire_item_writer().await?;
    execute_writes_checked(
        state,
        &statements,
        accountability,
        UPDATE_ACTION,
        collection,
    )
    .await?;
    let _ = wrote;
    if !written_keys.is_empty() {
        crate::websocket::publish_item_event(collection, "update", written_keys.clone());
        for key in &written_keys {
            let delta = updates
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, p)| Value::Object(p.clone()));
            crate::management::record_activity_revision(
                state,
                accountability,
                "update",
                collection,
                key,
                None,
                delta,
            )
            .await;
        }
    }

    let engine = directus_query::engine::Engine {
        db: &state.db,
        schema: &registry_schema,
        gate_rows: Vec::new(),
    };
    let mask = read_back_fields(state, &registry_schema, collection, accountability).await;
    if mask.is_none() && !updates.is_empty() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let mask = mask.unwrap_or_default();
    let mut nodes = Vec::new();
    for key in &applied_keys {
        nodes.push(mask_read_back(
            engine.read_back_by_key(collection, key).await?,
            &mask,
        ));
    }
    let mut payload_map = Map::new();
    payload_map.insert("data".to_owned(), Value::Array(nodes));
    Ok((StatusCode::OK, Json(payload_map)).into_response())
}

/// `DELETE /items/:collection/:id` — deleteOne → 204.
pub async fn delete_one(
    Path(path): Path<(String, String)>,
    State(state): State<AppState>,
    accountability: Accountable,
) -> Response {
    let (collection, key) = path;
    handle_delete(&state, &collection, &[key], &accountability.0)
        .await
        .unwrap_or_else(|error| {
            error_response(&resolve_valve(
                &format!("DELETE /items/{collection}/:id"),
                error,
            ))
        })
}

/// `DELETE /items/:collection` — deleteMany: body `[ids…]` or
/// `{keys: [...]}` → 204. One transaction.
pub async fn delete_many(
    Path(collection): Path<String>,
    State(state): State<AppState>,
    accountability: Accountable,
    Json(body): Json<Value>,
) -> Response {
    let keys: Result<Vec<String>, DirectusError> = match &body {
        Value::Array(ids) => ids
            .iter()
            .map(|id| {
                key_to_string(id).ok_or_else(|| DirectusError::InvalidPayload {
                    reason: "No data was provided".into(),
                })
            })
            .collect(),
        Value::Object(map) => match map.get("keys") {
            Some(Value::Array(ids)) => ids
                .iter()
                .map(|id| {
                    key_to_string(id).ok_or_else(|| DirectusError::InvalidPayload {
                        reason: "No data was provided".into(),
                    })
                })
                .collect(),
            // {query:{filter}} resolved in handle_delete_query below via
            // sentinel: encode as empty + query handled by caller branch.
            _ if map.contains_key("query") => Ok(vec!["\u{1}query".to_owned()]),
            _ => Err(DirectusError::InvalidPayload {
                reason: "Invalid payload. \"value\" must contain at least one of [query, keys]."
                    .into(),
            }),
        },
        _ => Err(DirectusError::InvalidPayload {
            reason: "No data was provided".into(),
        }),
    };

    // Query form: resolve keys through the delete permission filter.
    let keys = match keys {
        Ok(keys) if keys.len() == 1 && keys[0] == "\u{1}query" => {
            let (registry_schema, _) = state.schema.schema();
            let query = body.get("query").cloned().unwrap_or(Value::Null);
            resolve_query_keys(
                &state,
                &registry_schema,
                &collection,
                &query,
                DELETE_ACTION,
                &accountability.0,
            )
            .await
        }
        other => other,
    };

    let keys = keys.and_then(|keys| check_batch_len(keys.len()).map(|()| keys));

    match keys {
        Ok(keys) if !keys.is_empty() => {
            handle_delete(&state, &collection, &keys, &accountability.0)
                .await
                .unwrap_or_else(|error| {
                    error_response(&resolve_valve(
                        &format!("DELETE /items/{collection}"),
                        error,
                    ))
                })
        }
        // Oracle: empty DELETE batch is 204.
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => error_response(&error),
    }
}

pub(crate) async fn handle_delete(
    state: &AppState,
    collection: &str,
    keys: &[String],
    accountability: &Accountability,
) -> Result<Response, DirectusError> {
    let (registry_schema, _) = state.schema.schema();
    collection_exists(collection, &registry_schema)?;
    assert_collection_active(collection, &registry_schema)?;
    assert_not_system(collection)?;

    check_batch_len(keys.len())?;

    let mut statements = Vec::new();
    let mut applied_keys = Vec::new();
    for key in keys {
        if let Some(statement) =
            prepare_delete(state, &registry_schema, collection, key, accountability).await?
        {
            statements.push(statement);
            applied_keys.push(key.clone());
        }
    }

    let _writer_permit = acquire_item_writer().await?;
    execute_writes_checked(
        state,
        &statements,
        accountability,
        DELETE_ACTION,
        collection,
    )
    .await?;
    if !applied_keys.is_empty() {
        crate::websocket::publish_item_event(collection, "delete", applied_keys.clone());
        for key in &applied_keys {
            crate::management::record_activity_revision(
                state,
                accountability,
                "delete",
                collection,
                key,
                None,
                None,
            )
            .await;
        }
    }

    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Subscription read (websocket rung): permission-filtered rows for
/// a subscriber, through the SAME read gate + engine as
/// `GET /items/:collection` — field masking and row filters are the
/// gate's, never a parallel implementation. `keys` restricts to the
/// event's primary keys (merged into the subscriber filter with
/// `_and`); `None` is the init read. System collections refuse
/// (plain Forbidden, items-route posture); the fork's system-table
/// subscription payloads (collections/fields/relations services)
/// are a named later slice, never silently approximated.
pub(crate) async fn subscription_read(
    state: &AppState,
    collection: &str,
    accountability: &Accountability,
    raw_query: Option<&Value>,
    keys: Option<&[String]>,
) -> Result<Vec<Value>, DirectusError> {
    let (registry_schema, _) = state.schema.schema();
    collection_exists(collection, &registry_schema)?;
    assert_collection_active(collection, &registry_schema)?;
    assert_not_system(collection)?;

    let mut query = match raw_query {
        Some(Value::Object(map)) => sanitize_query(map, &QueryLimits::default())?,
        Some(_) => {
            return Err(DirectusError::InvalidPayload {
                reason: "Subscription query must be an object".into(),
            });
        }
        None => ItemsQuery::default(),
    };
    // Aggregate/group/deep subscription shapes refuse typed rather
    // than silently dropping the requested shape.
    if query.aggregate.is_some() || query.group.is_some() || query.deep.is_some() {
        return Err(DirectusError::InvalidPayload {
            reason: "Aggregate/group/deep subscription queries are not supported".into(),
        });
    }
    // Implicit wildcard (no fields, or bare `*`): fork masks the
    // expansion to read-granted fields instead of refusing on the
    // first ungranted column. Explicit field lists keep the gate's
    // refusal for ungranted fields.
    let implicit_wildcard = match &query.fields {
        None => true,
        Some(fields) => fields.len() == 1 && fields[0] == "*",
    };
    if query.fields.is_none() {
        query.fields = Some(vec!["*".to_owned()]);
    }
    let mut query = expand_query_fields(&registry_schema, collection, query)?;
    if implicit_wildcard && !accountability.admin {
        let probe = ItemsQuery {
            fields: Some(Vec::new()),
            ..Default::default()
        };
        let outcome = run_gate(
            state,
            &registry_schema,
            collection,
            accountability,
            READ_ACTION,
            &probe,
        )
        .await?;
        let mut allowed = std::collections::BTreeSet::new();
        let mut wildcard_grant = false;
        for row in &outcome.rows {
            if let Some(fields) = &row.fields {
                for field in fields {
                    if field == "*" {
                        wildcard_grant = true;
                    }
                    allowed.insert(field.clone());
                }
            }
        }
        if !wildcard_grant {
            if let Some(fields) = &mut query.fields {
                fields.retain(|field| allowed.contains(field));
            }
            if query.fields.as_ref().is_none_or(|fields| fields.is_empty()) {
                return Err(DirectusError::Forbidden { reason: None });
            }
        }
    }

    if let Some(keys) = keys {
        let primary = registry_schema
            .collection(collection)
            .map(|meta| meta.primary.clone())
            .unwrap_or_else(|| "id".to_owned());
        // Keys ride as strings on the bus; integer pks re-type to
        // numbers so the filter binds the column's own type.
        let primary_type = registry_schema
            .collection(collection)
            .and_then(|meta| meta.fields.get(&primary))
            .map(|field| field.r#type.clone())
            .unwrap_or_default();
        let typed_keys: Vec<Value> = keys
            .iter()
            .map(|key| {
                if matches!(
                    primary_type.as_str(),
                    "integer" | "bigInteger" | "float" | "decimal"
                ) && let Ok(number) = key.parse::<i64>()
                {
                    Value::from(number)
                } else {
                    Value::from(key.clone())
                }
            })
            .collect();
        let key_filter = serde_json::json!({ primary: { "_in": typed_keys } });
        query.filter = Some(match query.filter.take() {
            Some(existing) => serde_json::json!({ "_and": [existing, key_filter] }),
            None => key_filter,
        });
        query.limit = Some(-1);
        query.offset = None;
        query.page = None;
    }

    let gate_outcome = run_gate(
        state,
        &registry_schema,
        collection,
        accountability,
        READ_ACTION,
        &query,
    )
    .await?;
    let engine = directus_query::engine::Engine {
        db: &state.db,
        schema: &registry_schema,
        gate_rows: gate_outcome.rows,
    };
    engine.read_by_query(collection, &query).await
}

/// Whether a collection exists in the registry (subscribe-time
/// `INVALID_COLLECTION` check mirrors the fork: non-admin unknown
/// collection refuses; admin unknown reaches the payload read and
/// refuses there — ours refuses typed at read either way).
pub(crate) fn collection_known(state: &AppState, collection: &str) -> bool {
    let (registry_schema, _) = state.schema.schema();
    registry_schema.collection(collection).is_some()
}

/// Evaluate one permission `validation` filter against a create payload
/// (fork `validatePayload` subset). Supported: `_and`/`_or` groups and
/// field operator objects (`_eq _neq _ieq _nieq _gt _gte _lt _lte _in
/// _nin _null _nnull _empty _nempty _contains _ncontains _icontains
/// _nicontains _starts_with _ends_with _between _nbetween _submitted`).
/// Anything else — non-object filter, unknown operator, nested relation
/// shape — is the NotImplemented valve: loud refusal, never a silent
/// pass (2026-12-19 fail-open sweep).
pub(crate) fn enforce_validation_filter(
    filter: &Value,
    payload: &Map<String, Value>,
) -> Result<(), DirectusError> {
    let Value::Object(map) = filter else {
        return Err(DirectusError::NotImplemented);
    };
    for (key, value) in map {
        match key.as_str() {
            "_and" => {
                let Value::Array(branches) = value else {
                    return Err(DirectusError::NotImplemented);
                };
                // Empty `_and` spells no restriction; valve-refuse like
                // empty `_or` instead of passing every payload.
                if branches.is_empty() {
                    return Err(DirectusError::NotImplemented);
                }
                for branch in branches {
                    enforce_validation_filter(branch, payload)?;
                }
            }
            "_or" => {
                let Value::Array(branches) = value else {
                    return Err(DirectusError::NotImplemented);
                };
                if branches.is_empty() {
                    return Err(DirectusError::NotImplemented);
                }
                let mut last_error = None;
                let mut passed = false;
                for branch in branches {
                    match enforce_validation_filter(branch, payload) {
                        Ok(()) => {
                            // No early break: every branch is evaluated
                            // so a valve branch anywhere refuses.
                            passed = true;
                        }
                        // Round two: an unsupported (valve) branch must
                        // refuse loud, never be silently outvoted by a
                        // passing sibling — "unknown shapes valve-refuse"
                        // holds inside `_or` too.
                        Err(error @ DirectusError::NotImplemented) => return Err(error),
                        Err(error) => last_error = Some(error),
                    }
                }
                if !passed {
                    return Err(last_error.unwrap_or(DirectusError::NotImplemented));
                }
            }
            field if !field.starts_with('_') => {
                let Value::Object(operators) = value else {
                    // Scalar shorthand = _eq.
                    if payload.get(field) != Some(value) {
                        return Err(validation_error(field, "eq", Some(value.clone()), None));
                    }
                    continue;
                };
                if operators.is_empty()
                    || !operators.keys().all(|operator| operator.starts_with('_'))
                {
                    return Err(DirectusError::NotImplemented);
                }
                for (operator, compare) in operators {
                    enforce_validation_operator(field, operator, compare, payload)?;
                }
            }
            _ => return Err(DirectusError::NotImplemented),
        }
    }
    Ok(())
}

fn validation_error(
    field: &str,
    rule: &str,
    valid: Option<Value>,
    invalid: Option<Value>,
) -> DirectusError {
    DirectusError::FailedValidation(Box::new(FailedValidationExt {
        field: field.to_owned(),
        path: Vec::new(),
        r#type: rule.to_owned(),
        valid,
        invalid,
        substring: None,
    }))
}

fn enforce_validation_operator(
    field: &str,
    operator: &str,
    compare: &Value,
    payload: &Map<String, Value>,
) -> Result<(), DirectusError> {
    let actual = payload.get(field);
    let rule = operator.trim_start_matches('_');
    let fail = |valid: Option<Value>, invalid: Option<Value>| {
        Err(validation_error(field, rule, valid, invalid))
    };
    let as_f64 = |value: Option<&Value>| value.and_then(Value::as_f64);
    match operator {
        "_submitted" => {
            // Fork `generateJoi`: `_submitted` is `required()` regardless
            // of the compare value — `{_submitted: false}` still requires
            // the field. Round one only enforced `true`.
            let _ = compare;
            if actual.is_none() {
                return Err(validation_error(field, "required", None, None));
            }
            Ok(())
        }
        "_eq" => {
            if actual == Some(compare) {
                Ok(())
            } else {
                fail(Some(compare.clone()), None)
            }
        }
        "_neq" => {
            if actual != Some(compare) {
                Ok(())
            } else {
                fail(None, Some(compare.clone()))
            }
        }
        "_ieq" | "_nieq" => {
            let equal = match (actual.and_then(Value::as_str), compare.as_str()) {
                (Some(actual), Some(compare)) => actual.eq_ignore_ascii_case(compare),
                _ => false,
            };
            if equal == (operator == "_ieq") {
                Ok(())
            } else if operator == "_ieq" {
                fail(Some(compare.clone()), None)
            } else {
                fail(None, Some(compare.clone()))
            }
        }
        "_gt" | "_gte" | "_lt" | "_lte" => {
            let (Some(actual), Some(compare)) = (as_f64(actual), compare.as_f64()) else {
                return fail(Some(compare.clone()), None);
            };
            let holds = match operator {
                "_gt" => actual > compare,
                "_gte" => actual >= compare,
                "_lt" => actual < compare,
                _ => actual <= compare,
            };
            if holds {
                Ok(())
            } else {
                fail(Some(compare.into()), None)
            }
        }
        "_in" | "_nin" => {
            let Value::Array(values) = compare else {
                return Err(DirectusError::NotImplemented);
            };
            let member = actual.is_some_and(|actual| values.contains(actual));
            if member == (operator == "_in") {
                Ok(())
            } else if operator == "_in" {
                fail(Some(compare.clone()), None)
            } else {
                fail(None, Some(compare.clone()))
            }
        }
        "_null" => {
            if actual.is_none_or(Value::is_null) {
                Ok(())
            } else {
                fail(None, None)
            }
        }
        "_nnull" => {
            if actual.is_some_and(|value| !value.is_null()) {
                Ok(())
            } else {
                fail(None, None)
            }
        }
        "_empty" | "_nempty" => {
            // Fork Joi: `_empty` is valid("") only — a present null /
            // [] / {} does NOT satisfy it (round one let them pass).
            // Absent still passes `_empty` (the key is not required).
            // `_nempty` keeps round one's stricter refusal: absent,
            // present null, "" and empty containers all fail it — a
            // validation restriction never widens on type confusion.
            let holds = if operator == "_empty" {
                actual.is_none() || actual.and_then(Value::as_str) == Some("")
            } else {
                match actual {
                    None | Some(Value::Null) => false,
                    Some(Value::String(text)) => !text.is_empty(),
                    Some(Value::Array(items)) => !items.is_empty(),
                    Some(Value::Object(map)) => !map.is_empty(),
                    Some(_) => true,
                }
            };
            if holds { Ok(()) } else { fail(None, None) }
        }
        "_contains" | "_ncontains" | "_icontains" | "_nicontains" | "_starts_with"
        | "_nstarts_with" | "_ends_with" | "_nends_with" => {
            let (Some(actual), Some(needle)) = (actual.and_then(Value::as_str), compare.as_str())
            else {
                return fail(None, None);
            };
            let (actual_cmp, needle_cmp) =
                if operator.contains("icontains") || operator.contains("nicontains") {
                    (actual.to_lowercase(), needle.to_lowercase())
                } else {
                    (actual.to_owned(), needle.to_owned())
                };
            let holds = match operator {
                "_contains" | "_icontains" => actual_cmp.contains(&needle_cmp),
                "_ncontains" | "_nicontains" => !actual_cmp.contains(&needle_cmp),
                "_starts_with" => actual_cmp.starts_with(&needle_cmp),
                "_nstarts_with" => !actual_cmp.starts_with(&needle_cmp),
                "_ends_with" => actual_cmp.ends_with(&needle_cmp),
                _ => !actual_cmp.ends_with(&needle_cmp),
            };
            if holds {
                Ok(())
            } else {
                Err(DirectusError::FailedValidation(Box::new(
                    FailedValidationExt {
                        field: field.to_owned(),
                        path: Vec::new(),
                        r#type: rule.to_owned(),
                        valid: None,
                        invalid: None,
                        substring: Some(needle.to_owned()),
                    },
                )))
            }
        }
        "_between" | "_nbetween" => {
            let Value::Array(values) = compare else {
                return Err(DirectusError::NotImplemented);
            };
            let (Some(actual), Some(low), Some(high)) = (
                as_f64(actual),
                values.first().and_then(Value::as_f64),
                values.get(1).and_then(Value::as_f64),
            ) else {
                return fail(Some(compare.clone()), None);
            };
            if values.len() != 2 {
                return Err(DirectusError::NotImplemented);
            }
            let inside = actual >= low && actual <= high;
            if inside == (operator == "_between") {
                Ok(())
            } else {
                fail(Some(compare.clone()), None)
            }
        }
        _ => Err(DirectusError::NotImplemented),
    }
}

/// The create gate: requested fields = the payload keys (fork processAst on
/// the create payload projection).
///
/// GRC control-test rung: the gate now runs with action `"create"` — fork
/// `services/items.ts:123` `createOne` opens with
/// `assertCollectionActive('create')`, whose non-admin miss renders
/// `createCollectionForbiddenError` (`api/src/permissions/modules/assert-collection-active/assert-collection-active.ts:26-31`).
/// Before this rung the port gated creates with `"read"` rows, so a
/// read-only principal (the GRC auditor) could write findings — exposed and
/// closed with the pack's permission matrix (CONTRACT-grc.toml
/// `create-gate-action-is-create`). Parity note: the fork's createOne runs
/// NO field-level processAst over create payload keys (collection-level
/// access only); the port additionally validates payload keys against the
/// create row's fields CSV — with `fields='*'` create rows the outcomes are
/// identical.
pub(crate) fn create_gate_query(payload: &Map<String, Value>) -> ItemsQuery {
    ItemsQuery {
        fields: Some(payload.keys().cloned().collect()),
        ..Default::default()
    }
}

// ── Gate invocation ──────────────────────────────────────────────────────────

pub(crate) async fn run_gate(
    state: &AppState,
    registry_schema: &directus_schema::RegistrySchema,
    collection: &str,
    accountability: &Accountability,
    action: &str,
    query: &ItemsQuery,
) -> Result<GateOutcome, DirectusError> {
    let context = GateContext {
        resolver: &RegistryResolver {
            schema: registry_schema,
        },
        collection_status: &|collection: &str| {
            registry_schema
                .collection(collection)
                .map(|meta| meta.status.clone())
        },
        schema_fields: &|collection: &str| {
            registry_schema.collection(collection).map(|meta| {
                meta.field_order
                    .iter()
                    .chain(meta.fields.keys())
                    .cloned()
                    .collect::<BTreeSet<String>>()
            })
        },
    };

    let field_map_query = gate_field_map_query(query, &alias_map(query));

    process_ast(
        &state.db,
        &context,
        accountability,
        action,
        collection,
        &field_map_query,
        state.config.aggregate_parity(),
    )
    .await
}

/// The aggregate crash trigger (fork quirk): an aggregate operation whose
/// value is not iterable after sanitization (bracket-nested `op[field]`).
fn has_invalid_aggregate(query: &ItemsQuery) -> bool {
    query.aggregate.as_ref().is_some_and(|aggregate| {
        aggregate
            .iter()
            .any(|(_operation, value)| matches!(value, AggregateValue::InvalidObject(_)))
    })
}

pub(crate) struct RegistryResolver<'a> {
    pub(crate) schema: &'a directus_schema::RegistrySchema,
}

impl RelationResolver for RegistryResolver<'_> {
    fn related_of(&self, collection: &str, field: &str) -> Option<String> {
        directus_query::resolve_relation(self.schema, collection, field).map(|(related, _)| related)
    }
}

fn alias_map(query: &ItemsQuery) -> Map<String, Value> {
    query
        .alias
        .as_ref()
        .map(|alias| {
            alias
                .iter()
                .map(|(key, value)| (key.clone(), Value::String(value.clone())))
                .collect()
        })
        .unwrap_or_default()
}

fn gate_field_map_query(query: &ItemsQuery, alias: &Map<String, Value>) -> FieldMapQuery {
    let mut aggregate: Option<AggregateInput> = None;

    if let Some(aggregate_map) = &query.aggregate {
        let mut input = AggregateInput::new();

        for (operation, value) in aggregate_map {
            let normalized = match value {
                AggregateValue::Fields(fields) => GateAggregateValue::Fields(fields.clone()),
                AggregateValue::InvalidObject(raw) => {
                    GateAggregateValue::InvalidObject(raw.clone())
                }
            };
            input.push((operation.clone(), normalized));
        }

        aggregate = Some(input);
    }

    let mut filter_paths = query
        .filter
        .as_ref()
        .map(directus_query::flatten_filter)
        .unwrap_or_default();
    let mut sort = sort_parts(query);
    let mut selection = selection_paths(query, alias);

    // Deep sub-parameters (dogfood 2026-12-18): `deep[field][_filter]`,
    // `deep[field][_sort]` and `deep[field][_fields]` name child fields,
    // so they ride the same gate as root filter/sort/selection, prefixed
    // by the relation field. Without this a deep _filter over an
    // ungranted child field oracles its value via the child row's
    // presence.
    if let Some(deep) = query.deep.as_ref().and_then(Value::as_object) {
        for (field, sub) in deep {
            let Some(sub) = sub.as_object() else { continue };
            if let Some(filter) = sub.get("_filter") {
                for mut path in directus_query::flatten_filter(filter) {
                    let mut prefixed = vec![field.clone()];
                    prefixed.append(&mut path);
                    filter_paths.push(prefixed);
                }
            }
            if let Some(deep_sort) = sub.get("_sort") {
                let entries: Vec<String> = match deep_sort {
                    Value::String(one) => vec![one.clone()],
                    Value::Array(many) => many
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect(),
                    _ => Vec::new(),
                };
                for entry in entries {
                    let trimmed = entry.trim().strip_prefix('-').unwrap_or(entry.trim());
                    if trimmed.is_empty() {
                        continue;
                    }
                    let mut path = vec![field.clone()];
                    path.extend(trimmed.split('.').map(str::to_owned));
                    sort.push(path);
                }
            }
            if let Some(deep_fields) = sub.get("_fields") {
                let fields: Vec<String> = match deep_fields {
                    Value::String(one) => one
                        .split(',')
                        .map(|part| part.trim().to_owned())
                        .filter(|part| !part.is_empty())
                        .collect(),
                    Value::Array(many) => many
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect(),
                    _ => Vec::new(),
                };
                if !fields.is_empty() {
                    selection.push(SelectionPath {
                        path: vec![field.clone()],
                        fields,
                    });
                }
            }
        }
    }

    FieldMapQuery {
        selection,
        filter_paths,
        sort_parts: sort,
        aggregate,
        group: query.group.clone().unwrap_or_default(),
    }
}

fn sort_parts(query: &ItemsQuery) -> Vec<Vec<String>> {
    query
        .sort
        .as_ref()
        .map(|sort| {
            sort.iter()
                .filter_map(|entry| {
                    let trimmed = entry.trim().strip_prefix('-').unwrap_or(entry.trim());
                    if trimmed.is_empty() {
                        return None;
                    }
                    Some(trimmed.split('.').map(str::to_owned).collect::<Vec<_>>())
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Selection paths for the gate (`extractFieldsFromChildren`): dotted paths
/// split into root + child entries; wildcards arrive pre-expanded via
/// [`expand_query_fields`].
fn selection_paths(query: &ItemsQuery, alias: &Map<String, Value>) -> Vec<SelectionPath> {
    if query.group.as_ref().is_some_and(|group| !group.is_empty()) {
        // Group queries: fields = group fields (fork get-ast).
        return vec![SelectionPath {
            path: Vec::new(),
            fields: query.group.clone().expect("group present"),
        }];
    }

    if query
        .aggregate
        .as_ref()
        .is_some_and(|aggregate| !aggregate.is_empty())
    {
        // Aggregates drop the fields list; the gate reads aggregate ops.
        return Vec::new();
    }

    let fields: Vec<String> = query.fields.clone().unwrap_or_else(|| vec!["*".to_owned()]);

    let mut roots = BTreeSet::new();
    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for field in &fields {
        let trimmed = field.trim();

        if trimmed.contains('*') {
            roots.insert(trimmed.to_owned());
            continue;
        }

        let resolved = alias
            .get(trimmed)
            .and_then(Value::as_str)
            .unwrap_or(trimmed);

        if let Some((root, rest)) = resolved.split_once('.') {
            children
                .entry(root.to_owned())
                .or_default()
                .push(rest.to_owned());
            roots.insert(root.to_owned());
        } else {
            roots.insert(resolved.to_owned());
        }
    }

    let mut paths = vec![SelectionPath {
        path: Vec::new(),
        fields: roots.into_iter().collect(),
    }];

    for (root, child_fields) in children {
        paths.push(SelectionPath {
            path: vec![root],
            fields: child_fields,
        });
    }

    paths
}

/// Wildcard expansion before the gate (fork: `convertWildcards` runs in
/// `get-ast-from-query`, which precedes `processAst`).
pub(crate) fn expand_query_fields(
    schema: &directus_schema::RegistrySchema,
    collection: &str,
    mut query: ItemsQuery,
) -> Result<ItemsQuery, DirectusError> {
    if let Some(fields) = &query.fields {
        let alias: Map<String, Value> = alias_map(&query);
        query.fields = Some(directus_query::expand_fields(
            schema,
            collection,
            fields.clone(),
            &alias,
        )?);
    }

    Ok(query)
}

// ── Accountability extractor (set by the auth middleware) ────────────────────

#[derive(Debug, Clone)]
/// The accountability extractor: the auth middleware's record, or the public
/// pseudo-accountability when no middleware ran.
pub struct Accountable(pub Accountability);

impl FromRequestParts<AppState> for Accountable {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let accountability = parts
            .extensions
            .get::<Accountability>()
            .cloned()
            .unwrap_or_else(|| Accountability::public(""));

        Ok(Accountable(accountability))
    }
}

/// The aggregate-crash response under the configured parity mode: fork-byte
/// replication or the correct aggregate in `CorrectAggregate` mode.
pub fn aggregate_crash_response(state: &AppState, admin: bool) -> Response {
    match state.config.aggregate_parity() {
        AggregateParity::ReplicateForkBytes => {
            let (status, envelope) = aggregate_crash_bytes(admin);
            (
                StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(envelope),
            )
                .into_response()
        }
        AggregateParity::CorrectAggregate => {
            // Correct mode never reaches this path (gate tolerates the shape).
            error_response(&DirectusError::Internal)
        }
    }
}

#[cfg(test)]
mod failopen_tests {
    use super::*;
    use serde_json::json;

    fn payload(value: Value) -> Map<String, Value> {
        value.as_object().expect("object payload").clone()
    }

    /// Bounded item-writer gate: permits exhaust ⇒ queue briefly,
    /// then typed 429 shedding (readers keep pool headroom).
    #[tokio::test]
    async fn item_writer_gate_sheds_typed_429_when_saturated() {
        let mut held = Vec::new();
        for _ in 0..ITEM_WRITER_PERMITS {
            held.push(acquire_item_writer().await.expect("permit"));
        }
        let shed = acquire_item_writer().await;
        assert!(
            matches!(shed, Err(DirectusError::HitRateLimit { .. })),
            "saturated writer gate sheds typed 429, got {shed:?}"
        );
        drop(held.pop());
        assert!(acquire_item_writer().await.is_ok());
    }

    /// Round two: `_submitted:false` still requires (fork Joi), `_empty`
    /// rejects present null, and a valve branch inside `_or` refuses
    /// instead of being outvoted by a passing sibling.
    #[test]
    fn validation_round_two_fail_closed() {
        assert!(
            enforce_validation_filter(
                &json!({"name": {"_submitted": false}}),
                &payload(json!({})),
            )
            .is_err()
        );
        assert!(
            enforce_validation_filter(
                &json!({"name": {"_submitted": false}}),
                &payload(json!({"name": "ada"})),
            )
            .is_ok()
        );
        assert!(
            enforce_validation_filter(
                &json!({"name": {"_empty": true}}),
                &payload(json!({"name": null})),
            )
            .is_err()
        );
        assert!(
            enforce_validation_filter(
                &json!({"name": {"_empty": true}}),
                &payload(json!({"name": ""})),
            )
            .is_ok()
        );
        assert!(matches!(
            enforce_validation_filter(
                &json!({"_or": [{"name": {"_eq": "ada"}}, {"name": {"_regex": "^a"}}]}),
                &payload(json!({"name": "ada"})),
            ),
            Err(DirectusError::NotImplemented)
        ));
        // `_nempty` refuses present null / absent; empty `_and` valves.
        assert!(
            enforce_validation_filter(
                &json!({"name": {"_nempty": true}}),
                &payload(json!({"name": null})),
            )
            .is_err()
        );
        assert!(
            enforce_validation_filter(&json!({"name": {"_nempty": true}}), &payload(json!({})),)
                .is_err()
        );
        assert!(matches!(
            enforce_validation_filter(&json!({"_and": []}), &payload(json!({}))),
            Err(DirectusError::NotImplemented)
        ));
        // Plain _or still passes on a conforming branch.
        assert!(
            enforce_validation_filter(
                &json!({"_or": [{"name": {"_eq": "ada"}}, {"name": {"_eq": "eve"}}]}),
                &payload(json!({"name": "ada"})),
            )
            .is_ok()
        );
    }
}
