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
use axum::Json;
use axum::extract::{FromRequestParts, Path, RawQuery, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use directus_core::envelope::ErrorEnvelope;
use directus_core::error::DirectusError;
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
const READ_ACTION: &str = "read";
const CREATE_ACTION: &str = "create";

/// The 400-500 response body for an exception: status + the same envelope the
/// fork's error handler writes.
pub fn error_response(error: &DirectusError) -> Response {
    let status = StatusCode::from_u16(error.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(ErrorEnvelope::single(error))).into_response()
}

fn collection_exists(
    collection: &str,
    schema: &directus_schema::RegistrySchema,
) -> Result<(), DirectusError> {
    if schema.collection(collection).is_none() {
        return Err(create_collection_forbidden_error("", collection));
    }

    Ok(())
}

fn assert_collection_active(
    collection: &str,
    schema: &directus_schema::RegistrySchema,
) -> Result<(), DirectusError> {
    let status = schema
        .collection(collection)
        .map(|collection| collection.status.clone());

    match status.as_deref() {
        Some(status) if status != "archived" => Ok(()),
        Some(_) => Err(DirectusError::CollectionInactive {
            collection: collection.to_owned(),
        }),
        None => Err(create_collection_forbidden_error("", collection)),
    }
}

/// Controller gate: the fork denies system-table reads through the items route
/// with a plain `ForbiddenError` (capture: admin `/items/directus_users` → 403
/// FORBIDDEN "You don't have permission to access this.").
fn assert_not_system(collection: &str) -> Result<(), DirectusError> {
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

async fn handle_read_many(
    state: &AppState,
    collection: &str,
    raw_query: &str,
    accountability: &Accountability,
) -> Result<Response, DirectusError> {
    // Global middleware order: sanitize first (fork: sanitizeQuery mounts
    // before the items router).
    let query = sanitize_query(&parse_qs(raw_query), &QueryLimits::default())?;

    let (registry_schema, sealed_generation) = state.schema.schema();
    let _ = sealed_generation; // cache tier seals on this generation (wave 3)

    collection_exists(collection, &registry_schema)?;
    assert_collection_active(collection, &registry_schema)?;
    assert_not_system(collection)?;

    // Wildcards expand pre-gate (fork: get-ast-from-query → processAst order);
    // the default selection (`['*']`) materializes for the gate as well.
    let query = if query.fields.is_some() {
        expand_query_fields(&registry_schema, collection, query)?
    } else {
        let mut defaulted = query;
        defaulted.fields = Some(vec!["*".to_owned()]);
        expand_query_fields(&registry_schema, collection, defaulted)?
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
        // deep sub-parameters ride the parsed selection (fork: get-deep-query
        // → nested nodes; deep _filter participates in child reads — non-admin
        // deep filter gating is part of the M4 policy work).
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

async fn handle_read_one(
    state: &AppState,
    collection: &str,
    key: &str,
    raw_query: &str,
    accountability: &Accountability,
) -> Result<Response, DirectusError> {
    let query = sanitize_query(&parse_qs(raw_query), &QueryLimits::default())?;

    let (registry_schema, _) = state.schema.schema();

    collection_exists(collection, &registry_schema)?;
    assert_collection_active(collection, &registry_schema)?;
    assert_not_system(collection)?;

    // Wildcard expansion for the gate ('*' default materializes).
    let query = if query.fields.is_some() {
        expand_query_fields(&registry_schema, collection, query)?
    } else {
        let mut defaulted = query;
        defaulted.fields = Some(vec!["*".to_owned()]);
        expand_query_fields(&registry_schema, collection, defaulted)?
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

    let item = engine.read_one(collection, key, &query).await?;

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

async fn handle_create_one(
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

    let gate_query = create_gate_query(payload);
    run_gate(
        state,
        &registry_schema,
        collection,
        accountability,
        CREATE_ACTION,
        &gate_query,
    )
    .await?;

    let engine = directus_query::engine::Engine {
        db: &state.db,
        schema: &registry_schema,
        gate_rows: Vec::new(),
    };

    let node = engine.create_one(collection, body).await?;

    let mut payload_map = Map::new();
    payload_map.insert("data".to_owned(), node);

    Ok((StatusCode::OK, Json(payload_map)).into_response())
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
fn create_gate_query(payload: &Map<String, Value>) -> ItemsQuery {
    ItemsQuery {
        fields: Some(payload.keys().cloned().collect()),
        ..Default::default()
    }
}

// ── Gate invocation ──────────────────────────────────────────────────────────

async fn run_gate(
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

    FieldMapQuery {
        selection: selection_paths(query, alias),
        filter_paths: query
            .filter
            .as_ref()
            .map(directus_query::flatten_filter)
            .unwrap_or_default(),
        sort_parts: sort_parts(query),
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
fn expand_query_fields(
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
