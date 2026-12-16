//! The item-store ops — fork `api/src/operations/item-create` /
//! `item-read` / `item-update` / `item-delete`, ported END-TO-END over the
//! items write path: reads/creates ride the [`directus_query::engine::Engine`]
//! the api items routes run, mutations write through [`directus_db::Db`],
//! gates run [`directus_permissions::gate::process_ast`], and role
//! accountabilities resolve through `directus-auth`'s `fetchRolesTree` /
//! `fetchGlobalAccess` — the `$public`/role-uuid posture the M0 store still
//! holds is REMOVED here.
//!
//! Fork op shape (byte behaviors from the fork sources + their vitest
//! fixtures + the node_modules probes of the porting day):
//!
//! * `permissions` picks the effective accountability — absent/`$trigger`
//!   keeps the run accountability (a NULL run accountability = the fork's
//!   unaccountable service posture: permission checks skip outright);
//!   `$full` builds the system accountability (admin+app, no user/role);
//!   `$public` the default anonymous one; a role uuid rides
//!   `getAccountabilityForRole`, whose missing-role throw is a PLAIN
//!   `new Error` — the chain row is the ledgered engine-convention row
//!   (`CONTRACT.toml [ops.divergences] plain_error_rows`);
//! * `payload`/`key`/`query` normalize through `optionToObject`/`toArray`
//!   — with the fork's THROW on unparseable strings (`packages/utils`
//!   probe: `optionToObject('not-json')` throws, `''` throws
//!   `Unexpected end of JSON input`; `utils_lite::option_object_throwing`);
//! * `item-update`/`item-delete` validate the input shapes with the fork's
//!   zod schemas (reason lines probe-verified from the fork's `zod@4.6.7` +
//!   `formatZodError`) and no-op to `null` exactly when the fork does
//!   (lodash `isEmpty`: numbers, booleans and `null` are "empty" — probe);
//! * returns are the fork's service-result shapes: `item-create` → the
//!   created-id array (or `null`), `item-read` → rows/row, `item-update` /
//!   `item-delete` → the key (single) or the key array;
//! * a store `NotImplemented` (the unwired [`UnwiredItemStore`]) routes OUT
//!   of the engine as the migration valve — never a chain reject — exactly
//!   the notification op's dispatch convention.
//!
//! The store seam ([`ItemStore`]) is the fork's `ItemsService` surface the
//! four ops call; the production [`DbItemStore`] rides the rung bytes.
//! Every service-behavior corner the rung doesn't reproduce yet (mutation
//! activity/revision rows, the `emitEvents` event surface, scalar service
//! payloads) is LEDGERED in `CONTRACT.toml [items.divergences]` — never
//! faked.

use serde_json::{Map, Value as Json};
use std::sync::Arc;

use crate::engine::{FlowOperation, KeyedData, OperationContext};
use crate::error::OperationError;
use directus_core::error::DirectusError;
use directus_db::SqlDialect;

use super::fault_rows;
use super::utils;
use super::utils_lite;

// ── accountability vocabulary ────────────────────────────────────────────────

/// The run accountability the ops resolve `permissions` against — the fork's
/// `Accountability` shape (the JSON the engine keys under `$accountability`).
#[derive(Debug, Clone, PartialEq)]
pub struct RunAccountability {
    /// `directus_users.id` — `None` for the public/default posture.
    pub user: Option<String>,
    /// `directus_roles.id` — `None` for the public/default posture.
    pub role: Option<String>,
    /// The roles-tree result (root first), `[]` for the default posture.
    pub roles: Vec<String>,
    /// Admin accountability — permission checks skip.
    pub admin: bool,
    /// App-access accountability.
    pub app: bool,
    /// The request ip (empty = none; the fork carries `null`).
    pub ip: String,
}

impl RunAccountability {
    /// `createDefaultAccountability()` — the fork's default: anonymous, no
    /// access, empty roles tree.
    pub fn default_public() -> Self {
        Self {
            user: None,
            role: None,
            roles: Vec::new(),
            admin: false,
            app: false,
            ip: String::new(),
        }
    }

    /// `createDefaultAccountability({admin: true, app: true})` — the fork's
    /// `getAccountabilityForRole('system')` result (the `$full` arm).
    pub fn system() -> Self {
        Self {
            admin: true,
            app: true,
            ..Self::default_public()
        }
    }

    /// The run accountability from keyed `$accountability` JSON — the fork's
    /// handler-context `accountability` (keys `user`/`role`/`roles`/`admin`/
    /// `app`/`ip`). `None` = the fork's null unaccountable service posture.
    pub fn from_run(value: Option<&Json>) -> Option<Self> {
        let Json::Object(map) = value? else {
            return None;
        };

        Some(Self {
            user: map.get("user").and_then(Json::as_str).map(str::to_owned),
            role: map.get("role").and_then(Json::as_str).map(str::to_owned),
            roles: map
                .get("roles")
                .and_then(Json::as_array)
                .map(|roles| roles.iter().map(utils::js_string).collect())
                .unwrap_or_default(),
            admin: map.get("admin").and_then(Json::as_bool).unwrap_or(false),
            app: map.get("app").and_then(Json::as_bool).unwrap_or(false),
            ip: map
                .get("ip")
                .and_then(|value| utils_lite::js_text(Some(value)))
                .unwrap_or_default(),
        })
    }
}

// ── the store seam ───────────────────────────────────────────────────────────

/// The typed role-arm error — the fork's `getAccountabilityForRole`
/// throws BOTH a plain `new Error` (the role missing) and lets the store's
/// own failures ride, so the seam carries them apart.
#[derive(Debug, Clone, PartialEq)]
pub enum RoleAccountabilityError {
    /// The fork's `roles.length === 0` throw — a plain `Error` instance, the
    /// chain row rides the ledgered engine convention (`[ops.divergences]`
    /// `plain_error_rows`).
    RoleNotConfigured {
        /// The role uuid the flow's `permissions` option carried.
        role: String,
    },
    /// Store/store-ladder failures (NotImplemented rides the valve at the
    /// caller; other store errors reject as the store's own class).
    Store(DirectusError),
}

impl RoleAccountabilityError {
    /// The chain fault the error resolves to at the op layer.
    pub fn into_operation_error(self) -> OperationError {
        match self {
            Self::RoleNotConfigured { role } => {
                let message =
                    format!("Configured role \"{role}\" isn't a valid role ID or doesn't exist.");
                OperationError::Fault {
                    kind: "error".into(),
                    message: message.clone(),
                    data: fault_rows::plain_error_row("Error", &message),
                }
            }
            Self::Store(DirectusError::NotImplemented) => {
                OperationError::Valve(DirectusError::NotImplemented)
            }
            Self::Store(other) => directus_fault(other),
        }
    }
}

/// The typed store seam — the fork's `ItemsService` surface the four item
/// ops call, accountability included (the fork passes it per service).
///
/// The production [`DbItemStore`] rides the real items write path (the
/// `$public`/role-uuid valves removed); the [`UnwiredItemStore`] keeps the
/// engine-only valve posture for unwired runs.
#[async_trait::async_trait]
pub trait ItemStore: Send + Sync {
    /// `getAccountabilityForRole(<role-uuid>)` — the roles tree + global
    /// access arm. A missing role errors the fork's plain `Error` message
    /// text ([`RoleAccountabilityError::RoleNotConfigured`]).
    async fn role_accountability(
        &self,
        role: &str,
        ip: Option<&str>,
    ) -> Result<(Vec<String>, bool, bool), RoleAccountabilityError>;

    /// `readByQuery` — a sanitize-query object in, fork `Item` rows out.
    async fn read_by_query(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        query: &Map<String, Json>,
    ) -> Result<Vec<Json>, DirectusError>;

    /// `readMany` — the pk-list read (fork: `readByQuery` with the `_in`
    /// filter over the primary key), fork `Item[]` out.
    async fn read_many(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        keys: &[Json],
        query: &Map<String, Json>,
    ) -> Result<Vec<Json>, DirectusError>;

    /// `readOne` — the fork's privacy semantics (missing rows/malformed PKs
    /// → the plain `ForbiddenError` byte) live behind the seam.
    async fn read_one(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        key: &Json,
        query: &Map<String, Json>,
    ) -> Result<Json, DirectusError>;

    /// `createMany` — the created-id array returns (fork `PrimaryKey[]`).
    async fn create_many(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        payloads: &[Json],
    ) -> Result<Vec<Json>, DirectusError>;

    /// `updateMany` — the fork returns the INPUT keys (even for updates
    /// that affect zero rows); access is confirmed by key read-back first.
    async fn update_many(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        keys: &[Json],
        payload: &Json,
    ) -> Result<Vec<Json>, DirectusError>;

    /// `updateByQuery` — `getKeysByQuery` (a READ-gated key projection) then
    /// `updateMany`; empty key sets ride back as `[]` without writing.
    async fn update_by_query(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        query: &Map<String, Json>,
        payload: &Json,
    ) -> Result<Vec<Json>, DirectusError>;

    /// `updateBatch` — per-payload key extraction (the payload's PK entry),
    /// each riding `updateMany`; the accumulated key list returns.
    async fn update_batch(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        payloads: &[Json],
    ) -> Result<Vec<Json>, DirectusError>;

    /// `deleteMany` — access confirmed by key read-back, then the write.
    /// The fork returns the INPUT keys.
    async fn delete_many(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        keys: &[Json],
    ) -> Result<Vec<Json>, DirectusError>;

    /// `deleteByQuery` — `getKeysByQuery` then `deleteMany`.
    async fn delete_by_query(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        query: &Map<String, Json>,
    ) -> Result<Vec<Json>, DirectusError>;
}

/// The unwired store (the engine-only posture): every call rides the
/// migration valve so unwired flow chains route the ladder instead of
/// faking a write.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnwiredItemStore;

fn valve() -> DirectusError {
    DirectusError::NotImplemented
}

#[async_trait::async_trait]
impl ItemStore for UnwiredItemStore {
    async fn role_accountability(
        &self,
        _role: &str,
        _ip: Option<&str>,
    ) -> Result<(Vec<String>, bool, bool), RoleAccountabilityError> {
        Err(RoleAccountabilityError::Store(valve()))
    }

    async fn read_by_query(
        &self,
        _collection: &str,
        _accountability: Option<&RunAccountability>,
        _query: &Map<String, Json>,
    ) -> Result<Vec<Json>, DirectusError> {
        Err(valve())
    }

    async fn read_many(
        &self,
        _collection: &str,
        _accountability: Option<&RunAccountability>,
        _keys: &[Json],
        _query: &Map<String, Json>,
    ) -> Result<Vec<Json>, DirectusError> {
        Err(valve())
    }

    async fn read_one(
        &self,
        _collection: &str,
        _accountability: Option<&RunAccountability>,
        _key: &Json,
        _query: &Map<String, Json>,
    ) -> Result<Json, DirectusError> {
        Err(valve())
    }

    async fn create_many(
        &self,
        _collection: &str,
        _accountability: Option<&RunAccountability>,
        _payloads: &[Json],
    ) -> Result<Vec<Json>, DirectusError> {
        Err(valve())
    }

    async fn update_many(
        &self,
        _collection: &str,
        _accountability: Option<&RunAccountability>,
        _keys: &[Json],
        _payload: &Json,
    ) -> Result<Vec<Json>, DirectusError> {
        Err(valve())
    }

    async fn update_by_query(
        &self,
        _collection: &str,
        _accountability: Option<&RunAccountability>,
        _query: &Map<String, Json>,
        _payload: &Json,
    ) -> Result<Vec<Json>, DirectusError> {
        Err(valve())
    }

    async fn update_batch(
        &self,
        _collection: &str,
        _accountability: Option<&RunAccountability>,
        _payloads: &[Json],
    ) -> Result<Vec<Json>, DirectusError> {
        Err(valve())
    }

    async fn delete_many(
        &self,
        _collection: &str,
        _accountability: Option<&RunAccountability>,
        _keys: &[Json],
    ) -> Result<Vec<Json>, DirectusError> {
        Err(valve())
    }

    async fn delete_by_query(
        &self,
        _collection: &str,
        _accountability: Option<&RunAccountability>,
        _query: &Map<String, Json>,
    ) -> Result<Vec<Json>, DirectusError> {
        Err(valve())
    }
}

// ── the REAL store: the rung's items write path ─────────────────────────────

/// The production store over the rung's schema + db: reads/creates ride
/// `directus_query::engine::Engine` exactly the way the api items routes
/// do; update/delete write through `directus_db::Db` with the same
/// gate-confirmed access the fork's `validateAccess` read-back performs.
///
/// Flow ops ride this WITHOUT the api route's items-controller gates (the
/// fork passes `allowGenericSystemCollections: true` — system collections
/// are reachable through the service, the route's controller gate is not
/// part of the service surface).
pub struct DbItemStore {
    /// The db the CRUD runs on.
    db: directus_db::Db,
    /// The schema registry (the rung's sealed snapshot source — the fork's
    /// `getSchema({database})` is the same per-call snapshot read).
    schema: Arc<directus_schema::SchemaRegistry>,
}

impl DbItemStore {
    /// Binds the store to the db + schema registry (the api AppState pair).
    pub fn new(db: directus_db::Db, schema: Arc<directus_schema::SchemaRegistry>) -> Self {
        Self { db, schema }
    }

    fn engine<'a>(
        &'a self,
        schema: &'a directus_schema::RegistrySchema,
        gate_rows: Vec<directus_permissions::policy::PermissionRow>,
    ) -> directus_query::engine::Engine<'a> {
        directus_query::engine::Engine {
            db: &self.db,
            schema,
            gate_rows,
        }
    }
}

/// A collection missing from the schema — the rung's
/// collection-forbidden byte (the fork's createCollectionForbiddenError).
fn collection_forbidden(collection: &str) -> DirectusError {
    directus_permissions::field_map::create_collection_forbidden_error("", collection)
}

/// The rung's write-value cast (the api create route's shape: objects/arrays
/// JSON-stringify into non-`json` columns, pass through `json` ones).
fn cast_write_value(column: &directus_schema::RegistryField, value: &Json) -> Json {
    match value {
        Json::Number(_) | Json::Bool(_) | Json::String(_) | Json::Null => value.clone(),
        Json::Array(_) | Json::Object(_) => match column.r#type.as_str() {
            "json" => value.clone(),
            _ => Json::String(value.to_string()),
        },
    }
}

/// `{ "<pk>": { "_in": [keys…] } }` — the pk-list filter the confirm/read
/// arms ride.
fn pk_in_filter(meta: &directus_schema::RegistryCollection, keys: &[Json]) -> Json {
    let mut in_arm = Map::new();
    in_arm.insert("_in".to_owned(), Json::Array(keys.to_vec()));

    let mut filter = Map::new();
    filter.insert(meta.primary.clone(), Json::Object(in_arm));
    Json::Object(filter)
}

/// `{ "_and": [key_filter, existing] }` — the combined-filter wrap.
fn and_filter(key_filter: Json, existing: Json) -> Json {
    let mut and = Map::new();
    and.insert("_and".to_owned(), Json::Array(vec![key_filter, existing]));
    Json::Object(and)
}

/// Loose primary-key equality over JSON scalars (numbers read back as
/// numbers on sqlite, text on mysql — text-folded compares cover both).
fn pk_equal(requested: &Json, returned: &Json) -> bool {
    match (requested, returned) {
        (Json::String(a), Json::String(b)) => a == b,
        (Json::Number(a), Json::Number(b)) => a.as_f64() == b.as_f64(),
        (Json::String(a), Json::Number(b)) => {
            a == &b.to_string() || a.parse::<i64>().ok() == b.as_i64()
        }
        (Json::Number(a), Json::String(b)) => {
            b == &a.to_string() || b.parse::<i64>().ok() == a.as_i64()
        }
        (a, b) => a == b,
    }
}

/// The typed gate identity — the fork's unaccountable (`null`) service
/// posture maps to the admin gate (permission checks skip; ledger row
/// `null_accountability_admin`), everything else rides the run JSON.
fn gate_identity(
    accountability: Option<&RunAccountability>,
) -> directus_permissions::Accountability {
    let Some(accountability) = accountability else {
        return directus_permissions::Accountability {
            user: None,
            role: None,
            roles: Vec::new(),
            admin: true,
            app: true,
            ip: String::new(),
            session: None,
        };
    };

    directus_permissions::Accountability {
        user: accountability.user.clone(),
        role: accountability.role.clone(),
        roles: accountability.roles.clone(),
        admin: accountability.admin,
        app: accountability.app,
        ip: accountability.ip.clone(),
        session: None,
    }
}

struct SchemaResolver<'a> {
    schema: &'a directus_schema::RegistrySchema,
}

impl directus_permissions::field_map::RelationResolver for SchemaResolver<'_> {
    fn related_of(&self, collection: &str, field: &str) -> Option<String> {
        directus_query::resolve_relation(self.schema, collection, field).map(|(related, _)| related)
    }
}

/// One gate run for an action over a (pre-expanded) field list — the fork's
/// processAst with the action's permission arm. The `SchemaResolver` lives
/// locally through the await (the api items route builds and passes its
/// context the same way).
async fn run_action_gate(
    db: &directus_db::Db,
    schema: &directus_schema::RegistrySchema,
    collection: &str,
    accountability: Option<&RunAccountability>,
    action: &str,
    fields: Vec<String>,
) -> Result<directus_permissions::gate::GateOutcome, DirectusError> {
    let identity = gate_identity(accountability);

    let query = directus_permissions::field_map::FieldMapQuery {
        selection: vec![directus_permissions::field_map::SelectionPath {
            path: Vec::new(),
            fields,
        }],
        filter_paths: Vec::new(),
        sort_parts: Vec::new(),
        aggregate: None,
        group: Vec::new(),
    };

    let resolver = SchemaResolver { schema };

    let context = directus_permissions::gate::GateContext {
        resolver: &resolver,
        collection_status: &|collection: &str| {
            schema
                .collection(collection)
                .map(|meta| meta.status.clone())
        },
        schema_fields: &|collection: &str| {
            schema.collection(collection).map(|meta| {
                meta.field_order
                    .iter()
                    .cloned()
                    .chain(meta.fields.keys().cloned())
                    .collect::<std::collections::BTreeSet<String>>()
            })
        },
    };

    directus_permissions::gate::process_ast(
        db,
        &context,
        &identity,
        action,
        collection,
        &query,
        directus_permissions::gate::AggregateParity::CorrectAggregate,
    )
    .await
}

/// The sanitized query + pre-expanded field list for a read (the api read
/// path's sequence: sanitize → wildcard expansion → gate → selection).
async fn prepare_read(
    store: &DbItemStore,
    collection: &str,
    accountability: Option<&RunAccountability>,
    query: &Map<String, Json>,
) -> Result<
    (
        Arc<directus_schema::RegistrySchema>,
        directus_query::params::ItemsQuery,
        Vec<directus_permissions::policy::PermissionRow>,
    ),
    DirectusError,
> {
    let (schema, _) = store.schema.schema();
    let snapshot = schema.as_ref();
    let meta = snapshot
        .collection(collection)
        .ok_or_else(|| collection_forbidden(collection))?;

    let mut sanitized = directus_query::params::sanitize_query(
        query,
        &directus_query::params::QueryLimits::default(),
    )?;

    // Wildcards expand BEFORE the gate (fork get-ast-from-query order); the
    // default `['*']` materializes the same way the api route defaults it.
    let fields = sanitized
        .fields
        .clone()
        .unwrap_or_else(|| vec!["*".to_owned()]);
    sanitized.fields = Some(directus_query::expand_fields(
        snapshot,
        collection,
        fields,
        &Map::new(),
    )?);

    let gate_rows = if gate_identity(accountability).admin {
        Vec::new()
    } else {
        run_action_gate(
            &store.db,
            snapshot,
            collection,
            accountability,
            "read",
            sanitized.fields.clone().unwrap_or_default(),
        )
        .await?
        .rows
    };

    let _ = meta;
    Ok((schema, sanitized, gate_rows))
}

impl DbItemStore {
    /// The key projection read (`getKeysByQuery`): fields pinned to the PK,
    /// the fork's read-permission guard for query-derived key lists.
    async fn keys_by_query(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        query: &Map<String, Json>,
    ) -> Result<Vec<Json>, DirectusError> {
        let (schema, _) = self.schema.schema();
        let meta = schema
            .as_ref()
            .collection(collection)
            .ok_or_else(|| collection_forbidden(collection))?;

        let mut projection = query.clone();
        projection.insert("fields".to_owned(), Json::String(meta.primary.clone()));

        let rows = ItemStore::read_by_query(self, collection, accountability, &projection).await?;

        Ok(rows
            .into_iter()
            .map(|row| row.get(&meta.primary).cloned().unwrap_or(Json::Null))
            .filter(|key| !key.is_null())
            .collect())
    }

    /// The key read-back confirm (the fork's validateItemAccess subset):
    /// the requested keys must ALL read back through the action rows'
    /// access filter, else the fork's validateAccess `ForbiddenError` byte.
    async fn confirm_key_access(
        &self,
        schema: &directus_schema::RegistrySchema,
        meta: &directus_schema::RegistryCollection,
        accountability: Option<&RunAccountability>,
        action: &str,
        gate_rows: &[directus_permissions::policy::PermissionRow],
        keys: &[&Json],
    ) -> Result<(), DirectusError> {
        if gate_identity(accountability).admin {
            return Ok(());
        }

        if keys.is_empty() {
            // Non-singleton collections: no keys = no access (the fork's
            // validateItemAccess early return).
            return Err(access_denied(action));
        }

        let filter = pk_in_filter(
            meta,
            &keys.iter().map(|key| (*key).clone()).collect::<Vec<Json>>(),
        );

        let query = directus_query::params::ItemsQuery {
            fields: Some(vec![meta.primary.clone()]),
            filter: Some(filter),
            limit: Some(-1),
            ..Default::default()
        };

        let engine = self.engine(schema, gate_rows.to_vec());
        let rows = engine.read_by_query(&meta.collection, &query).await?;

        for key in keys {
            let confirmed = rows.iter().any(|row| {
                row.get(&meta.primary)
                    .is_some_and(|found| pk_equal(key, found))
            });
            if !confirmed {
                return Err(access_denied(action));
            }
        }

        Ok(())
    }

    /// The shared UPDATE writer (the rung's own write idiom — the fork
    /// validated access already, so the WHERE rides the bare PK list; SET
    /// values ride the rung's write cast in the payload's own order).
    async fn write_update(
        &self,
        meta: &directus_schema::RegistryCollection,
        keys: &[Json],
        payload: &Map<String, Json>,
    ) -> Result<(), DirectusError> {
        let dialect = self.db.dialect();

        let mut statement = directus_db::Sql::empty();
        statement.push_raw("UPDATE ");
        statement.push_raw(&dialect.quote_identifier(&meta.collection));
        statement.push_raw(" SET ");

        // The assignment list interleaves column text and binds in order
        // (the rung's fragment/bind pair; a bind pushed between the SET and
        // the join would reorder the wire — caught by the sqlite battery).
        for (index, (field, value)) in payload.iter().enumerate() {
            let Some(column) = meta.fields.get(field) else {
                // Unknown field — the create route's Forbidden byte shape.
                return Err(access_denied_field(field, &meta.collection));
            };

            if index > 0 {
                statement.push_raw(", ");
            }
            statement.push_raw(&dialect.quote_identifier(&column.field));
            statement.push_raw(" = ");
            statement.push_bind(cast_write_value(column, value));
        }

        statement.push_raw(" WHERE ");
        statement.push_raw(&dialect.quote_identifier(&meta.primary));

        append_pk_in(&mut statement, dialect, meta, keys);

        eprintln!("DEBUG SQL: {:?}", statement.text);
        self.db
            .execute_in_transaction(std::slice::from_ref(&statement))
            .await
            .map_err(fork_db_error)
    }

    /// The shared DELETE writer.
    async fn write_delete(
        &self,
        meta: &directus_schema::RegistryCollection,
        keys: &[Json],
    ) -> Result<(), DirectusError> {
        let dialect = self.db.dialect();

        let mut statement = directus_db::Sql::empty();
        statement.push_raw("DELETE FROM ");
        statement.push_raw(&dialect.quote_identifier(&meta.collection));
        statement.push_raw(" WHERE ");
        statement.push_raw(&dialect.quote_identifier(&meta.primary));

        append_pk_in(&mut statement, dialect, meta, keys);

        self.db
            .execute_in_transaction(std::slice::from_ref(&statement))
            .await
            .map_err(fork_db_error)
    }
}

/// The `IN (…) PK-list` tail (binds ride the fragment; uuid-family keys
/// carry the pg cast suffix like the verify rung's binds).
fn append_pk_in(
    statement: &mut directus_db::Sql,
    dialect: directus_db::Dialect,
    meta: &directus_schema::RegistryCollection,
    keys: &[Json],
) {
    let cast = directus_db::cast_suffix(dialect, pk_type(meta).unwrap_or("text"));
    statement.push_raw(" IN (");

    for (index, key) in keys.iter().enumerate() {
        if index > 0 {
            statement.push_raw(", ");
        }
        // The placeholder mark rides push_bind itself (a raw `?` would
        // resolve without a bind slot — the sqlite double-`?` catch).
        statement.push_bind(key.clone());
        statement.push_raw(&cast);
    }

    statement.push_raw(")");
}

/// The PK column's fork node type (uuid keys ride the cast suffix on pg).
fn pk_type(meta: &directus_schema::RegistryCollection) -> Option<&str> {
    meta.fields
        .get(&meta.primary)
        .map(|field| field.r#type.as_str())
}

/// The fork's validateAccess `ForbiddenError({reason})` byte.
fn access_denied(action: &str) -> DirectusError {
    DirectusError::Forbidden {
        reason: Some(format!(
            "You don't have permission to perform \"{action}\" for this item or it does not exist."
        )),
    }
}

/// The field-access byte (the create route's unknown-field shape).
fn access_denied_field(field: &str, collection: &str) -> DirectusError {
    DirectusError::Forbidden {
        reason: Some(format!(
            "You don't have permission to access field \"{field}\" in collection \"{collection}\" or it does not exist. Queried in root."
        )),
    }
}

fn fork_db_error(error: directus_db::DbError) -> DirectusError {
    DirectusError::ServiceUnavailable {
        service: "database".into(),
        reason: error.to_string(),
    }
}

#[async_trait::async_trait]
impl ItemStore for DbItemStore {
    /// `getAccountabilityForRole` role arm: the roles tree (empty = the
    /// fork's plain `Error` throw) + `fetchGlobalAccess` for the tree
    /// (the fork passes `user: null` here — the user arm is skipped).
    async fn role_accountability(
        &self,
        role: &str,
        ip: Option<&str>,
    ) -> Result<(Vec<String>, bool, bool), RoleAccountabilityError> {
        let roles = directus_auth::fetch_roles_tree(&self.db, Some(role))
            .await
            .map_err(fork_db_error)
            .map_err(RoleAccountabilityError::Store)?;

        if roles.is_empty() {
            return Err(RoleAccountabilityError::RoleNotConfigured {
                role: role.to_owned(),
            });
        }

        let (admin, app) =
            directus_auth::fetch_global_access(&self.db, None, &roles, ip.unwrap_or_default())
                .await
                .map_err(fork_db_error)
                .map_err(RoleAccountabilityError::Store)?;

        Ok((roles, admin, app))
    }

    async fn read_by_query(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        query: &Map<String, Json>,
    ) -> Result<Vec<Json>, DirectusError> {
        let (schema, sanitized, gate_rows) =
            prepare_read(self, collection, accountability, query).await?;
        let snapshot = schema.as_ref();

        let selection = directus_query::parse_selection(snapshot, collection, &sanitized)?;
        let engine = self.engine(snapshot, gate_rows);

        match selection {
            Some(selection) => {
                engine
                    .read_by_query_with_selection(collection, &sanitized, &selection)
                    .await
            }
            // No selection materialized — the non-selection read shapes by
            // the schema's field order.
            None => engine.read_by_query(collection, &sanitized).await,
        }
    }

    async fn read_many(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        keys: &[Json],
        query: &Map<String, Json>,
    ) -> Result<Vec<Json>, DirectusError> {
        let (schema, mut sanitized, gate_rows) =
            prepare_read(self, collection, accountability, query).await?;
        let snapshot = schema.as_ref();
        let meta = snapshot
            .collection(collection)
            .ok_or_else(|| collection_forbidden(collection))?;

        let key_filter = pk_in_filter(meta, keys);

        sanitized.filter = Some(match sanitized.filter.clone() {
            Some(existing) => and_filter(key_filter, existing),
            None => key_filter,
        });

        let selection = directus_query::parse_selection(snapshot, collection, &sanitized)?;
        let engine = self.engine(snapshot, gate_rows);

        match selection {
            Some(selection) => {
                engine
                    .read_by_query_with_selection(collection, &sanitized, &selection)
                    .await
            }
            None => engine.read_by_query(collection, &sanitized).await,
        }
    }

    async fn read_one(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        key: &Json,
        query: &Map<String, Json>,
    ) -> Result<Json, DirectusError> {
        let (schema, sanitized, gate_rows) =
            prepare_read(self, collection, accountability, query).await?;
        let snapshot = schema.as_ref();

        let engine = self.engine(snapshot, gate_rows);

        // The engine's readOne rides the privacy semantics internally
        // (missing rows/malformed keys → the plain ForbiddenError byte).
        engine
            .read_one(collection, &utils::js_string(key), &sanitized)
            .await
    }

    async fn create_many(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        payloads: &[Json],
    ) -> Result<Vec<Json>, DirectusError> {
        if payloads.is_empty() {
            return Ok(Vec::new());
        }

        let (schema, _) = self.schema.schema();
        let snapshot = schema.as_ref();
        let meta = snapshot
            .collection(collection)
            .ok_or_else(|| collection_forbidden(collection))?;

        // The create gate over the union of the batch's payload fields.
        let mut fields: Vec<String> = Vec::new();
        for payload in payloads {
            if let Json::Object(payload_fields) = payload {
                for field in payload_fields.keys() {
                    if !fields.iter().any(|existing| existing == field) {
                        fields.push(field.clone());
                    }
                }
            }
        }

        let gate_rows = run_action_gate(
            &self.db,
            snapshot,
            collection,
            accountability,
            "create",
            fields,
        )
        .await?
        .rows;

        let engine = self.engine(snapshot, gate_rows);

        let mut keys = Vec::with_capacity(payloads.len());
        for payload in payloads {
            let node = engine.create_one(collection, payload).await?;
            keys.push(node.get(&meta.primary).cloned().unwrap_or(Json::Null));
        }

        Ok(keys)
    }

    async fn update_many(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        keys: &[Json],
        payload: &Json,
    ) -> Result<Vec<Json>, DirectusError> {
        let (schema, _) = self.schema.schema();
        let snapshot = schema.as_ref();
        let meta = snapshot
            .collection(collection)
            .ok_or_else(|| collection_forbidden(collection))?;

        let Json::Object(fields) = payload else {
            return Err(DirectusError::InvalidPayload {
                reason: "No data was provided".into(),
            });
        };

        let requested: Vec<String> = fields.keys().cloned().collect();
        let gate_rows = run_action_gate(
            &self.db,
            snapshot,
            collection,
            accountability,
            "update",
            requested,
        )
        .await?
        .rows;

        // The fork's validateAccess read-back confirm (keys deduped first —
        // the fork's validateItemAccess dedupes).
        let mut unique: Vec<&Json> = Vec::new();
        for key in keys {
            if !unique.iter().any(|existing| pk_equal(existing, key)) {
                unique.push(key);
            }
        }

        self.confirm_key_access(
            snapshot,
            meta,
            accountability,
            "update",
            &gate_rows,
            &unique,
        )
        .await?;

        if !keys.is_empty() {
            self.write_update(meta, keys, fields).await?;
        }

        Ok(keys.to_vec())
    }

    async fn update_by_query(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        query: &Map<String, Json>,
        payload: &Json,
    ) -> Result<Vec<Json>, DirectusError> {
        let keys = self
            .keys_by_query(collection, accountability, query)
            .await?;

        if keys.is_empty() {
            return Ok(Vec::new());
        }

        ItemStore::update_many(self, collection, accountability, &keys, payload).await
    }

    async fn update_batch(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        payloads: &[Json],
    ) -> Result<Vec<Json>, DirectusError> {
        let (schema, _) = self.schema.schema();
        let meta = schema
            .as_ref()
            .collection(collection)
            .ok_or_else(|| collection_forbidden(collection))?;

        let mut keys = Vec::with_capacity(payloads.len());

        // fork updateBatch: per payload the PK entry splits out and the rest
        // rides updateMany as the single-key update; keys accumulate.
        for payload in payloads {
            let Json::Object(fields) = payload else {
                return Err(DirectusError::InvalidPayload {
                    reason: "No data was provided".into(),
                });
            };

            let key = fields.get(&meta.primary).cloned().unwrap_or(Json::Null);
            if key.is_null() {
                return Err(DirectusError::InvalidPayload {
                    reason: "No primary key was provided".into(),
                });
            }

            let mut update_payload = fields.clone();
            update_payload.shift_remove(&meta.primary);

            let updated = ItemStore::update_many(
                self,
                collection,
                accountability,
                std::slice::from_ref(&key),
                &Json::Object(update_payload),
            )
            .await?;

            keys.extend(updated);
        }

        Ok(keys)
    }

    async fn delete_many(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        keys: &[Json],
    ) -> Result<Vec<Json>, DirectusError> {
        let (schema, _) = self.schema.schema();
        let snapshot = schema.as_ref();
        let meta = snapshot
            .collection(collection)
            .ok_or_else(|| collection_forbidden(collection))?;

        let gate_rows = run_action_gate(
            &self.db,
            snapshot,
            collection,
            accountability,
            "delete",
            vec![meta.primary.clone()],
        )
        .await?
        .rows;

        let mut unique: Vec<&Json> = Vec::new();
        for key in keys {
            if !unique.iter().any(|existing| pk_equal(existing, key)) {
                unique.push(key);
            }
        }

        self.confirm_key_access(
            snapshot,
            meta,
            accountability,
            "delete",
            &gate_rows,
            &unique,
        )
        .await?;

        if !keys.is_empty() {
            self.write_delete(meta, keys).await?;
        }

        Ok(keys.to_vec())
    }

    async fn delete_by_query(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        query: &Map<String, Json>,
    ) -> Result<Vec<Json>, DirectusError> {
        let keys = self
            .keys_by_query(collection, accountability, query)
            .await?;

        if keys.is_empty() {
            return Ok(Vec::new());
        }

        ItemStore::delete_many(self, collection, accountability, &keys).await
    }
}

// ── the shared op layer ──────────────────────────────────────────────────────

/// The store-call wrapper: a store `NotImplemented` (the unwired store's
/// every call) routes OUT of the engine as the migration valve (the caller
/// ladders on) — every other store error rejects as its own class row (the
/// [`directus_fault`] mapping). The notification op pins the same dispatch
/// convention.
fn store_error(error: DirectusError) -> OperationError {
    if error.is_not_implemented() {
        OperationError::Valve(DirectusError::NotImplemented)
    } else {
        directus_fault(error)
    }
}

/// The shared `permissions` resolution (the fork's getAccountabilityForRole
/// arms) — `None` = the fork's null unaccountable service posture.
async fn resolve_accountability(
    store: &dyn ItemStore,
    permissions: Option<&Json>,
    run: Option<&RunAccountability>,
) -> Result<Option<RunAccountability>, OperationError> {
    // fork `!permissions` (JS falsy) OR `$trigger` → keep the run's own.
    let falsy = permissions.is_none_or(|value| !utils::is_truthy(value));
    let permission_text = utils::js_string(permissions.unwrap_or(&Json::Null));

    if falsy || permission_text == "$trigger" {
        return Ok(run.cloned());
    }

    if permission_text == "$full" {
        return Ok(Some(RunAccountability::system()));
    }

    if permission_text == "$public" {
        return Ok(Some(RunAccountability::default_public()));
    }

    // Role uuid: the roles tree + global access.
    let ip = run.map(|run| run.ip.as_str()).filter(|ip| !ip.is_empty());
    let (roles, admin, app) = store
        .role_accountability(&permission_text, ip)
        .await
        .map_err(RoleAccountabilityError::into_operation_error)?;

    Ok(Some(RunAccountability {
        user: None,
        role: utils_lite::js_text(permissions),
        roles,
        admin,
        app,
        ip: ip.unwrap_or_default().to_owned(),
    }))
}

/// The fork's collection option read (a truthy string; falsy rides the
/// collection-forbidden byte at the store layer).
fn collection_option(options: &Json) -> Option<&str> {
    options.get("collection").and_then(Json::as_str)
}

/// The op-level error wrapper: a `DirectusError` reject carries the fork
/// class-row bytes (name/message/code/status/extensions).
fn directus_fault(error: DirectusError) -> OperationError {
    fault_rows::directus_error_fault(error)
}

/// The `optionToObject` throw surface — the fork's `JSON.parse` SyntaxError
/// class; our engine-native wording is the ledgered byte
/// (`[ops.divergences] transform_syntax_bytes`, the convention the transform
/// op pins and the item/token ops share).
fn syntax_fault(fault: utils_lite::OperationFault) -> OperationError {
    let utils_lite::OperationFault::Syntax(message) = fault;
    OperationError::Fault {
        kind: "syntax".into(),
        message: message.clone(),
        data: crate::error::error_row("SyntaxError", &message),
    }
}

/// The fork's zod input rejection — `InvalidPayloadError(formattedIssues)`.
fn invalid_payload(issues: Vec<String>) -> OperationError {
    fault_rows::invalid_payload_fault(issues.join("; "))
}

// ── item-create ──────────────────────────────────────────────────────────────

/// `item-create` — fork `api/src/operations/item-create/index.ts`. The
/// resolve data is the created-id array (`createMany(toArray(payload))`),
/// or `null` when the payload normalizes falsy.
pub struct ItemCreateOperation {
    /// The item store the create rides.
    pub store: Arc<dyn ItemStore>,
}

impl ItemCreateOperation {
    /// Builds the op over its store seam.
    pub fn new(store: Arc<dyn ItemStore>) -> Self {
        Self { store }
    }
}

#[async_trait::async_trait]
impl FlowOperation for ItemCreateOperation {
    fn op_type(&self) -> &'static str {
        "item-create"
    }

    async fn execute(
        &self,
        options: Json,
        data: &KeyedData,
        _context: &OperationContext,
    ) -> Result<Json, OperationError> {
        let Some(collection) = collection_option(&options) else {
            return Err(directus_fault(collection_forbidden("undefined")));
        };

        let run = RunAccountability::from_run(data.get(crate::engine::ACCOUNTABILITY_KEY));
        let accountability = resolve_accountability(
            self.store.as_ref(),
            options.get("permissions"),
            run.as_ref(),
        )
        .await?;

        // fork: `optionToObject(payload) ?? null` — a STRING payload parses
        // (the fork's parseJSON; an invalid text throws the SyntaxError row
        // before the falsy gate can ever see it).
        let payload_object = match utils_lite::option_object_throwing(options.get("payload")) {
            Ok(payload) => payload,
            Err(fault) => return Err(syntax_fault(fault)),
        };

        // fork: `if (!payloadObject) result = null` — the JS-falsy gate.
        if !utils::is_truthy(&payload_object) {
            return Ok(Json::Null);
        }

        let payloads = utils::to_array(&payload_object);

        let keys = self
            .store
            .create_many(collection, accountability.as_ref(), &payloads)
            .await
            .map_err(store_error)?;

        Ok(Json::Array(keys))
    }
}

// ── item-read ────────────────────────────────────────────────────────────────

/// `item-read` — fork `api/src/operations/item-read/index.ts`: no (or empty)
/// `key` → `readByQuery` (rows array); one key → `readOne` (the row);
/// multiple keys → `readMany` (the pk-list read, rows array).
pub struct ItemReadOperation {
    /// The item store the read rides.
    pub store: Arc<dyn ItemStore>,
}

impl ItemReadOperation {
    /// Builds the op over its store seam.
    pub fn new(store: Arc<dyn ItemStore>) -> Self {
        Self { store }
    }
}

#[async_trait::async_trait]
impl FlowOperation for ItemReadOperation {
    fn op_type(&self) -> &'static str {
        "item-read"
    }

    async fn execute(
        &self,
        options: Json,
        data: &KeyedData,
        _context: &OperationContext,
    ) -> Result<Json, OperationError> {
        let Some(collection) = collection_option(&options) else {
            return Err(directus_fault(collection_forbidden("undefined")));
        };

        let run = RunAccountability::from_run(data.get(crate::engine::ACCOUNTABILITY_KEY));
        let accountability = resolve_accountability(
            self.store.as_ref(),
            options.get("permissions"),
            run.as_ref(),
        )
        .await?;

        // fork: `queryObject = query ? optionToObject(query) : {}` then the
        // sanitize pass — the fork parses only TRUTHY query values (an
        // empty-string option rides the kless `{}` arm, no parse); a string
        // parses to the query object (an invalid text throws the fork's
        // SyntaxError row); arrays/scalars duck-type through `sanitizeQuery`
        // keyless — the projection rides the fork's keyless form either way.
        let query_map = match options.get("query") {
            Some(Json::Object(map)) => map.clone(),
            Some(Json::String(text)) if !text.is_empty() => {
                match utils_lite::option_object_throwing(Some(&Json::String(text.clone()))) {
                    Ok(Json::Object(map)) => map,
                    Ok(_) => Map::new(),
                    Err(fault) => return Err(syntax_fault(fault)),
                }
            }
            _ => Map::new(),
        };

        let key = match options.get("key") {
            Some(Json::String(text)) if text.is_empty() => None,
            Some(Json::Null) => None,
            other => other,
        };

        // fork: `!key || (Array.isArray(key) && key.length === 0)` →
        // readByQuery.
        let empty_or_absent = match key {
            None => true,
            Some(Json::Array(items)) => items.is_empty(),
            _ => false,
        };

        if empty_or_absent {
            let rows = self
                .store
                .read_by_query(collection, accountability.as_ref(), &query_map)
                .await
                .map_err(store_error)?;
            return Ok(Json::Array(rows));
        }

        let keys = utils::to_array(key.expect("key carried"));

        if keys.len() == 1 {
            let row = self
                .store
                .read_one(collection, accountability.as_ref(), &keys[0], &query_map)
                .await
                .map_err(store_error)?;
            return Ok(row);
        }

        let rows = self
            .store
            .read_many(collection, accountability.as_ref(), &keys, &query_map)
            .await
            .map_err(store_error)?;

        Ok(Json::Array(rows))
    }
}

// ── item-update / item-delete: input-shape gates ─────────────────────────────

/// The fork's zod input mirror (the three-arm schema `item-update` /
/// `item-delete` validate their options with) — reason bytes probe-verified
/// from the fork's `zod@4.6.7` + `formatZodError` (see the module doc).
pub mod gate_shapes {
    use serde_json::Value as Json;

    /// The keys arm: `z.array(z.union([z.string(), z.number()]))` — string/
    /// number elements ride; any other element carries the fork's union
    /// line (`expected string … or expected number …`).
    pub fn keys_arm(keys: &[Json]) -> Option<String> {
        for key in keys {
            match key {
                Json::String(_) | Json::Number(_) => {}
                other => {
                    let received = js_received(other);
                    return Some(format!(
                        "Invalid input: expected string, received {received} at \"keys[0]\" or Invalid input: expected number, received {received} at \"keys[0]\""
                    ));
                }
            }
        }

        None
    }

    /// The query arm: `z.record(z.string(), z.any()).nullable()`.
    pub fn query_arm(query: Option<&Json>) -> Option<String> {
        match query {
            None | Some(Json::Null) => None,
            Some(Json::Object(_)) => None,
            Some(other) => Some(format!(
                "Invalid input: expected record, received {} at \"query\"",
                js_received(other)
            )),
        }
    }

    /// The payload arm: `z.union([record, array(record)]).nullable()` — a
    /// scalar carries the two-branch union line; array ELEMENTS ride the
    /// record arm individually (the fork's element paths `payload[i]`).
    pub fn payload_arm(payload: Option<&Json>) -> Option<String> {
        match payload {
            None | Some(Json::Null) => None,
            Some(Json::Object(_)) => None,
            Some(Json::Array(items)) => {
                for (index, item) in items.iter().enumerate() {
                    if !matches!(item, Json::Object(_)) {
                        return Some(format!(
                            "Invalid input: expected record, received {} at \"payload[{index}]\"",
                            js_received(item)
                        ));
                    }
                }
                None
            }
            Some(other) => {
                let received = js_received(other);
                Some(format!(
                    "Invalid input: expected record, received {received} at \"payload\" or Invalid input: expected array, received {received} at \"payload\""
                ))
            }
        }
    }

    /// The zod `received` type word (probe-verified from the fork's
    /// zod@4.6.7 wording for the shapes the fixtures exercise).
    pub fn js_received(value: &Json) -> &'static str {
        match value {
            Json::Null => "null",
            Json::Bool(_) => "boolean",
            Json::Number(_) => "number",
            Json::String(_) => "string",
            Json::Array(_) => "array",
            Json::Object(_) => "object",
        }
    }
}

// ── item-update ──────────────────────────────────────────────────────────────

/// `item-update` — fork `api/src/operations/item-update/index.ts`: the zod
/// input-shape gate, the `Cannot use both "key" and "query"` /
/// `Cannot use "key" or "query" with a batch payload` rejections, the fork's
/// no-op matrix, then `updateBatch` / `updateByQuery` / `updateMany` with
/// the fork's scalar-single-key return.
pub struct ItemUpdateOperation {
    /// The item store the update rides.
    pub store: Arc<dyn ItemStore>,
}

impl ItemUpdateOperation {
    /// Builds the op over its store seam.
    pub fn new(store: Arc<dyn ItemStore>) -> Self {
        Self { store }
    }
}

#[async_trait::async_trait]
impl FlowOperation for ItemUpdateOperation {
    fn op_type(&self) -> &'static str {
        "item-update"
    }

    async fn execute(
        &self,
        options: Json,
        data: &KeyedData,
        _context: &OperationContext,
    ) -> Result<Json, OperationError> {
        let Some(collection) = collection_option(&options) else {
            return Err(directus_fault(collection_forbidden("undefined")));
        };

        // fork normalization order: payload/query → the keys. Payload/query
        // strings parse (the fork's parseJSON throw shape rides both); a
        // FALSY query option (absent/null/'') rides null WITHOUT a parse
        // (the ternary's falsy arm).
        let payload_object = match utils_lite::option_object_throwing(options.get("payload")) {
            Ok(payload) => payload,
            Err(fault) => return Err(syntax_fault(fault)),
        };

        let query_object = match options.get("query") {
            Some(value) if utils::is_truthy(value) => {
                match utils_lite::option_object_throwing(Some(value)) {
                    Ok(parsed) => Some(parsed),
                    Err(fault) => return Err(syntax_fault(fault)),
                }
            }
            _ => None,
        };

        let raw_key = options.get("key");
        let keys = if utils_lite::is_nil(raw_key) || raw_key == Some(&Json::String(String::new())) {
            None
        } else {
            Some(utils::to_array(raw_key.expect("keys carried")))
        };

        // ── zod input-shape gate (fork: inputSchema.safeParse) ─────────────
        let mut issues: Vec<String> = Vec::new();
        if let Some(keys) = &keys
            && let Some(issue) = gate_shapes::keys_arm(keys)
        {
            issues.push(issue);
        }
        if let Some(issue) = gate_shapes::query_arm(query_object.as_ref()) {
            issues.push(issue);
        }
        if let Some(issue) = gate_shapes::payload_arm(Some(&payload_object)) {
            issues.push(issue);
        }
        if !issues.is_empty() {
            return Err(invalid_payload(issues));
        }

        let is_batch = matches!(payload_object, Json::Array(_));
        let has_keys = keys.as_ref().is_some_and(|keys| !keys.is_empty());
        let has_query = query_object
            .as_ref()
            .map(|query| query.as_object().is_some_and(|map| !map.is_empty()))
            .unwrap_or(false);

        // Cross-field rejections (fork-exact reason bytes).
        if has_keys && has_query {
            return Err(invalid_payload(vec![
                "Cannot use both \"key\" and \"query\"".to_owned(),
            ]));
        }

        if is_batch && (has_keys || has_query) {
            // A batch payload carries its own keys.
            return Err(invalid_payload(vec![
                "Cannot use \"key\" or \"query\" with a batch payload".to_owned(),
            ]));
        }

        // The no-op matrix (fork: `!payloadObject || isEmpty(payloadObject)`
        // `|| (!isBatch && !hasKeys && !hasQuery)` → null).
        if utils_lite::is_empty(&payload_object) || (!is_batch && !has_keys && !has_query) {
            return Ok(Json::Null);
        }

        let run = RunAccountability::from_run(data.get(crate::engine::ACCOUNTABILITY_KEY));
        let accountability = resolve_accountability(
            self.store.as_ref(),
            options.get("permissions"),
            run.as_ref(),
        )
        .await?;

        if is_batch {
            let Json::Array(payloads) = &payload_object else {
                return Err(invalid_payload(vec!["payload must be an array".to_owned()]));
            };
            let keys = self
                .store
                .update_batch(collection, accountability.as_ref(), payloads)
                .await
                .map_err(store_error)?;
            return Ok(Json::Array(keys));
        }

        if has_query {
            let Some(query) = query_object.as_ref().and_then(Json::as_object) else {
                return Err(invalid_payload(vec![
                    "Cannot use both \"key\" and \"query\"".to_owned(),
                ]));
            };
            let updated = self
                .store
                .update_by_query(collection, accountability.as_ref(), query, &payload_object)
                .await
                .map_err(store_error)?;
            return Ok(Json::Array(updated));
        }

        // The key-listed update: the scalar return for a single-key update.
        let key_list = keys.expect("keys present");
        let keys = self
            .store
            .update_many(
                collection,
                accountability.as_ref(),
                &key_list,
                &payload_object,
            )
            .await
            .map_err(store_error)?;

        if key_list.len() == 1 {
            return Ok(key_list[0].clone());
        }

        Ok(Json::Array(keys))
    }
}

// ── item-delete ──────────────────────────────────────────────────────────────

/// `item-delete` — fork `api/src/operations/item-delete/index.ts`: the
/// keys/query zod gate, the `Cannot use both "key" and "query"` rejection,
/// the no-op matrix, then `deleteByQuery` / `deleteMany` with the fork's
/// scalar-single-key return.
pub struct ItemDeleteOperation {
    /// The item store the delete rides.
    pub store: Arc<dyn ItemStore>,
}

impl ItemDeleteOperation {
    /// Builds the op over its store seam.
    pub fn new(store: Arc<dyn ItemStore>) -> Self {
        Self { store }
    }
}

#[async_trait::async_trait]
impl FlowOperation for ItemDeleteOperation {
    fn op_type(&self) -> &'static str {
        "item-delete"
    }

    async fn execute(
        &self,
        options: Json,
        data: &KeyedData,
        _context: &OperationContext,
    ) -> Result<Json, OperationError> {
        let Some(collection) = collection_option(&options) else {
            return Err(directus_fault(collection_forbidden("undefined")));
        };

        // fork: `queryObject = query ? optionToObject(query) : null` — only
        // a TRUTHY query option parses (absent/null/'' ride null, no parse).
        let query_object = match options.get("query") {
            Some(value) if utils::is_truthy(value) => {
                match utils_lite::option_object_throwing(Some(value)) {
                    Ok(parsed) => Some(parsed),
                    Err(fault) => return Err(syntax_fault(fault)),
                }
            }
            _ => None,
        };

        let raw_key = options.get("key");
        let keys = if utils_lite::is_nil(raw_key) || raw_key == Some(&Json::String(String::new())) {
            None
        } else {
            Some(utils::to_array(raw_key.expect("keys carried")))
        };

        // ── zod input-shape gate ───────────────────────────────────────────
        let mut issues: Vec<String> = Vec::new();
        if let Some(keys) = &keys
            && let Some(issue) = gate_shapes::keys_arm(keys)
        {
            issues.push(issue);
        }
        if let Some(issue) = gate_shapes::query_arm(query_object.as_ref()) {
            issues.push(issue);
        }
        if !issues.is_empty() {
            return Err(invalid_payload(issues));
        }

        let has_keys = keys.as_ref().is_some_and(|keys| !keys.is_empty());
        let has_query = query_object
            .as_ref()
            .map(|query| query.as_object().is_some_and(|map| !map.is_empty()))
            .unwrap_or(false);

        if has_keys && has_query {
            return Err(invalid_payload(vec![
                "Cannot use both \"key\" and \"query\"".to_owned(),
            ]));
        }

        // fork: `return null` when nothing is targeted.
        if !has_keys && !has_query {
            return Ok(Json::Null);
        }

        let run = RunAccountability::from_run(data.get(crate::engine::ACCOUNTABILITY_KEY));
        let accountability = resolve_accountability(
            self.store.as_ref(),
            options.get("permissions"),
            run.as_ref(),
        )
        .await?;

        if has_query {
            let Some(query) = query_object.as_ref().and_then(Json::as_object) else {
                return Err(invalid_payload(vec![
                    "Cannot use both \"key\" and \"query\"".to_owned(),
                ]));
            };
            let deleted = self
                .store
                .delete_by_query(collection, accountability.as_ref(), query)
                .await
                .map_err(store_error)?;
            return Ok(Json::Array(deleted));
        }

        let key_list = keys.expect("keys present");
        let deleted = self
            .store
            .delete_many(collection, accountability.as_ref(), &key_list)
            .await
            .map_err(store_error)?;

        // The scalar return for a single-key delete (fork deleteOne shim).
        if key_list.len() == 1 {
            return Ok(key_list[0].clone());
        }

        Ok(Json::Array(deleted))
    }
}
