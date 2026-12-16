//! `POST /collections` — the apply rung (`controllers/collections.ts` POST +
//! `services/collections.ts createOne`).
//!
//! Fork execution order (collections.ts:65-256), reproduced verbatim:
//! 1. admin gate (`ForbiddenError` when accountability is set and not admin),
//! 2. the byte-exact `InvalidPayloadError` chain (missing collection, empty
//!    name, whitespace padding, `directus_` prefix, `/` slash, schema/meta
//!    presence, `fields` array check),
//! 3. `helpers.schema.parseCollectionName` (identity everywhere except the
//!    mysql `lower_case_table_names` lowering),
//! 4. the existing-collections check — `directus_collections` rows **plus**
//!    the request schema's collection keys,
//! 5. primary-key injection: a collection created without a pk field gets
//!    `id` integer auto-increment (hidden/numeric/readonly meta),
//! 6. field-meta fill (`field`/`collection`) + the date-helper flags
//!    (`cast-json` everywhere, `cast-timestamp` on sqlite),
//! 7. `trx.schema.createTable` — real DDL per dialect
//!    ([`directus_db::ddl`], knex 3.1.0 capture shapes),
//! 8. the `directus_fields` meta rows — group-less fields sort ascending
//!    (index+1, an explicit `sort` wins), grouped fields restart at 1 per
//!    group — and the `directus_fields.special` system field carries
//!    `cast-csv`, so meta `special` arrays insert CSV-joined,
//! 9. the `directus_collections` meta row.
//!
//! Everything rides ONE transaction scope (`transaction(this.knex, …)`,
//! collections.ts:114-117) — the fork's "create the collection/fields in a
//! transaction so it'll be reverted in case of errors or permission
//! problems" posture. The batch (array-body) createMany wraps all payloads
//! in the same single outer scope (fork `createMany`).
//!
//! Fork behaviors deliberately out of this rung (engine-coverage rows in
//! `CONTRACT`): the entitlement `assert('collections')` license gate, the
//! action-event emitter (`nestedActionEvents`) and the concurrent-index
//! creation knob.

use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use directus_core::error::DirectusError;
use directus_db::Db;
use directus_db::DbError;
use directus_db::Dialect;
use directus_db::RowMap;
use directus_db::Transaction;
use directus_db::ddl::{CreateTablePlan, DdlColumn, DdlType, IndexKind, index_name};
use directus_db::{Sql, SqlDialect};
use directus_permissions::Accountability;
use serde_json::{Map, Value};
use std::collections::HashSet;

use crate::items::error_response;
use crate::translate::translate_db_error;

/// JS truthiness (the fork's `if (payload.schema)` checks): false/null →
/// false; numbers 0 and empty strings → false; objects/arrays → true.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => false,
        Value::Bool(true) => true,
        Value::Number(number) => number.as_f64().is_some_and(|f| f != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Object(_) | Value::Array(_) => true,
    }
}

/// Fork `ALIAS_TYPES` (`api/src/constants.ts`): fields whose columns never
/// reach the DDL (meta-only rows ride on), plus the fork's `unknown` sentinel
/// (the same early return in `addColumnToTable`).
const ALIAS_TYPES: &[&str] = &["alias", "o2m", "m2m", "m2a", "o2a", "files", "translations"];

/// The `POST /collections` handler: object bodies create one, array bodies
/// create many (fork `createMany`).
pub async fn create(
    State(state): State<AppState>,
    accountability: crate::items::Accountable,
    raw: axum::body::Bytes, // body-consuming extractor stays last (axum rule)
) -> Response {
    let body = match crate::body::strict_json_body(&raw) {
        Ok(body) => body,
        Err(error) => {
            return error_response(&crate::ladder::resolve_valve("POST /collections", error));
        }
    };

    handle(&state, &body, &accountability.0)
        .await
        .unwrap_or_else(|error| {
            error_response(&crate::ladder::resolve_valve("POST /collections", error))
        })
}

async fn handle(
    state: &AppState,
    body: &Value,
    accountability: &Accountability,
) -> Result<Response, DirectusError> {
    let (registry_schema, _) = state.schema.schema();

    if let Some(payloads) = body.as_array() {
        // Fork createMany: every payload rides the SAME outer transaction
        // scope (the fork builds the per-payload service on `trx`; the nested
        // `transaction(this.knex, …)` re-enters that one scope) — commit on
        // success, roll the WHOLE batch back on any failure. The cache clear
        // waits for the outer scope (fork autoPurgeSystemCache: false on the
        // nested createOne calls), and the in-loop reads ride the open scope
        // (an out-of-scope pool read fails loud on sqlite).
        let mut names = Vec::with_capacity(payloads.len());
        let tx = state
            .db
            .begin_transaction()
            .await
            .map_err(translate_db_error)?;
        let mut scope = ApplyScope::Tx(tx);

        for payload in payloads {
            match create_payload(state, &registry_schema, payload, accountability, &mut scope).await
            {
                Ok(name) => names.push(name),
                Err(error) => {
                    scope.rollback().await;
                    return Err(error);
                }
            }
        }

        scope.commit().await.map_err(translate_db_error)?;
        state
            .schema
            .invalidate(&state.db)
            .await
            .map_err(translate_db_error)?;

        // Fork controller: `readMany(collectionKeys)` → `{data: records}`.
        let mut records = Vec::with_capacity(names.len());

        for name in &names {
            records.push(read_one_collection(state, name).await?);
        }

        return Ok((StatusCode::OK, Json(serde_json::json!({ "data": records }))).into_response());
    }

    let mut scope = ApplyScope::Pool(&state.db);
    let name = create_payload(state, &registry_schema, body, accountability, &mut scope).await?;

    // Fork finally-block: cache clears + action events; the registry
    // re-snapshots (invalidate → generation bump) after the scope closes.
    state
        .schema
        .invalidate(&state.db)
        .await
        .map_err(translate_db_error)?;
    let record = read_one_collection(state, &name).await?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "data": record }))).into_response())
}

/// The write scope one create applies within (fork `transaction(this.knex,
/// …)`): a createOne opens its OWN single-request pool scope; the createMany
/// loop rides ONE outer scope (knex's re-entrant `transaction` returns the
/// same scope for the nested createOne) — so reads (the
/// `directus_collections` keys, the mysql lowering probe) and writes ride the
/// SAME open scope.
enum ApplyScope<'a> {
    /// The pool: each [`ApplyScope::execute`] opens its own scope.
    Pool(&'a Db),
    /// The open batch scope (owned; commit/rollback consume it).
    Tx(Transaction<'a>),
}

impl ApplyScope<'_> {
    async fn execute(&mut self, statements: &[Sql]) -> Result<(), DbError> {
        match self {
            Self::Pool(db) => db.execute_in_transaction(statements).await,
            Self::Tx(tx) => {
                for statement in statements {
                    tx.execute(statement).await?;
                }
                Ok(())
            }
        }
    }

    async fn fetch_rows(&mut self, sql: &Sql) -> Result<Vec<RowMap>, DbError> {
        match self {
            Self::Pool(db) => db.fetch_rows(sql).await,
            Self::Tx(tx) => tx.fetch_rows(sql).await,
        }
    }

    /// Commit the open batch scope (pool scopes commit per execute).
    async fn commit(self) -> Result<(), DbError> {
        match self {
            Self::Pool(_) => Ok(()),
            Self::Tx(tx) => tx.commit().await,
        }
    }

    /// Roll the open batch scope back (pool scopes roll back on execute error).
    async fn rollback(self) {
        if let Self::Tx(tx) = self {
            tx.rollback().await;
        }
    }
}

/// The fork's createOne — validation, then the DDL + meta writes in the
/// caller's scope. Returns the created collection name; the caller commits /
/// rolls back and re-seals the registry.
async fn create_payload(
    state: &AppState,
    registry_schema: &directus_schema::RegistrySchema,
    payload: &Value,
    accountability: &Accountability,
    scope: &mut ApplyScope<'_>,
) -> Result<String, DirectusError> {
    let Value::Object(body) = payload else {
        // Fork: a non-object payload fails the `'collection' in payload`
        // property check — the same missing-collection reason.
        return Err(DirectusError::InvalidPayload {
            reason: "\"collection\" is required".to_owned(),
        });
    };

    // 1. admin gate (`services/collections.ts:66-68`).
    if !accountability.admin {
        return Err(DirectusError::Forbidden { reason: None });
    }

    // 2. the validation chain (collections.ts:70-91) — byte-exact reasons.
    let Some(collection) = body.get("collection") else {
        return Err(DirectusError::InvalidPayload {
            reason: "\"collection\" is required".to_owned(),
        });
    };

    let Some(collection_name) = collection.as_str() else {
        return Err(DirectusError::InvalidPayload {
            reason: "\"collection\" must be a non-empty string".to_owned(),
        });
    };

    if collection_name.trim().is_empty() {
        return Err(DirectusError::InvalidPayload {
            reason: "\"collection\" must be a non-empty string".to_owned(),
        });
    }

    // Fork: reject rather than trim — knex trims table identifiers, so a
    // padded name would mismatch between the meta row and the table name.
    if collection_name != collection_name.trim() {
        return Err(DirectusError::InvalidPayload {
            reason: "\"collection\" can't start or end with whitespace".to_owned(),
        });
    }

    if collection_name.starts_with("directus_") {
        return Err(DirectusError::InvalidPayload {
            reason: "\"collection\" can't start with \"directus_\"".to_owned(),
        });
    }

    if collection_name.contains('/') {
        return Err(DirectusError::InvalidPayload {
            reason: "\"collection\" can't contain \"/\"".to_owned(),
        });
    }

    // JS truthiness: `null` (and `0`/`""`) schema/meta are ABSENT.
    let schema = body.get("schema").filter(|value| truthy(value));
    let meta = body.get("meta").filter(|value| truthy(value));

    if schema.is_none() && meta.is_none() {
        return Err(DirectusError::InvalidPayload {
            reason: "\"schema\" or \"meta\" is required".to_owned(),
        });
    }

    if let Some(fields) = body.get("fields")
        && !fields.is_array()
    {
        return Err(DirectusError::InvalidPayload {
            reason: "\"fields\" must be an array".to_owned(),
        });
    }

    // 3. parseCollectionName — identity except the mysql lowering.
    let collection_name = parse_collection_name(state, scope, collection_name).await?;

    // 4. existing-collections check (collections.ts:102-110): meta rows +
    //    the request schema's keys.
    let mut existing = HashSet::new();

    for row in directus_collection_keys(state, scope).await? {
        if let Some(name) = row.get("collection").and_then(Value::as_str) {
            existing.insert(name.to_owned());
        }
    }

    for name in registry_schema.collections.keys() {
        existing.insert(name.clone());
    }

    if existing.contains(collection_name.as_str()) {
        return Err(DirectusError::InvalidPayload {
            reason: format!("Collection \"{collection_name}\" already exists"),
        });
    }

    // 5-9. build every statement, then run the list in the caller's scope.
    let statements = plan_create(state, registry_schema, &collection_name, schema, meta, body)?;
    scope
        .execute(&statements)
        .await
        .map_err(translate_db_error)?;

    Ok(collection_name)
}

/// The statement plan: DDL + `directus_fields` rows + `directus_collections`
/// row, in the fork's write order inside the scope.
fn plan_create(
    state: &AppState,
    registry_schema: &directus_schema::RegistrySchema,
    collection: &str,
    schema: Option<&Value>,
    meta: Option<&Value>,
    body: &Map<String, Value>,
) -> Result<Vec<Sql>, DirectusError> {
    let dialect = state.db.dialect();
    let mut statements = Vec::new();

    if let Some(_schema) = schema {
        let fields = body
            .get("fields")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        // 5-6. pk injection + meta fill + date flags.
        let mut fields = normalize_fields(fields, collection, dialect)?;
        insert_pk_field_if_missing(&mut fields, collection);

        // 7. the physical table.
        let mut plan = CreateTablePlan {
            collection: collection.to_owned(),
            columns: Vec::new(),
            unique_constraints: Vec::new(),
            indexes: Vec::new(),
        };

        for field in &fields {
            if is_alias(field) {
                continue;
            }

            plan.columns.push(ddl_column(field)?);
        }

        // Field-level unique/index constraints ride the fork's
        // `generateIndexName`-named second-pass statements (knex renders
        // those as separate statements per the capture).
        for field in &fields {
            if is_alias(field) {
                continue;
            }

            let Some(column_schema) = field.get("schema").and_then(Value::as_object) else {
                continue;
            };

            let field_name = field
                .get("field")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();

            if column_schema.get("is_unique").and_then(Value::as_bool) == Some(true) {
                let name = index_name(IndexKind::Unique, collection, &field_name);
                plan.unique_constraints
                    .push((name, vec![field_name.clone()]));
            }

            if column_schema.get("is_indexed").and_then(Value::as_bool) == Some(true) {
                let name = index_name(IndexKind::Index, collection, &field_name);
                plan.indexes.push((name, vec![field_name.clone()]));
            }
        }

        statements.extend(plan.statements(dialect).map_err(translate_db_error)?);

        // 8. the directus_fields meta rows (fork createMany, sorted).
        for payload in sorted_field_meta_payloads(&fields) {
            statements.push(meta_row_insert(
                dialect,
                "directus_fields",
                &payload,
                registry_schema,
            )?);
        }
    }

    if let Some(meta) = meta {
        // 9. the directus_collections meta row: `{...meta, collection}` — the
        // fork's spread; a non-object meta spreads nothing.
        let mut payload = match meta {
            Value::Object(object) => object.clone(),
            _ => Map::new(),
        };

        payload.insert(
            "collection".to_owned(),
            Value::String(collection.to_owned()),
        );

        statements.push(meta_row_insert(
            dialect,
            "directus_collections",
            &Value::Object(payload),
            registry_schema,
        )?);
    }

    Ok(statements)
}

/// Normalize the payload fields: every field meta gains `field`/`collection`
/// (`collections.ts:152-159`) and the date-helper flag
/// (`addFieldFlag(field, helpers.date.fieldFlagForField(type))`).
fn normalize_fields(
    fields: Vec<Value>,
    collection: &str,
    dialect: Dialect,
) -> Result<Vec<Value>, DirectusError> {
    fields
        .into_iter()
        .map(|mut field| {
            let Some(object) = field.as_object_mut() else {
                return Ok(field);
            };

            let field_name = object
                .get("field")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();

            // Meta fill — the fork spreads truthy meta objects; truthy
            // non-object meta spreads nothing (the same fields/collection
            // keys land in the row).
            if let Some(meta_object) = object
                .get("meta")
                .filter(|value| truthy(value))
                .and_then(Value::as_object)
            {
                let mut filled = meta_object.clone();
                filled.insert("field".to_owned(), Value::String(field_name.clone()));
                filled.insert(
                    "collection".to_owned(),
                    Value::String(collection.to_owned()),
                );
                object.insert("meta".to_owned(), Value::Object(filled));
            }

            // addFieldFlag(field, fieldFlagForField(type)): `special` is an
            // array gaining the flag once (cast-json on every dialect;
            // cast-timestamp on sqlite).
            let node_type = object.get("type").and_then(Value::as_str).unwrap_or("");
            let flag = match node_type {
                "json" => Some("cast-json"),
                "timestamp" if dialect == Dialect::Sqlite => Some("cast-timestamp"),
                _ => None,
            };

            if let Some(flag) = flag {
                let meta = object
                    .get("meta")
                    .filter(|value| value.is_object())
                    .cloned()
                    .unwrap_or_else(|| Value::Object(Map::new()));
                let meta = add_field_flag(meta, flag);
                object.insert("meta".to_owned(), meta);
            }

            Ok(field)
        })
        .collect()
}

/// Injected pk (`collections.ts:129-148`): `id` integer auto-increment with
/// the hidden/numeric/readonly meta when the payload carries no fields — or
/// no field with `is_primary_key`/`has_auto_increment`.
fn insert_pk_field_if_missing(fields: &mut Vec<Value>, collection: &str) {
    let has_pk = fields.iter().any(|field| {
        let schema = field.get("schema").and_then(Value::as_object);

        matches!(
            schema.map(|schema| schema.get("is_primary_key").and_then(Value::as_bool)),
            Some(Some(true))
        ) || matches!(
            schema.map(|schema| schema.get("has_auto_increment").and_then(Value::as_bool)),
            Some(Some(true))
        )
    });

    if has_pk {
        return;
    }

    let meta = serde_json::json!({
        "field": "id",
        "collection": collection,
        "hidden": true,
        "interface": "numeric",
        "readonly": true,
    });
    let schema = serde_json::json!({"is_primary_key": true, "has_auto_increment": true});

    fields.insert(
        0,
        serde_json::json!({"field": "id", "type": "integer", "meta": meta, "schema": schema}),
    );
}

fn is_alias(field: &Value) -> bool {
    let node_type = field.get("type").and_then(Value::as_str).unwrap_or("");
    ALIAS_TYPES.contains(&node_type) || node_type == "unknown"
}

/// One `addFieldFlag` (`packages/utils/shared/add-field-flag.ts`): the meta
/// object materializes when absent; `special` is an array that gains the
/// flag once.
fn add_field_flag(meta: Value, flag: &str) -> Value {
    let mut meta = meta;

    if let Some(object) = meta.as_object_mut() {
        let mut special = object
            .get("special")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        if special.iter().any(|entry| entry == flag) {
            return meta;
        }

        special.push(Value::String(flag.to_owned()));
        object.insert("special".to_owned(), Value::Array(special));
    }

    meta
}

/// The fork's createMany sort (`collections.ts:191-212`): group-less metas
/// sort ascending (`merge({sort: index+1}, field)` — an explicit `sort`
/// wins); grouped metas append afterwards, restarting at 1 per group.
fn sorted_field_meta_payloads(fields: &[Value]) -> Vec<Value> {
    let meta_of = |field: &Value| -> Value {
        // Only fields WITH a meta object insert (fork `filter(field.meta)`).
        field
            .get("meta")
            .filter(|value| value.is_object())
            .cloned()
            .unwrap_or(Value::Null)
    };

    let payloads: Vec<Value> = fields
        .iter()
        .map(meta_of)
        .filter(|meta| !meta.is_null())
        .collect();

    // lodash merge({sort: n}, field): starts from the sort default, the
    // payload's own keys overlay it.
    let merged_with_sort = |payload: &Value, sort: usize| -> Value {
        let mut merged = Map::new();
        merged.insert("sort".to_owned(), Value::from(sort));

        if let Some(object) = payload.as_object() {
            for (key, value) in object {
                merged.insert(key.clone(), value.clone());
            }
        }

        Value::Object(merged)
    };

    let mut sorted: Vec<Value> = Vec::new();

    // Pass one: group-less fields, ascending. JS: `field?.group ===
    // undefined || field?.group === null` — an empty-string (or any other
    // truthy-adjacent) group is NOT group-less; it rides the grouped pass
    // below, keyed by the JS string coercion.
    for (index, payload) in payloads
        .iter()
        .filter(|payload| matches!(payload.get("group"), None | Some(Value::Null)))
        .enumerate()
    {
        sorted.push(merged_with_sort(payload, index + 1));
    }

    // Pass two: grouped fields, restarting per group key (`groupBy` keys are
    // JS-strings: `String(group)` — numbers fold to their decimal spelling,
    // booleans to true/false).
    let group_key = |value: &Value| -> String {
        match value {
            Value::String(text) => text.clone(),
            Value::Number(number) => number.to_string(),
            Value::Bool(flag) => flag.to_string(),
            other => other.to_string(),
        }
    };

    let mut groups: Vec<(String, Vec<Value>)> = Vec::new();

    for payload in &payloads {
        // JS: `fieldPayloads.filter((field) => field?.group)` — the falsy
        // group spellings (absent/null) are already in pass one.
        let Some(group) = payload.get("group").filter(|value| truthy(value)) else {
            continue;
        };
        let group = group_key(group);

        match groups.iter_mut().find(|(existing, _)| *existing == group) {
            Some((_, members)) => members.push(payload.clone()),
            None => groups.push((group, vec![payload.clone()])),
        }
    }

    for (_, members) in groups {
        for (index, payload) in members.iter().enumerate() {
            sorted.push(merged_with_sort(payload, index + 1));
        }
    }

    sorted
}

/// The `RawField` → `DdlColumn` lowering (`fields.ts addColumnToTable`).
///
/// # Errors
/// `InvalidPayload` with the fork's `Illegal type passed` reason for node
/// types outside the KNEX_TYPES + csv/hash vocabulary.
fn ddl_column(field: &Value) -> Result<DdlColumn, DirectusError> {
    let node_type = field.get("type").and_then(Value::as_str).unwrap_or("");
    let schema = field.get("schema").and_then(Value::as_object);

    let has_auto_increment = matches!(
        schema.map(|schema| schema.get("has_auto_increment").and_then(Value::as_bool)),
        Some(Some(true))
    );

    let is_primary_key = matches!(
        schema.map(|schema| schema.get("is_primary_key").and_then(Value::as_bool)),
        Some(Some(true))
    );

    // The fork's setNullable default: nullable — BUT the pk override runs
    // after it (`fields.ts addColumnToTable`:
    // `if (field.schema?.is_primary_key) column.primary().notNullable()`).
    let nullable = match schema.and_then(|schema| schema.get("is_nullable")) {
        Some(Value::Bool(flag)) => *flag,
        _ => true,
    };

    let nullable = if is_primary_key { false } else { nullable };

    let r#type = match node_type {
        "bigInteger" => DdlType::BigInteger,
        "boolean" => DdlType::Boolean,
        "date" => DdlType::Date,
        "dateTime" => DdlType::DateTime,
        "decimal" => DdlType::Decimal,
        "float" => DdlType::Float,
        "integer" => DdlType::Integer,
        "json" => DdlType::Json,
        "string" => DdlType::String,
        "text" => DdlType::Text,
        "time" => DdlType::Time,
        "timestamp" => DdlType::Timestamp,
        "binary" => DdlType::Binary,
        "uuid" => DdlType::Uuid,
        "csv" => DdlType::Csv,
        "hash" => DdlType::Hash,
        other => {
            // Fork: the vocabulary's else branch throws before any DDL.
            return Err(DirectusError::InvalidPayload {
                reason: format!("Illegal type passed: \"{other}\""),
            });
        }
    };

    // has_auto_increment renders the increments kinds (only for the int
    // vocabulary — the pk injection only ever names integer/bigInteger).
    let r#type = match r#type {
        DdlType::BigInteger if has_auto_increment => DdlType::BigIncrements,
        DdlType::Integer if has_auto_increment => DdlType::Increments,
        r#type => r#type,
    };

    Ok(DdlColumn {
        name: field
            .get("field")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        r#type,
        max_length: schema
            .and_then(|schema| schema.get("max_length"))
            .map(|value| {
                value
                    .as_u64()
                    .map(|len| u32::try_from(len).unwrap_or(u32::MAX))
            }),
        precision: schema
            .and_then(|schema| schema.get("numeric_precision"))
            .and_then(Value::as_u64)
            .map(|value| u32::try_from(value).unwrap_or(u32::MAX)),
        scale: schema
            .and_then(|schema| schema.get("numeric_scale"))
            .and_then(Value::as_u64)
            .map(|value| u32::try_from(value).unwrap_or(u32::MAX)),
        nullable,
        // fork: default_value !== undefined → defaultTo; an explicit null
        // default renders nothing (the sqlite/pg ddl is identical either
        // way for the fork's payload shapes).
        default_value: schema
            .and_then(|schema| schema.get("default_value"))
            .cloned()
            .filter(|value| !value.is_null()),
        is_primary_key,
        has_auto_increment,
    })
}

/// The meta-table row insert: the payload keys picked down to the physical
/// table's columns (fork `ItemsService createOne` → `pick(payload, fields)`),
/// with the `special` system-field casting (`directus_fields.special` is a
/// `cast-csv` system field — arrays join CSV) and bound values.
pub(crate) fn meta_row_insert(
    dialect: Dialect,
    table: &str,
    payload: &Value,
    registry_schema: &directus_schema::RegistrySchema,
) -> Result<Sql, DirectusError> {
    let Some(table_meta) = registry_schema.collection(table) else {
        // The fixture is missing the physical system table — a 500 (fork:
        // unknown system table is not a payload error).
        return Err(DirectusError::Internal);
    };

    let Some(object) = payload.as_object() else {
        return Err(DirectusError::InvalidPayload {
            reason: format!("\"{table}\" payload must be an object"),
        });
    };

    let mut insert = Sql::empty();
    insert.text.push_str("INSERT INTO ");
    insert.text.push_str(&dialect.quote_identifier(table));
    insert.text.push_str(" (");

    let mut column_names = String::new();
    let mut placeholders = String::new();

    for (key, value) in object {
        // pick(): unknown keys drop against the schema fields.
        let Some(field) = table_meta.fields.get(key) else {
            continue;
        };

        if field.alias {
            continue;
        }

        let mut value = value.clone();

        // The `cast-csv` system fields: `directus_fields.special` and
        // `directus_permissions.fields` (the fork's system-data special —
        // arrays join CSV on the write; strings pass).
        if key == "special" || (table == "directus_permissions" && key == "fields") {
            value = cast_special_csv(&value);
        }

        if !column_names.is_empty() {
            column_names.push_str(", ");
            placeholders.push_str(", ");
        }

        column_names.push_str(&dialect.quote_identifier(key));
        placeholders.push('?');
        insert.binds.push(value);
    }

    if column_names.is_empty() {
        // The fork's insert always names the payload keys; directus rows
        // carry at least collection+field.
        return Err(DirectusError::Internal);
    }

    insert.text.push_str(&column_names);
    insert.text.push_str(") VALUES (");
    insert.text.push_str(&placeholders);
    insert.text.push(')');

    Ok(insert)
}

/// `cast-csv` write shape (`payload.ts processField`): arrays join CSV;
/// strings pass through.
fn cast_special_csv(value: &Value) -> Value {
    match value {
        Value::Array(entries) => Value::String(
            entries
                .iter()
                .map(|entry| entry.as_str().unwrap_or_default().to_owned())
                .collect::<Vec<_>>()
                .join(","),
        ),
        _ => value.clone(),
    }
}

/// The `directus_collections` key read (the existing-collections source) —
/// rides the caller's open scope (`state.db` supplies the quoting dialect
/// without touching the pool).
async fn directus_collection_keys(
    state: &AppState,
    scope: &mut ApplyScope<'_>,
) -> Result<Vec<Map<String, Value>>, DirectusError> {
    let quoted = state.db.dialect().quote_identifier("directus_collections");
    scope
        .fetch_rows(&Sql::raw(format!("SELECT collection FROM {quoted}")))
        .await
        .map_err(translate_db_error)
}

/// The fork controller's post-create read (`readOne`): the meta row plus
/// `schema: null`. The full inspector table-info wire shape is the
/// collections READ rung's surface — recorded as an engine-coverage row in
/// the CONTRACT (this rung's parity target is the apply mechanism).
async fn read_one_collection(state: &AppState, collection: &str) -> Result<Value, DirectusError> {
    let (registry_schema, _) = state.schema.schema();
    let quoted = state.db.dialect().quote_identifier("directus_collections");

    let mut select = Sql::empty();
    select.text.push_str("SELECT * FROM ");
    select.text.push_str(&quoted);
    select.text.push_str(" WHERE collection = ?");
    select.binds.push(Value::String(collection.to_owned()));

    let rows = state
        .db
        .fetch_rows(&select)
        .await
        .map_err(translate_db_error)?;

    // Fork `CollectionsService.readOne` (`readMany` → `readByQuery`): a
    // collection only OUTSIDE the schema renders the plain ForbiddenError
    // (the empty-filter arm); a schema-backed collection with NO meta row
    // rides the schema fallback and renders `meta: null` (the capture row 1
    // create response — a schema-only create body answers 200 with
    // `"meta":null`). The pre-fix rung answered the false FORBIDDEN for the
    // meta-less create (a 4xx for an authorized operation — the
    // findings-row defect; fixed with the replay evidence).
    if registry_schema.collection(collection).is_none() {
        return Err(DirectusError::Forbidden { reason: None });
    }

    let meta = rows
        .into_iter()
        .next()
        .map(|row| shape_meta_row(state, "directus_collections", row))
        .unwrap_or(Value::Null);

    let record = serde_json::json!({
        "collection": collection,
        "meta": meta,
        // The fork returns the schema-inspector table info for table-backed
        // collections; the wire shape arrives with the read rung.
        "schema": null,
    });

    Ok(record)
}

/// The meta-row readback shaping: boolean-typed columns render fork
/// `toBoolean` values (the fork's `cast-boolean` system specials), JSON-typed
/// columns parse, and keys keep the table's introspection order.
fn shape_meta_row(state: &AppState, table: &str, row: Map<String, Value>) -> Value {
    let (registry_schema, _) = state.schema.schema();
    let mut shaped = Map::new();

    let mut keys = registry_schema
        .collection(table)
        .map(|table| table.field_order.clone())
        .unwrap_or_default();

    for key in row.keys() {
        if !keys.contains(key) {
            keys.push(key.clone());
        }
    }

    for key in keys {
        let Some(mut value) = row.get(&key).cloned() else {
            continue;
        };

        match registry_schema
            .collection(table)
            .and_then(|table| table.fields.get(&key))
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

        shaped.insert(key, value);
    }

    Value::Object(shaped)
}

/// The mysql `parseCollectionName` quirk: table names lower-case when
/// `@@lower_case_table_names` is 1 (fork `SchemaHelperMySQL`; every other
/// dialect parses identity).
async fn parse_collection_name(
    state: &AppState,
    scope: &mut ApplyScope<'_>,
    collection: &str,
) -> Result<String, DirectusError> {
    if state.db.dialect() != Dialect::MySql {
        return Ok(collection.to_owned());
    }

    let rows = scope
        .fetch_rows(&Sql::raw("SELECT @@lower_case_table_names AS lctn"))
        .await
        .map_err(translate_db_error)?;

    let lowered = rows
        .first()
        .and_then(|row| row.get("lctn"))
        .and_then(Value::as_i64)
        .unwrap_or_default()
        == 1;

    Ok(if lowered {
        collection.to_lowercase()
    } else {
        collection.to_owned()
    })
}
