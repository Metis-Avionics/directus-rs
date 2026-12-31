//! `POST /relations` — the apply rung (`controllers/relations.ts` POST +
//! `services/relations.ts createOne`).
//!
//! Fork execution order (relations.ts:191-307):
//! 1. admin gate,
//! 2. the validation chain (byte-exact reasons): collection/field required,
//!    collection exists, field exists in the collection, a primary key is
//!    rejected (`Field "f" in collection "c" is a primary key`), the related
//!    collection must exist, and the field must be relation-free already
//!    (`… already has an associated relationship`),
//! 3. `preRelationChange` (the schema-helper noop default),
//! 4. when `related_collection` is set: `trx.schema.alterTable` — the FK
//!    constraint named `getDefaultIndexName('foreign', …)` referencing the
//!    related collection's primary (the fork's mysql `alterType`
//!    int-unsigned quirk rides the mysql rung),
//! 5. the `directus_relations` meta row:
//!    `{...meta, many_collection, many_field, one_collection}`.
//!
//! ONE transaction scope for the whole apply (fork `transaction(this.knex,
//! …)`; relations.ts:253-288). On sqlite the FK add is a **table rebuild**
//! (knex `SQLite3_DDL.foreign`): the stored `CREATE TABLE` gains the
//! constraint, a `_knex_temp_alterNNN` table copies, the original drops, the
//! temp renames, the stored indices re-create, and `PRAGMA
//! foreign_key_check` keeps violations loud. knex's surrounding
//! `PRAGMA foreign_keys = OFF/ON` are no-ops inside the fork's service scope
//! (SQLite ignores the pragma mid-transaction — the runner analysis in the
//! CONTRACT) and are therefore not issued here.
//!
//! Controller note (fork parity): the POST body passes `newRelationSchema`
//! Joi — `schema.on_delete` is vocabulary-validated (`"schema.on_delete"`
//! must be one of the five actions), while `schema.on_update` is an
//! `.unknown()` key that rides to the knex builder verbatim.

use crate::state::AppState;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use directus_core::error::DirectusError;
use directus_db::Dialect;
use directus_db::ddl::{
    ForeignKeyPlan, add_foreign_key_statement, index_name, quote_ddl_identifier,
    sqlite_rebuild_foreign_key_statements,
};
use directus_db::{IndexKind, Sql, SqlDialect};
use directus_permissions::Accountability;
use directus_schema::RegistrySchema;
use serde_json::{Map, Value};

use crate::items;
use crate::items::error_response;
use crate::translate::translate_db_error;

/// The sqlite rebuild temp-table counter (knex `nanonum(3)` mirror: three
/// digits, unique per process call via a hopping counter — the fork randomizes
/// with the same 3-digit shape).
fn next_temp_suffix() -> u32 {
    static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    let next = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    next % 1000
}

/// The controller's Joi vocabulary for `schema.on_delete` (`relations.ts`).
const FK_ACTIONS: &[&str] = &[
    "NO ACTION",
    "SET NULL",
    "SET DEFAULT",
    "CASCADE",
    "RESTRICT",
];

/// `POST /relations` (fork: object bodies only — `RelationsService` has no
/// createMany; an array body fails the `"collection" is required` check).
pub async fn create(
    State(state): State<AppState>,
    accountability: items::Accountable,
    raw: axum::body::Bytes, // body-consuming extractor stays last (axum rule)
) -> Response {
    let body = match crate::body::strict_json_body(&raw) {
        Ok(body) => body,
        Err(error) => {
            return error_response(&crate::ladder::resolve_valve("POST /relations", error));
        }
    };

    handle(&state, &body, &accountability.0)
        .await
        .unwrap_or_else(|error| {
            error_response(&crate::ladder::resolve_valve("POST /relations", error))
        })
}

async fn handle(
    state: &AppState,
    body: &Value,
    accountability: &Accountability,
) -> Result<Response, DirectusError> {
    let (registry_schema, _) = state.schema.schema();

    create_payload(state, &registry_schema, body, accountability).await?;

    // Fork controller: `service.readOne(req.body.collection, req.body.field)`.
    // Both keys are guaranteed by the create validation; read them from the
    // body the fork reads them from.
    let collection = body
        .get("collection")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let field = body
        .get("field")
        .and_then(Value::as_str)
        .unwrap_or_default();

    // Fork controller catch (`relations.ts:92-101`): a ForbiddenError on the
    // post-create read returns `next()` with no payload → the 204 the
    // respond middleware renders; any other read error propagates.
    let relation = match read_one(state, &registry_schema, collection, field, accountability).await
    {
        Ok(relation) => relation,
        Err(DirectusError::Forbidden { .. }) => return Ok(StatusCode::NO_CONTENT.into_response()),
        Err(error) => return Err(error),
    };

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "data": relation })),
    )
        .into_response())
}

/// The fork's createOne.
async fn create_payload(
    state: &AppState,
    registry_schema: &RegistrySchema,
    body: &Value,
    accountability: &Accountability,
) -> Result<(), DirectusError> {
    // 1. admin gate (`relations.ts:192-194`).
    if !accountability.admin {
        return Err(DirectusError::Forbidden { reason: None });
    }

    let Some(collection) = body.get("collection").and_then(Value::as_str) else {
        return Err(DirectusError::InvalidPayload {
            reason: "\"collection\" is required".to_owned(),
        });
    };

    let Some(field) = body.get("field").and_then(Value::as_str) else {
        return Err(DirectusError::InvalidPayload {
            reason: "\"field\" is required".to_owned(),
        });
    };

    // 2. the validation chain (relations.ts:204-238).
    let Some(collection_schema) = registry_schema.collection(collection) else {
        return Err(DirectusError::InvalidPayload {
            reason: format!("Collection \"{collection}\" doesn't exist"),
        });
    };

    if !collection_schema.fields.contains_key(field) {
        return Err(DirectusError::InvalidPayload {
            reason: format!("Field \"{field}\" doesn't exist in collection \"{collection}\""),
        });
    }

    if collection_schema.primary == field {
        return Err(DirectusError::InvalidPayload {
            reason: format!("Field \"{field}\" in collection \"{collection}\" is a primary key"),
        });
    }

    // The controller's Joi vocabulary for `schema.on_delete`
    // (relations.ts — the route validates the body BEFORE the service, so the
    // vocabulary reject precedes every service check and applies regardless
    // of `related_collection`).
    let schema = body.get("schema").and_then(Value::as_object);

    // Threat hunt 2026-12-25: on_update rode verbatim into DDL
    // (admin-only SQL injection via comma-chained ALTER actions).
    // Validate it with the same vocabulary as on_delete; non-string
    // shapes refuse too — never splice unvalidated input into DDL.
    for key in ["on_delete", "on_update"] {
        if let Some(action) = schema.and_then(|schema| schema.get(key)) {
            match action {
                Value::String(action) if FK_ACTIONS.contains(&action.as_str()) => {}
                Value::String(action) => {
                    return Err(DirectusError::InvalidPayload {
                        reason: format!(
                            "\"schema.{key}\" must be one of [NO ACTION, SET NULL, SET DEFAULT, CASCADE, RESTRICT] (was \"{action}\")"
                        ),
                    });
                }
                _ => {
                    return Err(DirectusError::InvalidPayload {
                        reason: format!("\"schema.{key}\" must be a string"),
                    });
                }
            }
        }
    }
    if let Some(action) = schema.and_then(|schema| schema.get("on_delete")) {
        match action {
            Value::String(action) if FK_ACTIONS.contains(&action.as_str()) => {}
            Value::String(action) => {
                return Err(DirectusError::InvalidPayload {
                    reason: format!(
                        "\"schema.on_delete\" must be one of [NO ACTION, SET NULL, SET DEFAULT, CASCADE, RESTRICT] (was \"{action}\")"
                    ),
                });
            }
            // Non-string shapes ride the Joi-unknown posture (fork: only the
            // string vocabulary is validated; other types pass through).
            _ => {}
        }
    }

    let related_collection = body.get("related_collection").and_then(Value::as_str);

    if let Some(related) = related_collection
        && registry_schema.collection(related).is_none()
    {
        return Err(DirectusError::InvalidPayload {
            reason: format!("Collection \"{related}\" doesn't exist"),
        });
    }

    let existing = registry_schema
        .relations_for(collection)
        .into_iter()
        .any(|relation| relation.field == field);

    if existing {
        return Err(DirectusError::InvalidPayload {
            reason: format!(
                "Field \"{field}\" in collection \"{collection}\" already has an associated relationship"
            ),
        });
    }

    // 3-5. ONE transaction scope — the FK constraint, then the meta row, in
    // the fork's in-scope order (relations.ts:253-288). The sqlite rebuild's
    // `sqlite_master` reads and the `foreign_key_check` probe run against the
    // same open tx connection.
    let dialect = state.db.dialect();

    let plan = fk_plan(registry_schema, collection, field, related_collection, body)?;
    let meta_insert = relations_meta_insert(
        dialect,
        registry_schema,
        collection,
        field,
        related_collection,
        body,
    )?;

    // Lane C race hunt: schema writes ride the shared writer gate
    // so they cannot hold every pool connection queueing on the
    // database writer lock while readers starve.
    let _writer_permit = crate::items::acquire_item_writer().await?;
    let mut tx = state
        .db
        .begin_transaction()
        .await
        .map_err(translate_db_error)?;

    match (&plan, dialect) {
        (Some(plan), Dialect::Sqlite) => {
            // knex's SQLite3_DDL.foreign: the read-then-rebuild sequence.
            let rebuild = sqlite_rebuild_from_tx(&mut tx, plan).await?;

            for statement in &rebuild {
                tx.execute(statement).await.map_err(translate_db_error)?;
            }
        }
        (
            Some(plan),
            Dialect::Postgres | Dialect::CockroachDb | Dialect::MySql | Dialect::MsSql,
        ) => {
            let statement = add_foreign_key_statement(dialect, plan).map_err(translate_db_error)?;
            tx.execute(&statement).await.map_err(translate_db_error)?;
        }
        _ => {}
    }

    tx.execute(&meta_insert).await.map_err(translate_db_error)?;

    // The fork's check statement rides the rebuild scope; any violation row
    // aborts the whole relation create.
    if let (Dialect::Sqlite, Some(sqlite_plan)) = (dialect, &plan) {
        let violations = tx
            .fetch_rows(&Sql::raw("PRAGMA foreign_key_check"))
            .await
            .map_err(translate_db_error)?;

        if !violations.is_empty() {
            tx.rollback().await;
            return Err(DirectusError::InvalidForeignKey {
                collection: Some(collection.to_owned()),
                field: Some(field.to_owned()),
                value: None,
                constraint: Some(sqlite_plan.constraint_name.clone()),
            });
        }
    }

    tx.commit().await.map_err(translate_db_error)?;

    state
        .schema
        .invalidate(&state.db)
        .await
        .map_err(translate_db_error)?;

    Ok(())
}

/// The FK plan when a related collection is named.
fn fk_plan(
    registry_schema: &RegistrySchema,
    collection: &str,
    field: &str,
    related_collection: Option<&str>,
    body: &Value,
) -> Result<Option<ForeignKeyPlan>, DirectusError> {
    let Some(related) = related_collection else {
        return Ok(None);
    };

    let Some(related_schema) = registry_schema.collection(related) else {
        return Err(DirectusError::InvalidPayload {
            reason: format!("Collection \"{related}\" doesn't exist"),
        });
    };

    // The controller's Joi validates `schema.on_delete` only; `on_update`
    // rides unknown to the builder.
    let schema = body.get("schema").and_then(Value::as_object);

    let on_delete = match schema.and_then(|schema| schema.get("on_delete")) {
        Some(Value::String(action)) if FK_ACTIONS.contains(&action.as_str()) => {
            Some(action.clone())
        }
        Some(Value::String(action)) => {
            return Err(DirectusError::InvalidPayload {
                reason: format!(
                    "\"schema.on_delete\" must be one of [NO ACTION, SET NULL, SET DEFAULT, CASCADE, RESTRICT] (was \"{action}\")"
                ),
            });
        }
        _ => None,
    };

    let on_update = schema
        .and_then(|schema| schema.get("on_update"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    Ok(Some(ForeignKeyPlan {
        collection: collection.to_owned(),
        field: field.to_owned(),
        constraint_name: index_name(IndexKind::Foreign, collection, field),
        related_collection: related.to_owned(),
        related_primary: related_schema.primary.clone(),
        on_delete,
        on_update,
    }))
}

/// The `directus_relations` meta insert (the shared meta-row insert helper —
/// the directus_relations table carries no `special` column).
#[allow(clippy::too_many_arguments)]
fn relations_meta_insert(
    dialect: Dialect,
    registry_schema: &RegistrySchema,
    collection: &str,
    field: &str,
    related_collection: Option<&str>,
    body: &Value,
) -> Result<Sql, DirectusError> {
    let mut payload = match body.get("meta").and_then(Value::as_object) {
        Some(meta) => meta.clone(),
        None => Map::new(),
    };

    payload.insert(
        "many_collection".to_owned(),
        Value::String(collection.to_owned()),
    );
    payload.insert("many_field".to_owned(), Value::String(field.to_owned()));
    payload.insert(
        "one_collection".to_owned(),
        related_collection
            .map(|related| Value::String(related.to_owned()))
            .unwrap_or(Value::Null),
    );

    crate::collections::meta_row_insert(
        dialect,
        "directus_relations",
        &Value::Object(payload),
        registry_schema,
    )
}

/// The sqlite rebuild executor: reads the stored CREATE TABLE + indices
/// INSIDE the transaction scope (knex's statementsProducer shape) and returns
/// the rebuild statements (create temp / insert select / drop / rename /
/// re-create indices) the caller executes on the same scope.
pub(crate) async fn sqlite_rebuild_from_tx(
    tx: &mut directus_db::Transaction<'_>,
    plan: &ForeignKeyPlan,
) -> Result<Vec<Sql>, DirectusError> {
    // knex getTableSql: the table + its indices (sql IS NOT NULL).
    let mut table_read = Sql::empty();
    table_read
        .text
        .push_str("SELECT type, sql FROM sqlite_master WHERE (type='table' OR (type='index' AND sql IS NOT NULL)) AND lower(tbl_name) = ?");
    table_read
        .binds
        .push(Value::String(plan.collection.to_lowercase()));

    let rows = tx
        .fetch_rows(&table_read)
        .await
        .map_err(translate_db_error)?;

    let stored_sql = rows
        .iter()
        .find(|row| row.get("type").and_then(Value::as_str) == Some("table"))
        .and_then(|row| row.get("sql"))
        .and_then(Value::as_str)
        .ok_or_else(|| DirectusError::InvalidPayload {
            reason: format!("Collection \"{}\" has no physical table", plan.collection),
        })?
        .to_owned();

    let stored_indices: Vec<String> = rows
        .iter()
        .filter(|row| row.get("type").and_then(Value::as_str) == Some("index"))
        .filter_map(|row| row.get("sql").and_then(Value::as_str).map(str::to_owned))
        .collect();

    sqlite_rebuild_foreign_key_statements(
        &plan.collection,
        &stored_sql,
        &stored_indices,
        plan,
        next_temp_suffix(),
    )
    .map_err(translate_db_error)
}

/// The fork's `readOne` stitch: the meta row (SELECT *) + the per-dialect
/// FK introspection row → the `Relation` wire shape. Non-admin
/// accountabilities gate through `validateAccess` on `directus_relations`
/// (read) and the row's field must ride the policy-resolved read projection
/// (`fetchAllowedFields`: `*` or the field, else the plain `ForbiddenError`).
/// Empty → the same plain `ForbiddenError`.
pub async fn read_one(
    state: &AppState,
    registry_schema: &RegistrySchema,
    collection: &str,
    field: &str,
    accountability: &Accountability,
) -> Result<Value, DirectusError> {
    if !accountability.admin {
        crate::permissions::validate_access(
            state,
            registry_schema,
            accountability,
            "directus_relations",
            "read",
        )
        .await?;

        // fetchAllowedFields: the read rows' field projection for the
        // collection. Fail closed (round two, 2026-12-19): a null/empty
        // `fields` cell grants NO fields here too — only an explicit `*`
        // or the field itself allows. The previous `unprojected` reading
        // turned a missing projection into a wildcard, contradicting
        // `validate_path_permissions` and the search allowlist.
        let policies = directus_permissions::policy::fetch_policies(&state.db, accountability)
            .await
            .map_err(translate_db_error)?;
        let permissions = directus_permissions::policy::fetch_permissions(
            &state.db,
            accountability,
            &policies,
            "read",
            Some(&["directus_relations".to_owned()]),
        )
        .await
        .map_err(translate_db_error)?;

        if !relation_field_allowed(&permissions, field) {
            return Err(DirectusError::Forbidden { reason: None });
        }
    }

    let dialect = state.db.dialect();
    let quoted_table = dialect.quote_identifier("directus_relations");

    let mut select = Sql::empty();
    select.text.push_str("SELECT * FROM ");
    select.text.push_str(&quoted_table);
    select
        .text
        .push_str(" WHERE many_collection = ? AND many_field = ?");
    select.binds.push(Value::String(collection.to_owned()));
    select.binds.push(Value::String(field.to_owned()));

    let meta_rows = state
        .db
        .fetch_rows(&select)
        .await
        .map_err(translate_db_error)?;
    let schema_row = foreign_key_row(state, collection, field).await?;

    let stitched = stitch(&meta_rows, schema_row.as_ref(), collection, field);

    if stitched.is_empty() {
        return Err(DirectusError::Forbidden { reason: None });
    }

    Ok(stitched.into_iter().next().unwrap_or_default())
}

/// Fork `stitchRelations` (single-pair subset): the schema row wins and
/// carries its matching meta; meta-only rows ride as schema-null relations.
fn stitch(
    meta_rows: &[Map<String, Value>],
    schema_row: Option<&Map<String, Value>>,
    collection: &str,
    field: &str,
) -> Vec<Value> {
    let mut results = Vec::new();

    if let Some(schema_row) = schema_row {
        let related = schema_row
            .get("foreign_key_table")
            .and_then(Value::as_str)
            .unwrap_or("");
        let matching_meta = meta_rows
            .iter()
            .find(|meta| {
                meta.get("many_collection").and_then(Value::as_str) == Some(collection)
                    && meta.get("many_field").and_then(Value::as_str) == Some(field)
            })
            .map(|meta| Value::Object(meta.clone()));

        results.push(serde_json::json!({
            "collection": collection,
            "field": field,
            "related_collection": related,
            "schema": Value::Object(schema_row.clone()),
            "meta": matching_meta.unwrap_or(Value::Null),
        }));
    }

    for meta in meta_rows {
        if schema_row.is_some()
            && meta.get("many_collection").and_then(Value::as_str) == Some(collection)
            && meta.get("many_field").and_then(Value::as_str) == Some(field)
        {
            continue;
        }

        results.push(serde_json::json!({
            "collection": meta.get("many_collection").cloned().unwrap_or(Value::Null),
            "field": meta.get("many_field").cloned().unwrap_or(Value::Null),
            "related_collection": meta.get("one_collection").cloned().unwrap_or(Value::Null),
            "schema": null,
            "meta": Value::Object(meta.clone()),
        }));
    }

    results
}

/// The per-dialect FK introspection row (`@directus/schema` inspector
/// `ForeignKey` shape; sqlite carries `constraint_name: null`).
async fn foreign_key_row(
    state: &AppState,
    collection: &str,
    field: &str,
) -> Result<Option<Map<String, Value>>, DirectusError> {
    let dialect = state.db.dialect();

    match dialect {
        Dialect::Sqlite => {
            let mut sql = Sql::empty();
            sql.text.push_str("PRAGMA foreign_key_list(");
            sql.text
                .push_str(&quote_ddl_identifier(dialect, collection));
            sql.text.push(')');

            let rows = state
                .db
                .fetch_rows(&sql)
                .await
                .map_err(translate_db_error)?;

            Ok(rows
                .iter()
                .find(|row| row.get("from").and_then(Value::as_str) == Some(field))
                .map(|row| {
                    let mut map = Map::new();
                    map.insert("table".to_owned(), Value::String(collection.to_owned()));
                    map.insert(
                        "column".to_owned(),
                        row.get("from").cloned().unwrap_or(Value::Null),
                    );
                    map.insert(
                        "foreign_key_table".to_owned(),
                        row.get("table").cloned().unwrap_or(Value::Null),
                    );
                    map.insert(
                        "foreign_key_column".to_owned(),
                        row.get("to").cloned().unwrap_or(Value::Null),
                    );
                    map.insert(
                        "on_update".to_owned(),
                        row.get("on_update").cloned().unwrap_or(Value::Null),
                    );
                    map.insert(
                        "on_delete".to_owned(),
                        row.get("on_delete").cloned().unwrap_or(Value::Null),
                    );
                    map.insert("constraint_name".to_owned(), Value::Null);
                    map
                }))
        }
        Dialect::Postgres | Dialect::CockroachDb => {
            // fork packages/schema dialects/postgres.ts foreignKeys (the
            // inspector's catalog walk, single-column-FK subset).
            let mut sql = Sql::empty();
            sql.text.push_str(
                "SELECT con.conname AS constraint_name, rel.relname AS table, att.attname AS column, \
                 frel.relname AS foreign_key_table, fatt.attname AS foreign_key_column, \
                 CASE con.confupdtype WHEN 'r' THEN 'RESTRICT' WHEN 'c' THEN 'CASCADE' WHEN 'n' THEN 'SET NULL' \
                 WHEN 'd' THEN 'SET DEFAULT' WHEN 'a' THEN 'NO ACTION' ELSE NULL END AS on_update, \
                 CASE con.confdeltype WHEN 'r' THEN 'RESTRICT' WHEN 'c' THEN 'CASCADE' WHEN 'n' THEN 'SET NULL' \
                 WHEN 'd' THEN 'SET DEFAULT' WHEN 'a' THEN 'NO ACTION' ELSE NULL END AS on_delete \
                 FROM pg_constraint con JOIN pg_class rel ON con.conrelid = rel.oid \
                 JOIN pg_class frel ON con.confrelid = frel.oid \
                 JOIN pg_attribute att ON att.attrelid = rel.oid AND att.attnum = ANY(con.conkey) \
                 JOIN pg_attribute fatt ON fatt.attrelid = frel.oid AND fatt.attnum = ANY(con.confkey) \
                 WHERE rel.relname = ? AND att.attname = ? AND con.contype = 'f'",
            );
            sql.binds.push(Value::String(collection.to_owned()));
            sql.binds.push(Value::String(field.to_owned()));

            let rows = state
                .db
                .fetch_rows(&sql)
                .await
                .map_err(translate_db_error)?;

            Ok(rows.into_iter().next().map(|mut row| {
                row.insert("foreign_key_schema".to_owned(), Value::Null);
                row
            }))
        }
        Dialect::MySql => {
            // The mysql rung's dialect pin; information_schema walk.
            let mut sql = Sql::empty();
            sql.text.push_str(
                "SELECT DISTINCT kcu.CONSTRAINT_NAME AS constraint_name, kcu.TABLE_NAME AS `table`, \
                 kcu.COLUMN_NAME AS `column`, kcu.REFERENCED_TABLE_NAME AS foreign_key_table, \
                 kcu.REFERENCED_COLUMN_NAME AS foreign_key_column, rc.UPDATE_RULE AS on_update, \
                 rc.DELETE_RULE AS on_delete FROM information_schema.KEY_COLUMN_USAGE kcu \
                 JOIN information_schema.REFERENTIAL_CONSTRAINTS rc ON rc.CONSTRAINT_NAME = kcu.CONSTRAINT_NAME \
                 WHERE kcu.TABLE_NAME = ? AND kcu.COLUMN_NAME = ? AND kcu.REFERENCED_TABLE_NAME IS NOT NULL",
            );
            sql.binds.push(Value::String(collection.to_owned()));
            sql.binds.push(Value::String(field.to_owned()));

            let rows = state
                .db
                .fetch_rows(&sql)
                .await
                .map_err(translate_db_error)?;
            Ok(rows.into_iter().next())
        }
        _ => Ok(None),
    }
}

/// Whether any read row grants `field` (explicitly or via `*`).
/// `fields: None` grants nothing (fail-closed, round two).
fn relation_field_allowed(
    permissions: &[directus_permissions::policy::PermissionRow],
    field: &str,
) -> bool {
    permissions.iter().any(|row| {
        row.fields.as_ref().is_some_and(|fields| {
            fields
                .iter()
                .any(|allowed| allowed == "*" || allowed == field)
        })
    })
}

#[cfg(test)]
mod failopen_tests {
    use super::*;
    use directus_permissions::policy::PermissionRow;

    fn row(fields: Option<Vec<String>>) -> PermissionRow {
        PermissionRow {
            policy: "p".to_owned(),
            collection: "directus_relations".to_owned(),
            action: "read".to_owned(),
            fields,
            permissions: None,
            validation: None,
            raw: Default::default(),
        }
    }

    /// Round two: null-fields rows do not wildcard the relation read.
    #[test]
    fn relation_field_null_fields_grant_nothing() {
        assert!(!relation_field_allowed(&[row(None)], "author"));
        assert!(!relation_field_allowed(&[], "author"));
        assert!(relation_field_allowed(
            &[row(Some(vec!["*".to_owned()]))],
            "author"
        ));
        assert!(relation_field_allowed(
            &[row(None), row(Some(vec!["author".to_owned()]))],
            "author"
        ));
        assert!(!relation_field_allowed(
            &[row(Some(vec!["title".to_owned()]))],
            "author"
        ));
    }
}
