//! Nested relational payload writes — m2o object and o2m array payloads
//! on item create/update (fork `PayloadService` relational processing).
//!
//! Semantics (Node-oracle probed 2026-12-25, see pack differential):
//! - m2o object without pk → create related row, link fk.
//! - m2o object pk-only → link existing (existence checked).
//! - m2o object pk + fields → update related row, link fk.
//! - o2m array items likewise create / link / update children with the
//!   fk forced to the parent key.
//! - Every nested collection is gated with its own action
//!   (create/update) and validation filters; link-only m2o is the
//!   scalar-fk equivalent (root field grant + existence), link-only
//!   o2m rewrites the child fk so it gates as a child update.
//! - All writes ride ONE transaction: any refusal or constraint
//!   failure rolls the whole tree back — no partial nested writes.
//! - Bounds fail closed: depth and total nested rows are capped,
//!   duplicate child pks refuse, m2m junction payloads valve
//!   (`NotImplemented`, loud) instead of silently dropping.

use crate::items::{
    CREATE_ACTION, UPDATE_ACTION, acquire_item_writer, assert_write_row_visible, create_gate_query,
    enforce_validation_filter, key_to_string, run_gate,
};
use crate::state::AppState;
use crate::translate::translate_db_error;
use directus_core::error::DirectusError;
use directus_db::{Dialect, Sql, SqlDialect, Transaction};
use directus_permissions::Accountability;
use directus_schema::{RegistryCollection, RegistryRelation, RegistrySchema};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

const MAX_DEPTH: usize = 4;
const MAX_NESTED_ROWS: usize = 100;

type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    Create,
    Update,
    Link,
}

/// One relational payload entry split out of a node payload.
enum NestedEntry {
    ManyToOne {
        field: String,
        related: String,
        value: Value,
    },
    OneToMany {
        child: String,
        fk_field: String,
        junction: bool,
        value: Value,
    },
}

struct Split {
    scalar: Map<String, Value>,
    nested: Vec<NestedEntry>,
    /// Payload keys after admin unknown/alias stripping (gate fields).
    gate_keys: Vec<String>,
}

fn relation_for<'a>(
    schema: &'a RegistrySchema,
    collection: &str,
    field: &str,
) -> Option<(&'a RegistryRelation, bool)> {
    // (relation, is_many_to_one_side)
    for relation in &schema.relations {
        if relation.collection == collection && relation.field == field {
            return Some((relation, true));
        }
        if relation.related_collection == collection && relation.one_field.as_deref() == Some(field)
        {
            return Some((relation, false));
        }
    }
    None
}

/// Does this payload carry a nested relational write (or a malformed
/// relational shape that must refuse typed instead of dropping)?
pub fn has_nested(schema: &RegistrySchema, collection: &str, payload: &Map<String, Value>) -> bool {
    payload.iter().any(
        |(field, value)| match relation_for(schema, collection, field) {
            Some((_, true)) => value.is_object() || value.is_array(),
            Some((_, false)) => !value.is_null(),
            None => false,
        },
    )
}

fn split_payload(
    schema: &RegistrySchema,
    collection: &str,
    payload: &Map<String, Value>,
    admin: bool,
) -> Split {
    let meta = schema.collection(collection);
    let mut scalar = Map::new();
    let mut nested = Vec::new();
    let mut gate_keys = Vec::new();
    for (field, value) in payload {
        if let Some((relation, many_to_one)) = relation_for(schema, collection, field) {
            if many_to_one {
                gate_keys.push(field.clone());
            }
            if many_to_one {
                if value.is_object() || value.is_array() {
                    nested.push(NestedEntry::ManyToOne {
                        field: field.clone(),
                        related: relation.related_collection.clone(),
                        value: value.clone(),
                    });
                } else {
                    scalar.insert(field.clone(), value.clone());
                }
            } else {
                nested.push(NestedEntry::OneToMany {
                    child: relation.collection.clone(),
                    fk_field: relation.field.clone(),
                    junction: relation.junction_field.is_some()
                        || relation
                            .meta
                            .get("junction_field")
                            .is_some_and(|v| !v.is_null()),
                    value: value.clone(),
                });
            }
            continue;
        }
        let known_scalar = meta
            .and_then(|meta| meta.fields.get(field))
            .is_some_and(|column| !column.alias);
        if admin && !known_scalar {
            // Oracle: admin unknown/alias keys drop silently.
            continue;
        }
        gate_keys.push(field.clone());
        scalar.insert(field.clone(), value.clone());
    }
    Split {
        scalar,
        nested,
        gate_keys,
    }
}

fn invalid(reason: &str) -> DirectusError {
    DirectusError::InvalidPayload {
        reason: reason.to_owned(),
    }
}

fn meta_of<'a>(
    schema: &'a RegistrySchema,
    collection: &str,
) -> Result<&'a RegistryCollection, DirectusError> {
    schema
        .collection(collection)
        .ok_or(DirectusError::Forbidden { reason: None })
}

fn assert_writable_collection(
    schema: &RegistrySchema,
    collection: &str,
) -> Result<(), DirectusError> {
    let meta = meta_of(schema, collection)?;
    if directus_schema::system_data::is_system_collection(collection) {
        return Err(DirectusError::Forbidden { reason: None });
    }
    if meta.status == "archived" {
        return Err(DirectusError::CollectionInactive {
            collection: collection.to_owned(),
        });
    }
    Ok(())
}

/// Decide create/update/link for a nested object against its pk.
fn node_mode(meta: &RegistryCollection, payload: &Map<String, Value>) -> Mode {
    if payload.contains_key(&meta.primary) {
        if payload.len() == 1 {
            Mode::Link
        } else {
            Mode::Update
        }
    } else {
        Mode::Create
    }
}

struct Ctx<'a> {
    state: &'a AppState,
    schema: &'a RegistrySchema,
    accountability: &'a Accountability,
    rows: std::sync::atomic::AtomicUsize,
}

impl Ctx<'_> {
    fn count_row(&self) -> Result<(), DirectusError> {
        let rows = self.rows.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        if rows > MAX_NESTED_ROWS {
            return Err(invalid("Nested payload exceeds the row limit"));
        }
        Ok(())
    }
}

/// Existence probe for link targets (pool read; FK constraint is the
/// in-transaction backstop).
async fn row_exists(ctx: &Ctx<'_>, collection: &str, key: &str) -> Result<bool, DirectusError> {
    let meta = meta_of(ctx.schema, collection)?;
    let mut sql = Sql::empty();
    sql.push_raw("SELECT ");
    sql.push_raw(&ctx.state.db.dialect().quote_identifier(&meta.primary));
    sql.push_raw(" FROM ");
    sql.push_raw(&ctx.state.db.dialect().quote_identifier(collection));
    sql.push_raw(" WHERE ");
    sql.push_raw(&ctx.state.db.dialect().quote_identifier(&meta.primary));
    sql.push_raw(" = ");
    push_key_bind(&mut sql, ctx.state.db.dialect(), meta, key);
    let rows = ctx
        .state
        .db
        .fetch_rows(&sql)
        .await
        .map_err(translate_db_error)?;
    Ok(!rows.is_empty())
}

fn push_key_bind(sql: &mut Sql, dialect: Dialect, meta: &RegistryCollection, key: &str) {
    let pk_type = meta
        .fields
        .get(&meta.primary)
        .map(|field| field.r#type.as_str())
        .unwrap_or_default();
    match pk_type {
        "integer" | "bigInteger" => {
            sql.push_bind(Value::from(key.parse::<i64>().unwrap_or_default()));
        }
        "uuid" => {
            sql.push_bind(Value::String(key.to_owned()));
            sql.push_raw(&directus_db::cast_suffix(dialect, "uuid"));
        }
        _ => sql.push_bind(Value::String(key.to_owned())),
    }
}

fn push_value_bind(
    sql: &mut Sql,
    dialect: Dialect,
    column: &directus_schema::RegistryField,
    value: &Value,
) {
    let bound = match value {
        Value::Array(_) | Value::Object(_) if column.r#type != "json" => {
            Value::String(value.to_string())
        }
        // Parent keys ride as strings; integer columns on Postgres
        // refuse text binds (sqlite affinity masked this).
        Value::String(text) if matches!(column.r#type.as_str(), "integer" | "bigInteger") => text
            .parse::<i64>()
            .map(Value::from)
            .unwrap_or_else(|_| value.clone()),
        Value::String(text) if matches!(column.r#type.as_str(), "float" | "decimal") => text
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .unwrap_or_else(|| value.clone()),
        other => other.clone(),
    };
    sql.push_bind(bound);
    if column.r#type == "uuid" {
        sql.push_raw(&directus_db::cast_suffix(dialect, "uuid"));
    }
}

/// Nested node mode by pk presence AND existence (oracle upsert):
/// pk + fields on a missing row creates it; on an existing row it
/// updates. Pk-only links (creating when missing, in preflight).
async fn resolve_mode(
    ctx: &Ctx<'_>,
    collection: &str,
    meta: &RegistryCollection,
    object: &Map<String, Value>,
) -> Result<Mode, DirectusError> {
    let mode = node_mode(meta, object);
    if mode == Mode::Update {
        let key = object
            .get(&meta.primary)
            .and_then(key_to_string)
            .ok_or_else(|| invalid("No data was provided"))?;
        if !row_exists(ctx, collection, &key).await? {
            return Ok(Mode::Create);
        }
    }
    Ok(mode)
}

/// Preflight one node: shape, gate, validation, visibility, recursion.
/// Nothing is written here; a refusal anywhere refuses the whole tree
/// before the writer gate is taken.
fn preflight<'a>(
    ctx: &'a Ctx<'a>,
    collection: &'a str,
    payload: &'a Map<String, Value>,
    mode: Mode,
    depth: usize,
    forced_fk: Option<&'a str>,
) -> BoxFut<'a, Result<(), DirectusError>> {
    Box::pin(async move {
        if depth > MAX_DEPTH {
            return Err(invalid("Nested payload exceeds the depth limit"));
        }
        ctx.count_row()?;
        assert_writable_collection(ctx.schema, collection)?;
        let meta = meta_of(ctx.schema, collection)?;
        let split = split_payload(ctx.schema, collection, payload, ctx.accountability.admin);

        if mode == Mode::Link {
            // Link-only: existence (+ child-fk update gate for o2m).
            let key = payload
                .get(&meta.primary)
                .and_then(key_to_string)
                .ok_or_else(|| invalid("No data was provided"))?;
            if let Some(fk_field) = forced_fk {
                let gate_payload: Map<String, Value> =
                    [(fk_field.to_owned(), Value::Null)].into_iter().collect();
                let outcome = run_gate(
                    ctx.state,
                    ctx.schema,
                    collection,
                    ctx.accountability,
                    UPDATE_ACTION,
                    &create_gate_query(&gate_payload),
                )
                .await?;
                if assert_write_row_visible(ctx.state, ctx.schema, collection, &key, outcome.rows)
                    .await
                    .is_err()
                {
                    if row_exists(ctx, collection, &key).await? {
                        // Exists but outside the update filter: refuse.
                        return Err(DirectusError::Forbidden {
                            reason: Some(format!(
                                "You don't have permission to perform \"update\" for collection \"{collection}\" or it does not exist."
                            )),
                        });
                    }
                    // Missing child pk-only: oracle upsert-creates it.
                    let gate_payload: Map<String, Value> =
                        [(meta.primary.clone(), Value::Null)].into_iter().collect();
                    run_gate(
                        ctx.state,
                        ctx.schema,
                        collection,
                        ctx.accountability,
                        CREATE_ACTION,
                        &create_gate_query(&gate_payload),
                    )
                    .await?;
                }
            } else if !row_exists(ctx, collection, &key).await? {
                // Oracle: pk-only nested object for a missing row
                // CREATES it (upsert), it does not refuse. Gate as a
                // create on the related collection.
                let gate_payload: Map<String, Value> =
                    [(meta.primary.clone(), Value::Null)].into_iter().collect();
                run_gate(
                    ctx.state,
                    ctx.schema,
                    collection,
                    ctx.accountability,
                    CREATE_ACTION,
                    &create_gate_query(&gate_payload),
                )
                .await?;
            }
            return Ok(());
        }

        let action = if mode == Mode::Create {
            CREATE_ACTION
        } else {
            UPDATE_ACTION
        };
        let gate_payload: Map<String, Value> = split
            .gate_keys
            .iter()
            .map(|key| (key.clone(), Value::Null))
            .collect();
        let outcome = run_gate(
            ctx.state,
            ctx.schema,
            collection,
            ctx.accountability,
            action,
            &create_gate_query(&gate_payload),
        )
        .await?;

        // Validation filters over scalar payload (create) or merged
        // row (update); nested keys are not scalar validation inputs.
        let validation_target = if mode == Mode::Update {
            let key = payload
                .get(&meta.primary)
                .and_then(key_to_string)
                .ok_or_else(|| invalid("No data was provided"))?;
            let existing = assert_write_row_visible(
                ctx.state,
                ctx.schema,
                collection,
                &key,
                outcome.rows.clone(),
            )
            .await
            .map_err(|_| {
                let fields = split
                    .gate_keys
                    .iter()
                    .filter(|field| *field != &meta.primary)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                DirectusError::Forbidden {
                    reason: Some(format!(
                        "You don't have permissions to perform \"update\" for the field(s) \"{fields}\" in collection \"{collection}\" or it does not exist."
                    )),
                }
            })?;
            let mut merged = existing.as_object().cloned().unwrap_or_default();
            for (field, value) in &split.scalar {
                merged.insert(field.clone(), value.clone());
            }
            merged
        } else {
            split.scalar.clone()
        };
        for row in &outcome.rows {
            if let Some(validation) = &row.validation
                && !validation.is_null()
            {
                enforce_validation_filter(validation, &validation_target)?;
            }
        }

        for entry in &split.nested {
            preflight_entry(ctx, entry, depth).await?;
        }
        Ok(())
    })
}

/// O2m payload forms (oracle): array of items, or the update
/// structure object `{create: [...], update: [...], delete: [...]}`.
/// Returns (items, delete_keys). Anything else refuses with the
/// fork's exact structure message.
fn o2m_parts(value: &Value) -> Result<(Vec<Value>, Vec<Value>), DirectusError> {
    match value {
        Value::Array(items) => Ok((items.clone(), Vec::new())),
        Value::Object(map) => {
            let mut items = Vec::new();
            let mut deletes = Vec::new();
            for (key, part) in map {
                let Value::Array(rows) = part else {
                    return Err(invalid(
                        "Invalid one-to-many update structure: \"value\" must be of type object",
                    ));
                };
                match key.as_str() {
                    "create" | "update" => items.extend(rows.iter().cloned()),
                    "delete" => deletes.extend(rows.iter().cloned()),
                    _ => {
                        return Err(invalid(
                            "Invalid one-to-many update structure: \"value\" must be of type object",
                        ));
                    }
                }
            }
            Ok((items, deletes))
        }
        _ => Err(invalid(
            "Invalid one-to-many update structure: \"value\" must be of type object",
        )),
    }
}

fn preflight_entry<'a>(
    ctx: &'a Ctx<'a>,
    entry: &'a NestedEntry,
    depth: usize,
) -> BoxFut<'a, Result<(), DirectusError>> {
    Box::pin(async move {
        match entry {
            NestedEntry::ManyToOne { related, value, .. } => {
                let Value::Object(object) = value else {
                    return Err(invalid("Invalid relational payload"));
                };
                if object.is_empty() {
                    return Err(invalid("Invalid relational payload"));
                }
                let meta = meta_of(ctx.schema, related)?;
                let mode = resolve_mode(ctx, related, meta, object).await?;
                preflight(ctx, related, object, mode, depth + 1, None).await
            }
            NestedEntry::OneToMany {
                child,
                fk_field,
                junction,
                value,
                ..
            } => {
                if *junction {
                    return Err(DirectusError::NotImplemented);
                }
                let (items, deletes) = o2m_parts(value)?;
                let meta = meta_of(ctx.schema, child)?;
                let mut seen = BTreeSet::new();
                for item in &items {
                    let Value::Object(object) = item else {
                        return Err(invalid("Invalid relational payload"));
                    };
                    if object.is_empty() {
                        return Err(invalid("Invalid relational payload"));
                    }
                    if let Some(key) = object.get(&meta.primary).and_then(key_to_string)
                        && !seen.insert(key)
                    {
                        return Err(invalid("Duplicate nested item"));
                    }
                    let mode = resolve_mode(ctx, child, meta, object).await?;
                    preflight(ctx, child, object, mode, depth + 1, Some(fk_field)).await?;
                }
                for delete in &deletes {
                    ctx.count_row()?;
                    let key = match delete {
                        Value::Object(object) => object
                            .get(&meta.primary)
                            .and_then(key_to_string)
                            .ok_or_else(|| invalid("Invalid relational payload"))?,
                        other => key_to_string(other)
                            .ok_or_else(|| invalid("Invalid relational payload"))?,
                    };
                    let outcome = run_gate(
                        ctx.state,
                        ctx.schema,
                        child,
                        ctx.accountability,
                        crate::items::DELETE_ACTION,
                        &create_gate_query(&Map::new()),
                    )
                    .await?;
                    assert_write_row_visible(ctx.state, ctx.schema, child, &key, outcome.rows)
                        .await
                        .map_err(|_| DirectusError::Forbidden {
                            reason: Some(format!(
                                "You don't have permission to perform \"delete\" for collection \"{child}\" or it does not exist."
                            )),
                        })?;
                }
                Ok(())
            }
        }
    })
}

/// Execute one node inside the open transaction; returns its key.
fn execute<'a>(
    ctx: &'a Ctx<'a>,
    tx: &'a mut Transaction<'_>,
    collection: &'a str,
    payload: &'a Map<String, Value>,
    mode: Mode,
    depth: usize,
    forced_fk: Option<(&'a str, Value)>,
) -> BoxFut<'a, Result<Value, DirectusError>> {
    Box::pin(async move {
        let meta = meta_of(ctx.schema, collection)?;
        let dialect = ctx.state.db.dialect();
        let split = split_payload(ctx.schema, collection, payload, ctx.accountability.admin);
        let mut scalar = split.scalar.clone();
        if let Some((fk_field, fk_value)) = &forced_fk {
            scalar.insert((*fk_field).to_owned(), fk_value.clone());
        }

        if mode == Mode::Link {
            let key = payload
                .get(&meta.primary)
                .cloned()
                .ok_or_else(|| invalid("No data was provided"))?;
            // Oracle upsert: missing pk-only target is created.
            let mut probe = Sql::empty();
            probe.push_raw("SELECT ");
            probe.push_raw(&dialect.quote_identifier(&meta.primary));
            probe.push_raw(" FROM ");
            probe.push_raw(&dialect.quote_identifier(collection));
            probe.push_raw(" WHERE ");
            probe.push_raw(&dialect.quote_identifier(&meta.primary));
            probe.push_raw(" = ");
            push_key_bind(
                &mut probe,
                dialect,
                meta,
                &key_to_string(&key).unwrap_or_default(),
            );
            let existing = tx.fetch_rows(&probe).await.map_err(translate_db_error)?;
            if existing.is_empty() {
                let mut insert_scalar = scalar.clone();
                insert_scalar.insert(meta.primary.clone(), key.clone());
                insert_row(ctx, tx, collection, &mut insert_scalar).await?;
            } else if forced_fk.is_some() {
                // o2m link: rewrite the child fk to the parent.
                let statement = update_statement(ctx, collection, &key, &scalar)?;
                tx.execute(&statement).await.map_err(translate_db_error)?;
            }
            return Ok(key);
        }

        // m2o first: the fk value must exist before this row writes.
        let mut o2m_entries = Vec::new();
        for entry in &split.nested {
            match entry {
                NestedEntry::ManyToOne {
                    field,
                    related,
                    value,
                } => {
                    let Value::Object(object) = value else {
                        return Err(invalid("Invalid relational payload"));
                    };
                    let related_meta = meta_of(ctx.schema, related)?;
                    let related_mode = node_mode(related_meta, object);
                    let key =
                        execute(ctx, tx, related, object, related_mode, depth + 1, None).await?;
                    scalar.insert(field.clone(), key);
                }
                NestedEntry::OneToMany { .. } => o2m_entries.push(entry),
            }
        }

        // Nested upsert re-check inside the transaction: update-mode
        // node whose row is absent inserts instead.
        let mode = if mode == Mode::Update && depth > 0 {
            let key_text = payload
                .get(&meta.primary)
                .and_then(key_to_string)
                .unwrap_or_default();
            let mut probe = Sql::empty();
            probe.push_raw("SELECT ");
            probe.push_raw(&dialect.quote_identifier(&meta.primary));
            probe.push_raw(" FROM ");
            probe.push_raw(&dialect.quote_identifier(collection));
            probe.push_raw(" WHERE ");
            probe.push_raw(&dialect.quote_identifier(&meta.primary));
            probe.push_raw(" = ");
            push_key_bind(&mut probe, dialect, meta, &key_text);
            if tx
                .fetch_rows(&probe)
                .await
                .map_err(translate_db_error)?
                .is_empty()
            {
                Mode::Create
            } else {
                Mode::Update
            }
        } else {
            mode
        };
        let key = if mode == Mode::Create {
            insert_row(ctx, tx, collection, &mut scalar).await?
        } else {
            let key = payload
                .get(&meta.primary)
                .cloned()
                .ok_or_else(|| invalid("No data was provided"))?;
            let writable: Map<String, Value> = scalar
                .iter()
                .filter(|(field, _)| *field != &meta.primary)
                .map(|(field, value)| (field.clone(), value.clone()))
                .collect();
            if !writable.is_empty() {
                let statement = update_statement(ctx, collection, &key, &writable)?;
                tx.execute(&statement).await.map_err(translate_db_error)?;
            }
            key
        };

        for entry in o2m_entries {
            let NestedEntry::OneToMany {
                child,
                fk_field,
                value,
                ..
            } = entry
            else {
                continue;
            };
            let (items, deletes) = o2m_parts(value)?;
            let child_meta = meta_of(ctx.schema, child)?;
            let mut kept_keys: Vec<Value> = Vec::new();
            for item in &items {
                let Value::Object(object) = item else {
                    return Err(invalid("Invalid relational payload"));
                };
                let child_mode = node_mode(child_meta, object);
                let child_key = execute(
                    ctx,
                    tx,
                    child,
                    object,
                    child_mode,
                    depth + 1,
                    Some((fk_field.as_str(), key.clone())),
                )
                .await?;
                kept_keys.push(child_key);
            }
            for delete in &deletes {
                let delete_key = match delete {
                    Value::Object(object) => object
                        .get(&child_meta.primary)
                        .cloned()
                        .ok_or_else(|| invalid("Invalid relational payload"))?,
                    other => other.clone(),
                };
                let mut statement = Sql::empty();
                statement.push_raw("DELETE FROM ");
                statement.push_raw(&dialect.quote_identifier(child));
                statement.push_raw(" WHERE ");
                statement.push_raw(&dialect.quote_identifier(&child_meta.primary));
                statement.push_raw(" = ");
                push_key_bind(
                    &mut statement,
                    dialect,
                    child_meta,
                    &key_to_string(&delete_key).unwrap_or_default(),
                );
                // Oracle: structure delete only removes children
                // currently linked to this parent.
                statement.push_raw(" AND ");
                statement.push_raw(&dialect.quote_identifier(fk_field));
                statement.push_raw(" = ");
                if let Some(column) = child_meta.fields.get(fk_field) {
                    push_value_bind(&mut statement, dialect, column, &key);
                } else {
                    statement.push_bind(key.clone());
                }
                tx.execute(&statement).await.map_err(translate_db_error)?;
                kept_keys.push(delete_key);
            }
            if mode == Mode::Update {
                unlink_omitted(ctx, tx, child, fk_field, &key, &kept_keys).await?;
            }
        }
        let _ = dialect;
        Ok(key)
    })
}

/// Omitted o2m children on update: fk set NULL (oracle-probed).
async fn unlink_omitted(
    ctx: &Ctx<'_>,
    tx: &mut Transaction<'_>,
    child: &str,
    fk_field: &str,
    parent_key: &Value,
    kept_keys: &[Value],
) -> Result<(), DirectusError> {
    let child_meta = meta_of(ctx.schema, child)?;
    let dialect = ctx.state.db.dialect();
    let mut sql = Sql::empty();
    sql.push_raw("UPDATE ");
    sql.push_raw(&dialect.quote_identifier(child));
    sql.push_raw(" SET ");
    sql.push_raw(&dialect.quote_identifier(fk_field));
    sql.push_raw(" = NULL WHERE ");
    sql.push_raw(&dialect.quote_identifier(fk_field));
    sql.push_raw(" = ");
    let parent_text = key_to_string(parent_key).unwrap_or_default();
    // Bind through the fk column type where known.
    if let Some(column) = child_meta.fields.get(fk_field) {
        push_value_bind(&mut sql, dialect, column, parent_key);
    } else {
        sql.push_bind(Value::String(parent_text));
    }
    if !kept_keys.is_empty() {
        sql.push_raw(" AND ");
        sql.push_raw(&dialect.quote_identifier(&child_meta.primary));
        sql.push_raw(" NOT IN (");
        for (index, kept) in kept_keys.iter().enumerate() {
            if index > 0 {
                sql.push_raw(", ");
            }
            let kept_text = key_to_string(kept).unwrap_or_default();
            push_key_bind(&mut sql, dialect, child_meta, &kept_text);
        }
        sql.push_raw(")");
    }
    tx.execute(&sql).await.map_err(translate_db_error)
}

fn update_statement(
    ctx: &Ctx<'_>,
    collection: &str,
    key: &Value,
    scalar: &Map<String, Value>,
) -> Result<Sql, DirectusError> {
    let meta = meta_of(ctx.schema, collection)?;
    let dialect = ctx.state.db.dialect();
    let mut sql = Sql::empty();
    sql.push_raw("UPDATE ");
    sql.push_raw(&dialect.quote_identifier(collection));
    sql.push_raw(" SET ");
    let mut first = true;
    for (field, value) in scalar {
        if field == &meta.primary {
            continue;
        }
        let Some(column) = meta.fields.get(field).filter(|column| !column.alias) else {
            return Err(DirectusError::Forbidden {
                reason: Some(format!(
                    "You don't have permission to access field \"{field}\" in collection \"{collection}\" or it does not exist. Queried in root."
                )),
            });
        };
        if !first {
            sql.push_raw(", ");
        }
        first = false;
        sql.push_raw(&dialect.quote_identifier(field));
        sql.push_raw(" = ");
        push_value_bind(&mut sql, dialect, column, value);
    }
    if first {
        return Err(invalid("No fields were provided"));
    }
    sql.push_raw(" WHERE ");
    sql.push_raw(&dialect.quote_identifier(&meta.primary));
    sql.push_raw(" = ");
    push_key_bind(
        &mut sql,
        dialect,
        meta,
        &key_to_string(key).unwrap_or_default(),
    );
    Ok(sql)
}

async fn insert_row(
    ctx: &Ctx<'_>,
    tx: &mut Transaction<'_>,
    collection: &str,
    scalar: &mut Map<String, Value>,
) -> Result<Value, DirectusError> {
    let meta = meta_of(ctx.schema, collection)?;
    let dialect = ctx.state.db.dialect();
    // Uuid pks generate app-side when absent (fork posture).
    if !scalar.contains_key(&meta.primary)
        && meta
            .fields
            .get(&meta.primary)
            .is_some_and(|column| column.r#type == "uuid")
    {
        scalar.insert(
            meta.primary.clone(),
            Value::String(uuid::Uuid::new_v4().to_string()),
        );
    }
    if scalar.is_empty() {
        return Err(invalid("No fields were provided"));
    }
    let mut sql = Sql::empty();
    sql.push_raw("INSERT INTO ");
    sql.push_raw(&dialect.quote_identifier(collection));
    sql.push_raw(" (");
    let mut placeholders = Sql::empty();
    let mut first = true;
    for (field, value) in scalar.iter() {
        let Some(column) = meta.fields.get(field).filter(|column| !column.alias) else {
            return Err(DirectusError::Forbidden {
                reason: Some(format!(
                    "You don't have permission to access field \"{field}\" in collection \"{collection}\" or it does not exist. Queried in root."
                )),
            });
        };
        if !first {
            sql.push_raw(", ");
            placeholders.push_raw(", ");
        }
        first = false;
        sql.push_raw(&dialect.quote_identifier(field));
        push_value_bind(&mut placeholders, dialect, column, value);
    }
    sql.push_raw(") VALUES (");
    sql.push_fragment(&placeholders);
    sql.push_raw(")");

    if let Some(key) = scalar.get(&meta.primary) {
        tx.execute(&sql).await.map_err(translate_db_error)?;
        return Ok(key.clone());
    }
    // Generated key: RETURNING where the dialect serves it.
    match dialect {
        Dialect::Postgres | Dialect::Sqlite => {
            sql.push_raw(" RETURNING ");
            sql.push_raw(&dialect.quote_identifier(&meta.primary));
            let rows = tx.fetch_rows(&sql).await.map_err(translate_db_error)?;
            rows.first()
                .and_then(|row| row.get(&meta.primary))
                .cloned()
                .ok_or(DirectusError::Internal)
        }
        _ => {
            tx.execute(&sql).await.map_err(translate_db_error)?;
            let mut select = Sql::empty();
            select.push_raw("SELECT MAX(");
            select.push_raw(&dialect.quote_identifier(&meta.primary));
            select.push_raw(") AS pk FROM ");
            select.push_raw(&dialect.quote_identifier(collection));
            let rows = tx.fetch_rows(&select).await.map_err(translate_db_error)?;
            rows.first()
                .and_then(|row| row.get("pk"))
                .cloned()
                .ok_or(DirectusError::Internal)
        }
    }
}

/// Create root with nested payload; returns the read-back root row.
pub async fn create_root(
    state: &AppState,
    schema: &RegistrySchema,
    collection: &str,
    payload: &Map<String, Value>,
    accountability: &Accountability,
) -> Result<Value, DirectusError> {
    let ctx = Ctx {
        state,
        schema,
        accountability,
        rows: std::sync::atomic::AtomicUsize::new(0),
    };
    preflight(&ctx, collection, payload, Mode::Create, 0, None).await?;
    let _writer_permit = acquire_item_writer().await?;
    let mut tx = state
        .db
        .begin_transaction()
        .await
        .map_err(translate_db_error)?;
    let key = match execute(&ctx, &mut tx, collection, payload, Mode::Create, 0, None).await {
        Ok(key) => key,
        Err(error) => {
            tx.rollback().await;
            return Err(error);
        }
    };
    tx.commit().await.map_err(translate_db_error)?;
    let engine = directus_query::engine::Engine {
        db: &state.db,
        schema,
        gate_rows: Vec::new(),
    };
    engine
        .read_back_by_key(collection, &key_to_string(&key).unwrap_or_default())
        .await
}

/// Update root with nested payload. `Ok(false)` = admin missing-row
/// silent no-op (oracle updateOne posture; nested tree not applied).
pub async fn update_root(
    state: &AppState,
    schema: &RegistrySchema,
    collection: &str,
    key: &str,
    payload: &Map<String, Value>,
    accountability: &Accountability,
) -> Result<bool, DirectusError> {
    let meta = meta_of(schema, collection)?;
    let mut rooted = payload.clone();
    rooted.insert(meta.primary.clone(), Value::String(key.to_owned()));
    // Admin missing row: silent 204, tree untouched.
    if accountability.admin && !row_exists_simple(state, schema, collection, key).await? {
        return Ok(false);
    }
    let ctx = Ctx {
        state,
        schema,
        accountability,
        rows: std::sync::atomic::AtomicUsize::new(0),
    };
    preflight(&ctx, collection, &rooted, Mode::Update, 0, None).await?;
    let _writer_permit = acquire_item_writer().await?;
    let mut tx = state
        .db
        .begin_transaction()
        .await
        .map_err(translate_db_error)?;
    if let Err(error) = execute(&ctx, &mut tx, collection, &rooted, Mode::Update, 0, None).await {
        tx.rollback().await;
        return Err(error);
    }
    tx.commit().await.map_err(translate_db_error)?;
    Ok(true)
}

async fn row_exists_simple(
    state: &AppState,
    schema: &RegistrySchema,
    collection: &str,
    key: &str,
) -> Result<bool, DirectusError> {
    let ctx = Ctx {
        state,
        schema,
        accountability: &Accountability {
            user: None,
            role: None,
            roles: Vec::new(),
            admin: true,
            app: false,
            ip: String::new(),
            session: None,
            share: None,
        },
        rows: std::sync::atomic::AtomicUsize::new(0),
    };
    row_exists(&ctx, collection, key).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use directus_schema::{RegistryCollection, RegistryField, RegistryRelation};
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    fn field(name: &str, alias: bool) -> RegistryField {
        RegistryField {
            field: name.to_owned(),
            r#type: "string".to_owned(),
            db_type: None,
            default_value: Value::Null,
            nullable: true,
            generated: false,
            special: Vec::new(),
            alias,
            searchable: true,
        }
    }

    fn schema() -> RegistrySchema {
        let mut authors = BTreeMap::new();
        authors.insert("id".to_owned(), field("id", false));
        authors.insert("name".to_owned(), field("name", false));
        authors.insert("posts".to_owned(), field("posts", true));
        let mut posts = BTreeMap::new();
        posts.insert("id".to_owned(), field("id", false));
        posts.insert("title".to_owned(), field("title", false));
        posts.insert("author".to_owned(), field("author", false));
        let collection = |name: &str, fields: BTreeMap<String, RegistryField>| {
            Arc::new(RegistryCollection {
                collection: name.to_owned(),
                primary: "id".to_owned(),
                singleton: false,
                note: Value::Null,
                sort_field: None,
                accountability: "all".to_owned(),
                status: "active".to_owned(),
                field_order: fields.keys().cloned().collect(),
                fields,
            })
        };
        RegistrySchema {
            collections: [
                ("authors".to_owned(), collection("authors", authors)),
                ("posts".to_owned(), collection("posts", posts)),
            ]
            .into_iter()
            .collect(),
            relations: vec![RegistryRelation {
                collection: "posts".to_owned(),
                field: "author".to_owned(),
                related_collection: "authors".to_owned(),
                one_field: Some("posts".to_owned()),
                junction_field: None,
                meta: Map::new(),
            }],
        }
    }

    #[test]
    fn has_nested_detects_m2o_object_and_o2m_array_not_scalar_fk() {
        let schema = schema();
        let scalar: Map<String, Value> =
            serde_json::from_value(json!({"title": "t", "author": 3})).unwrap_or_default();
        assert!(!has_nested(&schema, "posts", &scalar));
        let nested: Map<String, Value> =
            serde_json::from_value(json!({"author": {"name": "Ada"}})).unwrap_or_default();
        assert!(has_nested(&schema, "posts", &nested));
        let o2m: Map<String, Value> =
            serde_json::from_value(json!({"posts": [{"title": "t"}]})).unwrap_or_default();
        assert!(has_nested(&schema, "authors", &o2m));
        let bad: Map<String, Value> =
            serde_json::from_value(json!({"posts": "nope"})).unwrap_or_default();
        assert!(has_nested(&schema, "authors", &bad));
    }

    #[test]
    fn split_strips_admin_unknown_keeps_nested() {
        let schema = schema();
        let payload: Map<String, Value> =
            serde_json::from_value(json!({"name": "Ada", "nope": 1, "posts": []}))
                .unwrap_or_default();
        let split = split_payload(&schema, "authors", &payload, true);
        assert_eq!(split.scalar.len(), 1);
        assert_eq!(split.nested.len(), 1);
        assert!(!split.gate_keys.iter().any(|key| key == "nope"));
    }

    #[test]
    fn node_mode_by_pk_presence() {
        let schema = schema();
        let meta = schema.collection("authors").expect("authors");
        let create: Map<String, Value> =
            serde_json::from_value(json!({"name": "Ada"})).unwrap_or_default();
        let link: Map<String, Value> = serde_json::from_value(json!({"id": 3})).unwrap_or_default();
        let update: Map<String, Value> =
            serde_json::from_value(json!({"id": 3, "name": "Ada"})).unwrap_or_default();
        assert_eq!(node_mode(meta, &create), Mode::Create);
        assert_eq!(node_mode(meta, &link), Mode::Link);
        assert_eq!(node_mode(meta, &update), Mode::Update);
    }
}
