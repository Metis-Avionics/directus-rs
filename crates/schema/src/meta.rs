//! Readers of the `directus_*` metadata tables (fork: `SELECT *
//! FROM directus_*` inside `get-schema.ts` / the metadata services).
//!
//! These are *row* reads only — same DB, no re-derivation from code. Typed
//! slices keep the merge logic honest while the raw rows ride along for wire
//! fidelity (`RegistryRelation.meta`, envelope payloads).

use directus_db::{Db, DbError, Dialect, RowMap, SqlDialect, Transaction};
use serde_json::Value;

fn string(row: &RowMap, key: &str) -> String {
    row.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn optional_string(row: &RowMap, key: &str) -> Option<String> {
    row.get(key).and_then(Value::as_str).map(str::to_owned)
}

/// `directus_collections` row subset the registry overlays.
#[derive(Debug, Clone, PartialEq)]
pub struct CollectionRow {
    /// `directus_collections.collection`.
    pub collection: String,
    /// `singleton` after the fork's toBoolean pass.
    pub singleton: bool,
    /// `meta.note` (raw passthrough).
    pub note: Value,
    /// `meta.sort_field`, when set.
    pub sort_field: Option<String>,
    /// `meta.accountability`, when set.
    pub accountability: Option<String>,
    /// `meta.status`, when set.
    pub status: Option<String>,
    /// Full raw row (fork passes `collectionMeta` through `toBoolean` etc.).
    pub raw: RowMap,
}

/// `directus_fields` row subset.
#[derive(Debug, Clone, PartialEq)]
pub struct FieldRow {
    /// `directus_fields.collection`.
    pub collection: String,
    /// The field's name.
    pub field: String,
    /// `toArray(special)` — the fork splits on ','.
    pub special: Vec<String>,
    /// `searchable` after the fork's toBoolean pass.
    pub searchable: bool,
    /// Full raw row (fork passes `fieldMeta` through).
    pub raw: RowMap,
}

/// `directus_relations` row subset.
#[derive(Debug, Clone, PartialEq)]
pub struct RelationRow {
    /// The many-side collection (m2o holder or o2m link).
    pub many_collection: String,
    /// The many-side field.
    pub many_field: String,
    /// The one-side collection.
    pub one_collection: String,
    /// The o2m `one_field`, when the relation is named from the one side.
    pub one_field: Option<String>,
    /// The `junction_field` for m2m, when set.
    pub junction_field: Option<String>,
    /// Full raw row (key order preserved for fidelity).
    pub raw: RowMap,
}

/// Scoped variant of [`select_all`]: rows for the named collections only
/// (round-five scoped registry refresh — same rows, `WHERE collection IN
/// (…)` with bound names).
fn select_for_collections_sql(
    dialect: Dialect,
    table: &str,
    collections: &[String],
) -> directus_db::Sql {
    let quoted = dialect.quote_identifier(table);
    let placeholders = vec!["?"; collections.len()].join(", ");
    let mut sql = directus_db::Sql::raw(format!(
        "SELECT * FROM {quoted} WHERE collection IN ({placeholders})"
    ));
    sql.binds = collections.iter().cloned().map(Value::String).collect();
    sql
}

async fn select_for_collections(
    db: &Db,
    table: &str,
    collections: &[String],
) -> Result<Vec<RowMap>, DbError> {
    if collections.is_empty() {
        return Ok(Vec::new());
    }
    db.fetch_rows(&select_for_collections_sql(
        db.dialect(),
        table,
        collections,
    ))
    .await
}

/// [`select_for_collections`] inside a caller-pinned read scope
/// ([`Db::begin_read_scope`], round-six state-growth fix): one
/// connection for the whole registry refresh, at most one schema
/// reparse per create instead of one per slice.
async fn select_for_collections_in_scope(
    scope: &mut Transaction<'_>,
    dialect: Dialect,
    table: &str,
    collections: &[String],
) -> Result<Vec<RowMap>, DbError> {
    if collections.is_empty() {
        return Ok(Vec::new());
    }
    scope
        .fetch_rows(&select_for_collections_sql(dialect, table, collections))
        .await
}

async fn select_all(db: &Db, table: &str) -> Result<Vec<RowMap>, DbError> {
    // Identifiers quote per dialect: mysql reads double quotes as string
    // literals (knex's mysql2 dialect emits backticks), so the fork's
    // `SELECT * FROM directus_*` reads must lower per-dialect or mysql parses
    // `"directus_collections"` as a column expression.
    let quoted = db.dialect().quote_identifier(table);

    db.fetch_rows(&directus_db::Sql::raw(format!("SELECT * FROM {quoted}")))
        .await
}

fn collection_rows(rows: Vec<RowMap>) -> Vec<CollectionRow> {
    rows.into_iter()
        .map(|row| CollectionRow {
            collection: string(&row, "collection"),
            singleton: bool_value(row.get("singleton")),
            note: row.get("note").cloned().unwrap_or(Value::Null),
            sort_field: optional_string(&row, "sort_field"),
            accountability: optional_string(&row, "accountability"),
            status: optional_string(&row, "status"),
            raw: row,
        })
        .collect::<Vec<CollectionRow>>()
}

/// `SELECT * FROM directus_collections`.
pub async fn read_collections(db: &Db) -> Result<Vec<CollectionRow>, DbError> {
    Ok(collection_rows(
        select_all(db, "directus_collections").await?,
    ))
}

/// Scoped [`read_collections`] for the named collections.
pub async fn read_collections_for(
    db: &Db,
    collections: &[String],
) -> Result<Vec<CollectionRow>, DbError> {
    Ok(collection_rows(
        select_for_collections(db, "directus_collections", collections).await?,
    ))
}

fn field_rows(rows: Vec<RowMap>) -> Vec<FieldRow> {
    rows.into_iter()
        .map(|row| {
            let special_raw = row.get("special").and_then(Value::as_str).unwrap_or("");
            let special: Vec<String> = if special_raw.is_empty() {
                Vec::new()
            } else {
                special_raw.split(',').map(str::to_owned).collect()
            };
            FieldRow {
                collection: string(&row, "collection"),
                field: string(&row, "field"),
                special,
                searchable: bool_value(row.get("searchable")),
                raw: row,
            }
        })
        .filter(|row| !row.special.iter().any(|marker| marker == "no-data"))
        .collect::<Vec<FieldRow>>()
}

/// `SELECT * FROM directus_fields` (fork filters `no-data` specials before use).
pub async fn read_fields(db: &Db) -> Result<Vec<FieldRow>, DbError> {
    Ok(field_rows(select_all(db, "directus_fields").await?))
}

/// Scoped [`read_fields`] for the named collections.
pub async fn read_fields_for(db: &Db, collections: &[String]) -> Result<Vec<FieldRow>, DbError> {
    Ok(field_rows(
        select_for_collections(db, "directus_fields", collections).await?,
    ))
}

/// Scoped [`read_collections`] inside a caller-pinned read scope
/// (round-six state-growth fix; see `select_for_collections_in_scope`).
pub async fn read_collections_for_in_scope(
    scope: &mut Transaction<'_>,
    dialect: Dialect,
    collections: &[String],
) -> Result<Vec<CollectionRow>, DbError> {
    Ok(collection_rows(
        select_for_collections_in_scope(scope, dialect, "directus_collections", collections)
            .await?,
    ))
}

/// Scoped [`read_fields`] inside a caller-pinned read scope
/// (round-six state-growth fix; see `select_for_collections_in_scope`).
pub async fn read_fields_for_in_scope(
    scope: &mut Transaction<'_>,
    dialect: Dialect,
    collections: &[String],
) -> Result<Vec<FieldRow>, DbError> {
    Ok(field_rows(
        select_for_collections_in_scope(scope, dialect, "directus_fields", collections).await?,
    ))
}

/// `SELECT * FROM directus_relations`.
pub async fn read_relations(db: &Db) -> Result<Vec<RelationRow>, DbError> {
    let rows = select_all(db, "directus_relations").await?;

    Ok(rows
        .into_iter()
        .map(|row| RelationRow {
            many_collection: string(&row, "many_collection"),
            many_field: string(&row, "many_field"),
            one_collection: string(&row, "one_collection"),
            one_field: optional_string(&row, "one_field"),
            junction_field: optional_string(&row, "junction_field"),
            raw: row,
        })
        .collect::<Vec<RelationRow>>())
}

/// `toBoolean` port (`packages/utils`): numbers, booleans, common strings.
pub fn bool_value(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64() == Some(1),
        Some(Value::Null) | None => false,
        Some(Value::String(text)) => to_boolean_str(text),
        _ => false,
    }
}

fn to_boolean_str(value: &str) -> bool {
    // Case-insensitive/trimmed (fail-open hunt 2026-12-26):
    // "TRUE" must not read false for singleton/searchable.
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "on"
    )
}

/// `getDefaultValue` port (`api/src/utils/get-default-value.ts`) for the
/// introspected column + mapped type. SQLite reports raw SQL literals
/// (`''0''`-style) — surrounding quote pairs are stripped first.
pub fn default_value_for(column: &crate::introspect::DbColumn, field_type: &str) -> Value {
    let raw = match &column.default_value {
        Value::String(text) => Value::String(strip_sql_quote_literal(text)),
        other => other.clone(),
    };

    if raw.is_null() {
        return Value::Null;
    }

    if raw.as_str() == Some("0000-00-00 00:00:00") {
        return Value::Null;
    }

    match field_type {
        "bigInteger" | "integer" | "decimal" | "float" => match &raw {
            Value::Number(_) => raw.clone(),
            Value::String(text) => text
                .parse::<i64>()
                .map(|n| Value::Number(n.into()))
                .unwrap_or_else(|_| {
                    text.parse::<f64>()
                        .ok()
                        .and_then(serde_json::Number::from_f64)
                        .map(Value::Number)
                        .unwrap_or_else(|| raw.clone())
                }),
            _ => raw.clone(),
        },
        "boolean" => Value::Bool(
            bool_value(Some(&raw))
                || matches!(raw, Value::Bool(true))
                || matches!(raw, Value::Number(ref n) if n.as_i64() == Some(1)),
        ),
        _ => raw,
    }
}

fn strip_sql_quote_literal(value: &str) -> String {
    let trimmed = value.trim();

    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        return trimmed[1..trimmed.len() - 1].replace("''", "'");
    }

    trimmed.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn to_boolean_matches_the_fork_spread() {
        assert!(bool_value(Some(&json!(1))));
        assert!(bool_value(Some(&json!(true))));
        assert!(bool_value(Some(&json!("true"))));
        assert!(!bool_value(Some(&json!(0))));
        assert!(!bool_value(Some(&json!("false"))));
        assert!(!bool_value(Some(&json!(null))));
        assert!(!bool_value(None));
        assert!(!bool_value(Some(&json!("nope"))));
    }

    #[test]
    fn default_values_cast_per_type_like_the_fork() {
        let boolean_col = crate::introspect::DbColumn {
            name: "published".into(),
            data_type: "boolean".into(),
            not_null: false,
            default_value: json!("'0'"),
        };
        assert_eq!(
            default_value_for(&boolean_col, "boolean"),
            Value::Bool(false)
        );

        let numeric_col = crate::introspect::DbColumn {
            name: "views".into(),
            data_type: "INTEGER".into(),
            not_null: false,
            default_value: json!("10"),
        };
        assert_eq!(default_value_for(&numeric_col, "integer"), json!(10));

        let datetime_sentinel = crate::introspect::DbColumn {
            name: "x".into(),
            data_type: "datetime".into(),
            not_null: false,
            default_value: json!("0000-00-00 00:00:00"),
        };
        assert_eq!(
            default_value_for(&datetime_sentinel, "dateTime"),
            Value::Null
        );

        let plain_col = crate::introspect::DbColumn {
            name: "x".into(),
            data_type: "varchar(10)".into(),
            not_null: false,
            default_value: json!("'hi'"),
        };
        assert_eq!(default_value_for(&plain_col, "string"), json!("hi"));
    }
}
