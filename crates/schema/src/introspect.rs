//! Physical introspection — per-dialect readers of the SQL catalog.
//!
//! Fork source: `directus/schema` inspector over knex, consumed by
//! `api/src/utils/get-schema.ts` (`schemaInspector.overview()`). Only what the
//! registry merge needs is materialized: table name, ordered columns with raw
//! `data_type` spellings, nullability, default literal, and the primary key.

use directus_db::{Db, DbError};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub struct DbColumn {
    pub name: String,
    /// Raw dialect spelling (`varchar(255)`, `INTEGER`, `character varying`,
    /// `jsonb`, …) — the fork carries `column.data_type` through unchanged.
    pub data_type: String,
    pub not_null: bool,
    /// Raw default literal as the dialect reports it (`''0''`-style quoting
    /// normalized by [`crate::meta::default_value_for`]).
    pub default_value: Value,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DbTable {
    pub name: String,
    pub columns: Vec<DbColumn>,
    /// Single-column primary key; composite keys make the collection invalid
    /// upstream (the fork's inspector reports `primary` only for the single case).
    pub primary_key: Option<String>,
}

impl DbTable {
    pub fn primary_key(&self) -> Option<String> {
        self.primary_key.clone()
    }
}

/// `schemaOverview`-adjacent result: tables keyed by name.
#[derive(Debug, Clone, Default)]
pub struct DbIntrospection {
    pub tables: BTreeMap<String, DbTable>,
}

/// Introspect the physical database for a dialect.
pub async fn introspect(db: &Db) -> Result<DbIntrospection, DbError> {
    match db {
        Db::Sqlite(_) => introspect_sqlite(db).await,
        Db::Postgres(_) => introspect_postgres(db).await,
    }
}

// ── SQLite ────────────────────────────────────────────────────────────────────

async fn introspect_sqlite(db: &Db) -> Result<DbIntrospection, DbError> {
    let rows = db
        .fetch_rows(&directus_db::Sql::raw(
            "SELECT name FROM sqlite_master WHERE type IN ('table','view') ORDER BY name",
        ))
        .await?;

    let mut tables = BTreeMap::new();

    for row in rows {
        let Some(name) = row.get("name").and_then(Value::as_str) else {
            continue;
        };

        // SQLite internal tables (sqlite_*) are not collections in the fork.
        if name.starts_with("sqlite_") {
            continue;
        }

        let table = introspect_sqlite_table(db, name).await?;
        tables.insert(name.to_owned(), table);
    }

    Ok(DbIntrospection { tables })
}

async fn introspect_sqlite_table(db: &Db, table: &str) -> Result<DbTable, DbError> {
    // PRAGMA result: (cid, name, type, notnull, dflt_value, pk).
    let mut pragma = directus_db::Sql::raw("PRAGMA table_info(\"");
    pragma.text.push_str(&table.replace('"', "\"\""));
    pragma.text.push_str("\")");

    let rows = db.fetch_rows(&pragma).await?;

    let mut columns = Vec::new();
    let mut primary_key: Option<String> = None;

    for row in rows {
        let Some(column_name) = row.get("name").and_then(Value::as_str) else {
            continue;
        };

        let data_type = row
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();

        let not_null = row.get("notnull").and_then(Value::as_i64).unwrap_or(0) != 0;
        let default_value = row.get("dflt_value").cloned().unwrap_or(Value::Null);
        let pk = row.get("pk").and_then(Value::as_i64).unwrap_or(0);

        if pk > 0 && primary_key.is_none() {
            // First pk column wins (fork reports a single `primary`).
            primary_key = Some(column_name.to_owned());
        }

        columns.push(DbColumn {
            name: column_name.to_owned(),
            data_type,
            not_null,
            default_value,
        });
    }

    Ok(DbTable {
        name: table.to_owned(),
        columns,
        primary_key,
    })
}

// ── Postgres ─────────────────────────────────────────────────────────────────

async fn introspect_postgres(db: &Db) -> Result<DbIntrospection, DbError> {
    // Current-schema base tables + views; column spellings match the fork's
    // pg inspector (information_schema is the least-common-denominator source).
    let table_rows = db
        .fetch_rows(&directus_db::Sql::raw(
            "SELECT table_name FROM information_schema.tables \
             WHERE table_schema = current_schema() AND table_type IN ('BASE TABLE','VIEW') \
             ORDER BY table_name",
        ))
        .await?;

    let mut tables = BTreeMap::new();

    for row in table_rows {
        let Some(name) = row.get("table_name").and_then(Value::as_str) else {
            continue;
        };

        if name.starts_with("pg_") {
            continue;
        }

        let table = introspect_postgres_table(db, name).await?;
        tables.insert(name.to_owned(), table);
    }

    Ok(DbIntrospection { tables })
}

async fn introspect_postgres_table(db: &Db, table: &str) -> Result<DbTable, DbError> {
    let mut columns_query = directus_db::Sql::raw(
        "SELECT column_name, data_type, is_nullable, column_default FROM information_schema.columns WHERE table_name = ",
    );
    columns_query.push_bind(Value::String(table.to_owned()));
    columns_query.text.push_str(" ORDER BY ordinal_position");

    let rows = db.fetch_rows(&columns_query).await?;

    let mut columns = Vec::new();

    for row in rows {
        let Some(column_name) = row.get("column_name").and_then(Value::as_str) else {
            continue;
        };

        columns.push(DbColumn {
            name: column_name.to_owned(),
            data_type: row
                .get("data_type")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            not_null: row.get("is_nullable").and_then(Value::as_str) == Some("NO"),
            default_value: row.get("column_default").cloned().unwrap_or(Value::Null),
        });
    }

    // Primary key via the pg catalog.
    let mut pk_query = directus_db::Sql::raw(
        "SELECT a.attname FROM pg_index i \
         JOIN pg_class c ON c.oid = i.indrelid \
         JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = any(i.indkey) \
         WHERE i.indisprimary AND c.relname = ",
    );
    pk_query.push_bind(Value::String(table.to_owned()));
    pk_query.text.push_str(" LIMIT 1");

    let pk_rows = db.fetch_rows(&pk_query).await?;
    let primary_key = pk_rows
        .first()
        .and_then(|row| row.get("attname").and_then(Value::as_str))
        .map(str::to_owned);

    Ok(DbTable {
        name: table.to_owned(),
        columns,
        primary_key,
    })
}
