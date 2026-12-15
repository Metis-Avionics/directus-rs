//! Physical introspection — per-dialect readers of the SQL catalog.
//!
//! Fork source: `directus/schema` inspector over knex, consumed by
//! `api/src/utils/get-schema.ts` (`schemaInspector.overview()`). Only what the
//! registry merge needs is materialized: table name, ordered columns with raw
//! `data_type` spellings, nullability, default literal, and the primary key.
//!
//! **Column order is part of the fork's observable surface**: `*` expansion,
//! single-read defaults and create read-backs all emit keys in the inspector's
//! column order, and each dialect's inspector reads its catalog differently
//! (pg/sqlite keep definition order; MySQL 8/9's data dictionary returns
//! alphabetical — see `introspect_mysql` (private).

use directus_db::{Db, DbError};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
/// One physically introspected column (dialect-normalized by the module).
pub struct DbColumn {
    /// The column name, as the dialect reports it.
    pub name: String,
    /// Raw dialect spelling (`varchar(255)`, `INTEGER`, `character varying`,
    /// `jsonb`, …) — the fork carries `column.data_type` through unchanged.
    pub data_type: String,
    /// Whether the column is NOT NULL.
    pub not_null: bool,
    /// Raw default literal as the dialect reports it (`''0''`-style quoting
    /// normalized by [`crate::meta::default_value_for`]).
    pub default_value: Value,
}

#[derive(Debug, Clone, PartialEq)]
/// One physically introspected table: columns plus its single-column PK.
pub struct DbTable {
    /// The physical table name.
    pub name: String,
    /// The columns, in introspection order.
    pub columns: Vec<DbColumn>,
    /// Single-column primary key; composite keys make the collection invalid
    /// upstream (the fork's inspector reports `primary` only for the single case).
    pub primary_key: Option<String>,
}

impl DbTable {
    /// The single-column primary key, when the table has one.
    pub fn primary_key(&self) -> Option<String> {
        self.primary_key.clone()
    }
}

/// `schemaOverview`-adjacent result: tables keyed by name.
#[derive(Debug, Clone, Default)]
pub struct DbIntrospection {
    /// Tables keyed by name (alphabetical on every fixture table).
    pub tables: BTreeMap<String, DbTable>,
}

/// Introspect the physical database for a dialect.
pub async fn introspect(db: &Db) -> Result<DbIntrospection, DbError> {
    match db {
        Db::Sqlite(_) => introspect_sqlite(db).await,
        Db::Postgres(_) => introspect_postgres(db).await,
        Db::MySql(_) => introspect_mysql(db).await,
    }
}

/// MySQL data-dictionary order is observable fork surface: `*` expansion,
/// single-read defaults and create read-backs emit keys in the inspector's
/// column order, and `@directus/schema`'s MySQL reader walks
/// `INFORMATION_SCHEMA.COLUMNS` with **no ORDER BY** — MySQL 8/9's dictionary
/// serves the rows alphabetical by table/column (verified against the live
/// 9.7 stack at capture time, fork join plan included). The DD's no-ORDER-BY
/// plan order is not contractual across churn (verified: a TRUNCATE/rebuild
/// cycle on the parity table flipped it back to ordinal scan order), so the
/// engine reads the same rows with an explicit `ORDER BY COLUMN_NAME` —
/// deterministic, and equal to the fork's observable order (fork output was
/// alphabetical on every fixture table in the matrix).
///
/// Data types mirror `@directus/schema` `rawColumnToColumn`: the parenthesized
/// size suffix of `COLUMN_TYPE` is stripped (`varchar(255)` → `varchar`,
/// `int unsigned` keeps its spelling), and **`tinyint(1)` → `boolean`** — the
/// fork's only MySQL boolean mapping. That makes the fork's `published` field
/// type `boolean` on mysql while the read path still hands back mysql2's
/// `0/1` numbers (values are never re-cast on reads).
///
/// Primary key: the fork's MySQL `overview()` picks the single `COLUMN_KEY =
/// 'PRI'` column when the table has exactly one.
async fn introspect_mysql(db: &Db) -> Result<DbIntrospection, DbError> {
    // Fork's MySQL overview() — TABLES join keeps BASE TABLE rows only.
    // `DATABASE()` rides as server-side function text exactly where knex binds
    // the connection database (same value, resolved by the server).
    let query = directus_db::Sql::raw(
        "SELECT C.TABLE_NAME AS table_name, C.COLUMN_NAME AS column_name, \
         C.IS_NULLABLE AS is_nullable, C.COLUMN_TYPE AS column_type, \
         C.COLUMN_DEFAULT AS column_default, C.COLUMN_KEY AS column_key, \
         C.EXTRA AS extra \
         FROM INFORMATION_SCHEMA.COLUMNS AS C \
         LEFT JOIN INFORMATION_SCHEMA.TABLES AS T ON C.TABLE_NAME = T.TABLE_NAME \
         AND C.TABLE_SCHEMA = T.TABLE_SCHEMA \
         WHERE T.TABLE_TYPE = 'BASE TABLE' AND C.TABLE_SCHEMA = DATABASE() \
         ORDER BY C.TABLE_NAME, C.COLUMN_NAME",
    );

    let rows = db.fetch_rows(&query).await?;

    let mut tables = BTreeMap::new();

    for row in rows {
        let Some(table_name) = row.get("table_name").and_then(Value::as_str) else {
            continue;
        };

        // Insertion order == fork order (alphabetical from the dictionary).
        let table = table(&mut tables, table_name);

        let column_name = row
            .get("column_name")
            .and_then(Value::as_str)
            .unwrap_or_default();

        let column_type = row
            .get("column_type")
            .and_then(Value::as_str)
            .unwrap_or_default();

        // Fork: size suffix stripped; tinyint(1) → boolean.
        let mut data_type = strip_size_suffix(column_type);
        if column_type.to_ascii_lowercase().starts_with("tinyint(1)") {
            data_type = "boolean".to_owned();
        }

        table.columns.push(DbColumn {
            name: column_name.to_owned(),
            data_type,
            not_null: row.get("is_nullable").and_then(Value::as_str) == Some("NO"),
            // Fork: auto-increment columns carry the "AUTO_INCREMENT"
            // sentinel instead of their (null) default literal.
            default_value: if row.get("extra").and_then(Value::as_str) == Some("auto_increment") {
                Value::String("AUTO_INCREMENT".to_owned())
            } else {
                row.get("column_default").cloned().unwrap_or(Value::Null)
            },
        });

        if row.get("column_key").and_then(Value::as_str) == Some("PRI") {
            table.primary_key_count += 1;
            if table.primary_key_count == 1 {
                table.primary = Some(column_name.to_owned());
            } else {
                // fork: `primaryKeys.length !== 1` → undefined primary.
                table.primary = None;
            }
        }
    }

    let mut introspection = DbIntrospection::default();

    for (table_name, table) in tables {
        if table.primary_key_count == 1 {
            introspection.tables.insert(
                table_name.clone(),
                DbTable {
                    name: table_name,
                    columns: table.columns,
                    primary_key: table.primary,
                },
            );
        }
    }

    Ok(introspection)
}

fn strip_size_suffix(column_type: &str) -> String {
    // fork: `COLUMN_TYPE.replace(/\(.*?\)/, "")` — strip only the first
    // parenthesized group, non-greedy.
    match column_type.find('(') {
        Some(open) => match column_type[open..].find(')') {
            Some(close) => format!(
                "{}{}",
                &column_type[..open],
                &column_type[open + close + 1..]
            ),
            None => column_type.to_owned(),
        },
        None => column_type.to_owned(),
    }
}

fn table<'t>(
    tables: &'t mut BTreeMap<String, MySqlTableAccumulator>,
    name: &str,
) -> &'t mut MySqlTableAccumulator {
    tables
        .entry(name.to_owned())
        .or_insert(MySqlTableAccumulator {
            columns: Vec::new(),
            primary: None,
            primary_key_count: 0,
        })
}

#[derive(Debug, Default)]
struct MySqlTableAccumulator {
    columns: Vec<DbColumn>,
    primary: Option<String>,
    primary_key_count: usize,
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
