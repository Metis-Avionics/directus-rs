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

use directus_db::{Db, DbError, RowMap, Transaction};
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
        #[cfg(feature = "mssql")]
        Db::MsSql(_) => introspect_mssql(db).await,
        #[cfg(feature = "oracle")]
        Db::Oracle(_) => introspect_oracle(db).await,
    }
}

/// Microsoft SQL Server data-dictionary read, mirroring the fork's MSSQL
/// `overview()` (packages/schema/src/dialects/mssql.ts) verbatim: a sys.*
/// catalog walk over `sys.columns ⋈ sys.tables ⋈ sys.types` (+ default
/// constraints and the single-column primary-key projection), ordered
/// `t.name, c.column_id` — the column_id scan serves the fork's observable
/// **DDL-ordinal order** (verified in the live capture: field order
/// id,title,views,published,author). Type facts the fork applies:
///
/// * `data_type` rides `sys.types.name` verbatim (`nvarchar`, `bit`, `int`)
///   — no size suffix (the fork's overview carries `max_length` nvarchar
///   byte/2 instead, unused by the registry surface);
/// * `is_identity` swaps the default for the **AUTO_INCREMENT** sentinel;
/// * `default_value` rides `dc.definition` (parenthesized T-SQL literal);
/// * `column_key = 'PRIMARY'` for single-column primaries only (`HAVING
///   COUNT(*) = 1` projection), so composite-key tables lose their primary
///   (same `primaryKeys.length !== 1 → undefined` shape as the other rungs).
#[cfg(feature = "mssql")]
async fn introspect_mssql(db: &Db) -> Result<DbIntrospection, DbError> {
    let query = directus_db::Sql::raw(
        "SELECT \
         t.name AS table_name, \
         c.name AS column_name, \
         ty.name AS data_type, \
         CASE WHEN c.is_nullable = 1 THEN 'YES' ELSE 'NO' END AS is_nullable, \
         c.is_identity, \
         dc.definition AS default_value, \
         CASE WHEN pk.column_id IS NOT NULL THEN 'PRIMARY' ELSE NULL END AS column_key \
         FROM sys.columns AS c \
         INNER JOIN sys.tables AS t ON t.object_id = c.object_id \
         INNER JOIN sys.types AS ty ON ty.user_type_id = c.user_type_id \
         LEFT JOIN sys.default_constraints AS dc ON dc.object_id = c.default_object_id \
         LEFT JOIN ( \
             SELECT ic.object_id, MIN(ic.column_id) AS column_id \
             FROM sys.indexes AS i \
             INNER JOIN sys.index_columns AS ic ON ic.object_id = i.object_id AND ic.index_id = i.index_id \
             WHERE i.is_primary_key = 1 \
             GROUP BY ic.object_id \
             HAVING COUNT(*) = 1 \
         ) AS pk ON pk.object_id = c.object_id AND pk.column_id = c.column_id \
         ORDER BY t.name, c.column_id",
    );

    let rows = db.fetch_rows(&query).await?;

    let mut tables = BTreeMap::new();

    for row in rows {
        let Some(table_name) = row.get("table_name").and_then(Value::as_str) else {
            continue;
        };

        // Insertion order == fork order (DDL-ordinal from the catalog scan).
        let table = table(&mut tables, table_name);

        let column_name = row
            .get("column_name")
            .and_then(Value::as_str)
            .unwrap_or_default();

        let data_type = row
            .get("data_type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();

        table.columns.push(DbColumn {
            name: column_name.to_owned(),
            data_type,
            not_null: row.get("is_nullable").and_then(Value::as_str) == Some("NO"),
            // Fork: identity columns carry the "AUTO_INCREMENT" sentinel
            // instead of their (usually null) T-SQL default definition.
            default_value: if row.get("is_identity") == Some(&Value::Bool(true)) {
                Value::String("AUTO_INCREMENT".to_owned())
            } else {
                row.get("default_value").cloned().unwrap_or(Value::Null)
            },
        });

        if row.get("column_key").and_then(Value::as_str) == Some("PRIMARY") {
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

/// Scoped introspection for the named tables (round-five registry
/// refresh). `None` on dialects without a scoped reader — the caller
/// falls back to a full rebuild, never a partial guess.
pub async fn introspect_tables(
    db: &Db,
    names: &[String],
) -> Option<Result<DbIntrospection, DbError>> {
    match db {
        Db::Sqlite(_) => Some(introspect_sqlite_scoped(db, Some(names)).await),
        _ => None,
    }
}

async fn introspect_sqlite(db: &Db) -> Result<DbIntrospection, DbError> {
    introspect_sqlite_scoped(db, None).await
}

/// Scoped introspection inside a caller-pinned read scope
/// ([`Db::begin_read_scope`], round-six state-growth fix): the registry
/// refresh runs its three slices on ONE connection so a create pays at
/// most one schema reparse for the refresh, not one per slice.
/// Sqlite-only by construction — the caller checks the dialect and
/// falls back to a full rebuild elsewhere, never a partial guess.
pub async fn introspect_tables_in_scope(
    scope: &mut Transaction<'_>,
    names: &[String],
) -> Result<DbIntrospection, DbError> {
    if names.is_empty() {
        return Ok(DbIntrospection::default());
    }
    let rows = scope.fetch_rows(&sqlite_catalog_sql(Some(names))).await?;
    Ok(parse_sqlite_catalog(rows))
}

async fn introspect_sqlite_scoped(
    db: &Db,
    only: Option<&[String]>,
) -> Result<DbIntrospection, DbError> {
    if let Some(names) = only
        && names.is_empty()
    {
        return Ok(DbIntrospection::default());
    }
    let rows = db.fetch_rows(&sqlite_catalog_sql(only)).await?;
    Ok(parse_sqlite_catalog(rows))
}

/// The one catalog query (see [`parse_sqlite_catalog`] for why).
fn sqlite_catalog_sql(only: Option<&[String]>) -> directus_db::Sql {
    // Round-five collections-collapse fix (2026-12-19): ONE catalog query
    // for every table's columns instead of one `PRAGMA table_info` round
    // trip per table. `build_schema` runs on every schema invalidate
    // (every collection create), so the old shape cost O(tables)
    // sequential pool checkouts per create (~1 ms/table measured, growing
    // without bound as collections accumulate). `pragma_table_info` as a
    // table-valued function returns the identical rows the PRAGMA did,
    // `cid`-ordered, views included.
    let mut sql = directus_db::Sql::raw(
        "SELECT m.name AS tbl, p.name AS name, p.type AS type, \
         p.\"notnull\" AS \"notnull\", p.dflt_value AS dflt_value, p.pk AS pk \
         FROM sqlite_master m JOIN pragma_table_info(m.name) p \
         WHERE m.type IN ('table','view')",
    );
    if let Some(names) = only {
        let placeholders = vec!["?"; names.len()].join(", ");
        sql.text
            .push_str(&format!(" AND m.name IN ({placeholders})"));
        sql.binds = names.iter().cloned().map(Value::String).collect();
    }
    sql.text.push_str(" ORDER BY m.name, p.cid");
    sql
}

/// Catalog rows → tables, identical for pool and pinned-scope reads.
fn parse_sqlite_catalog(rows: Vec<RowMap>) -> DbIntrospection {
    let mut tables: BTreeMap<String, DbTable> = BTreeMap::new();

    for row in rows {
        let Some(table_name) = row.get("tbl").and_then(Value::as_str) else {
            continue;
        };

        // SQLite internal tables (sqlite_*) are not collections in the fork.
        if table_name.starts_with("sqlite_") {
            continue;
        }

        let Some(column_name) = row.get("name").and_then(Value::as_str) else {
            continue;
        };

        let table = tables
            .entry(table_name.to_owned())
            .or_insert_with(|| DbTable {
                name: table_name.to_owned(),
                columns: Vec::new(),
                primary_key: None,
            });

        let pk = row.get("pk").and_then(Value::as_i64).unwrap_or(0);

        if pk > 0 && table.primary_key.is_none() {
            // First pk column wins (fork reports a single `primary`).
            table.primary_key = Some(column_name.to_owned());
        }

        table.columns.push(DbColumn {
            name: column_name.to_owned(),
            data_type: row
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            not_null: row.get("notnull").and_then(Value::as_i64).unwrap_or(0) != 0,
            default_value: row.get("dflt_value").cloned().unwrap_or(Value::Null),
        });
    }

    DbIntrospection { tables }
}

// ── Postgres ─────────────────────────────────────────────────────────────────

async fn introspect_postgres(db: &Db) -> Result<DbIntrospection, DbError> {
    // N+1 fix (2026-12-26): was 1 + 2-per-table queries (columns + pk
    // per table via `introspect_postgres_table`). Now three queries total:
    // tables, all columns, all primary keys — grouped in memory.
    // Current-schema base tables + views; column spellings match the fork's
    // pg inspector (information_schema is the least-common-denominator source).
    let table_rows = db
        .fetch_rows(&directus_db::Sql::raw(
            "SELECT table_name FROM information_schema.tables \
             WHERE table_schema = current_schema() AND table_type IN ('BASE TABLE','VIEW') \
             ORDER BY table_name",
        ))
        .await?;

    let mut tables: BTreeMap<String, DbTable> = BTreeMap::new();
    for row in table_rows {
        let Some(name) = row.get("table_name").and_then(Value::as_str) else {
            continue;
        };
        if name.starts_with("pg_") {
            continue;
        }
        tables.insert(
            name.to_owned(),
            DbTable {
                name: name.to_owned(),
                columns: Vec::new(),
                primary_key: None,
            },
        );
    }

    let column_rows = db
        .fetch_rows(&directus_db::Sql::raw(
            "SELECT table_name, column_name, data_type, is_nullable, column_default \
             FROM information_schema.columns \
             WHERE table_schema = current_schema() \
             ORDER BY table_name, ordinal_position",
        ))
        .await?;
    for row in column_rows {
        let (Some(table_name), Some(column_name)) = (
            row.get("table_name").and_then(Value::as_str),
            row.get("column_name").and_then(Value::as_str),
        ) else {
            continue;
        };
        let Some(table) = tables.get_mut(table_name) else {
            continue;
        };
        table.columns.push(DbColumn {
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

    // Primary keys via the pg catalog, one query for every table.
    // First pk column per table wins (fork reports a single `primary`).
    let pk_rows = db
        .fetch_rows(&directus_db::Sql::raw(
            "SELECT c.relname AS table_name, a.attname AS attname \
             FROM pg_index i \
             JOIN pg_class c ON c.oid = i.indrelid \
             JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = any(i.indkey) \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE i.indisprimary AND n.nspname = current_schema()",
        ))
        .await?;
    for row in pk_rows {
        let (Some(table_name), Some(attname)) = (
            row.get("table_name").and_then(Value::as_str),
            row.get("attname").and_then(Value::as_str),
        ) else {
            continue;
        };
        if let Some(table) = tables.get_mut(table_name)
            && table.primary_key.is_none()
        {
            table.primary_key = Some(attname.to_owned());
        }
    }

    Ok(DbIntrospection { tables })
}

// ── Oracle (rung oracle, feature-gated) ──────────────────────────────────────

/// Oracle data-dictionary introspection — the fork's oracledb `overview()`
/// verbatim (`packages/schema/src/dialects/oracledb.ts`, the "optimized for
/// speed" query with its `MATERIALIZE` + `OPTIMIZER_FEATURES_ENABLE('11.2.
/// 0.4')` hints riding the `USER_TAB_COLS` ⋈ `USER_CONSTRAINTS`/`USER_CONS_
/// COLUMNS` CTE).
///
/// **Column order is the fork's observable oracle surface** (mssql-rung
/// discipline, mysql-rung precedent): the fork query carries no ORDER BY, so
/// the rows arrive in the plan's dictionary-scan order, and `*` expansion,
/// single-read defaults and create read-backs emit keys in exactly that
/// order — the captured oracle matrix's `{"id":…,"views":…,"title":…,…}` key
/// family is this plan order. The engine therefore runs the SAME query text
/// and consumes rows in return order (verified live against
/// gvenzl/oracle-free:23-slim 23.26.4, runbook §12).
///
/// Semantics mirrored from the fork (`rawColumnToColumn`/`parseDefaultValue`
/// in the same file):
/// * `data_type` rides the raw dictionary spelling (`NUMBER`, `VARCHAR2`, …).
/// * nullable is `NULLABLE == 'Y'`; generated rows (`VIRTUAL_COLUMN ==
///   'YES'`) keep `null` defaults with the generation expression dropped
///   (the fork's overview keeps it in `default_value` only for the column
///   shape it emits to the payload service — default `null`).
/// * `parseDefaultValue`: trim-lower `null` → null, the trailing-space
///   `CURRENT_TIMESTAMP ` legacy literal is canonicalized, otherwise the
///   raw literal (quote stripping stays a meta-layer concern, like pg/mysql).
/// * `AUTO_INCREMENT` spell: numeric PK with no default (`NUMBER` + `P` key
///   + null default) → `"AUTO_INCREMENT"` — knex-oracle has no identity
///   support and rides sequences + BEFORE-INSERT triggers.
/// * Primary key: the single-P constraint column (`CONSTRAINT_COUNT = 1`),
///   the fork's `columns.find(column_key === 'P')` first match.
#[cfg(feature = "oracle")]
async fn introspect_oracle(db: &Db) -> Result<DbIntrospection, DbError> {
    // The fork's overview() query, byte-for-byte (no ORDER BY by design —
    // plan order IS the observable surface this rung documents).
    let query = directus_db::Sql::raw(
        r#"WITH "uc" AS (
            SELECT /*+ MATERIALIZE */
                "uc"."TABLE_NAME",
                "ucc"."COLUMN_NAME",
                "uc"."CONSTRAINT_TYPE",
                COUNT(*) OVER(
                    PARTITION BY
                        "uc"."CONSTRAINT_NAME"
                ) "CONSTRAINT_COUNT"
            FROM "USER_CONSTRAINTS" "uc"
            INNER JOIN "USER_CONS_COLUMNS" "ucc"
                ON "uc"."CONSTRAINT_NAME" = "ucc"."CONSTRAINT_NAME"
                AND "uc"."CONSTRAINT_TYPE" = 'P'
        )
        SELECT /*+ OPTIMIZER_FEATURES_ENABLE('11.2.0.4') */
            "c"."TABLE_NAME" "table_name",
            "c"."COLUMN_NAME" "column_name",
            "c"."DATA_DEFAULT" "default_value",
            "c"."NULLABLE" "is_nullable",
            "c"."DATA_TYPE" "data_type",
            "c"."DATA_PRECISION" "numeric_precision",
            "c"."DATA_SCALE" "numeric_scale",
            "ct"."CONSTRAINT_TYPE" "column_key",
            "c"."CHAR_LENGTH" "max_length",
            "c"."VIRTUAL_COLUMN" "is_generated"
        FROM "USER_TAB_COLS" "c"
        LEFT JOIN "uc" "ct"
            ON "c"."TABLE_NAME" = "ct"."TABLE_NAME"
            AND "c"."COLUMN_NAME" = "ct"."COLUMN_NAME"
            AND "ct"."CONSTRAINT_COUNT" = 1
        WHERE "c"."HIDDEN_COLUMN" = 'NO'"#,
    );

    let rows = db.fetch_rows(&query).await?;

    let mut tables: BTreeMap<String, OracleTableAccumulator> = BTreeMap::new();

    for row in rows {
        let Some(table_name) = row.get("table_name").and_then(Value::as_str) else {
            continue;
        };

        // Insertion order == fork order (plan order — intentionally NOT
        // sorted; the fork's overview object keys carry this order).
        let table = tables.entry(table_name.to_owned()).or_default();

        let column_name = row
            .get("column_name")
            .and_then(Value::as_str)
            .unwrap_or_default();

        // Fork: the primary is the FIRST row whose column_key is 'P' for the
        // table (single-P join guard in the query).
        if table.primary.is_none() && row.get("column_key").and_then(Value::as_str) == Some("P") {
            table.primary = Some(column_name.to_owned());
        }

        let raw_default = row.get("default_value").cloned().unwrap_or(Value::Null);

        let is_generated = row.get("is_generated").and_then(Value::as_str) == Some("YES");

        // Fork parseDefaultValue + the AUTO_INCREMENT spell; generated rows
        // keep the default the fork's overview hands back (the expression),
        // with the columns field staying null per the fork's default_value
        // split (`rawColumnToColumn`).
        let parsed_default = if is_generated {
            Value::Null
        } else {
            oracle_parse_default_value(&raw_default)
        };

        let data_type = row
            .get("data_type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let column_key = row.get("column_key").and_then(Value::as_str);

        // Knex doesn't support AUTO_INCREMENT. Assume all numeric primary
        // keys without a default are AUTO_INCREMENT (fork comment verbatim).
        let default_value =
            if parsed_default.is_null() && data_type == "NUMBER" && column_key == Some("P") {
                Value::String("AUTO_INCREMENT".to_owned())
            } else {
                parsed_default
            };

        table.columns.push(DbColumn {
            name: column_name.to_owned(),
            data_type: data_type.to_owned(),
            not_null: row.get("is_nullable").and_then(Value::as_str) == Some("N"),
            default_value,
        });
    }

    let tables = tables
        .into_iter()
        .map(|(name, accumulator)| {
            let table = DbTable {
                name,
                columns: accumulator.columns,
                primary_key: accumulator.primary,
            };
            (table.name.clone(), table)
        })
        .collect();

    Ok(DbIntrospection { tables })
}

/// Oracle rows accumulate in plan order with the fork's first-P primary pick
/// (the mysql accumulator's count-based primary rule doesn't apply — the
/// fork's oracledb query joins only single-constraint PKs and takes the
/// first 'P' row).
#[cfg(feature = "oracle")]
#[derive(Debug, Default)]
struct OracleTableAccumulator {
    columns: Vec<DbColumn>,
    primary: Option<String>,
}

/// The fork's `parseDefaultValue` (packages/schema/src/dialects/oracledb.ts):
/// null-or-`null` literal → null, the legacy trailing-space
/// `CURRENT_TIMESTAMP ` spelling canonicalizes, else the literal passes
/// through (stripQuotes remains the meta layer's normalize step, as on
/// pg/mysql).
#[cfg(feature = "oracle")]
fn oracle_parse_default_value(raw: &Value) -> Value {
    let Some(text) = raw.as_str() else {
        return Value::Null;
    };

    if text.trim().eq_ignore_ascii_case("null") {
        return Value::Null;
    }

    if text == "CURRENT_TIMESTAMP " {
        return Value::String("CURRENT_TIMESTAMP".to_owned());
    }

    raw.clone()
}
