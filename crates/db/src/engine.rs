//! The engine seam: pooled SQL execution behind [`Db`].
//!
//! Mirrors the fork's `getDatabase()` + knex pool posture for the two dialects
//! the M1 read engine serves (fork dialect ladder order: postgres → sqlite —
//! `docs/PARITY_HARNESS.md` §5): Postgres and SQLite. Queries are built as
//! [`crate::Sql`] fragments (bind-only, no interpolation — `CONTRACT.toml`)
//! and executed with explicit single-request transaction scopes, the fork's
//! knex transaction shape for services
//! (`api/src/services/items.ts` wraps create/update in knex transactions).

use serde_json::{Map, Value};
use sqlx::{Column, Row, ValueRef};

use crate::Dialect;

/// A database handle for one dialect. Cloned handles share the pool.
#[derive(Debug, Clone)]
pub enum Db {
    Postgres(sqlx::PgPool),
    Sqlite(sqlx::SqlitePool),
}

/// A row as the engine materializes it: column name (as selected / aliased) →
/// JSON value. Decoding follows the fork's knex behavior of handing the payload
/// service *raw* driver values; typed casting per field (booleans, JSON, dates)
/// happens in the query engine's shaping layer, driven by schema types.
pub type RowMap = Map<String, Value>;

/// SAFETY AUDIT POINT (CONTRACT.toml invariant `parameterized-only`): every
/// dynamic SQL string that reaches sqlx passes through `sqlx::AssertSqlSafe`
/// here, after `Sql::resolve()`. The resolved text may contain ONLY:
///
/// * fixed operator/keyword text written by code in this crate,
/// * identifiers quoted per-dialect (`SqlDialect::quote_identifier`), and
/// * JSON path literals passing `parse_json_path`'s allowlist
///   (`helpers/fn/json/parse-function.ts` injection guard in the fork) or the
///   `json_extract` `$`-path, which travels as a bind for SQLite.
///
/// All user input rides in `Sql::binds` as parameters. sqlx 0.9's own audit
/// gate (`SqlSafeStr`) forces this declaration at every execution site.
///
/// Macro binding a list of JSON values onto a typed-per-dialect sqlx query:
/// scalars stay scalars (postgres infers parameter types from context), NULL
/// binds as an untyped null, JSON documents travel as their serialized text
/// (matches the fork's `->>`/text comparison posture for `json` columns).
macro_rules! bind_all {
    ($query:expr, $binds:expr) => {{
        let mut query = $query;

        for value in $binds {
            query = match value {
                Value::Null => query.bind(None::<String>),
                Value::Bool(flag) => query.bind(*flag),
                Value::Number(number) => {
                    if let Some(i) = number.as_i64()
                        && number.as_f64().is_some_and(|f| f == i as f64)
                    {
                        query.bind(i)
                    } else if let Some(f) = number.as_f64() {
                        query.bind(f)
                    } else {
                        query.bind(number.to_string())
                    }
                }
                Value::String(text) => query.bind(text.clone()),
                Value::Array(_) | Value::Object(_) => query.bind(value.to_string()),
            };
        }

        query
    }};
}

impl Db {
    /// Connect for a dialect + location. `location` is a connection URL for
    /// postgres (`postgres://…`) or a sqlite file path / URL (`file:…`).
    pub async fn connect(dialect: Dialect, location: &str) -> Result<Self, DbError> {
        match dialect {
            Dialect::Postgres => {
                let pool = sqlx::postgres::PgPoolOptions::new()
                    .max_connections(10)
                    .connect(location)
                    .await?;
                Ok(Self::Postgres(pool))
            }
            Dialect::Sqlite => {
                let mut options = location
                    .parse::<sqlx::sqlite::SqliteConnectOptions>()
                    .map_err(|error| DbError::Configuration(error.to_string()))?;
                // The fork keeps foreign keys on its sqlite connections
                // (knex sqlite3 defaults used by `api/src/database/index.ts`); the
                // fixture DB is created by the reference bootstrap, so missing
                // files must surface as an error rather than a silent empty DB.
                options = options.foreign_keys(true);
                let pool = sqlx::sqlite::SqlitePoolOptions::new()
                    .max_connections(10)
                    .connect_with(options)
                    .await?;
                Ok(Self::Sqlite(pool))
            }
            other => Err(DbError::UnsupportedDialect {
                dialect: other.as_client().to_owned(),
            }),
        }
    }

    /// Dialect backing this handle.
    pub fn dialect(&self) -> Dialect {
        match self {
            Self::Postgres(_) => Dialect::Postgres,
            Self::Sqlite(_) => Dialect::Sqlite,
        }
    }

    /// Execute an [`Sql`](crate::Sql) fragment (binds resolved per dialect) and
    /// return the rows keyed by column name.
    pub async fn fetch_rows(&self, sql: &crate::Sql) -> Result<Vec<RowMap>, DbError> {
        match self {
            Self::Postgres(pool) => {
                let text = sql.resolve(|i| format!("${i}"));
                let mut query = sqlx::query(sqlx::AssertSqlSafe(text));
                query = bind_all!(query, &sql.binds);
                let rows = query.fetch_all(pool).await?;
                rows.iter().map(postgres_row).collect()
            }
            Self::Sqlite(pool) => {
                let text = sql.resolve(|_| "?".to_string());
                let mut query = sqlx::query(sqlx::AssertSqlSafe(text));
                query = bind_all!(query, &sql.binds);
                let rows = query.fetch_all(pool).await?;
                rows.iter().map(sqlite_row).collect()
            }
        }
    }

    /// Execute DML fragments inside a fresh single-request transaction scope,
    /// per the fork's service shape. The scope commits when this returns `Ok`
    /// and rolls back otherwise.
    pub async fn execute_in_transaction(&self, statements: &[crate::Sql]) -> Result<(), DbError> {
        let mut tx = self.begin_transaction().await?;

        for statement in statements {
            if let Err(error) = tx.execute(statement).await {
                tx.rollback().await;
                return Err(error);
            }
        }

        tx.commit().await
    }

    /// Begin an explicit single-request transaction scope. Dropping the scope
    /// uncommitted rolls back.
    pub async fn begin_transaction(&self) -> Result<Transaction<'_>, DbError> {
        match self {
            Self::Postgres(pool) => Ok(Transaction {
                inner: TxInner::Postgres(Some(pool.begin().await?)),
            }),
            Self::Sqlite(pool) => Ok(Transaction {
                inner: TxInner::Sqlite(Some(pool.begin().await?)),
            }),
        }
    }

    #[cfg(feature = "loom-tests")]
    /// Smoke probe used by the loom-gated pool tests: round-trips a scalar.
    pub async fn ping(&self) -> Result<(), DbError> {
        let mut probe = crate::Sql::raw("SELECT 1 AS x");

        if let Self::Postgres(_) = self {
            probe.text = "SELECT 1::int AS x".to_owned();
        }

        let rows = self.fetch_rows(&probe).await?;
        assert_eq!(rows[0]["x"], Value::from(1));
        Ok(())
    }
}

/// Single-request transaction scope (`knex.transaction` mirror). Commits on
/// [`Transaction::commit`]; a dropped, uncommitted scope rolls back — the write
/// path never leaks partial mutations to a later statement.
#[derive(Debug)]
pub struct Transaction<'a> {
    inner: TxInner<'a>,
}

#[derive(Debug)]
enum TxInner<'a> {
    Postgres(Option<sqlx::Transaction<'a, sqlx::Postgres>>),
    Sqlite(Option<sqlx::Transaction<'a, sqlx::Sqlite>>),
}

impl Transaction<'_> {
    /// Execute one fragment inside the scope.
    pub async fn execute(&mut self, sql: &crate::Sql) -> Result<(), DbError> {
        match &mut self.inner {
            TxInner::Postgres(tx) => {
                let text = sql.resolve(|i| format!("${i}"));
                let mut query = sqlx::query(sqlx::AssertSqlSafe(text));
                query = bind_all!(query, &sql.binds);
                query
                    .execute(&mut **tx.as_mut().expect("transaction still open"))
                    .await?;
            }
            TxInner::Sqlite(tx) => {
                let text = sql.resolve(|_| "?".to_string());
                let mut query = sqlx::query(sqlx::AssertSqlSafe(text));
                query = bind_all!(query, &sql.binds);
                query
                    .execute(&mut **tx.as_mut().expect("transaction still open"))
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn commit(mut self) -> Result<(), DbError> {
        let result = match &mut self.inner {
            TxInner::Postgres(slot) => slot.take().expect("transaction still open").commit().await,
            TxInner::Sqlite(slot) => slot.take().expect("transaction still open").commit().await,
        };
        Ok(result?)
    }

    pub async fn rollback(mut self) {
        let _ = match &mut self.inner {
            TxInner::Postgres(slot) => {
                slot.take()
                    .expect("transaction still open")
                    .rollback()
                    .await
            }
            TxInner::Sqlite(slot) => {
                slot.take()
                    .expect("transaction still open")
                    .rollback()
                    .await
            }
        };
    }
}

fn postgres_row(row: &sqlx::postgres::PgRow) -> Result<RowMap, DbError> {
    let mut map = RowMap::new();

    for (index, column) in row.columns().iter().enumerate() {
        let name = column.name().to_owned();
        map.insert(name, decode_cell_postgres(row, index));
    }

    Ok(map)
}

fn sqlite_row(row: &sqlx::sqlite::SqliteRow) -> Result<RowMap, DbError> {
    let mut map = RowMap::new();

    for (index, column) in row.columns().iter().enumerate() {
        let name = column.name().to_owned();
        map.insert(name, decode_cell_sqlite(row, index));
    }

    Ok(map)
}

/// Postgres cell decode: NULL → i64 → f64 → bool → text → bytes fallback. The
/// first decode that type-checks wins. knex/pg hands the payload service the
/// driver's raw values likewise; typed casting (booleans, JSON, dates) happens
/// in the query engine's shaping layer.
fn decode_cell_postgres(row: &sqlx::postgres::PgRow, index: usize) -> Value {
    if matches!(row.try_get_raw(index), Ok(raw) if raw.is_null()) {
        return Value::Null;
    }

    if let Ok(value) = row.try_get::<i64, _>(index) {
        return Value::Number(value.into());
    }

    if let Ok(value) = row.try_get::<f64, _>(index) {
        return serde_json::Number::from_f64(value)
            .map(Value::Number)
            .unwrap_or(Value::Null);
    }

    if let Ok(value) = row.try_get::<bool, _>(index) {
        return Value::Bool(value);
    }

    if let Ok(value) = row.try_get::<String, _>(index) {
        return Value::String(value);
    }

    if let Ok(value) = row.try_get::<Vec<u8>, _>(index) {
        return Value::String(String::from_utf8_lossy(&value).into_owned());
    }

    Value::Null
}

/// SQLite cell decode: NULL → i64 → f64 → bool → text → bytes fallback.
/// Mirrors knex's sqlite3 driver values (integers for boolean-affinity
/// columns, strings otherwise); schema-driven casting to the fork's JS types
/// happens in the query engine's shaping layer, not here.
fn decode_cell_sqlite(row: &sqlx::sqlite::SqliteRow, index: usize) -> Value {
    if matches!(row.try_get_raw(index), Ok(raw) if raw.is_null()) {
        return Value::Null;
    }

    if let Ok(value) = row.try_get::<i64, _>(index) {
        return Value::Number(value.into());
    }

    if let Ok(value) = row.try_get::<f64, _>(index) {
        return serde_json::Number::from_f64(value)
            .map(Value::Number)
            .unwrap_or(Value::Null);
    }

    if let Ok(value) = row.try_get::<bool, _>(index) {
        return Value::Bool(value);
    }

    if let Ok(value) = row.try_get::<String, _>(index) {
        return Value::String(value);
    }

    if let Ok(value) = row.try_get::<Vec<u8>, _>(index) {
        return Value::String(String::from_utf8_lossy(&value).into_owned());
    }

    Value::Null
}

/// Engine-level errors. Typed per the fork's posture: config problems and
/// unsupported dialects are distinct from runtime SQL failures.
#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("db pool failed: {0}")]
    Pool(sqlx::Error),
    #[error("query failed: {0}")]
    Query(sqlx::Error),
    #[error("unsupported dialect for this operation: {dialect}")]
    UnsupportedDialect { dialect: String },
    #[error("invalid configuration: {0}")]
    Configuration(String),
}

impl From<sqlx::Error> for DbError {
    fn from(error: sqlx::Error) -> Self {
        match error {
            sqlx::Error::Configuration(_) | sqlx::Error::InvalidArgument(_) => {
                Self::Configuration(error.to_string())
            }
            other => Self::Query(other),
        }
    }
}
