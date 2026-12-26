//! The engine seam: pooled SQL execution behind [`Db`].
//!
//! Mirrors the fork's `getDatabase()` + knex pool posture for the dialects the
//! read engine serves (fork dialect ladder order: postgres → sqlite → mysql
//! — `docs/PARITY_HARNESS.md` §5; CONTRACT.toml carries one `[rung.*]` row per
//! captured rung): Postgres, MySQL and SQLite. Queries are built as
//! [`crate::Sql`] fragments (bind-only, no interpolation — `CONTRACT.toml`)
//! and executed with explicit single-request transaction scopes, the fork's
//! knex transaction shape for services
//! (`api/src/services/items.ts` wraps create/update in knex transactions).

use serde_json::{Map, Value};
use sqlx::types::Json;
use sqlx::{Column, Row, TypeInfo, ValueRef};

use crate::Dialect;

/// Sqlite pool cap (round-six state-growth fix, 2026-12-19; rationale
/// at the connect site): every DDL bumps the schema cookie and each
/// pooled connection re-parses the whole schema on next use, so pool
/// size multiplies reparse work per collection create.
pub const SQLITE_POOL_MAX_CONNECTIONS: u32 = 4;

/// SQLite `synchronous` posture (Leo decision 2026-12-25): FULL is
/// the default — every commit fsyncs, slower writes accepted for
/// durability. NORMAL is explicit opt-in only
/// (`DIRECTUS_RS_SQLITE_SYNCHRONOUS=NORMAL`): WAL syncs at
/// checkpoint/close instead of every commit, so an OS crash/power
/// loss may roll back the last commits (process crash stays safe).
/// Unknown values refuse boot (fail-closed), never silently downgrade.
pub fn sqlite_synchronous_from_env(
    raw: Option<&str>,
) -> Result<sqlx::sqlite::SqliteSynchronous, DbError> {
    match raw
        .map(|value| value.trim().to_ascii_uppercase())
        .as_deref()
    {
        None | Some("") | Some("FULL") => Ok(sqlx::sqlite::SqliteSynchronous::Full),
        Some("NORMAL") => Ok(sqlx::sqlite::SqliteSynchronous::Normal),
        Some(other) => Err(DbError::Configuration(format!(
            "invalid DIRECTUS_RS_SQLITE_SYNCHRONOUS: {other:?} (expected FULL or NORMAL)"
        ))),
    }
}

/// A database handle for one dialect. Cloned handles share the pool.
#[derive(Debug, Clone)]
pub enum Db {
    /// The postgres rung pool.
    Postgres(sqlx::PgPool),
    /// The mysql rung pool (node-mysql2 byte semantics).
    MySql(sqlx::MySqlPool),
    /// The sqlite rung pool.
    Sqlite(sqlx::SqlitePool),
    /// mssql rung (`CONTRACT.toml [rung.mssql]`): TDS over the sqlx-mssql-rs
    /// bridge (Microsoft mssql-tds). Cargo-feature `mssql` — the third-party
    /// alpha bridge and its OpenSSL TLS stack stay out of the hermetic default
    /// battery (see workspace Cargo.toml).
    #[cfg(feature = "mssql")]
    MsSql(sqlx_mssql_rs::MssqlPool),
    /// oracle rung (`CONTRACT.toml [rung.oracle]`): TNS/TTC over Oracle's own
    /// pure-Rust thin driver (`oracledb` crate — github.com/oracle/rust-
    /// oracledb, the node-oracledb lineage the fork's knex client rides).
    /// Cargo-feature `oracle` — the beta-published driver stays out of the
    /// hermetic default battery (see workspace Cargo.toml). The pool handle
    /// is `Arc`-wrapped: `oracledb::Pool` manages its own background worker
    /// and is not `Clone`/`Copy`; every clone shares it. Calls are
    /// SYNCHRONOUS like node-oracledb and ride `spawn_blocking`.
    #[cfg(feature = "oracle")]
    Oracle(std::sync::Arc<oracledb::Pool>),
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
            // CockroachDB boots as a postgres wire client — the fork's own
            // Client_CockroachDB extends Client_PostgreSQL (same wire, only the
            // version parse + a session-knob hook differ), and the fork's
            // capabilities table maps `cockroachdb` onto
            // `CapabilitiesHelperPostgres` verbatim. The handle therefore
            // reports `Dialect::Postgres` for the wire client: every pg-shaped
            // surface (casts, capabilities, now() session filters, wire decode)
            // is provably the fork's cockroach behavior (cockroach-rung goldens
            // replay 56/56 on live cockroach v25.4, 2026-12-15). The
            // `Dialect::CockroachDb` variant survives for client-spelling
            // surfaces (`as_client` → the `cockroachdb` health label).
            Dialect::Postgres | Dialect::CockroachDb => {
                let pool = sqlx::postgres::PgPoolOptions::new()
                    .max_connections(10)
                    .connect(location)
                    .await?;
                Ok(Self::Postgres(pool))
            }
            Dialect::MySql => {
                let pool = sqlx::mysql::MySqlPoolOptions::new()
                    .max_connections(10)
                    .connect(location)
                    .await?;
                Ok(Self::MySql(pool))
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
                // Round-five collections-collapse fix (2026-12-19) set
                // WAL + synchronous NORMAL; Leo decision 2026-12-25
                // reverses the durability half: synchronous FULL is
                // the default (slower writes accepted), NORMAL only
                // via explicit opt-in env — see
                // `sqlite_synchronous_from_env` for the tradeoff.
                // WAL stays: readers run during writes either way.
                // busy_timeout 30 s (sqlx default 5 s) lets a queued
                // writer wait out a burst instead of failing
                // SQLITE_BUSY into a 500.
                let synchronous = sqlite_synchronous_from_env(
                    std::env::var("DIRECTUS_RS_SQLITE_SYNCHRONOUS")
                        .ok()
                        .as_deref(),
                )?;
                options = options
                    .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
                    .synchronous(synchronous)
                    .busy_timeout(std::time::Duration::from_secs(30));
                // Round-six state-growth fix (2026-12-19): sqlite pool is
                // 4, not 10. Every DDL bumps the schema cookie, and each
                // pooled connection re-parses the ENTIRE schema on its
                // next statement — measured ~200 ms per connection at
                // ~6,000 tables (offline probe, round-six report), while
                // the scoped-refresh queries themselves are sub-ms warm.
                // Total reparse work per DDL therefore scales with pool
                // size, paid by whichever request checks a stale
                // connection out next (mixed 64+64 at ~6,000 collections
                // pre-fix: readers 3.1 ok rps, p95 15 s, transport
                // errors). WAL still lets the 4 connections read in
                // parallel during writes; writers serialize on the
                // single-writer lock regardless of pool size.
                let pool = sqlx::sqlite::SqlitePoolOptions::new()
                    .max_connections(SQLITE_POOL_MAX_CONNECTIONS)
                    .connect_with(options)
                    .await?;
                Ok(Self::Sqlite(pool))
            }
            #[cfg(feature = "mssql")]
            Dialect::MsSql => {
                let pool = sqlx_mssql_rs::MssqlPoolOptions::new()
                    .max_connections(10)
                    .connect(location)
                    .await?;
                Ok(Self::MsSql(pool))
            }
            #[cfg(feature = "oracle")]
            Dialect::Oracle => {
                // The fork's knex-oracledb connection posture
                // (`resolveConnectString` in node_modules/knex lib/dialects/
                // oracledb/index.js): `host:port/database` service-name TNS
                // connect string, user/password credentials. The engine URL
                // carries the same components (state.rs renders
                // `oracle://user:password@host:port/service`); the driver's
                // pool worker performs session creation.
                let (config, pool_bounds) = parse_oracle_location(location)?;
                let pool_config = oracledb::PoolConfig::default()
                    .set_credentials(&config.0, &config.1)
                    .set_connect_string(&config.2)
                    .map_err(|error| DbError::Configuration(error.to_string()))?
                    .set_min_connections(pool_bounds.0)
                    .set_max_connections(pool_bounds.1);
                let pool = oracledb::create_pool(pool_config)
                    .map_err(|e| DbError::Oracle(e.to_string()))?;
                Ok(Self::Oracle(std::sync::Arc::new(pool)))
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
            Self::MySql(_) => Dialect::MySql,
            Self::Sqlite(_) => Dialect::Sqlite,
            #[cfg(feature = "mssql")]
            Self::MsSql(_) => Dialect::MsSql,
            #[cfg(feature = "oracle")]
            Self::Oracle(_) => Dialect::Oracle,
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
            Self::MySql(pool) => {
                // The fork's knex/mysql2 posture is the text protocol over
                // `conn.query` (no prepared statements); sqlx prepares instead —
                // observable bytes for decoded scalars are identical (mysql2's
                // casting table in `mysql2/lib/parsers/text_parser.js` maps the
                // same wire types the binary protocol reports).
                let text = sql.resolve(|_| "?".to_string());
                let mut query = sqlx::query(sqlx::AssertSqlSafe(text));
                query = bind_all!(query, &sql.binds);
                let rows = query.fetch_all(pool).await?;
                rows.iter().map(mysql_row).collect()
            }
            Self::Sqlite(pool) => {
                let text = sql.resolve(|_| "?".to_string());
                let mut query = sqlx::query(sqlx::AssertSqlSafe(text));
                query = bind_all!(query, &sql.binds);
                let rows = query.fetch_all(pool).await?;
                rows.iter().map(sqlite_row).collect()
            }
            #[cfg(feature = "mssql")]
            Self::MsSql(pool) => {
                // The fork's knex mssql posture is the tedious text protocol
                // (`Request(sql)` execSql). The bridge rewrites SQLx's `?`
                // markers to `@P1…` in source order before execution
                // (literal-aware scan — `sqlx-mssql-rs-core/param_markers.rs`),
                // the same rewrite knex mssql does in `positionBindings` where
                // `?` becomes `@p${questionCount}` (node_modules/knex
                // lib/dialects/mssql/index.js:202) — so the fragment
                // resolution keeps the `?` convention here.
                let text = sql.resolve(|_| "?".to_string());
                let mut query = sqlx::query(sqlx::AssertSqlSafe(text));
                query = bind_all!(query, &sql.binds);
                let rows = query.fetch_all(pool).await?;
                rows.iter().map(mssql_row).collect()
            }
            #[cfg(feature = "oracle")]
            Self::Oracle(pool) => {
                // The fork's knex-oracledb posture: knex rewrites `?` → `:1..:N`
                // in source order (`positionBindings`, node_modules/knex
                // lib/dialects/oracle/index.js) and the oracledb driver binds
                // positionally; the fragment resolution renders `:{i}` the same
                // way. Every call is synchronous (the driver is node-oracledb's
                // Rust sibling) and rides spawn_blocking; the acquired pooled
                // connection is returned to the pool when the scope drops
                // (driver's `Drop` → `return_connection`).
                let text = sql.resolve(|i| format!(":{i}"));
                let boxed = oracle_params(&sql.binds);
                let pool = pool.clone();
                let inner = tokio::task::spawn_blocking(move || {
                    let binds: Vec<&dyn oracledb::ToDbValue> =
                        boxed.iter().map(|value| value.as_ref()).collect();
                    let conn = pool.acquire().map_err(|e| DbError::Oracle(e.to_string()))?;
                    let cursor = conn
                        .query(&text, &binds)
                        .map_err(|e| DbError::Oracle(e.to_string()))?;
                    decode_oracle_cursor(cursor)
                })
                .await
                .map_err(|e| DbError::Oracle(format!("join: {e}")))?;
                inner
            }
        }
    }

    /// Execute DML fragments inside a fresh single-request transaction scope,
    /// per the fork's service shape. The scope commits when this returns `Ok`
    /// and rolls back otherwise.
    pub async fn execute_in_transaction(&self, statements: &[crate::Sql]) -> Result<(), DbError> {
        self.execute_in_transaction_affected(statements)
            .await
            .map(|_| ())
    }

    /// [`Db::execute_in_transaction`] returning per-statement
    /// rows-affected (lane C race hunt 2026-12-25): write paths whose
    /// WHERE carries an authorization predicate must prove the row
    /// still matched at write time — 0 affected is the TOCTOU refusal
    /// signal, never a silent success.
    pub async fn execute_in_transaction_affected(
        &self,
        statements: &[crate::Sql],
    ) -> Result<Vec<u64>, DbError> {
        let mut tx = self.begin_transaction().await?;
        let mut affected = Vec::with_capacity(statements.len());

        for statement in statements {
            match tx.execute_affected(statement).await {
                Ok(rows) => affected.push(rows),
                Err(error) => {
                    tx.rollback().await;
                    return Err(error);
                }
            }
        }

        tx.commit().await?;
        Ok(affected)
    }

    /// Begin an explicit single-request transaction scope. Dropping the scope
    /// uncommitted rolls back.
    pub async fn begin_transaction(&self) -> Result<Transaction<'_>, DbError> {
        match self {
            Self::Postgres(pool) => Ok(Transaction {
                inner: TxInner::Postgres(Some(pool.begin().await?)),
            }),
            Self::MySql(pool) => Ok(Transaction {
                inner: TxInner::MySql(Some(pool.begin().await?)),
            }),
            // BEGIN IMMEDIATE (round-five fix): every caller of this seam
            // is a write scope. A deferred sqlite transaction that reads
            // first and writes later fails its lock upgrade with
            // SQLITE_BUSY_SNAPSHOT the moment a concurrent writer commits
            // — busy_timeout does not retry snapshot errors — which
            // surfaced as instant 500s on concurrent batch collection
            // creates (98% at concurrency 4). Taking the RESERVED lock at
            // BEGIN makes writers queue under busy_timeout instead.
            Self::Sqlite(pool) => Ok(Transaction {
                inner: TxInner::Sqlite(Some(
                    pool.begin_with(sqlx::AssertSqlSafe("BEGIN IMMEDIATE"))
                        .await?,
                )),
            }),
            #[cfg(feature = "mssql")]
            Self::MsSql(pool) => Ok(Transaction {
                inner: TxInner::MsSql(Some(pool.begin().await?)),
            }),
            #[cfg(feature = "oracle")]
            Self::Oracle(pool) => {
                // The fork's knex-oracle transaction shape (knex
                // lib/dialects/oracledb/transaction.js): NO BEGIN statement —
                // the txn scope is "hold one connection, autocommit off,
                // commit/rollback at the end"; the acquired session dies
                // `isTransaction = true` so `_query` skips the implicit
                // commit. The oracledb driver defaults autocommit off
                // (verified in the feasibility spike: uncommitted INSERT
                // rolls back), so holding the connection IS the scope.
                let conn = tokio::task::spawn_blocking({
                    let pool = pool.clone();
                    move || pool.acquire().map_err(|e| DbError::Oracle(e.to_string()))
                })
                .await
                .map_err(|e| DbError::Oracle(format!("join: {e}")))?;
                Ok(Transaction {
                    inner: TxInner::Oracle(Some(conn?)),
                })
            }
        }
    }

    /// Begin a read-only scope pinned to ONE pooled connection
    /// (round-six state-growth fix, 2026-12-19). The schema registry's
    /// scoped refresh reads three catalog/meta slices per collection
    /// create; run as separate pool checkouts, each checkout can land
    /// on a connection whose schema cookie the create's own DDL just
    /// bumped, so one create paid up to three full schema re-parses
    /// (~200 ms each at ~6,000 tables, measured) for sub-ms queries.
    /// One pinned connection pays at most one reparse and reads a
    /// single snapshot. Sqlite `BEGIN` is deferred — no RESERVED lock,
    /// writers are not blocked (unlike [`Db::begin_transaction`]'s
    /// `BEGIN IMMEDIATE` write scopes); other dialects reuse the plain
    /// transaction scope. Caller ends the scope with
    /// [`Transaction::rollback`] (nothing to commit).
    pub async fn begin_read_scope(&self) -> Result<Transaction<'_>, DbError> {
        match self {
            Self::Sqlite(pool) => Ok(Transaction {
                inner: TxInner::Sqlite(Some(pool.begin_with(sqlx::AssertSqlSafe("BEGIN")).await?)),
            }),
            _ => self.begin_transaction().await,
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
    MySql(Option<sqlx::Transaction<'a, sqlx::MySql>>),
    Sqlite(Option<sqlx::Transaction<'a, sqlx::Sqlite>>),
    #[cfg(feature = "mssql")]
    MsSql(Option<sqlx_mssql_rs::MssqlTransaction<'a>>),
    #[cfg(feature = "oracle")]
    Oracle(Option<oracledb::Connection>),
}

impl Transaction<'_> {
    /// Read rows inside the open scope (the sqlite rebuild's `sqlite_master`
    /// reads and the post-copy `foreign_key_check` probe run against the same
    /// connection the rebuild statements ride).
    pub async fn fetch_rows(&mut self, sql: &crate::Sql) -> Result<Vec<RowMap>, DbError> {
        match &mut self.inner {
            TxInner::Postgres(tx) => {
                let text = sql.resolve(|i| format!("${i}"));
                let mut query = sqlx::query(sqlx::AssertSqlSafe(text));
                query = bind_all!(query, &sql.binds);
                let rows = query
                    .fetch_all(&mut **tx.as_mut().expect("transaction still open"))
                    .await?;
                rows.iter().map(postgres_row).collect()
            }
            TxInner::MySql(tx) => {
                let text = sql.resolve(|_| "?".to_string());
                let mut query = sqlx::query(sqlx::AssertSqlSafe(text));
                query = bind_all!(query, &sql.binds);
                let rows = query
                    .fetch_all(&mut **tx.as_mut().expect("transaction still open"))
                    .await?;
                rows.iter().map(mysql_row).collect()
            }
            TxInner::Sqlite(tx) => {
                let text = sql.resolve(|_| "?".to_string());
                let mut query = sqlx::query(sqlx::AssertSqlSafe(text));
                query = bind_all!(query, &sql.binds);
                let rows = query
                    .fetch_all(&mut **tx.as_mut().expect("transaction still open"))
                    .await?;
                rows.iter().map(sqlite_row).collect()
            }
            #[cfg(feature = "mssql")]
            TxInner::MsSql(tx) => {
                let text = sql.resolve(|_| "?".to_string());
                let mut query = sqlx::query(sqlx::AssertSqlSafe(text));
                query = bind_all!(query, &sql.binds);
                let rows = query
                    .fetch_all(&mut **tx.as_mut().expect("transaction still open"))
                    .await?;
                rows.iter().map(mssql_row).collect()
            }
            #[cfg(feature = "oracle")]
            TxInner::Oracle(tx) => {
                // Same `?` → `:n` rewrite as the pool-level oracle fetch; the
                // txn-scoped connection takes out for the blocking call and
                // returns into the scope (the single pooled session posture).
                let text = sql.resolve(|i| format!(":{i}"));
                let boxed = oracle_params(&sql.binds);
                let conn = tx.take().expect("transaction still open");
                let (result, conn) = tokio::task::spawn_blocking(move || {
                    let binds: Vec<&dyn oracledb::ToDbValue> =
                        boxed.iter().map(|value| value.as_ref()).collect();
                    let outcome = conn
                        .query(&text, &binds)
                        .map_err(|e| DbError::Oracle(e.to_string()))
                        .and_then(decode_oracle_cursor);
                    (outcome, conn)
                })
                .await
                .map_err(|e| DbError::Oracle(format!("join: {e}")))?;
                *tx = Some(conn);
                result
            }
        }
    }

    /// Execute one fragment inside the scope.
    pub async fn execute(&mut self, sql: &crate::Sql) -> Result<(), DbError> {
        self.execute_affected(sql).await.map(|_| ())
    }

    /// Execute one fragment, returning rows affected. Oracle's driver
    /// surface here does not report a count, so it returns 1
    /// (unknown-as-applied, recorded residual — predicate-checked
    /// writes on oracle cannot distinguish a predicate miss).
    pub async fn execute_affected(&mut self, sql: &crate::Sql) -> Result<u64, DbError> {
        match &mut self.inner {
            TxInner::Postgres(tx) => {
                let text = sql.resolve(|i| format!("${i}"));
                let mut query = sqlx::query(sqlx::AssertSqlSafe(text));
                query = bind_all!(query, &sql.binds);
                let result = query
                    .execute(&mut **tx.as_mut().expect("transaction still open"))
                    .await?;
                Ok(result.rows_affected())
            }
            TxInner::MySql(tx) => {
                // Knex runs DML inside `` START TRANSACTION `` scopes on mysql2
                // with `?` placeholders — same fragment resolution as sqlite.
                // Note the fork's DDL rides *outside* these scopes on mysql
                // ("do not mix transactions and DDL"); the read/write engine has
                // no DDL in scopes, so the single-request shape holds.
                let text = sql.resolve(|_| "?".to_string());
                let mut query = sqlx::query(sqlx::AssertSqlSafe(text));
                query = bind_all!(query, &sql.binds);
                let result = query
                    .execute(&mut **tx.as_mut().expect("transaction still open"))
                    .await?;
                Ok(result.rows_affected())
            }
            TxInner::Sqlite(tx) => {
                let text = sql.resolve(|_| "?".to_string());
                let mut query = sqlx::query(sqlx::AssertSqlSafe(text));
                query = bind_all!(query, &sql.binds);
                let result = query
                    .execute(&mut **tx.as_mut().expect("transaction still open"))
                    .await?;
                Ok(result.rows_affected())
            }
            #[cfg(feature = "mssql")]
            TxInner::MsSql(tx) => {
                // T-SQL scopes ride BEGIN/COMMIT over the TDS RPC (`BEGIN
                // TRANSACTION` spell is the bridge's transaction manager);
                // the `?` → `@Pn` rewrite happens per statement as in
                // `fetch_rows`.
                let text = sql.resolve(|_| "?".to_string());
                let mut query = sqlx::query(sqlx::AssertSqlSafe(text));
                query = bind_all!(query, &sql.binds);
                let result = query
                    .execute(&mut **tx.as_mut().expect("transaction still open"))
                    .await?;
                Ok(result.rows_affected())
            }
            #[cfg(feature = "oracle")]
            TxInner::Oracle(tx) => {
                // Same `?` → `:n` rewrite as `fetch_rows`; the txn-scoped
                // connection keeps autocommit off for its whole scope
                // (knex-oracle posture). The connection TAKES out of the
                // scope for the blocking call and returns into it — the
                // scope stays the single pooled session for its lifetime.
                let text = sql.resolve(|i| format!(":{i}"));
                let boxed = oracle_params(&sql.binds);
                let conn = tx.take().expect("transaction still open");
                let (result, conn) = tokio::task::spawn_blocking(move || {
                    let binds: Vec<&dyn oracledb::ToDbValue> =
                        boxed.iter().map(|value| value.as_ref()).collect();
                    let outcome = conn
                        .execute(&text, &binds)
                        .map(|_| ())
                        .map_err(|e| DbError::Oracle(e.to_string()));
                    (outcome, conn)
                })
                .await
                .map_err(|e| DbError::Oracle(format!("join: {e}")))?;
                *tx = Some(conn);
                result?;
                Ok(1)
            }
        }
    }

    /// Commits the transaction (each dialect's own commit). Consumes the tx.
    pub async fn commit(mut self) -> Result<(), DbError> {
        #[cfg(feature = "oracle")]
        if let TxInner::Oracle(slot) = &mut self.inner {
            let conn = slot.take().expect("transaction still open");
            let result = tokio::task::spawn_blocking(move || conn.commit())
                .await
                .map_err(|e| DbError::Oracle(format!("join: {e}")))?;
            return match result {
                Ok(()) => Ok(()),
                Err(error) => Err(DbError::Oracle(error.to_string())),
            };
        }

        let result: Result<(), sqlx::Error> = match &mut self.inner {
            TxInner::Postgres(slot) => slot.take().expect("transaction still open").commit().await,
            TxInner::MySql(slot) => slot.take().expect("transaction still open").commit().await,
            TxInner::Sqlite(slot) => slot.take().expect("transaction still open").commit().await,
            #[cfg(feature = "mssql")]
            TxInner::MsSql(slot) => slot.take().expect("transaction still open").commit().await,
            #[cfg(feature = "oracle")]
            TxInner::Oracle(_) => unreachable!("oracle commit handled above"),
        };
        Ok(result?)
    }

    /// Rolls the transaction back; consumes the tx and never fails the
    /// caller (rollback failure is loud-logged, not surfaced).
    pub async fn rollback(self) {
        let inner = self.inner;

        #[cfg(feature = "oracle")]
        let inner = match inner {
            TxInner::Oracle(slot) => {
                let conn = slot.expect("transaction still open");
                // Loud-degrade: rollback failures log at error and never
                // reach the caller; the connection returns to the pool on
                // scope drop either way.
                let result = tokio::task::spawn_blocking(move || conn.rollback()).await;
                match result {
                    Err(join_error) => {
                        tracing::error!(error = %join_error, "oracle txn rollback join failed")
                    }
                    Ok(Err(error)) => {
                        tracing::error!(error = %error, "oracle txn rollback failed")
                    }
                    Ok(Ok(())) => {}
                }
                return;
            }
            other => other,
        };

        #[cfg(not(feature = "oracle"))]
        let result = match inner {
            TxInner::Postgres(mut slot) => {
                slot.take()
                    .expect("transaction still open")
                    .rollback()
                    .await
            }
            TxInner::MySql(mut slot) => {
                slot.take()
                    .expect("transaction still open")
                    .rollback()
                    .await
            }
            TxInner::Sqlite(mut slot) => {
                slot.take()
                    .expect("transaction still open")
                    .rollback()
                    .await
            }
            #[cfg(feature = "mssql")]
            TxInner::MsSql(slot) => {
                slot.take()
                    .expect("transaction still open")
                    .rollback()
                    .await
            }
        };

        #[cfg(feature = "oracle")]
        let result = match inner {
            TxInner::Postgres(mut slot) => {
                slot.take()
                    .expect("transaction still open")
                    .rollback()
                    .await
            }
            TxInner::MySql(mut slot) => {
                slot.take()
                    .expect("transaction still open")
                    .rollback()
                    .await
            }
            TxInner::Sqlite(mut slot) => {
                slot.take()
                    .expect("transaction still open")
                    .rollback()
                    .await
            }
            #[cfg(feature = "mssql")]
            TxInner::MsSql(mut slot) => {
                slot.take()
                    .expect("transaction still open")
                    .rollback()
                    .await
            }
            TxInner::Oracle(_) => unreachable!("oracle rollback handled above"),
        };

        // Loud-degrade (2026-12-19 sweep): the doc promised rollback
        // failures log at error, but the non-oracle arms discarded the
        // result silently. Log it; the caller still never sees it.
        if let Err(error) = result {
            tracing::error!(error = %error, "txn rollback failed");
        }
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

/// MySQL cell decode: NULL → decimal-string → signed/unsigned int → float →
/// JSON → string → null. Mirrors the fork's knex/mysql2 surface exactly —
/// `mysql2/lib/parsers/text_parser.js` default casting (knex sets no
/// `typeCast`, `decimalNumbers` stays off):
///
/// * `TINY`/`SHORT`/`LONG`/`INT24`/`YEAR` → `parseLengthCodedIntNoBigCheck` —
///   JS numbers. **Boolean columns are TINYINT(1) and ride as `0/1` numbers**
///   (no boolean special-casing in mysql2's default; the fork's schema layer
///   types the field `boolean` but reads hand driver values straight through).
/// * `LONGLONG` (BIGINT) → `parseLengthCodedInt` — JS numbers too, unlike pg's
///   int8-as-text (aggregate `count` stays `{"count":5}` on mysql).
/// * `DECIMAL`/`NEWDECIMAL` → `readLengthCodedString("ascii")` — **text
///   always**, since `decimalNumbers` is off (knex mysql2 default). SUM(int)
///   and AVG(int) are DECIMAL at the server, so sums/averages surface as
///   strings (`{"sum":{"views":"150"}}`) — the DECIMAL-as-string family.
///   sqlx carries no raw-byte escape hatch for mysql, so the string form
///   decodes through `rust_decimal` (`= sqlx rust_decimal` feature) whose
///   parse/Display preserves the server's printed scale verbatim.
/// * `FLOAT`/`DOUBLE` → JS numbers.
/// * `JSON` → `packet.parseJson` — parsed documents (mysql2 auto-parses JSON
///   columns; MariaDB's LONGTEXT-encoded JSON rides the same extended-metadata
///   branch).
/// * `CHAR`/`VARCHAR`/`TEXT`/… (non-binary collation) → strings.
/// * DATE/DATETIME/TIMESTAMP/TIME → mysql2 hands `Date` objects (JSON-stringed
///   to ISO by the server). No matrix or registry surface carries date/time
///   columns (the parity fixtures and the three `directus_*` meta reads have
///   none — verified by column introspection), and sqlx without the `chrono`
///   feature exposes no public decode for them, so they fall through to null
///   with the gap recorded in `CONTRACT.toml [rung.mysql]`.
///
/// Unsigned integers (`id int unsigned` is the fork's mysql auto-increment PK
/// spelling) decode through sqlx's `u64` arm — int types carry an UNSIGNED
/// flag, and node's numbers are IEEE doubles; values in matrix range are
/// exact in both.
fn mysql_row(row: &sqlx::mysql::MySqlRow) -> Result<RowMap, DbError> {
    let mut map = RowMap::new();

    for (index, column) in row.columns().iter().enumerate() {
        let name = column.name().to_owned();
        map.insert(name, decode_cell_mysql(row, index));
    }

    Ok(map)
}

fn decode_cell_mysql(row: &sqlx::mysql::MySqlRow, index: usize) -> Value {
    if matches!(row.try_get_raw(index), Ok(raw) if raw.is_null()) {
        return Value::Null;
    }

    let type_name = row.columns()[index].type_info().name();

    // DECIMAL/NEWDECIMAL → string, keeping the server's printed scale
    // (`150`, `30.0000` for avg) — mysql2's `decimalNumbers`-off surface.
    if type_name == "DECIMAL"
        && let Ok(value) = row.try_get::<sqlx::types::Decimal, _>(index)
    {
        return Value::String(value.to_string());
    }

    // Integer families (incl. TINYINT(1) — sqlx names it "BOOLEAN" but its
    // compatibility still decodes Tiny) → JS numbers. Signed first, then
    // unsigned (`id int unsigned` is the mysql PK spelling).
    if matches!(
        type_name,
        "TINYINT"
            | "SMALLINT"
            | "MEDIUMINT"
            | "INT"
            | "BIGINT"
            | "YEAR"
            | "BOOLEAN"
            | "TINYINT UNSIGNED"
            | "SMALLINT UNSIGNED"
            | "MEDIUMINT UNSIGNED"
            | "INT UNSIGNED"
            | "BIGINT UNSIGNED"
    ) {
        if let Ok(value) = row.try_get::<i64, _>(index) {
            return Value::Number(value.into());
        }

        if let Ok(value) = row.try_get::<u64, _>(index) {
            return Value::Number(value.into());
        }
    }

    if let Ok(value) = row.try_get::<f64, _>(index) {
        return serde_json::Number::from_f64(value)
            .map(Value::Number)
            .unwrap_or(Value::Null);
    }

    if let Ok(value) = row.try_get::<f32, _>(index) {
        return serde_json::Number::from_f64(value as f64)
            .map(Value::Number)
            .unwrap_or(Value::Null);
    }

    // JSON columns → parsed documents (mysql2 `packet.parseJson`).
    if let Ok(value) = row.try_get::<Json<Value>, _>(index) {
        return value.0;
    }

    // String columns ride mysql2's string casting (non-binary collation).
    if let Ok(value) = row.try_get::<String, _>(index) {
        return Value::String(value);
    }

    // Blob text (LONGTEXT variants carry non-binary collations too, but the
    // binary-collation spellings decode as bytes → lossy string).
    if let Ok(value) = row.try_get::<Vec<u8>, _>(index) {
        return Value::String(String::from_utf8_lossy(&value).into_owned());
    }

    Value::Null
}

fn sqlite_row(row: &sqlx::sqlite::SqliteRow) -> Result<RowMap, DbError> {
    let mut map = RowMap::new();

    for (index, column) in row.columns().iter().enumerate() {
        let name = column.name().to_owned();
        map.insert(name, decode_cell_sqlite(row, index));
    }

    Ok(map)
}

/// Postgres cell decode: NULL → uuid → numeric → i64 → f64 → bool → JSON →
/// text → bytes fallback. The first decode that type-checks wins. Mirrors the
/// fork's knex/pg surface: uuid columns return canonical text spellings, json /
/// jsonb columns arrive **parsed** (node-pg deserializes them into JS values),
/// and numeric columns arrive as postgres's canonical text form (node-pg keeps
/// numeric values as strings, unrounded) — typed casting per field (booleans,
/// dates) happens in the query engine's shaping layer, driven by schema types.
fn decode_cell_postgres(row: &sqlx::postgres::PgRow, index: usize) -> Value {
    if matches!(row.try_get_raw(index), Ok(raw) if raw.is_null()) {
        return Value::Null;
    }

    // uuid (binary wire: 16 raw bytes) → canonical 8-4-4-4-12 text. System
    // tables carry uuid PKs/FKs; the fork's drivers surface them as strings.
    if let Ok(value) = row.try_get::<uuid::Uuid, _>(index) {
        return Value::String(value.to_string());
    }

    // numeric → postgres's own text rendering (a JS string at the fork). The
    // binary wire shape is decoded to the exact bytes `numeric_out` prints —
    // trailing dscale zeros included, e.g. avg(int) → "30.0000000000000000".
    if let Ok(raw) = row.try_get_raw(index)
        && raw.type_info().name() == "NUMERIC"
    {
        let decoded = match raw.format() {
            sqlx::postgres::PgValueFormat::Binary => {
                raw.as_bytes().ok().and_then(numeric_wire_to_canonical_text)
            }
            sqlx::postgres::PgValueFormat::Text => raw.as_str().ok().map(str::to_owned),
        };

        if let Some(value) = decoded {
            return Value::String(value);
        }
        // A malformed numeric falls through to the null terminator below.
        return Value::Null;
    }

    // int8/bigint: node-pg's default int8 parser keeps the text — the fork's
    // payload service passes the string through untouched, so aggregate counts
    // (`count: "5"`) and sums (`sum: "150"`) surface as JSON strings on pg.
    // The fork's meta service alone runs `Number(...)` over counts — the meta
    // path in the query engine mirrors that conversion.
    if let Ok(value) = row.try_get::<i64, _>(index) {
        return Value::String(value.to_string());
    }

    // int4/int2: node-pg parses those to JS numbers (its int4/int2 parsers are
    // numeric).
    if let Ok(value) = row.try_get::<i32, _>(index) {
        return Value::Number(value.into());
    }

    if let Ok(value) = row.try_get::<i16, _>(index) {
        return Value::Number(value.into());
    }

    if let Ok(value) = row.try_get::<bool, _>(index) {
        return Value::Bool(value);
    }

    // json / jsonb → parsed as a JSON document (node-pg behavior: `pg` parses
    // json/jsonb types automatically, so the fork's payload service receives
    // real objects — never the wire text).
    if let Ok(value) = row.try_get::<Json<Value>, _>(index) {
        return value.0;
    }

    // float8 has no numeric-int fallback; single floats decode via f32.
    if let Ok(value) = row.try_get::<f64, _>(index) {
        return serde_json::Number::from_f64(value)
            .map(Value::Number)
            .unwrap_or(Value::Null);
    }

    if let Ok(value) = row.try_get::<f32, _>(index) {
        return serde_json::Number::from_f64(value as f64)
            .map(Value::Number)
            .unwrap_or(Value::Null);
    }

    if let Ok(value) = row.try_get::<String, _>(index) {
        return Value::String(value);
    }

    if let Ok(value) = row.try_get::<Vec<u8>, _>(index) {
        return Value::String(String::from_utf8_lossy(&value).into_owned());
    }

    Value::Null
}

/// Decode the postgres numeric **binary wire** format into the canonical text
/// postgres's `numeric_out` prints (the exact string node-pg hands the fork).
///
/// Wire shape (pg source `numeric_recv`): `int16 ndigits`, `int16 weight`,
/// `int16 sign`, `int16 dscale`, then `ndigits` base-10000 digit groups stored
/// most-significant-first (group `i` sits at exponent `weight - i`). Weight is
/// the exponent of the leading group; dscale is the exact count of printable
/// decimal digits after the point — trailing zeros carry significance (`avg`
/// on an int column prints `"30.0000000000000000"`, never `"30"`).
fn numeric_wire_to_canonical_text(bytes: &[u8]) -> Option<String> {
    const NUMERIC_POS: i32 = 0x0000;
    const NUMERIC_NEG: i32 = 0x4000;
    const NUMERIC_NAN: i32 = 0xC000;
    const NUMERIC_PINF: i32 = 0xD000;
    const NUMERIC_NINF: i32 = 0xF000;

    let read_i16 = |offset: usize| -> Option<i16> {
        Some(i16::from_be_bytes(
            bytes.get(offset..offset + 2)?.try_into().ok()?,
        ))
    };

    let ndigits = read_i16(0)?.max(0) as usize;
    let weight = read_i16(2)? as i32;
    // Sign codes are 16-bit patterns (0xC000…), widen unsigned.
    let sign = read_i16(4)? as u16 as i32;
    let dscale = read_i16(6)?.max(0) as usize;

    let mut digits = Vec::with_capacity(ndigits.min(bytes.len().saturating_sub(8) / 2));
    for index in 0..ndigits {
        digits.push(read_i16(8 + 2 * index)? as i32);
    }

    match sign {
        NUMERIC_NAN => return Some("NaN".to_owned()),
        NUMERIC_PINF => return Some("Infinity".to_owned()),
        NUMERIC_NINF => return Some("-Infinity".to_owned()),
        NUMERIC_NEG => {}
        NUMERIC_POS => {}
        other => return Some(format!("sign {other}")),
    }

    let mut output = String::new();
    if sign == NUMERIC_NEG {
        output.push('-');
    }

    // Integer part: groups from exponent `weight` down to `0`. The leading
    // printable group prints unpadded (postgres shows `1`, not `0001`); every
    // later group is zero-padded to its full base-10000 width.
    if weight < 0 {
        output.push('0');
    } else {
        for index in 0..=weight as usize {
            let digit = digits.get(index).copied().unwrap_or(0);
            if index == 0 {
                output.push_str(&digit.to_string());
            } else {
                output.push_str(&format!("{digit:04}"));
            }
        }
    }

    // Fraction: exactly dscale digits. The group covering the k-th block after
    // the decimal point sits at exponent -k, i.e. digit index `weight + k`
    // (zero, with leading zeros filling in, when the group was suppressed).
    // dscale prints verbatim — never trimmed.
    if dscale > 0 {
        output.push('.');

        let mut printed = 0usize;
        let mut block = 1usize;

        while printed < dscale {
            let index = weight + block as i32;
            let digit = if index >= 0 && ndigits > 0 {
                digits.get(index as usize).copied().unwrap_or(0)
            } else {
                0
            };

            for character in format!("{digit:04}").chars() {
                if printed == dscale {
                    break;
                }
                output.push(character);
                printed += 1;
            }

            block += 1;
        }
    }

    Some(output)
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

/// MSSQL cell decode: NULL → bit bool → int family (incl. the `intn`
/// nullable-int aggregate spelling) → float/real JS numbers →
/// decimal/money exact text → uniqueidentifier canonical text → f64/f32 →
/// strings → bytes fallback. Mirrors the fork's knex-mssql surface — the
/// tedious driver decodes BIT to JS booleans (the fork's `published: true`
/// wire bytes on mssql, unlike mysql TINYINT(1)'s 0/1 or sqlite's 0/1),
/// integer payloads to JS numbers, NVARCHAR/NVARCHAR(MAX)/VARCHAR to strings,
/// and UNIQUEIDENTIFIER to its canonical 8-4-4-4-12 text; TDS date/time
/// types (.datetime2/.datetimeoffset) have no decode arm in this sqlx-less
/// build and fall to null with the gap recorded in `CONTRACT.toml
/// [rung.mssql]` (no matrix or registry surface carries date/time columns —
/// the auth/session expiry comparison rides server-side GETDATE() text).
///
/// Type names verified against the live mssql/server:2025 stack in the
/// feasibility spike (crates/db/docs note + runbook §11): `bit`, `tinyint`,
/// `int`, `bigint`, `intn`, `decimal`, `money`, `float`, `real`,
/// `nvarchar`, `varchar`, `uniqueidentifier`, `varbinary`, `numeric` (for
/// SCOPE_IDENTITY()).
#[cfg(feature = "mssql")]
fn mssql_row(row: &sqlx_mssql_rs::MssqlRow) -> Result<RowMap, DbError> {
    let mut map = RowMap::new();

    for (index, column) in row.columns().iter().enumerate() {
        let name = column.name().to_owned();
        map.insert(name, decode_cell_mssql(row, index));
    }

    Ok(map)
}

#[cfg(feature = "mssql")]
fn decode_cell_mssql(row: &sqlx_mssql_rs::MssqlRow, index: usize) -> Value {
    if matches!(row.try_get_raw(index), Ok(raw) if raw.is_null()) {
        return Value::Null;
    }

    let type_name = row.columns()[index].type_info().name();

    // BIT → JS boolean (tedious bit decode — the fork mssql boolean family).
    if type_name == "bit" || type_name == "bitn" {
        if let Ok(value) = row.try_get::<bool, _>(index) {
            return Value::Bool(value);
        }
    }

    // Integer families (tinyint/smallint/int/bigint + `intn`, the nullable
    // aggregate spelling the bridge reports for COUNT/SUM/AVG over ints) →
    // JS numbers, like tedious.
    if matches!(
        type_name,
        "int" | "intn" | "tinyint" | "smallint" | "smallintn" | "bigint"
    ) {
        if let Ok(value) = row.try_get::<i64, _>(index) {
            return Value::Number(value.into());
        }
    }

    // float/real → JS numbers (tedious FLT8/FLT4).
    if matches!(type_name, "float" | "real")
        && let Some(value) = row
            .try_get::<f64, _>(index)
            .ok()
            .and_then(serde_json::Number::from_f64)
    {
        return Value::Number(value);
    }

    // decimal/money/numeric → exact text (rust_decimal Display preserves the
    // server's scale; the DECIMAL-as-string family mirrors the mysql rung's
    // NEWDECIMAL posture — latent on this matrix: no fixture carries a
    // decimal/money column, and mssql AVG(int) is INT so aggregates stay
    // numbers, matching the sqlite/pg capture bytes).
    if matches!(type_name, "decimal" | "money" | "smallmoney" | "numeric")
        && let Ok(value) = row.try_get::<sqlx::types::Decimal, _>(index)
    {
        return Value::String(value.to_string());
    }

    // uniqueidentifier → canonical 8-4-4-4-12 text (tedious UUIDN decode).
    if let Ok(value) = row.try_get::<uuid::Uuid, _>(index) {
        return Value::String(value.to_string());
    }

    if let Ok(value) = row.try_get::<f64, _>(index) {
        return serde_json::Number::from_f64(value)
            .map(Value::Number)
            .unwrap_or(Value::Null);
    }

    if let Ok(value) = row.try_get::<f32, _>(index) {
        return serde_json::Number::from_f64(value as f64)
            .map(Value::Number)
            .unwrap_or(Value::Null);
    }

    // NVARCHAR (incl. NVARCHAR(MAX)) / VARCHAR / CHAR / TEXT → strings
    // (tedious BIGVARCHR etc.).
    if let Ok(value) = row.try_get::<String, _>(index) {
        return Value::String(value);
    }

    // varbinary/binary → lossy bytes-string (matches the other rungs).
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
    /// Pool acquisition or connection failure.
    Pool(sqlx::Error),
    #[error("query failed: {0}")]
    /// The statement itself failed.
    Query(sqlx::Error),
    #[error("unsupported dialect for this operation: {dialect}")]
    /// A dialect family has no strategy for this engine call.
    UnsupportedDialect {
        /// The dialect that cannot serve this operation.
        dialect: String,
    },
    #[error("invalid configuration: {0}")]
    /// A configuration value the engine cannot act on.
    Configuration(String),
    #[error("storage full: {0}")]
    /// Disk/volume full (SQLITE_FULL, PG 53100, MySQL 1021/1114, ENOSPC):
    /// typed so callers surface 503, never a generic 500 (lane C 2026-12-25).
    StorageFull(String),
    #[error("oracle driver failure: {0}")]
    /// The oracle rung's TNS driver surfaced an error (`oracledb` crate —
    /// connect strings, pool acquisition, ORA- server errors, decode
    /// mismatches). Message-form like [`DbError::Configuration`] because the
    /// driver's error type is its own (`oracledb::Error`), not `sqlx::Error`.
    Oracle(String),
}

impl DbError {
    /// True when this error is a disk/volume-full condition, including
    /// string-wrapped paths that lost the driver code.
    #[must_use]
    pub fn is_storage_full(&self) -> bool {
        match self {
            Self::StorageFull(_) => true,
            Self::Query(error) | Self::Pool(error) => storage_full_signal(
                error.as_database_error().and_then(|e| e.code()).as_deref(),
                &error.to_string(),
            ),
            other => storage_full_signal(None, &other.to_string()),
        }
    }
}

/// Disk-full signals per dialect: SQLite SQLITE_FULL (13) / message,
/// Postgres SQLSTATE 53100, MySQL 1021 (disk full) / 1114 (table full),
/// plus raw ENOSPC text from IO layers.
#[must_use]
pub fn storage_full_signal(code: Option<&str>, message: &str) -> bool {
    if matches!(code, Some("13" | "53100" | "1021" | "1114")) {
        return true;
    }
    let text = message.to_ascii_lowercase();
    text.contains("database or disk is full")
        || text.contains("disk is full")
        || text.contains("no space left on device")
        || text.contains("sqlite_full")
        || text.contains("53100")
}

impl From<sqlx::Error> for DbError {
    fn from(error: sqlx::Error) -> Self {
        let code = error
            .as_database_error()
            .and_then(|e| e.code())
            .map(|c| c.into_owned());
        if storage_full_signal(code.as_deref(), &error.to_string()) {
            return Self::StorageFull(error.to_string());
        }
        match error {
            sqlx::Error::Configuration(_) | sqlx::Error::InvalidArgument(_) => {
                Self::Configuration(error.to_string())
            }
            other => Self::Query(other),
        }
    }
}

#[cfg(test)]
mod synchronous_tests {
    use super::sqlite_synchronous_from_env;
    use sqlx::sqlite::SqliteSynchronous;

    #[test]
    fn storage_full_signals_are_typed() {
        use super::{DbError, storage_full_signal};
        assert!(storage_full_signal(Some("13"), "x"));
        assert!(storage_full_signal(Some("53100"), "x"));
        assert!(storage_full_signal(None, "database or disk is full"));
        assert!(storage_full_signal(
            None,
            "No space left on device (os error 28)"
        ));
        assert!(!storage_full_signal(Some("19"), "UNIQUE constraint failed"));
        assert!(DbError::Configuration("database or disk is full".into()).is_storage_full());
        assert!(!DbError::Configuration("generic".into()).is_storage_full());
    }

    #[test]
    fn full_is_default_normal_is_explicit_opt_in() {
        assert_eq!(
            sqlite_synchronous_from_env(None).expect("default"),
            SqliteSynchronous::Full
        );
        assert_eq!(
            sqlite_synchronous_from_env(Some("FULL")).expect("full"),
            SqliteSynchronous::Full
        );
        assert_eq!(
            sqlite_synchronous_from_env(Some(" normal ")).expect("normal"),
            SqliteSynchronous::Normal
        );
        assert!(sqlite_synchronous_from_env(Some("OFF")).is_err());
        assert!(sqlite_synchronous_from_env(Some("EXTRA")).is_err());
    }
}

#[cfg(test)]
mod numeric_wire_tests {
    use super::numeric_wire_to_canonical_text;

    /// pg `numeric_recv` wire encoder for test vectors: ndigits, weight, sign,
    /// dscale, then base-10000 digit groups (most-significant group first).
    fn wire(weight: i16, dscale: i16, sign: i16, digits: &[i16]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend((digits.len() as i16).to_be_bytes());
        bytes.extend(weight.to_be_bytes());
        bytes.extend(sign.to_be_bytes());
        bytes.extend(dscale.to_be_bytes());
        for digit in digits {
            bytes.extend(digit.to_be_bytes());
        }
        bytes
    }

    #[test]
    fn decodes_canonical_numeric_text_like_numeric_out() {
        // avg(int) on postgres: numeric with full dscale trailing zeros —
        // the string node-pg surfaces, not a rounded float.
        assert_eq!(
            numeric_wire_to_canonical_text(&wire(0, 16, 0x0000, &[30])),
            Some("30.0000000000000000".to_owned())
        );

        // sum/count/bigint-typed values keep no fraction.
        assert_eq!(
            numeric_wire_to_canonical_text(&wire(0, 0, 0x0000, &[150])),
            Some("150".to_owned())
        );

        // A zero numeric (ndigits 0, leading group suppressed).
        assert_eq!(
            numeric_wire_to_canonical_text(&wire(0, 0, 0x0000, &[])),
            Some("0".to_owned())
        );

        // Multi-group integer with a short fraction.
        assert_eq!(
            numeric_wire_to_canonical_text(&wire(2, 2, 0x0000, &[1, 2345, 6789, 1200])),
            Some("123456789.12".to_owned())
        );

        // Sub-unit values: leading zero groups suppressed by the wire weight.
        assert_eq!(
            numeric_wire_to_canonical_text(&wire(-1, 6, 0x0000, &[12, 3400])),
            Some("0.001234".to_owned())
        );
        assert_eq!(
            numeric_wire_to_canonical_text(&wire(-2, 8, 0x0000, &[1234])),
            Some("0.00001234".to_owned())
        );

        // Negative and fractional-negative spellings.
        assert_eq!(
            numeric_wire_to_canonical_text(&wire(0, 1, 0x0000, &[12, 5000])),
            Some("12.5".to_owned())
        );
        assert_eq!(
            numeric_wire_to_canonical_text(&wire(-1, 1, 0x4000, &[5000])),
            Some("-0.5".to_owned())
        );

        // Specials print as postgres's numeric_out does.
        assert_eq!(
            numeric_wire_to_canonical_text(&wire(0, 0, -16384, &[])),
            Some("NaN".to_owned())
        );
        assert_eq!(
            numeric_wire_to_canonical_text(&wire(0, 0, -12288, &[])),
            Some("Infinity".to_owned())
        );
        assert_eq!(
            numeric_wire_to_canonical_text(&wire(0, 0, -4096, &[])),
            Some("-Infinity".to_owned())
        );
    }
}

/// Parse the engine's oracle location (`oracle://user:password@host:port/
/// service` — the shape `crates/api/src/state.rs` renders from the fork's
/// `DB_*` env) into the driver's (user, password, connectString) triple plus
/// pool bounds. The connect string is exactly the fork's knex-oracledb
/// `resolveConnectString` spell (`host:port/database`, service name).
#[cfg(feature = "oracle")]
fn parse_oracle_location(
    location: &str,
) -> Result<((String, String, String), (usize, usize)), DbError> {
    let rest = location.strip_prefix("oracle://").ok_or_else(|| {
        DbError::Configuration(format!("oracle location must be oracle://…: {location}"))
    })?;
    let (creds, host_part) = rest.rsplit_once('@').ok_or_else(|| {
        DbError::Configuration("oracle location needs user:password@host".to_owned())
    })?;
    let (user, password) = creds.split_once(':').ok_or_else(|| {
        DbError::Configuration("oracle credentials need user:password".to_owned())
    })?;
    let (hostport, service) = host_part.split_once('/').ok_or_else(|| {
        DbError::Configuration("oracle location needs host:port/service".to_owned())
    })?;
    let (host, port) = match hostport.split_once(':') {
        Some((host, port)) => (host, port),
        None => (hostport, "1521"),
    };
    let connect_string = format!("{host}:{port}/{service}");
    Ok((
        (user.to_owned(), password.to_owned(), connect_string),
        (1, 10),
    ))
}

/// Materialize the fragment's bind list as the driver's `&dyn ToDbValue`
/// parameters. Bools ride `1/0` per the fork's knex-oracledb `prepBindings`
/// (`typeof value === 'boolean'` → number — node_modules/knex lib/dialects/
/// oracledb/index.js), NULL binds as an untyped null, numbers bind i64 when
/// exactly integral, strings ride verbatim, JSON payloads ride serialized
/// text (the fork's varchar2(4000)-is-json posture for json columns).
#[cfg(feature = "oracle")]
fn oracle_params(binds: &[Value]) -> Vec<Box<dyn oracledb::ToDbValue>> {
    binds
        .iter()
        .map(|value| match value {
            Value::Null => Box::new(None::<String>) as Box<dyn oracledb::ToDbValue>,
            Value::Bool(flag) => {
                Box::new(if *flag { 1i64 } else { 0i64 }) as Box<dyn oracledb::ToDbValue>
            }
            Value::Number(number) => {
                if let Some(i) = number.as_i64()
                    && number.as_f64().is_some_and(|f| f == i as f64)
                {
                    Box::new(i) as Box<dyn oracledb::ToDbValue>
                } else {
                    Box::new(number.as_f64().unwrap_or(0.0)) as Box<dyn oracledb::ToDbValue>
                }
            }
            Value::String(text) => Box::new(text.clone()) as Box<dyn oracledb::ToDbValue>,
            Value::Array(_) | Value::Object(_) => {
                Box::new(value.to_string()) as Box<dyn oracledb::ToDbValue>
            }
        })
        .collect()
}

/// Decode one oracle cursor into `RowMap`s keyed by (aliased) column name,
/// rows in fetch order and columns in describe order — the fork's knex-
/// oracledb surface: node-oracledb hands the payload service raw driver
/// values, so NUMBER arrives as a JS number (i64 when exactly integral,
/// f64 otherwise), VARCHAR2/CHAR/CLOB as strings, native BOOLEAN as booleans.
#[cfg(feature = "oracle")]
fn decode_oracle_cursor(cursor: oracledb::Cursor) -> Result<Vec<RowMap>, DbError> {
    let meta: Vec<(String, &'static oracledb::DbType)> = cursor
        .columns()
        .iter()
        .map(|m| (m.name().to_owned(), m.db_type()))
        .collect();
    let mut rows = Vec::new();
    for row in cursor {
        let row = row.map_err(|e| DbError::Oracle(e.to_string()))?;
        let mut map = RowMap::new();
        for (index, (name, db_type)) in meta.iter().enumerate() {
            map.insert(name.clone(), decode_cell_oracle(&row, index, *db_type));
        }
        rows.push(map);
    }
    Ok(rows)
}

#[cfg(feature = "oracle")]
fn decode_cell_oracle(
    row: &oracledb::Row,
    index: usize,
    db_type: &'static oracledb::DbType,
) -> Value {
    // The type dispatch mirrors node-oracledb's thin-client fetch table; the
    // type names verified live in the feasibility spike (server 23.26.4.0.0).
    // Type identity rides `DbType::num()` (the driver's published oracle-type
    // ids) — matching by const identity, which survives the driver's fresh
    // per-statement `Metadata` describes (ptr identity does not).
    if db_type.is_date_type() {
        // TIMESTAMP / DATE / TIMESTAMP WITH (LOCAL) TIME ZONE: decode to the
        // driver's ISO text (`YYYY-MM-DDTHH:MM:SS[.nnn…]`). No matrix or
        // system-meta surface carries date/time columns (the auth/session
        // expiry filter rides server-side `SYSDATE` per the fork's
        // `NLS_TIMESTAMP_FORMAT` session merge); the exact node-oracledb
        // JS-Date re-serialization spine is recorded in `CONTRACT.toml
        // [rung.oracle]` known_gaps.
        if let Ok(Some(timestamp)) = row.get::<Option<oracledb::OracleTimestamp>>(index) {
            return Value::String(timestamp.to_string());
        }
        return Value::Null;
    }

    if db_type.num() == oracledb::DB_TYPE_BOOLEAN.num() {
        // Oracle 23ai native BOOLEAN (no matrix surface carries one — the
        // fork's knex boolean columns are NUMBER(1)).
        if let Ok(Some(flag)) = row.get::<Option<bool>>(index) {
            return Value::Bool(flag);
        }
        return Value::Null;
    }

    if db_type.num() == oracledb::DB_TYPE_NUMBER.num()
        || db_type.num() == oracledb::DB_TYPE_BINARY_INTEGER.num()
    {
        // NUMBER → JS number (node-oracledb NUMERIC fetch). Exact-integral
        // values ride i64 (COUNT/SUM/MAX over the fixture ints stay `5/150/50`
        // like the captured bytes); anything else rides f64. The exact-text
        // `OracleNumber` arm only fires past i64/f64 fidelity — recorded
        // posture, unreachable on the matrix.
        if let Ok(Some(value)) = row.get::<Option<i64>>(index) {
            return Value::Number(value.into());
        }
        if let Ok(Some(value)) = row.get::<Option<f64>>(index)
            && let Some(number) = serde_json::Number::from_f64(value)
        {
            return Value::Number(number);
        }
        if let Ok(Some(exact)) = row.get::<Option<oracledb::OracleNumber>>(index) {
            return Value::String(exact.to_string());
        }
        return Value::Null;
    }

    if db_type.is_string_type() {
        // VARCHAR2/NVARCHAR2/CHAR/CLOB/… → JS strings (node-oracledb STRING
        // fetch; LOBs auto-fetched for the fixture sizes). The fork's knex
        // json columns are varchar2(4000) `check (… is json)` — plain
        // VARCHAR2 — and ride here too (the engine's json shaping layer does
        // document-side handling per schema type).
        if let Ok(Some(text)) = row.get::<Option<String>>(index) {
            return Value::String(text);
        }
        return Value::Null;
    }

    // Remaining types (native BOOLEAN-typed OSON, RAW/BLOB/ROWID/objects/
    // native OSON JSON columns) have no matrix or registry surface: uuid
    // columns are char(36) strings, json columns are varchar2(4000). They
    // decode to null with the gap recorded in `CONTRACT.toml [rung.oracle]`
    // known_gaps (the mssql rung posture for decode-less types).
    Value::Null
}
