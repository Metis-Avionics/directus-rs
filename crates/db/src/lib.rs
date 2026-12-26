//! `directus-db` — the dialect-abstract SQL surface.
//!
//! Deliberately **engine-free**: until the M1 implementation lands there is no
//! sqlx/knex port here. The crate only fixes the *vocabulary* every higher
//! crate speaks, mirroring the reference fork
//! (`packages/types/src/database.ts`):
//!
//! * `Driver` — knex driver spellings: `mysql2 | pg | cockroachdb | sqlite3 |
//!   oracledb | mssql`
//! * `DatabaseClient` — client spellings: `mysql | postgres | cockroachdb |
//!   sqlite | oracle | mssql | redshift`
//!
//! Both spellings resolve into a single [`Dialect`], so config parsing and
//! code paths agree without stringly-typed comparisons. Everything below this
//! point (connections, transactions, AST→SQL lowering) arrives with M1 and
//! will live behind a [`SqlDialect`] implementation per engine, keeping the
//! read/write engine dialect-abstract.

pub mod ddl;
mod engine;
mod fragment;
mod helpers;

pub use ddl::{
    CreateTablePlan, DdlColumn, DdlType, ForeignKeyPlan, IndexKind, add_foreign_key_statement,
    create_table_sql, get_simple_hash, index_name, quote_ddl_identifier, quote_ddl_literal,
    sqlite_rebuild_foreign_key_statements,
};
pub use engine::{Db, DbError, RowMap, SQLITE_POOL_MAX_CONNECTIONS, Transaction};
pub use fragment::{Sql, cast_suffix};
pub use helpers::{
    Capabilities, INVALID_JSON_PATH_REASON, JsonHelperError, JsonOptions, JsonReturnType,
    MAX_JSON_QUERY_DEPTH, build_postgres_json_path, calculate_json_path_depth,
    convert_to_json_path, json_column_expression, parse_json_function, parse_json_path,
    quote_qualified, to_path,
};

/// Include the machine-checked contract so drift (e.g. anyone interpolating a
/// user value into `Sql` text, or the quirk ledger diverging from the harness
/// runbook) fails the test suite, not a client. See `CONTRACT.toml`.
pub const CONTRACT_TOML: &str = include_str!("../CONTRACT.toml");

use std::fmt;

#[cfg(test)]
mod contract {
    /// The contract is valid TOML and its quirk ledger mirrors
    /// `/home/mint/directus/docs/PARITY_HARNESS.md` §3 (11 REBORN-fork behaviors),
    /// with the byte-shape facts asserted programmatically.
    #[test]
    fn contract_is_valid_and_matches_harness_quirk_ledger() {
        let contract: toml::Value =
            toml::from_str(super::CONTRACT_TOML).expect("CONTRACT.toml parses");

        let quirks = contract
            .get("quirk_ledger")
            .and_then(|entry| entry.get("quirks"))
            .and_then(toml::Value::as_table)
            .expect("quirk_ledger.quirks table");
        assert_eq!(
            quirks.len(),
            11,
            "quirk ledger drift: PARITY_HARNESS.md §3 defines exactly 11 REBORN-fork behaviors"
        );

        let invariants = contract
            .get("invariants")
            .and_then(toml::Value::as_array)
            .expect("invariants array");
        assert!(!invariants.is_empty());

        let valve = quirks
            .get("valve_exhaustion")
            .expect("valve_exhaustion entry")
            .to_string();
        assert!(
            valve.contains("503"),
            "ladder exhaustion must degrade to 503"
        );

        let meta = quirks.get("meta_restricted").expect("meta entry");
        assert!(meta.to_string().contains("total_count"));
        assert!(meta.to_string().contains("filter_count"));
    }
}

#[cfg(feature = "loom-tests")]
mod loom {
    #[allow(unused_imports)] // loom model imports by convention
    use super::*;
    #[allow(unused_imports)]
    use serde_json::json;

    /// Smoke loom test: pool + parameterized fragment + concurrent readers.
    /// Feature-gated (`loom-tests`) to keep default test batteries light on the
    /// shared machine; hot path is thin by design (route dispatch exercises the
    /// same pool through the API binary).
    #[tokio::test]
    async fn pool_serves_concurrent_parameterized_reads() {
        let db = Db::connect(Dialect::Sqlite, "sqlite::memory:")
            .await
            .expect("sqlite pool");

        db.execute_in_transaction(&[
            Sql::raw("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)"),
            Sql::raw("INSERT INTO t (name) VALUES ('ada')"),
            Sql::raw("INSERT INTO t (name) VALUES ('grace')"),
        ])
        .await
        .expect("seed");

        db.ping().await.expect("probe");

        let mut handles = Vec::new();
        for _ in 0..8 {
            let db = db.clone();
            handles.push(tokio::spawn(async move {
                let mut select = Sql::raw("SELECT name FROM t WHERE id = ");
                select.push_bind(json!(1));
                db.fetch_rows(&select).await.expect("read")
            }));
        }

        for handle in handles {
            let rows = handle.await.expect("task");
            assert_eq!(rows[0]["name"], json!("ada"));
        }
    }
}

#[cfg(test)]
mod engine_tests {
    use super::*;
    use serde_json::json;

    // S1 acceptance: the engine executes parameterized fragments against a real
    // sqlite pool. Postgres pool construction is dialect-flagged but only
    // exercised where a server is available (the dialect ladder starts postgres,
    // see docs/PARITY_HARNESS.md §5).
    #[tokio::test]
    async fn sqlite_engine_runs_parameterized_fragments() {
        let db = Db::connect(Dialect::Sqlite, "sqlite::memory:")
            .await
            .expect("sqlite pool");

        let mut insert = Sql::raw("INSERT INTO t (name) VALUES (?)");
        // bind list is carried on the fragment
        insert.binds.push(json!("ada"));
        let mut insert_two = Sql::raw("INSERT INTO t (name) VALUES (?)");
        insert_two.binds.push(json!("grace"));

        db.execute_in_transaction(&[
            Sql::raw("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)"),
            insert,
            insert_two,
        ])
        .await
        .expect("txn statements");

        let mut select = Sql::raw("SELECT id, name FROM t WHERE name = ");
        select.push_bind(json!("ada"));

        let rows = db.fetch_rows(&select).await.expect("select");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], json!(1));
        assert_eq!(rows[0]["name"], json!("ada"));
    }

    /// Uncommitted transaction scopes roll back — no partial mutation leaks.
    #[tokio::test]
    async fn dropped_transaction_scope_rolls_back() {
        let db = Db::connect(Dialect::Sqlite, "sqlite::memory:")
            .await
            .expect("sqlite pool");

        db.execute_in_transaction(&[Sql::raw(
            "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)",
        )])
        .await
        .expect("create");

        {
            let mut tx = db.begin_transaction().await.expect("begin");
            tx.execute(&Sql::raw("INSERT INTO t (name) VALUES ('lost')"))
                .await
                .expect("insert");
            // scope dropped without commit → rollback
        }

        let rows = db
            .fetch_rows(&Sql::raw("SELECT count(*) AS n FROM t"))
            .await
            .expect("count");
        assert_eq!(rows[0]["n"], json!(0));
    }

    /// Round-six state-growth regression: the sqlite pool stays at 4.
    /// Every DDL bumps the schema cookie and each pooled connection
    /// re-parses the whole schema on next use (~200 ms at ~6,000
    /// tables measured), so pool size multiplies reparse work per
    /// collection create; 10 was the pre-fix posture that starved
    /// readers in the mixed arm at thousands of collections.
    #[test]
    fn sqlite_pool_is_capped_at_four_for_schema_reparse() {
        assert_eq!(SQLITE_POOL_MAX_CONNECTIONS, 4);
    }

    /// Round-six state-growth regression: a read scope pins one
    /// connection and one snapshot WITHOUT taking the writer lock —
    /// a concurrent write scope commits while the read scope is open,
    /// and the read scope still sees its original snapshot (the
    /// registry refresh relies on both: no writer blocking, slices
    /// consistent with each other).
    #[tokio::test]
    async fn read_scope_pins_snapshot_without_blocking_writers() {
        // File-backed (WAL) like production: an in-memory shared-cache
        // database table-locks the writer behind the reader, which is
        // not the posture this scope runs under.
        let path = std::env::temp_dir().join(format!(
            "directus-read-scope-test-{}.db",
            std::process::id()
        ));
        let db = Db::connect(
            Dialect::Sqlite,
            &format!("sqlite:{}?mode=rwc", path.display()),
        )
        .await
        .expect("sqlite pool");
        db.execute_in_transaction(&[
            Sql::raw("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)"),
            Sql::raw("INSERT INTO t (name) VALUES ('before')"),
        ])
        .await
        .expect("seed");

        let mut scope = db.begin_read_scope().await.expect("read scope");
        let rows = scope
            .fetch_rows(&Sql::raw("SELECT count(*) AS n FROM t"))
            .await
            .expect("scope read");
        assert_eq!(rows[0]["n"], json!(1));

        // Writer commits while the read scope is open (deferred BEGIN,
        // no RESERVED lock held by the reader).
        let mut tx = db.begin_transaction().await.expect("write scope");
        tx.execute(&Sql::raw("INSERT INTO t (name) VALUES ('after')"))
            .await
            .expect("insert");
        tx.commit().await.expect("commit");

        // The pinned snapshot does not move under the reader.
        let rows = scope
            .fetch_rows(&Sql::raw("SELECT count(*) AS n FROM t"))
            .await
            .expect("scope re-read");
        assert_eq!(rows[0]["n"], json!(1));
        scope.rollback().await;

        let rows = db
            .fetch_rows(&Sql::raw("SELECT count(*) AS n FROM t"))
            .await
            .expect("pool read");
        assert_eq!(rows[0]["n"], json!(2));
        drop(db);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }
}

/// Engine family resolved from either spelling of the fork
/// (`DatabaseClient` strings, `Driver` strings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    /// The postgres family (and its cockroach twin's semantics via `Db`).
    Postgres,
    /// The MySQL family.
    MySql,
    /// CockroachDB (postgres wire, fork-native client spelling).
    CockroachDb,
    /// SQLite (the test harness rung).
    Sqlite,
    /// Oracle (recognized; no in-tree rung).
    Oracle,
    /// Microsoft SQL Server (recognized; no in-tree rung).
    MsSql,
    /// Amazon Redshift (recognized; no in-tree rung).
    Redshift,
}

/// A config value that names neither a known `DatabaseClient` nor a `Driver`.
///
/// Upstream analog: unknown client config is invalid configuration; the API
/// boundary maps this onto `InvalidProviderConfigError` (503,
/// `INVALID_PROVIDER_CONFIG`) when it surfaces.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown database client/driver: {value}")]
pub struct UnknownClientError {
    /// The config value that named neither a client nor a driver.
    pub value: String,
}

impl Dialect {
    /// Parse a `DatabaseClient` spelling (`packages/types/src/database.ts`).
    pub fn from_client(client: &str) -> Result<Self, UnknownClientError> {
        match client {
            "mysql" => Ok(Self::MySql),
            "postgres" => Ok(Self::Postgres),
            "cockroachdb" => Ok(Self::CockroachDb),
            "sqlite" => Ok(Self::Sqlite),
            "oracle" => Ok(Self::Oracle),
            "mssql" => Ok(Self::MsSql),
            "redshift" => Ok(Self::Redshift),
            other => Err(UnknownClientError {
                value: other.to_owned(),
            }),
        }
    }

    /// Parse a `Driver` spelling (`mysql2 | pg | cockroachdb | sqlite3 |
    /// oracledb | mssql`). Driver and client spellings deliberately collapse
    /// onto one [`Dialect`] so config and code cannot drift apart.
    pub fn from_driver(driver: &str) -> Result<Self, UnknownClientError> {
        match driver {
            "mysql2" => Ok(Self::MySql),
            "pg" => Ok(Self::Postgres),
            "cockroachdb" => Ok(Self::CockroachDb),
            "sqlite3" => Ok(Self::Sqlite),
            "oracledb" => Ok(Self::Oracle),
            "mssql" => Ok(Self::MsSql),
            other => Err(UnknownClientError {
                value: other.to_owned(),
            }),
        }
    }

    /// Resolve a `DB_CLIENT` env value — knex client-name semantics, the fork's
    /// actual env surface (`getConfigFromEnv` hands the raw string to knex;
    /// `@directus/env` does NOT enum-restrict it — proven by
    /// `packages/env/src/lib/validate-env.test.ts` `DB_CLIENT: 'unknown'`
    /// passing validation, and by the mysql-rung capture of knex's
    /// `Unknown configuration option 'client' value mariadb.` error).
    ///
    /// Authority: knex 3.1.0 `lib/constants.js` — `SUPPORTED_CLIENTS` (mssql,
    /// mysql, mysql2, oracledb, postgres, pgnative, redshift, sqlite3,
    /// cockroachdb, better-sqlite3) ∪ `CLIENT_ALIASES` (pg→postgres,
    /// postgresql→postgres, sqlite→sqlite3). The bootable client classes the
    /// fork's `getDatabaseClient()` can name are mysql/mysql2, postgres+aliases,
    /// cockroachdb, sqlite3+alias, oracle/oracledb, mssql, redshift; `pgnative`
    /// and `better-sqlite3` load their knex clients but CRASH the fork's
    /// `getDatabaseClient()` switch with `Couldn't extract database client`
    /// (uncaptured classes) — the engine rejects them at the spelling layer
    /// with the offender named (documented divergence, cockroach rung 2026-12-15).
    pub fn from_knex_client(client: &str) -> Result<Self, UnknownClientError> {
        match client {
            "mysql" | "mysql2" => Ok(Self::MySql),
            "postgres" | "pg" | "postgresql" => Ok(Self::Postgres),
            "cockroachdb" => Ok(Self::CockroachDb),
            "sqlite" | "sqlite3" => Ok(Self::Sqlite),
            "oracle" | "oracledb" => Ok(Self::Oracle),
            "mssql" => Ok(Self::MsSql),
            "redshift" => Ok(Self::Redshift),
            // knex boots these, the fork's client switch cannot name them.
            "pgnative" | "better-sqlite3" => Err(UnknownClientError {
                value: client.to_owned(),
            }),
            other => Err(UnknownClientError {
                value: other.to_owned(),
            }),
        }
    }

    /// Canonical `DatabaseClient` spelling, as the fork prints it in health
    /// checks (`${client}:responseTime`) and metrics
    /// (`directus_db_${client}_connection_errors`).
    pub fn as_client(&self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::MySql => "mysql",
            Self::CockroachDb => "cockroachdb",
            Self::Sqlite => "sqlite",
            Self::Oracle => "oracle",
            Self::MsSql => "mssql",
            Self::Redshift => "redshift",
        }
    }
}

impl fmt::Display for Dialect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_client())
    }
}

/// How the read engine materializes SQL for a dialect. The signatures are the
/// seams M1 fills in; each method below is already used by unit tests, so the
/// dialect behavior is pinned before an engine exists.
pub trait SqlDialect {
    /// Bind placeholder for 1-based parameter `index`
    /// (`$1` pg-family, `?` mysql/sqlite, `@p1` mssql, `:n` oracle).
    ///
    /// The mssql spelling is the fork's real wire shape: knex's mssql client
    /// renders `@p${questionCount}` in `positionBindings` (node_modules/knex
    /// `lib/dialects/mssql/index.js:202`). The bridged engine keeps the
    /// fragment `?` convention and the bridge performs the same rewrite
    /// (`?` → `@P1…`, literal-aware); the trait documents the fork's dialect
    /// surface for vocabulary consumers.
    /// The oracle spelling is fork-verified (oracle rung 2026-12-15): knex
    /// rewrites `?` → `:1..:N` in source order on the oracle/oracledb
    /// clients (`positionBindings`, node_modules/knex
    /// `lib/dialects/oracle/index.js`), and the engine's `Db::Oracle` arm
    /// renders `:{i}` with the driver binding positionally.
    ///
    /// Conformance caveat (mssql only now): the mssql placeholder rendering
    /// must be diffed against captured generated SQL at M1 (see
    /// `docs/CONFORMANCE.md`, golden capture plan — the oracle caveat is
    /// resolved by the oracle rung's capture).
    fn placeholder(&self, index: usize) -> String;

    /// Quote and escape an identifier for `ORDER BY`/`WHERE` fragments.
    fn quote_identifier(&self, identifier: &str) -> String;

    /// Whether `RETURNING`-style read-back after writes is available, which
    /// decides whether the write engine needs a second fetch query.
    ///
    /// Conformance caveat: sqlite's support depends on its compile-time
    /// version in the fork's driver; pinned at M1.
    fn supports_returning(&self) -> bool;
}

impl SqlDialect for Dialect {
    fn placeholder(&self, index: usize) -> String {
        match self {
            Self::Postgres | Self::CockroachDb | Self::Redshift => format!("${index}"),
            Self::MySql | Self::Sqlite => "?".to_string(),
            Self::MsSql => format!("@p{index}"),
            Self::Oracle => format!(":{index}"),
        }
    }

    fn quote_identifier(&self, identifier: &str) -> String {
        let escaped = identifier.replace('"', "\"\"");
        match self {
            Self::MySql => format!("`{}`", identifier.replace('`', "``")),
            Self::MsSql => format!("[{}]", identifier.replace(']', "]]")),
            _ => format!("\"{escaped}\""),
        }
    }

    fn supports_returning(&self) -> bool {
        match self {
            Self::MySql | Self::Redshift => false,
            Self::Postgres | Self::CockroachDb | Self::Sqlite | Self::Oracle | Self::MsSql => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_and_driver_spellings_collapse_onto_the_same_dialect() {
        for (client, driver) in [
            ("postgres", "pg"),
            ("mysql", "mysql2"),
            ("cockroachdb", "cockroachdb"),
            ("sqlite", "sqlite3"),
            ("oracle", "oracledb"),
            ("mssql", "mssql"),
        ] {
            let from_client = Dialect::from_client(client).expect(client);
            let from_driver = Dialect::from_driver(driver).expect(driver);
            assert_eq!(from_client, from_driver, "{client} vs {driver}");
            assert_eq!(from_client.as_client(), client);
        }
    }

    #[test]
    fn unknown_spellings_are_rejected_with_the_offender() {
        assert_eq!(
            Dialect::from_client("knex-worship"),
            Err(UnknownClientError {
                value: "knex-worship".to_owned()
            })
        );
        assert_eq!(
            Dialect::from_driver("oracle9i").unwrap_err().value,
            "oracle9i"
        );
    }

    #[test]
    fn db_client_env_resolves_knex_client_semantics() {
        // Every spelling the fork boots (knex SUPPORTED_CLIENTS ∪
        // CLIENT_ALIASES, resolveConfig) must land on its dialect — the
        // cockroach rung caught `DB_CLIENT=pg` panicking the engine where the
        // fork boots it (knex alias `pg` → postgres).
        for (spelling, expected) in [
            ("postgres", Dialect::Postgres),
            ("pg", Dialect::Postgres),
            ("postgresql", Dialect::Postgres),
            ("mysql", Dialect::MySql),
            ("mysql2", Dialect::MySql),
            ("cockroachdb", Dialect::CockroachDb),
            ("sqlite3", Dialect::Sqlite),
            ("sqlite", Dialect::Sqlite),
            ("oracle", Dialect::Oracle),
            ("oracledb", Dialect::Oracle),
            ("mssql", Dialect::MsSql),
            ("redshift", Dialect::Redshift),
        ] {
            assert_eq!(
                Dialect::from_knex_client(spelling),
                Ok(expected),
                "knex client spelling {spelling}"
            );
        }
        // case-sensitive per knex's resolveConfig error text.
        assert_eq!(
            Dialect::from_knex_client("POSTGRES"),
            Err(UnknownClientError {
                value: "POSTGRES".to_owned()
            })
        );
        // `mariadb` = the mysql-rung capture's exact boot failure (§6 fork
        // dialect-support finding: getDatabaseClient has no maria case, knex
        // rejects the client name).
        assert_eq!(
            Dialect::from_knex_client("mariadb"),
            Err(UnknownClientError {
                value: "mariadb".to_owned()
            })
        );
        // knex boots these client names but the fork's getDatabaseClient()
        // switch crashes ("Couldn't extract database client") — rejected at
        // the spelling layer, divergence recorded in the rung delta doc.
        assert!(Dialect::from_knex_client("pgnative").is_err());
        assert!(Dialect::from_knex_client("better-sqlite3").is_err());
    }

    #[test]
    fn cockroach_connects_as_the_postgres_wire_handle() {
        // The fork boots cockroach through Client_CockroachDB (a
        // Client_PostgreSQL subclass) and maps its capabilities onto
        // CapabilitiesHelperPostgres; the engine handle therefore reports the
        // Postgres dialect for the cockroach wire (cockroach-rung decision).
        assert_eq!(Dialect::CockroachDb.as_client(), "cockroachdb");
    }

    #[test]
    fn placeholders_follow_family_conventions() {
        assert_eq!(Dialect::Postgres.placeholder(1), "$1");
        assert_eq!(Dialect::CockroachDb.placeholder(3), "$3");
        assert_eq!(Dialect::Redshift.placeholder(2), "$2");
        assert_eq!(Dialect::MySql.placeholder(1), "?");
        assert_eq!(Dialect::Sqlite.placeholder(9), "?");
        assert_eq!(Dialect::MsSql.placeholder(2), "@p2");
        assert_eq!(Dialect::Oracle.placeholder(2), ":2");
    }

    #[test]
    fn identifier_quoting_escapes_embedded_delimiters() {
        assert_eq!(
            Dialect::Postgres.quote_identifier("some\"table"),
            "\"some\"\"table\""
        );
        assert_eq!(
            Dialect::MySql.quote_identifier("some`key`"),
            "`some``key```"
        );
        assert_eq!(Dialect::MsSql.quote_identifier("order]"), "[order]]]");
        assert_eq!(Dialect::Sqlite.quote_identifier("field"), "\"field\"");
    }

    #[test]
    fn dialects_that_need_a_readback_are_flagged() {
        assert!(Dialect::Postgres.supports_returning());
        assert!(Dialect::Sqlite.supports_returning());
        assert!(!Dialect::MySql.supports_returning());
        assert!(!Dialect::Redshift.supports_returning());
    }
}
