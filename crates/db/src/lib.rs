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

use std::fmt;

/// Engine family resolved from either spelling of the fork
/// (`DatabaseClient` strings, `Driver` strings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Postgres,
    MySql,
    CockroachDb,
    Sqlite,
    Oracle,
    MsSql,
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
    /// (`$1` pg-family, `?` mysql/sqlite, `@n` mssql, `:n` oracle).
    ///
    /// Conformance caveat: knex mssql/oracle placeholder rendering must be
    /// diffed against captured generated SQL at M1 (see
    /// `docs/CONFORMANCE.md`, golden capture plan).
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
            Self::MsSql => format!("@{index}"),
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
    fn placeholders_follow_family_conventions() {
        assert_eq!(Dialect::Postgres.placeholder(1), "$1");
        assert_eq!(Dialect::CockroachDb.placeholder(3), "$3");
        assert_eq!(Dialect::Redshift.placeholder(2), "$2");
        assert_eq!(Dialect::MySql.placeholder(1), "?");
        assert_eq!(Dialect::Sqlite.placeholder(9), "?");
        assert_eq!(Dialect::MsSql.placeholder(2), "@2");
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
