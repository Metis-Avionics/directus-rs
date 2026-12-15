//! Application state and configuration (fork env surface for the read slice).

use directus_db::Db;
use directus_permissions::gate::AggregateParity;
use directus_schema::SchemaRegistry;

#[derive(Clone)]
/// Everything every handler needs: the db pool, the schema registry and the
/// fork's env-surface configuration.
pub struct AppState {
    /// The database handle (engine-selected rung).
    pub db: Db,
    /// The schema registry (snapshotted per request at read time).
    pub schema: std::sync::Arc<SchemaRegistry>,
    /// Configuration parsed from the fork's environment surface.
    pub config: ApiConfig,
}

#[derive(Clone)]
/// The api process's configuration, parsed straight from the fork's env names.
pub struct ApiConfig {
    /// `SECRET` — the fork's access-token signing secret (HS256).
    pub secret: String,
    /// `parity.crash_replication` (orchestrator directive): `true` (default) —
    /// replicate the fork's aggregate-crash 500 bytes;
    /// `false` — serve correct aggregates (`CorrectAggregate` mode).
    pub crash_replication: bool,
}

impl ApiConfig {
    /// The aggregate-crash parity mode the config selects.
    pub fn aggregate_parity(&self) -> AggregateParity {
        AggregateParity::from_config_flag(self.crash_replication)
    }
}

impl AppState {
    /// Env surface for the M1 read slice (`PARITY_HARNESS.md` runbook spellings):
    /// `SECRET`, `DB_CLIENT` (knex client semantics — `postgres|pg|postgresql`,
    /// `mysql|mysql2`, `sqlite3|sqlite`, `cockroachdb`, `oracle|oracledb`,
    /// `mssql`, `redshift`; see `Dialect::from_knex_client`), `DB_FILENAME`
    /// (sqlite) / `DB_HOST`+`DB_PORT`+`DB_DATABASE`+`DB_USER`+`DB_PASSWORD`
    /// (pg-family incl. cockroach, mysql), `PARITY_CRASH_REPLICATION`
    /// (comma/bool per `toBoolean`).
    pub async fn from_env() -> Result<Self, String> {
        let secret = std::env::var("SECRET").unwrap_or_default();

        let dialect = match std::env::var("DB_CLIENT").as_deref() {
            Ok(client) => directus_db::Dialect::from_knex_client(client)
                .map_err(|error| format!("invalid DB_CLIENT: {error}"))?,
            Err(_) => directus_db::Dialect::Sqlite,
        };

        let location = match dialect {
            directus_db::Dialect::Sqlite => {
                let filename = std::env::var("DB_FILENAME")
                    .map_err(|_| "DB_FILENAME is required for sqlite3".to_owned())?;
                format!("sqlite:{filename}?mode=rw")
            }
            // Cockroach rides the pg wire with the same connection fields —
            // runbook stack: 127.0.0.1:5113, db directus_dev_crank, insecure
            // single-node (any-password). The fork boots it DB_CLIENT=cockroachdb
            // (Client_CockroachDB); `postgres`/`pg` also reach the wire.
            directus_db::Dialect::Postgres | directus_db::Dialect::CockroachDb => {
                let host = std::env::var("DB_HOST").unwrap_or_else(|_| "localhost".into());
                let port = std::env::var("DB_PORT").unwrap_or_else(|_| "5432".into());
                let db = std::env::var("DB_DATABASE")
                    .map_err(|_| "DB_DATABASE is required for postgres".to_owned())?;
                let user = std::env::var("DB_USER").unwrap_or_default();
                let password = std::env::var("DB_PASSWORD").unwrap_or_default();
                format!("postgres://{user}:{password}@{host}:{port}/{db}")
            }
            directus_db::Dialect::MySql => {
                let host = std::env::var("DB_HOST").unwrap_or_else(|_| "127.0.0.1".into());
                let port = std::env::var("DB_PORT").unwrap_or_else(|_| "3306".into());
                let db = std::env::var("DB_DATABASE")
                    .map_err(|_| "DB_DATABASE is required for mysql".to_owned())?;
                let user = std::env::var("DB_USER").unwrap_or_default();
                let password = std::env::var("DB_PASSWORD").unwrap_or_default();
                // The fork's mysql2 connection posture: no TLS knob in local
                // parity runs (`tls-none`), socket protocol otherwise.
                format!("mysql://{user}:{password}@{host}:{port}/{db}")
            }
            // oracle rung (`CONTRACT.toml [rung.oracle]`): the fork's knex-
            // oracledb posture is `DB_HOST:DB_PORT/DB_DATABASE` as a TNS
            // service-name connect string (`resolveConnectString` in knex
            // lib/dialects/oracledb/index.js) with user/password credentials.
            // The engine URL carries the same components; the runbook stack is
            // 127.0.0.1:5104 service FREEPDB1 (gvenzl/oracle-free:23-slim).
            directus_db::Dialect::Oracle => {
                let host = std::env::var("DB_HOST").unwrap_or_else(|_| "127.0.0.1".into());
                let port = std::env::var("DB_PORT").unwrap_or_else(|_| "1521".into());
                let service = std::env::var("DB_DATABASE")
                    .map_err(|_| "DB_DATABASE is required for oracledb".to_owned())?;
                let user = std::env::var("DB_USER").unwrap_or_default();
                let password = std::env::var("DB_PASSWORD").unwrap_or_default();
                format!("oracle://{user}:{password}@{host}:{port}/{service}")
            }
            other => {
                return Err(format!(
                    "dialect {other} arrives with its rung (docs/PARITY_HARNESS.md §5)"
                ));
            }
        };

        let crash_replication = match std::env::var("PARITY_CRASH_REPLICATION") {
            Ok(raw) => to_boolean(&raw),
            Err(_) => true,
        };

        let db = Db::connect(dialect, &location)
            .await
            .map_err(|error| format!("db connect failed: {error}"))?;

        let schema = std::sync::Arc::new(
            SchemaRegistry::connect(&db)
                .await
                .map_err(|error| format!("schema registry failed: {error}"))?,
        );

        Ok(Self {
            db,
            schema,
            config: ApiConfig {
                secret,
                crash_replication,
            },
        })
    }
}

/// `toBoolean` port subset for env flags.
fn to_boolean(raw: &str) -> bool {
    matches!(raw.trim(), "true" | "1" | "on")
}

/// Token extraction — the fork's `extract-token.ts` (query `access_token`,
/// `Authorization: Bearer`, cookie; RFC 6750 multi-method rule). Cookies ride
/// with M4 auth (no login route yet) — documented seam.
pub fn extract_token<'t>(
    query_token: Option<&'t str>,
    header_token: Option<&'t str>,
) -> Result<Option<&'t str>, directus_core::error::DirectusError> {
    match (query_token, header_token) {
        (Some(_), Some(_)) => Err(directus_core::error::DirectusError::InvalidPayload {
            reason: "The request uses more than one method for including an access token".into(),
        }),
        (Some(token), None) => Ok(Some(token)),
        (None, Some(header)) => Ok(Some(
            header
                .strip_prefix("Bearer ")
                .map(str::trim)
                .unwrap_or(header),
        )),
        (None, None) => Ok(None),
    }
}
