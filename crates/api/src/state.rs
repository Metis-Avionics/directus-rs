//! Application state and configuration (fork env surface for the read slice).

use directus_db::Db;
use directus_permissions::gate::AggregateParity;
use directus_schema::SchemaRegistry;

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub schema: std::sync::Arc<SchemaRegistry>,
    pub config: ApiConfig,
}

#[derive(Clone)]
pub struct ApiConfig {
    /// `SECRET` — the fork's access-token signing secret (HS256).
    pub secret: String,
    /// `parity.crash_replication` (orchestrator directive): `true` (default) —
    /// replicate the fork's aggregate-crash 500 bytes;
    /// `false` — serve correct aggregates (`CorrectAggregate` mode).
    pub crash_replication: bool,
}

impl ApiConfig {
    pub fn aggregate_parity(&self) -> AggregateParity {
        AggregateParity::from_config_flag(self.crash_replication)
    }
}

impl AppState {
    /// Env surface for the M1 read slice (`PARITY_HARNESS.md` runbook spellings):
    /// `SECRET`, `DB_CLIENT` (`sqlite3|pg|mysql`), `DB_FILENAME` (sqlite) /
    /// `DB_HOST`+`DB_PORT`+`DB_DATABASE`+`DB_USER`+`DB_PASSWORD` (postgres,
    /// mysql), `PARITY_CRASH_REPLICATION` (comma/bool per `toBoolean`).
    pub async fn from_env() -> Result<Self, String> {
        let secret = std::env::var("SECRET").unwrap_or_default();

        let dialect = match std::env::var("DB_CLIENT").as_deref() {
            Ok(client) => directus_db::Dialect::from_client(client)
                .map_err(|error| format!("invalid DB_CLIENT: {error}"))?,
            Err(_) => directus_db::Dialect::Sqlite,
        };

        let location = match dialect {
            directus_db::Dialect::Sqlite => {
                let filename = std::env::var("DB_FILENAME")
                    .map_err(|_| "DB_FILENAME is required for sqlite3".to_owned())?;
                format!("sqlite:{filename}?mode=rw")
            }
            directus_db::Dialect::Postgres => {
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
            directus_db::Dialect::MsSql => {
                let host = std::env::var("DB_HOST").unwrap_or_else(|_| "127.0.0.1".into());
                let port = std::env::var("DB_PORT").unwrap_or_else(|_| "1433".into());
                let db = std::env::var("DB_DATABASE")
                    .map_err(|_| "DB_DATABASE is required for mssql".to_owned())?;
                let user = std::env::var("DB_USER").unwrap_or_default();
                let password = std::env::var("DB_PASSWORD").unwrap_or_default();
                // The fork's knex-mssql connection posture (tedious): SQL
                // login auth, no encryption trust knob in the fork's compose
                // (local dev cert). The bridge URL carries the same
                // `trust_certificate=true` the parity stack needs (the
                // container serves a self-signed cert).
                format!("mssql://{user}:{password}@{host}:{port}/{db}?trust_certificate=true")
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
