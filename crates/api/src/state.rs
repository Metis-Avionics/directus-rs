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
    /// The login-attempts TokenBucket (fork: the
    /// rate-limiter-flexible memory bucket keyed by user id — see
    /// `directus_auth::login::LoginAttemptsLimiter` for the
    /// daf-resilience seam note).
    pub login_attempts_limiter: directus_auth::login::LoginAttemptsLimiter,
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
    /// `ACCESS_TOKEN_TTL` in ms (fork default 15m → 900_000).
    pub access_token_ttl_ms: i64,
    /// `REFRESH_TOKEN_TTL` in ms (fork default 7d → 604_800_000).
    pub refresh_token_ttl_ms: i64,
    /// `SESSION_COOKIE_TTL` in ms (fork default 1d → 86_400_000).
    pub session_cookie_ttl_ms: i64,
    /// `SESSION_REFRESH_GRACE_PERIOD` in ms (fork default 10s → 10_000).
    pub session_refresh_grace_period_ms: i64,
    /// `LOGIN_STALL_TIME` in ms (fork default 500).
    pub login_stall_ms: i64,
    /// `REFRESH_TOKEN_COOKIE_NAME` (fork default `directus_refresh_token`).
    pub refresh_token_cookie_name: String,
    /// `SESSION_COOKIE_NAME` (fork default `directus_session_token`).
    pub session_cookie_name: String,
}

impl ApiConfig {
    /// The fork-default configuration for a given secret — the values the
    /// boot env would parse (`packages/env defaults.ts`), used by fixtures
    /// and tests that don't drive `from_env`.
    pub fn fork_login_defaults(secret: &str) -> Self {
        Self {
            secret: secret.to_owned(),
            crash_replication: true,
            access_token_ttl_ms: 15 * 60 * 1_000,
            refresh_token_ttl_ms: 7 * 24 * 3_600 * 1_000,
            session_cookie_ttl_ms: 24 * 3_600 * 1_000,
            session_refresh_grace_period_ms: 10_000,
            login_stall_ms: 500,
            refresh_token_cookie_name: "directus_refresh_token".into(),
            session_cookie_name: "directus_session_token".into(),
        }
    }

    /// The auth-crate configuration surface for the login/refresh/logout
    /// flows (see `directus_auth::login::AuthConfig`).
    pub fn auth_config(&self) -> directus_auth::login::AuthConfig {
        directus_auth::login::AuthConfig {
            secret: self.secret.clone(),
            access_token_ttl_ms: self.access_token_ttl_ms,
            refresh_token_ttl_ms: self.refresh_token_ttl_ms,
            session_cookie_ttl_ms: self.session_cookie_ttl_ms,
            session_refresh_grace_period_ms: self.session_refresh_grace_period_ms,
            stall_ms: self.login_stall_ms,
        }
    }

    /// The aggregate-crash parity mode the config selects.
    pub fn aggregate_parity(&self) -> AggregateParity {
        AggregateParity::from_config_flag(self.crash_replication)
    }
}

impl AppState {
    /// The MCP parity-lane runtime the api serves at `/mcp` (feature `mcp`):
    /// the process' db handle + secret resolve tokens, the store seam is the
    /// M0 placeholder valve until the M4 write/auth rung lands the real
    /// DataAccess, and the fork env surface drives every other knob.
    #[cfg(feature = "mcp")]
    pub fn mcp_runtime(&self) -> Result<directus_mcp::McpRuntime, String> {
        directus_mcp::McpRuntime::from_env(self.db.clone(), self.config.secret.clone())
            .map_err(|error| format!("mcp runtime: {error}"))
    }

    /// Env surface for the M1 read slice + the M4 auth flows
    /// (`PARITY_HARNESS.md` runbook spellings): `SECRET`, `DB_CLIENT` (knex
    /// client semantics — `postgres|pg|postgresql`, `mysql|mysql2`,
    /// `sqlite3|sqlite`, `cockroachdb`, `oracle|oracledb`, `mssql`,
    /// `redshift`; see `Dialect::from_knex_client`), `DB_FILENAME` (sqlite) /
    /// `DB_HOST`+`DB_PORT`+`DB_DATABASE`+`DB_USER`+`DB_PASSWORD`
    /// (pg-family incl. cockroach, mysql), `PARITY_CRASH_REPLICATION`
    /// (comma/bool per `toBoolean`), plus the auth surface: `ACCESS_TOKEN_TTL`
    /// / `REFRESH_TOKEN_TTL` / `SESSION_COOKIE_TTL` /
    /// `SESSION_REFRESH_GRACE_PERIOD` (`ms`-library duration strings or bare
    /// ms numbers), `LOGIN_STALL_TIME` (ms number), `REFRESH_TOKEN_COOKIE_NAME`
    /// and `SESSION_COOKIE_NAME` — fork defaults 15m/7d/1d/10s/500 and
    /// `directus_refresh_token`/`directus_session_token`
    /// (`packages/env defaults.ts:62-78`).
    pub async fn from_env() -> Result<Self, String> {
        let secret = std::env::var("SECRET").unwrap_or_default();

        let duration_ms = |name: &str, default: i64| -> Result<i64, String> {
            match std::env::var(name) {
                Ok(raw) => {
                    let raw = raw.trim().to_owned();
                    // bare numbers are already milliseconds (the env cast's
                    // toMilliseconds('500') keeps numbers as-is)
                    if let Ok(ms) = raw.parse::<i64>() {
                        Ok(ms)
                    } else {
                        directus_auth::login::AuthConfig::parse_duration_ms(&raw)
                            .ok_or_else(|| format!("invalid {name}: {raw:?}"))
                    }
                }
                Err(_) => Ok(default),
            }
        };

        let access_token_ttl_ms = duration_ms("ACCESS_TOKEN_TTL", 15 * 60 * 1_000)?;
        let refresh_token_ttl_ms = duration_ms("REFRESH_TOKEN_TTL", 7 * 24 * 3_600 * 1_000)?;
        let session_cookie_ttl_ms = duration_ms("SESSION_COOKIE_TTL", 24 * 3_600 * 1_000)?;
        let session_refresh_grace_period_ms = duration_ms("SESSION_REFRESH_GRACE_PERIOD", 10_000)?;
        let login_stall_ms = duration_ms("LOGIN_STALL_TIME", 500)?;

        let refresh_token_cookie_name = std::env::var("REFRESH_TOKEN_COOKIE_NAME")
            .unwrap_or_else(|_| "directus_refresh_token".into());
        let session_cookie_name = std::env::var("SESSION_COOKIE_NAME")
            .unwrap_or_else(|_| "directus_session_token".into());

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
                access_token_ttl_ms,
                refresh_token_ttl_ms,
                session_cookie_ttl_ms,
                session_refresh_grace_period_ms,
                login_stall_ms,
                refresh_token_cookie_name,
                session_cookie_name,
            },
            login_attempts_limiter: directus_auth::login::LoginAttemptsLimiter::default(),
        })
    }
}

/// `toBoolean` port subset for env flags.
fn to_boolean(raw: &str) -> bool {
    matches!(raw.trim(), "true" | "1" | "on")
}

/// Token extraction — the fork's `extract-token.ts` (query `access_token`,
/// `Authorization: Bearer`, cookie; RFC 6750 multi-method rule). The cookie
/// source reads the SESSION cookie (`SESSION_COOKIE_NAME`) and — fork
/// `middleware/extract-token.ts:39-45` — is EXCLUDED from the multi-method
/// rule: it only fills in when neither the query nor the header token is
/// present. (Wired with the M4 auth routes: `extract_token_with_cookie`.)
pub fn extract_token_with_cookie<'t>(
    query_token: Option<&'t str>,
    header_token: Option<&'t str>,
    cookie_token: Option<&'t str>,
) -> Result<Option<&'t str>, directus_core::error::DirectusError> {
    let resolved = extract_token(query_token, header_token)?;

    match resolved {
        Some(_) => Ok(resolved),
        // fork: the session cookie only fills a missing token; it never
        // participates in the RFC6750 multi-method rejection.
        None => Ok(cookie_token),
    }
}

/// Token extraction — the fork's `extract-token.ts` (query `access_token`,
/// `Authorization: Bearer`, cookie; RFC 6750 multi-method rule). The query +
/// header pair; the cookie source rides `extract_token_with_cookie` (the M4
/// auth routes + the authenticate layer consume it).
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
