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
    /// `REFRESH_TOKEN_COOKIE_SECURE` (harden6b S6): append `Secure` to
    /// the refresh cookie. Default false = fork parity (plain-HTTP dev
    /// keeps working); TLS deployments MUST set it — see
    /// docs/HARDEN6B-REPORT-2026-12-19.md closure.
    pub refresh_cookie_secure: bool,
    /// `SESSION_COOKIE_SECURE` (harden6b S6): same for the session cookie.
    pub session_cookie_secure: bool,
    /// Entitlement seam for the fork's `custom_permission_rules_enabled`
    /// restricted resource (GRC residual
    /// `grc2-restricted-resource-entitlement-gate-residual`): `true` =
    /// licensed posture (custom permission rules may be created — the
    /// staging posture the conformance batteries ride); `false` =
    /// unlicensed posture, rendering the fork's recorded
    /// `RESOURCE_RESTRICTED` 403 before processPayload. This is OUR seam,
    /// not a fork env name: real licence verification substrate does not
    /// exist yet, so the posture is explicit configuration, never inferred.
    pub custom_permission_rules_enabled: bool,
    /// `TRUSTED_PROXIES` (Leo decision 2026-12-25): comma-separated
    /// proxy peer IPs whose `X-Forwarded-Proto` may be believed for
    /// TLS-termination detection (Secure cookie + HSTS). Empty =
    /// trust nobody: forwarded headers are attacker-controlled and
    /// ignored. Explicit config only, never inferred.
    pub trusted_proxies: Vec<std::net::IpAddr>,
    /// `CORS_ORIGIN` allowlist (Leo decision 2026-12-25):
    /// comma-separated exact origins. Empty = deny-by-absence (no
    /// ACAO ever). `*` is refused at boot — allowlist only, since
    /// credentialed cookie CORS with a wildcard is never safe.
    pub cors_allowed_origins: Vec<String>,
    /// `STORAGE_LOCAL_ROOT` (fork env): local file-storage directory
    /// for multipart uploads / asset serving. Default `./uploads`.
    pub storage_local_root: String,
    /// `EXTENSIONS_PATH`: directory scanned (read-only) for
    /// extension manifests. Code is never loaded from it.
    pub extensions_path: String,
    /// `FILES_MAX_UPLOAD_SIZE`: hard upload cap in bytes (suffixes
    /// kb/mb/gb accepted). Fail-closed default 100 MiB — an uncapped
    /// upload surface is a disk-fill vector.
    pub files_max_upload_bytes: u64,
    /// `TUS_ENABLED` (fork env): tus resumable uploads mount only
    /// when explicitly enabled; default off = oracle posture
    /// (`/files/tus` falls to `ROUTE_NOT_FOUND`).
    pub tus_enabled: bool,
    /// `QUERY_LIMIT_MAX` (DOS-B-10): operator ceiling on items-read
    /// `limit` (including `-1` unlimited). `None` = lane A hard cap
    /// (10,000) applies; a positive value may only lower it.
    pub query_limit_max: Option<i64>,
    /// `WEBSOCKETS_ENABLED` (fork default false): master switch for
    /// the REST + GraphQL subscription controllers. Off = upgrade
    /// requests refuse typed 404, exactly the unmounted fork shape.
    pub websockets_enabled: bool,
    /// `WEBSOCKETS_REST_ENABLED` (fork default true).
    pub ws_rest_enabled: bool,
    /// `WEBSOCKETS_GRAPHQL_ENABLED` (fork default true).
    pub ws_graphql_enabled: bool,
    /// `WEBSOCKETS_REST_AUTH` (fork default `handshake`).
    pub ws_rest_auth: WsAuthMode,
    /// `WEBSOCKETS_GRAPHQL_AUTH` (fork default `handshake`).
    pub ws_graphql_auth: WsAuthMode,
    /// `WEBSOCKETS_REST_AUTH_TIMEOUT` seconds (fork default 10).
    pub ws_rest_auth_timeout_secs: u64,
    /// `WEBSOCKETS_GRAPHQL_AUTH_TIMEOUT` seconds (fork default 10).
    pub ws_graphql_auth_timeout_secs: u64,
    /// `WEBSOCKETS_REST_PATH` (fork default `/websocket`).
    pub ws_rest_path: String,
    /// `WEBSOCKETS_GRAPHQL_PATH` (fork default `/graphql`).
    pub ws_graphql_path: String,
    /// `WEBSOCKETS_HEARTBEAT_ENABLED` (fork default true).
    pub ws_heartbeat_enabled: bool,
    /// `WEBSOCKETS_HEARTBEAT_PERIOD` seconds (fork default 30).
    pub ws_heartbeat_period_secs: u64,
    /// Per-endpoint connection cap (`WEBSOCKETS_*_CONN_LIMIT`).
    /// Fork default is unbounded; ours is bounded 1024 by default
    /// (fail-closed resource posture, ledgered divergence).
    pub ws_conn_limit: usize,
    /// Configured storage locations (`STORAGE_LOCATIONS` +
    /// `STORAGE_<LOCATION>_DRIVER/ROOT`, see `crate::storage`).
    /// Only `local` is servable; a non-local default refuses boot
    /// (typed valve) instead of silently writing to local disk.
    pub storage_locations: Vec<crate::storage::StorageLocation>,
    /// Entitlement seam for the 12.8 Core flows cap (captured:
    /// 6th flow create on a no-key 12.8.0 instance → 403
    /// `LIMIT_EXCEEDED`, "flows limit exceeded."). Decision
    /// 2026-12-26: **enforce labelled, opt-in only** — absent =
    /// no cap (11.17.4 parity; this binary is not Monospace's
    /// licensed product and must not silently inherit its licence
    /// limits), `ENTITLEMENT_FLOWS_LIMIT=5` reproduces the Core
    /// posture for parity runs. Our seam, not a fork env name.
    pub entitlement_flows_limit: Option<usize>,
    /// Generic OAuth2/OIDC providers (`AUTH_PROVIDERS` +
    /// `AUTH_<NAME>_*`). Empty = local only; half-configured
    /// refuses boot; secrets never logged/serialised.
    pub auth_providers: Vec<directus_auth::ProviderConfig>,
    /// `AUTH_DISABLE_DEFAULT`: local/default provider disabled
    /// (discovery omits it, local login refuses closure).
    pub auth_disable_default: bool,
    /// `AUTH_REQUIRE_VERIFIED_EMAIL`: SSO/register require a
    /// verified email claim / verification completion.
    pub auth_require_verified_email: bool,
    /// `AUTH_ALLOWED_PUBLIC_URLS`: callback base allowlist
    /// (origin + optional subpath, exact segment match).
    pub auth_allowed_public_urls: Vec<String>,
    /// `PUBLIC_URL`: canonical public base for callback derivation.
    pub public_url: Option<String>,
    /// `PUBLIC_REGISTRATION_ENABLED` (ours; fork rides settings):
    /// default false = register refuses typed.
    pub public_registration_enabled: bool,
}

/// WebSocket authentication mode (fork `AuthMode` zod union).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsAuthMode {
    /// Anonymous connections allowed; auth message may upgrade.
    Public,
    /// First message must authenticate within the timeout
    /// (GraphQL: `connection_init` payload token).
    Handshake,
    /// Token required on the upgrade request itself.
    Strict,
}

impl WsAuthMode {
    /// Parse the fork env spelling; anything else refuses boot.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "public" => Ok(Self::Public),
            "handshake" => Ok(Self::Handshake),
            "strict" => Ok(Self::Strict),
            other => Err(format!(
                "invalid websocket auth mode: {other:?} (public|handshake|strict)"
            )),
        }
    }

    /// The fork env spelling.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Handshake => "handshake",
            Self::Strict => "strict",
        }
    }
}

/// Validate a websocket mount path: absolute, no params/wildcards,
/// no query/fragment. Invalid refuses boot loud.
pub fn parse_ws_path(name: &str, raw: Option<&str>, default: &str) -> Result<String, String> {
    let path = raw
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .unwrap_or(default);
    if !path.starts_with('/')
        || path.len() > 128
        || path
            .chars()
            .any(|c| matches!(c, '{' | '}' | '*' | '?' | '#' | ' ' | '\\'))
        || path.contains("//")
    {
        return Err(format!("invalid {name}: {path:?}"));
    }
    Ok(path.to_owned())
}

impl ApiConfig {
    /// The fork-default configuration for a given secret — the values the
    /// boot env would parse (`packages/env defaults.ts`), used by fixtures
    /// and tests that don't drive `from_env`. TEST/FIXTURE ONLY: this
    /// bypasses the boot weak-`SECRET` refusal; production boot is
    /// `from_env`, which validates. Entitlement defaults to the
    /// LICENSED posture here (fixtures stage narrowed-fields/custom-rule
    /// rows through the rung); `from_env` defaults UNLICENSED (fail-closed,
    /// the fork's unlicensed parity) unless explicitly enabled.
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
            refresh_cookie_secure: false,
            session_cookie_secure: false,
            custom_permission_rules_enabled: true,
            trusted_proxies: Vec::new(),
            cors_allowed_origins: Vec::new(),
            storage_local_root: "./uploads".into(),
            extensions_path: "./extensions".into(),
            files_max_upload_bytes: 100 * 1024 * 1024,
            tus_enabled: false,
            query_limit_max: None,
            websockets_enabled: false,
            ws_rest_enabled: true,
            ws_graphql_enabled: true,
            ws_rest_auth: WsAuthMode::Handshake,
            ws_graphql_auth: WsAuthMode::Handshake,
            ws_rest_auth_timeout_secs: 10,
            ws_graphql_auth_timeout_secs: 10,
            ws_rest_path: "/websocket".into(),
            ws_graphql_path: "/graphql".into(),
            ws_heartbeat_enabled: true,
            ws_heartbeat_period_secs: 30,
            ws_conn_limit: 1024,
            storage_locations: crate::storage::parse_storage_locations(|_| None)
                .unwrap_or_default(),
            entitlement_flows_limit: None,
            auth_providers: Vec::new(),
            auth_disable_default: false,
            auth_require_verified_email: false,
            auth_allowed_public_urls: Vec::new(),
            public_url: None,
            public_registration_enabled: false,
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
        // Weak-SECRET refusal at boot (defensive rung 2026-12-25):
        // empty/short/known-default/low-diversity secrets are
        // publicly guessable HMAC keys — refuse to boot rather
        // than mint forgeable tokens. (Fixture constructors that
        // bypass `from_env` are test-only and labelled as such.)
        directus_auth::validate_secret(&secret)?;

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

        // Fail-closed duration ranges (2026-12-19 sweep): a negative or
        // zero TTL / negative grace or stall was silently accepted from
        // env. TTLs must be positive; grace/stall non-negative. Refuse
        // boot loud instead of minting already-expired sessions or
        // disabling the login stall.
        let positive = |name: &str, value: i64| -> Result<i64, String> {
            if value > 0 {
                Ok(value)
            } else {
                Err(format!("invalid {name}: must be positive, got {value}"))
            }
        };
        let non_negative = |name: &str, value: i64| -> Result<i64, String> {
            if value >= 0 {
                Ok(value)
            } else {
                Err(format!("invalid {name}: must be non-negative, got {value}"))
            }
        };
        let access_token_ttl_ms = positive(
            "ACCESS_TOKEN_TTL",
            duration_ms("ACCESS_TOKEN_TTL", 15 * 60 * 1_000)?,
        )?;
        let refresh_token_ttl_ms = positive(
            "REFRESH_TOKEN_TTL",
            duration_ms("REFRESH_TOKEN_TTL", 7 * 24 * 3_600 * 1_000)?,
        )?;
        let session_cookie_ttl_ms = positive(
            "SESSION_COOKIE_TTL",
            duration_ms("SESSION_COOKIE_TTL", 24 * 3_600 * 1_000)?,
        )?;
        let session_refresh_grace_period_ms = non_negative(
            "SESSION_REFRESH_GRACE_PERIOD",
            duration_ms("SESSION_REFRESH_GRACE_PERIOD", 10_000)?,
        )?;
        let login_stall_ms =
            non_negative("LOGIN_STALL_TIME", duration_ms("LOGIN_STALL_TIME", 500)?)?;

        let refresh_token_cookie_name = std::env::var("REFRESH_TOKEN_COOKIE_NAME")
            .unwrap_or_else(|_| "directus_refresh_token".into());
        let session_cookie_name = std::env::var("SESSION_COOKIE_NAME")
            .unwrap_or_else(|_| "directus_session_token".into());
        let refresh_cookie_secure = parse_env_bool("REFRESH_TOKEN_COOKIE_SECURE", false)?;
        let session_cookie_secure = parse_env_bool("SESSION_COOKIE_SECURE", false)?;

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

        // Entitlement seam (see the field doc): fail-closed unlicensed
        // unless explicitly enabled — never silently licensed in prod.
        let custom_permission_rules_enabled =
            parse_env_bool("CUSTOM_PERMISSION_RULES_ENABLED", false)?;

        // Trusted proxies / CORS allowlist (Leo decision 2026-12-25):
        // explicit config only; invalid entries refuse boot loud.
        let trusted_proxies =
            parse_trusted_proxies(std::env::var("TRUSTED_PROXIES").ok().as_deref())?;
        let cors_allowed_origins =
            parse_cors_origins(std::env::var("CORS_ORIGIN").ok().as_deref())?;

        // Storage drivers: typed valves (see crate::storage). A
        // non-local default location refuses boot loud; the local
        // root every handler rides is derived from the default
        // location, never assumed.
        let storage_locations =
            crate::storage::parse_storage_locations(|key| std::env::var(key).ok())?;
        let storage_local_root = crate::storage::default_local_root(&storage_locations)?;
        let entitlement_flows_limit =
            parse_flows_limit(std::env::var("ENTITLEMENT_FLOWS_LIMIT").ok().as_deref())?;
        // Generic OAuth2/OIDC providers: half-configured refuses
        // boot loud (field names only, never secret values).
        let auth_providers = directus_auth::parse_providers(|key| std::env::var(key).ok())?;
        let auth_disable_default = match std::env::var("AUTH_DISABLE_DEFAULT") {
            Ok(raw) => directus_auth::parse_strict_bool("AUTH_DISABLE_DEFAULT", &raw)?,
            Err(_) => false,
        };
        let auth_require_verified_email = match std::env::var("AUTH_REQUIRE_VERIFIED_EMAIL") {
            Ok(raw) => directus_auth::parse_strict_bool("AUTH_REQUIRE_VERIFIED_EMAIL", &raw)?,
            Err(_) => false,
        };
        let auth_allowed_public_urls = directus_auth::parse_allowed_public_urls(
            std::env::var("AUTH_ALLOWED_PUBLIC_URLS").ok().as_deref(),
        )?;
        let public_url = std::env::var("PUBLIC_URL")
            .ok()
            .map(|v| v.trim().trim_end_matches('/').to_owned())
            .filter(|v| !v.is_empty());
        if let Some(url) = &public_url {
            directus_auth::validate_redirect_target(url).map_err(|_| {
                "PUBLIC_URL must be absolute https (or loopback http) without userinfo/fragment/wildcard; refusing to boot".to_owned()
            })?;
        }
        let public_registration_enabled = match std::env::var("PUBLIC_REGISTRATION_ENABLED") {
            Ok(raw) => directus_auth::parse_strict_bool("PUBLIC_REGISTRATION_ENABLED", &raw)?,
            Err(_) => false,
        };
        let files_max_upload_bytes =
            parse_upload_cap(std::env::var("FILES_MAX_UPLOAD_SIZE").ok().as_deref())?;
        let tus_enabled = std::env::var("TUS_ENABLED")
            .map(|raw| to_boolean(&raw))
            .unwrap_or(false);
        // DOS-B-10: QUERY_LIMIT_MAX was never wired (sanitize always
        // rode QueryLimits::default). Absent/-1 = fork uncapped;
        // a positive value is the operator ceiling; anything else
        // refuses boot loud.
        let query_limit_max =
            parse_query_limit_max(std::env::var("QUERY_LIMIT_MAX").ok().as_deref())?;

        let crash_replication = parse_env_bool("PARITY_CRASH_REPLICATION", true)?;

        // WebSocket surface (fork env defaults: master switch OFF,
        // rest+graphql on, handshake auth, 10s timeout, heartbeat
        // 30s). Invalid mode/path/period refuses boot loud.
        let env_bool = |name: &str, default: bool| -> bool {
            std::env::var(name)
                .map(|raw| to_boolean(&raw))
                .unwrap_or(default)
        };
        let env_secs = |name: &str, default: u64| -> Result<u64, String> {
            match std::env::var(name) {
                Ok(raw) => raw
                    .trim()
                    .parse::<u64>()
                    .ok()
                    .filter(|v| (1..=3600).contains(v))
                    .ok_or_else(|| format!("invalid {name}: {raw:?} (1..=3600 seconds)")),
                Err(_) => Ok(default),
            }
        };
        let websockets_enabled = env_bool("WEBSOCKETS_ENABLED", false);
        let ws_rest_enabled = env_bool("WEBSOCKETS_REST_ENABLED", true);
        let ws_graphql_enabled = env_bool("WEBSOCKETS_GRAPHQL_ENABLED", true);
        let ws_rest_auth = WsAuthMode::parse(
            &std::env::var("WEBSOCKETS_REST_AUTH").unwrap_or_else(|_| "handshake".into()),
        )?;
        let ws_graphql_auth = WsAuthMode::parse(
            &std::env::var("WEBSOCKETS_GRAPHQL_AUTH").unwrap_or_else(|_| "handshake".into()),
        )?;
        let ws_rest_auth_timeout_secs = env_secs("WEBSOCKETS_REST_AUTH_TIMEOUT", 10)?;
        let ws_graphql_auth_timeout_secs = env_secs("WEBSOCKETS_GRAPHQL_AUTH_TIMEOUT", 10)?;
        let ws_rest_path = parse_ws_path(
            "WEBSOCKETS_REST_PATH",
            std::env::var("WEBSOCKETS_REST_PATH").ok().as_deref(),
            "/websocket",
        )?;
        let ws_graphql_path = parse_ws_path(
            "WEBSOCKETS_GRAPHQL_PATH",
            std::env::var("WEBSOCKETS_GRAPHQL_PATH").ok().as_deref(),
            "/graphql",
        )?;
        let ws_heartbeat_enabled = env_bool("WEBSOCKETS_HEARTBEAT_ENABLED", true);
        let ws_heartbeat_period_secs = env_secs("WEBSOCKETS_HEARTBEAT_PERIOD", 30)?;
        let ws_conn_limit = match std::env::var("WEBSOCKETS_REST_CONN_LIMIT")
            .or_else(|_| std::env::var("WEBSOCKETS_GRAPHQL_CONN_LIMIT"))
        {
            Ok(raw) => raw
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|v| (1..=100_000).contains(v))
                .ok_or_else(|| format!("invalid WEBSOCKETS_*_CONN_LIMIT: {raw:?}"))?,
            Err(_) => 1024,
        };

        // WebSocket surface (fork env defaults: master switch OFF,
        // rest+graphql on, handshake auth, 10s timeout, heartbeat
        // 30s). Invalid mode/path/period refuses boot loud.
        let env_bool = |name: &str, default: bool| -> bool {
            std::env::var(name)
                .map(|raw| to_boolean(&raw))
                .unwrap_or(default)
        };
        let env_secs = |name: &str, default: u64| -> Result<u64, String> {
            match std::env::var(name) {
                Ok(raw) => raw
                    .trim()
                    .parse::<u64>()
                    .ok()
                    .filter(|v| (1..=3600).contains(v))
                    .ok_or_else(|| format!("invalid {name}: {raw:?} (1..=3600 seconds)")),
                Err(_) => Ok(default),
            }
        };
        let websockets_enabled = env_bool("WEBSOCKETS_ENABLED", false);
        let ws_rest_enabled = env_bool("WEBSOCKETS_REST_ENABLED", true);
        let ws_graphql_enabled = env_bool("WEBSOCKETS_GRAPHQL_ENABLED", true);
        let ws_rest_auth = WsAuthMode::parse(
            &std::env::var("WEBSOCKETS_REST_AUTH").unwrap_or_else(|_| "handshake".into()),
        )?;
        let ws_graphql_auth = WsAuthMode::parse(
            &std::env::var("WEBSOCKETS_GRAPHQL_AUTH").unwrap_or_else(|_| "handshake".into()),
        )?;
        let ws_rest_auth_timeout_secs = env_secs("WEBSOCKETS_REST_AUTH_TIMEOUT", 10)?;
        let ws_graphql_auth_timeout_secs = env_secs("WEBSOCKETS_GRAPHQL_AUTH_TIMEOUT", 10)?;
        let ws_rest_path = parse_ws_path(
            "WEBSOCKETS_REST_PATH",
            std::env::var("WEBSOCKETS_REST_PATH").ok().as_deref(),
            "/websocket",
        )?;
        let ws_graphql_path = parse_ws_path(
            "WEBSOCKETS_GRAPHQL_PATH",
            std::env::var("WEBSOCKETS_GRAPHQL_PATH").ok().as_deref(),
            "/graphql",
        )?;
        let ws_heartbeat_enabled = env_bool("WEBSOCKETS_HEARTBEAT_ENABLED", true);
        let ws_heartbeat_period_secs = env_secs("WEBSOCKETS_HEARTBEAT_PERIOD", 30)?;
        let ws_conn_limit = match std::env::var("WEBSOCKETS_REST_CONN_LIMIT")
            .or_else(|_| std::env::var("WEBSOCKETS_GRAPHQL_CONN_LIMIT"))
        {
            Ok(raw) => raw
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|v| (1..=100_000).contains(v))
                .ok_or_else(|| format!("invalid WEBSOCKETS_*_CONN_LIMIT: {raw:?}"))?,
            Err(_) => 1024,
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
                refresh_cookie_secure,
                session_cookie_secure,
                custom_permission_rules_enabled,
                trusted_proxies,
                cors_allowed_origins,
                storage_local_root,
                extensions_path: std::env::var("EXTENSIONS_PATH")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or_else(|| "./extensions".to_owned()),
                files_max_upload_bytes,
                tus_enabled,
                query_limit_max,
                websockets_enabled,
                ws_rest_enabled,
                ws_graphql_enabled,
                ws_rest_auth,
                ws_graphql_auth,
                ws_rest_auth_timeout_secs,
                ws_graphql_auth_timeout_secs,
                ws_rest_path,
                ws_graphql_path,
                ws_heartbeat_enabled,
                ws_heartbeat_period_secs,
                ws_conn_limit,
                storage_locations,
                entitlement_flows_limit,
                auth_providers,
                auth_disable_default,
                auth_require_verified_email,
                auth_allowed_public_urls,
                public_url,
                public_registration_enabled,
            },
            login_attempts_limiter: directus_auth::login::LoginAttemptsLimiter::default(),
        })
    }
}

/// Parse `TRUSTED_PROXIES`: comma-separated peer IPs. Empty/absent =
/// trust nobody. Invalid entries refuse boot.
pub fn parse_trusted_proxies(raw: Option<&str>) -> Result<Vec<std::net::IpAddr>, String> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    raw.split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            entry
                .parse::<std::net::IpAddr>()
                .map_err(|_| format!("invalid TRUSTED_PROXIES entry: {entry:?}"))
        })
        .collect()
}

/// Parse `CORS_ORIGIN`: comma-separated exact origins, allowlist
/// only. `*` refuses boot (credentialed CORS must never wildcard).
pub fn parse_cors_origins(raw: Option<&str>) -> Result<Vec<String>, String> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let origins: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_owned)
        .collect();
    if origins.iter().any(|origin| origin == "*") {
        return Err(
            "invalid CORS_ORIGIN: \"*\" refused, list exact origins (allowlist only)".to_owned(),
        );
    }
    Ok(origins)
}

/// TLS-terminated detection (Leo decision 2026-12-25): true only
/// when the socket peer is an explicitly trusted proxy AND it
/// asserts `X-Forwarded-Proto: https` (first value). Spoofed
/// forwarded headers from untrusted peers are ignored.
pub fn tls_terminated(
    peer: Option<std::net::IpAddr>,
    forwarded_proto: Option<&str>,
    trusted_proxies: &[std::net::IpAddr],
) -> bool {
    let Some(peer) = peer else { return false };
    if !trusted_proxies.contains(&peer) {
        return false;
    }
    forwarded_proto
        .and_then(|value| value.split(',').next())
        .map(|value| value.trim().eq_ignore_ascii_case("https"))
        .unwrap_or(false)
}

/// `toBoolean` port subset for env flags. Case-insensitive
/// (fail-open hunt 2026-12-26): `TRUE`/`True`/`ON` previously read
/// false, so an operator who set `SESSION_COOKIE_SECURE=TRUE`
/// silently got an insecure cookie.
fn to_boolean(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "on"
    )
}

/// Strict env boolean: absent = default; a present value must be a
/// recognised true/false spelling, otherwise boot refuses loud
/// instead of silently picking the permissive side (a typo in a
/// `*_COOKIE_SECURE` flag must never downgrade the cookie).
fn parse_env_bool(name: &str, default: bool) -> Result<bool, String> {
    match std::env::var(name) {
        Err(_) => Ok(default),
        Ok(raw) => parse_env_bool_value(name, &raw),
    }
}

fn parse_env_bool_value(name: &str, raw: &str) -> Result<bool, String> {
    if to_boolean(raw) {
        return Ok(true);
    }
    match raw.trim().to_ascii_lowercase().as_str() {
        "false" | "0" | "off" => Ok(false),
        _ => Err(format!(
            "invalid {name}: {raw:?} (expected true/false/1/0/on/off)"
        )),
    }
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
        // Present-but-empty cookie token refuses (below), never
        // downgrades to anonymous.
        None => match cookie_token {
            Some(token) if token.trim().is_empty() => {
                Err(directus_core::error::DirectusError::InvalidCredentials)
            }
            other => Ok(other),
        },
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
    // Present-but-empty credential refuses (fail-open hunt
    // 2026-12-26): `access_token=` / `Authorization: Bearer ` used
    // to resolve to the empty token, which verify treats as
    // anonymous — an invalid credential silently succeeding as
    // public. Absent stays anonymous; empty is a failed credential.
    fn non_empty(token: &str) -> Result<&str, directus_core::error::DirectusError> {
        if token.trim().is_empty() {
            Err(directus_core::error::DirectusError::InvalidCredentials)
        } else {
            Ok(token)
        }
    }
    match (query_token, header_token) {
        (Some(_), Some(_)) => Err(directus_core::error::DirectusError::InvalidPayload {
            reason: "The request uses more than one method for including an access token".into(),
        }),
        (Some(token), None) => Ok(Some(non_empty(token)?)),
        (None, Some(header)) => Ok(Some(non_empty(
            header
                .strip_prefix("Bearer ")
                .map(str::trim)
                .unwrap_or(header),
        )?)),
        (None, None) => Ok(None),
    }
}

/// Parse `QUERY_LIMIT_MAX`: absent/empty/`-1` = uncapped (fork
/// default); positive = ceiling; zero/negative-other/garbage
/// refuses boot.
pub fn parse_query_limit_max(raw: Option<&str>) -> Result<Option<i64>, String> {
    let Some(raw) = raw.map(str::trim).filter(|r| !r.is_empty()) else {
        return Ok(None);
    };
    let value: i64 = raw
        .parse()
        .map_err(|_| format!("invalid QUERY_LIMIT_MAX: {raw:?}"))?;
    match value {
        -1 => Ok(None),
        v if v > 0 => Ok(Some(v)),
        _ => Err(format!(
            "invalid QUERY_LIMIT_MAX: must be -1 or positive, got {value}"
        )),
    }
}

/// Parse `ENTITLEMENT_FLOWS_LIMIT` (our seam, see the field doc):
/// absent/empty = no cap; a positive integer caps flow creation;
/// anything else refuses boot (a mistyped cap must not silently
/// become no cap, nor zero silently lock flow creation).
pub fn parse_flows_limit(raw: Option<&str>) -> Result<Option<usize>, String> {
    let Some(raw) = raw.map(str::trim).filter(|r| !r.is_empty()) else {
        return Ok(None);
    };
    raw.parse::<usize>()
        .ok()
        .filter(|v| *v > 0)
        .map(Some)
        .ok_or_else(|| {
            format!("invalid ENTITLEMENT_FLOWS_LIMIT: {raw:?} (positive integer or unset)")
        })
}

/// Parse `FILES_MAX_UPLOAD_SIZE`: plain bytes or kb/mb/gb suffix.
/// Absent = 100 MiB fail-closed cap; invalid/zero refuses boot.
pub fn parse_upload_cap(raw: Option<&str>) -> Result<u64, String> {
    let Some(raw) = raw.map(str::trim).filter(|r| !r.is_empty()) else {
        return Ok(100 * 1024 * 1024);
    };
    let lower = raw.to_ascii_lowercase();
    let (num, mult) = if let Some(n) = lower.strip_suffix("gb") {
        (n, 1024u64 * 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix("mb") {
        (n, 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix("kb") {
        (n, 1024)
    } else {
        (lower.as_str(), 1)
    };
    let value: u64 = num
        .trim()
        .parse()
        .map_err(|_| format!("invalid FILES_MAX_UPLOAD_SIZE: {raw:?}"))?;
    value
        .checked_mul(mult)
        .filter(|v| *v > 0)
        .ok_or_else(|| format!("invalid FILES_MAX_UPLOAD_SIZE: {raw:?}"))
}

#[cfg(test)]
mod flows_limit_tests {
    use super::parse_flows_limit;

    #[test]
    fn absent_is_no_cap_and_positive_caps() {
        assert_eq!(parse_flows_limit(None), Ok(None));
        assert_eq!(parse_flows_limit(Some("")), Ok(None));
        assert_eq!(parse_flows_limit(Some("5")), Ok(Some(5)));
    }

    #[test]
    fn invalid_refuses_boot() {
        for raw in ["0", "-1", "five", "5.0"] {
            assert!(parse_flows_limit(Some(raw)).is_err(), "{raw}");
        }
    }
}

#[cfg(test)]
mod failopen_hunt_tests {
    use super::*;

    #[test]
    fn present_but_empty_token_refuses_not_anonymous() {
        assert!(extract_token(Some(""), None).is_err());
        assert!(extract_token(None, Some("Bearer ")).is_err());
        assert!(extract_token_with_cookie(None, None, Some("")).is_err());
        // Controls: absent stays anonymous, present valid passes.
        assert_eq!(extract_token(None, None).unwrap(), None);
        assert_eq!(
            extract_token(None, Some("Bearer abc")).unwrap(),
            Some("abc")
        );
    }

    #[test]
    fn env_boolean_true_spellings_are_not_silently_false() {
        assert!(to_boolean("TRUE"));
        assert!(to_boolean(" True "));
        assert!(to_boolean("ON"));
        assert!(!to_boolean("false"));
        assert!(parse_env_bool_value("X", "TRUE").unwrap());
        assert!(!parse_env_bool_value("X", "off").unwrap());
        assert!(parse_env_bool_value("X", "treu").is_err());
    }
}
