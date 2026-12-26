//! The M4 LOGIN side — password authentication, session rows and token
//! minting. Port of the fork's `AuthenticationService.login/refresh/logout`
//! (`api/src/services/authentication.ts`) + the local auth driver
//! (`api/src/auth/drivers/local.ts`), with every branch order and shape the
//! fork produces on the wire and in the `directus_sessions` write.
//!
//! The *verification* side (`verify.rs`) resolves a token already riding a
//! request; this module creates the rows and tokens a login/refresh/logout
//! round-trip produces. Fork evidence baked into the behavior:
//!
//! * password hashes are PHC `argon2id` strings the fork's node-argon2@0.44
//!   wrote with its default params — verified live as
//!   `$argon2id$v=19$m=65536,t=3,p=4$…` (node-argon2 `hash()` sample + the
//!   reference dev DB `/tmp/opencode/directus-dev.db` rows); the RustCrypto
//!   `argon2` crate verifies against the hash-embedded m/t/p params;
//! * `directus_sessions.token` holds the **refresh token** — `nanoid(64)`
//!   over nanoid@5.1.16's `useandom-26T198340PX75pxJACKVERYMINDBUSHWOLF_GQZbfghjklqvwyzrict`
//!   alphabet (`authentication.ts:252`, `nanoid/url-alphabet`), NOT a JWT;
//! * the sqlite rung stores fork timestamps (sessions `expires`, users
//!   `last_access`, activity `timestamp`) as **integer unix milliseconds**
//!   (`typeof='integer'` in the reference dev DB — the driver's Date
//!   binding; knex `toSQL` prints them as ISO strings but the driver binds
//!   epoch ms); postgres/mysql would ride the drivers' Date serialization
//!   (cast-suffixed text binds);
//! * the access token is the HS256 JWT with claims in jsonwebtoken@9.0.3's
//!   insertion order `{id, role, app_access, admin_access, [session], iat,
//!   exp, iss}` (verified by executing the fork's pinned jsonwebtoken), via
//!   [`crate::sign_access_jwt`];
//! * login throttling (defensive rung 2026-12-25, divergence from
//!   fork parity): failures are throttled per (ip, account) plus a
//!   per-ip ceiling, checked BEFORE Argon2, and the fork's
//!   attacker-triggerable account suspension is NOT reproduced
//!   (lockout DoS against a known email). `auth_login_attempts`
//!   still caps the per-(ip,account) allowance (itself capped);
//!   NULL/absent settings no longer disable throttling. Argon2
//!   verification additionally rides a bounded concurrency permit
//!   ([`crate::hardening::argon2_permit`]);
//! * knex postures reproduced: `useNullAsDefault` (sqlite `database/index.ts:76`)
//!   renders undefined insert columns as NULL binds; object-`where` null
//!   values compile to `IS NULL` (verified live against the fork's knex).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use directus_core::error::DirectusError;
use directus_db::{Db, DbError, Sql, SqlDialect};
use serde_json::Value;

use crate::Token;
use crate::jwt::sign_access_jwt;
use crate::verify::{fetch_policy_globals, fetch_roles_tree};

/// nanoid@5.1.16 default alphabet (`nanoid/url-alphabet`) — the byte order the
/// fork's refresh tokens are drawn from (reference dev DB tokens confirm).
const NANOID_ALPHABET: &[u8; 64] =
    b"useandom-26T198340PX75pxJACKVERYMINDBUSHWOLF_GQZbfghjklqvwyzrict";

/// `nanoid(64)` port (`authentication.ts:252` / `:412`): 64 uniform indices
/// drawn from crypto-random bytes — `bytes[i] & 63` exactly like the JS
/// implementation (`256 / 64 = 4`, no modulo bias).
///
/// Randomness comes from `/dev/urandom` (std-only: the repo's pinned
/// dependency surface carries no RNG crate; the harness targets Linux, whose
/// entropy posture matches the fork's `crypto.getRandomValues`). A failed
/// open/read is a loud panic — credentials must never mint from a
/// deterministic fallback.
pub fn nanoid64() -> String {
    use std::io::Read;

    let mut bytes = vec![0u8; 64];
    let mut urandom = std::fs::File::open("/dev/urandom").expect("entropy /dev/urandom opens");
    urandom.read_exact(&mut bytes).expect("64 random bytes");

    bytes
        .iter()
        .map(|byte| NANOID_ALPHABET[(byte & 63) as usize] as char)
        .collect()
}

// ── bounded argon2 execution (lane A) ─────────────────────────────────────
//
// One verify/hash at fork params allocates 64 MiB and runs 4 lanes;
// previously it ran synchronously on the async worker with no
// concurrency bound, so an anonymous parallel login burst against a
// known email (all passing the status gate before the per-account
// limiter suspends, or with the limiter disabled) multiplied memory
// and blocked executor threads. Bounded gate: at most
// `ARGON2_PERMITS` concurrent executions on the blocking pool,
// brief queue, then typed 429 shedding — the same posture as the
// item-writer/collections-create gates.
/// Maximum concurrent argon2 verifications/hashes (lane A gate).
pub const ARGON2_PERMITS: usize = 4;
const ARGON2_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

fn argon2_gate() -> &'static Arc<tokio::sync::Semaphore> {
    static GATE: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    GATE.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(ARGON2_PERMITS)))
}

async fn argon2_permit() -> Result<tokio::sync::OwnedSemaphorePermit, DirectusError> {
    match tokio::time::timeout(ARGON2_WAIT, argon2_gate().clone().acquire_owned()).await {
        Ok(Ok(permit)) => Ok(permit),
        _ => {
            let reset = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or_default()
                + ARGON2_WAIT.as_millis() as i64;
            Err(DirectusError::hit_rate_limit(ARGON2_PERMITS as u32, reset))
        }
    }
}

/// [`verify_password`] on the blocking pool behind the bounded gate.
pub async fn verify_password_bounded(
    password: String,
    stored_hash: String,
) -> Result<(), DirectusError> {
    let _permit = argon2_permit().await?;
    tokio::task::spawn_blocking(move || verify_password(&password, &stored_hash))
        .await
        .map_err(|_| DirectusError::ServiceUnavailable {
            service: "argon2".into(),
            reason: "Couldn't verify password.".into(),
        })?
}

/// [`hash_password`] on the blocking pool behind the bounded gate.
pub async fn hash_password_bounded(password: String) -> Result<String, DirectusError> {
    let _permit = argon2_permit().await?;
    tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|_| DirectusError::ServiceUnavailable {
            service: "argon2".into(),
            reason: "Couldn't hash password.".into(),
        })?
}

// ── password verification (fork local.ts verify → argon2.verify) ────────────

/// Verify a submitted password against a stored PHC hash exactly as the fork's
/// `argon2.verify(user.password, password)` does
/// (`api/src/auth/drivers/local.ts:38-42`): a missing stored hash never
/// verifies (the fork short-circuits `!user.password || !verify(...)` →
/// `InvalidCredentials`).
///
/// The variant, version and `m/t/p` parameters ride the PHC string itself
/// (self-describing format) — the fork's users carry node-argon2@0.44 default
/// params (`m=65536,t=3,p=4`), and the engine re-uses exactly those embedded
/// parameters instead of any local default.
pub fn verify_password(password: &str, stored_hash: &str) -> Result<(), DirectusError> {
    if stored_hash.is_empty() {
        return Err(DirectusError::InvalidCredentials);
    }

    let parsed = argon2::password_hash::PasswordHash::new(stored_hash)
        .map_err(|_| DirectusError::InvalidCredentials)?;

    let algorithm = match parsed.algorithm.as_str() {
        "argon2i" => argon2::Algorithm::Argon2i,
        "argon2d" => argon2::Algorithm::Argon2d,
        "argon2id" => argon2::Algorithm::Argon2id,
        _ => return Err(DirectusError::InvalidCredentials),
    };

    let version =
        argon2::Version::try_from(parsed.version.ok_or(DirectusError::InvalidCredentials)?)
            .map_err(|_| DirectusError::InvalidCredentials)?;

    let params =
        argon2::Params::try_from(&parsed).map_err(|_| DirectusError::InvalidCredentials)?;

    // Fail-closed resource caps (2026-12-19 sweep): the PHC string is
    // DB-stored data, and its m/t/p parameters size the verification work.
    // A planted hash with enormous parameters would turn every login
    // attempt for that user into a memory/CPU exhaustion. The fork mints
    // m=65536,t=3,p=4; the caps keep generous headroom for re-parameterised
    // hashes while refusing absurd work factors as InvalidCredentials.
    if params.m_cost() > 262_144 || params.t_cost() > 10 || params.p_cost() > 16 {
        return Err(DirectusError::InvalidCredentials);
    }

    let engine = argon2::Argon2::new(algorithm, version, params);

    use argon2::password_hash::PasswordVerifier;
    engine
        .verify_password(password.as_bytes(), &parsed)
        .map_err(|_| DirectusError::InvalidCredentials)
}

/// Hash a password for storage / persona seeding — the mint side of
/// [`verify_password`], in the fork's exact PHC shape: `argon2id` v19,
/// node-argon2@0.44 default params (`m=65536,t=3,p=4`), 16-byte random salt,
/// 32-byte output (`$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>`), so a hash
/// minted here verifies in the fork and vice versa. Salt randomness rides
/// `/dev/urandom`, the same entropy posture as [`nanoid64`] (no RNG crate in
/// the pinned surface; a failed read panics rather than minting from a
/// deterministic fallback).
///
/// An empty password refuses (`InvalidPayload` — an internal seeding
/// closure, not a wire shape: no route calls this yet, and seeding a
/// credential-less persona is exactly the footgun this exists to prevent).
pub fn hash_password(password: &str) -> Result<String, DirectusError> {
    use std::io::Read;

    if password.is_empty() {
        return Err(DirectusError::InvalidPayload {
            reason: "password must not be empty".into(),
        });
    }

    let mut salt_bytes = [0u8; 16];
    let mut urandom = std::fs::File::open("/dev/urandom").expect("entropy /dev/urandom opens");
    urandom
        .read_exact(&mut salt_bytes)
        .expect("16 random salt bytes");

    let salt = argon2::password_hash::SaltString::encode_b64(&salt_bytes).map_err(|_| {
        DirectusError::ServiceUnavailable {
            service: "argon2".into(),
            reason: "Couldn't hash password.".into(),
        }
    })?;
    let params = argon2::Params::new(65_536, 3, 4, Some(32)).map_err(|_| {
        DirectusError::ServiceUnavailable {
            service: "argon2".into(),
            reason: "Couldn't hash password.".into(),
        }
    })?;
    let engine = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

    use argon2::password_hash::PasswordHasher;
    engine
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| DirectusError::ServiceUnavailable {
            service: "argon2".into(),
            reason: "Couldn't hash password.".into(),
        })
}

// Lane C's duplicate bounded-argon2 gate (30 s queue) removed in
// reconciliation: lane A's 2 s shed-fast gate above is the one gate.

// ── public surface ───────────────────────────────────────────────────────────

/// The fork's `DEFAULT_AUTH_PROVIDER` (`api/src/constants.ts:62`). The local
/// login route mounts this provider.
pub const DEFAULT_AUTH_PROVIDER: &str = "default";

/// Login payload for [`login_local`] — the fork's
/// `provider.getUserID(payload)` input (`api/src/auth/drivers/local.ts:20`).
///
/// The password rides [`Token`] so the raw secret never prints through
/// [`std::fmt::Debug`] (crate hygiene: `Token(***)`).
#[derive(Clone)]
pub struct LoginInput {
    /// The login email (the fork's payload `email`).
    pub email: String,
    /// The submitted password.
    pub password: Token,
}

impl std::fmt::Debug for LoginInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginInput")
            .field("email", &self.email)
            .field("password", &self.password)
            .finish()
    }
}

/// Request context the fork builds from the express request and carries on
/// the service accountability (`accountability.ip/userAgent/origin`; the
/// route truncates `user-agent` to 1024 chars before it reaches the service —
/// `local.ts:73`, `auth.ts:109/160`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoginContext {
    /// The request ip (fork `getIPFromReq`; `None` → NULL columns).
    pub ip: Option<String>,
    /// The request user-agent (`None` → NULL columns).
    pub user_agent: Option<String>,
    /// The request origin header (`None` → NULL columns).
    pub origin: Option<String>,
}

/// The fork's `AuthenticationMode` subset the login routes select — the local
/// login route defaults to `json` (`local.ts:91`), refresh/logout resolve
/// body/cookie per `getCurrentMode` (`controllers/auth.ts:68-78`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginMode {
    /// Tokens in the JSON body.
    Json,
    /// Refresh token rides the refresh cookie, access token in the body.
    Cookie,
    /// Access token (carrying a `session` claim) rides the session cookie;
    /// the body carries only `expires`.
    Session,
}

/// Options the fork forwards into `login(payload, {session, otp})`
/// (`authentication.ts:60-63`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoginOptions {
    /// `mode === 'session'` — mint the JWT with a `session` claim.
    pub session: bool,
    /// The `otp` payload field (TFA seam — see the module docs).
    pub otp: Option<String>,
}

/// Env-surface configuration for the auth flows — the fork's
/// `ACCESS_TOKEN_TTL` / `REFRESH_TOKEN_TTL` / `SESSION_COOKIE_TTL` /
/// `SESSION_REFRESH_GRACE_PERIOD` / `LOGIN_STALL_TIME` parsed to
/// milliseconds (`packages/env` cast → `toMilliseconds` → the `ms` library)
/// and `SECRET`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthConfig {
    /// `SECRET` — HS256 access-token signing secret (the fork refuses to run
    /// without one; a rung serving tokens without a secret is a posture
    /// failure, not a client error).
    pub secret: String,
    /// `ACCESS_TOKEN_TTL` (fork default 15m → 900_000 ms).
    pub access_token_ttl_ms: i64,
    /// `REFRESH_TOKEN_TTL` (fork default 7d → 604_800_000 ms).
    pub refresh_token_ttl_ms: i64,
    /// `SESSION_COOKIE_TTL` (fork default 1d → 86_400_000 ms).
    pub session_cookie_ttl_ms: i64,
    /// `SESSION_REFRESH_GRACE_PERIOD` (fork default 10s → 10_000 ms).
    pub session_refresh_grace_period_ms: i64,
    /// `LOGIN_STALL_TIME` (fork default 500).
    pub stall_ms: i64,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            secret: String::new(),
            access_token_ttl_ms: 15 * 60 * 1_000,
            refresh_token_ttl_ms: 7 * 24 * 3_600 * 1_000,
            session_cookie_ttl_ms: 24 * 3_600 * 1_000,
            session_refresh_grace_period_ms: 10_000,
            stall_ms: 500,
        }
    }
}

impl AuthConfig {
    /// Parse the fork's duration-string env spelling (`'15m'`, `'7d'`, `'1d'`,
    /// `'10s'`, bare numbers) with the `ms`-library unit set the auth envs
    /// carry (`packages/env/src/lib/cast.ts` → `@directus/utils
    /// toMilliseconds` → `ms(String(value))`). Unknown units → `None` (the
    /// `ms` library's undefined result → env cast undefined).
    pub fn parse_duration_ms(raw: &str) -> Option<i64> {
        let raw = raw.trim();
        if raw.is_empty() {
            return None;
        }

        let digits_end = raw
            .find(|c: char| !c.is_ascii_digit() && c != '-')
            .unwrap_or(raw.len());
        let (number_raw, unit) = raw.split_at(digits_end);
        let number: i64 = number_raw.parse().ok()?;

        const SECOND: i64 = 1_000;
        const MINUTE: i64 = SECOND * 60;
        const HOUR: i64 = MINUTE * 60;
        const DAY: i64 = HOUR * 24;
        const WEEK: i64 = DAY * 7;
        const YEAR: i64 = DAY * 365;

        let multiplier: i64 = match unit {
            "" | "ms" => 1,
            "s" | "sec" | "secs" | "second" | "seconds" => SECOND,
            "m" | "min" | "mins" | "minute" | "minutes" => MINUTE,
            "h" | "hr" | "hrs" | "hour" | "hours" => HOUR,
            "d" | "day" | "days" => DAY,
            "w" | "week" | "weeks" => WEEK,
            "y" | "year" | "years" => YEAR,
            _ => return None,
        };

        number.checked_mul(multiplier)
    }
}

/// The fork's `LoginResult` (`authentication.ts:315-320`). The route renders
/// a SUBSET — the fork's login response body carries
/// `{expires, access_token, refresh_token}` only (`local.ts:98-103`); the
/// `id` never reaches the wire for login, refresh or logout (the responses
/// that carry it would break byte parity — see the route module).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginOutcome {
    /// The minted HS256 access token.
    pub access_token: String,
    /// The `nanoid(64)` refresh token (also the `directus_sessions.token` id).
    pub refresh_token: String,
    /// The TTL in milliseconds the response's `expires` field reports.
    pub expires: i64,
    /// `directus_users.id`.
    pub id: String,
}

/// One `directus_sessions` write — the EXACT column set the fork inserts on
/// login (`authentication.ts:282-289`: token, user, expires, ip, user_agent,
/// origin) and on a stateful session refresh (`:537-546`: + share,
/// oauth_client). Unwritten columns (`share`/`next_token`/`oauth_client` on
/// login) stay NULL, as knex `useNullAsDefault` renders the fork's undefined
/// keys. sqlite evidence (reference dev DB): `expires` binds integer unix ms,
/// refresh tokens are 64-char nanoid-alphabet strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRow {
    /// `token` — the refresh token (nanoid(64)).
    pub token: String,
    /// `user` — `directus_users.id`.
    pub user: String,
    /// `expires` — unix milliseconds (sqlite convention; module docs).
    pub expires: i64,
    /// `ip` — request ip, `None` → NULL (fork `accountability?.ip`).
    pub ip: Option<String>,
    /// `user_agent` — request UA, `None` → NULL (fork undefined-key → NULL).
    pub user_agent: Option<String>,
    /// `origin` — request origin, `None` → NULL.
    pub origin: Option<String>,
    /// `share` — public-share id (stateful refresh only).
    pub share: Option<String>,
    /// `oauth_client` — oauth session marker (stateful refresh only).
    pub oauth_client: Option<String>,
}

impl SessionRow {
    /// The login write (`authentication.ts:282-289`): no share, no
    /// oauth_client column — the fork's undefined keys stay NULL
    /// (`useNullAsDefault`). Also the mission's `Session::create` seam: this
    /// is the function that writes "the SAME DB row Node would write", with
    /// the same field set, NULL posture and timestamp binding.
    pub async fn create(db: &Db, row: &SessionRow) -> Result<(), DbError> {
        let mut insert = session_insert_sql(db, SessionKind::Login, false);
        row_binds(db, &mut insert, row, SessionKind::Login, false);
        insert.push_raw(")");
        db.execute_in_transaction(&[insert]).await
    }
}

/// Which fork write shape the INSERT renders — the fork's two insert sites:
/// login (`authentication.ts:282-289`) and the stateful refresh copy
/// (`:537-546`).
enum SessionKind {
    /// token, user, expires, ip, user_agent, origin.
    Login,
    /// token, user, expires, ip, user_agent, origin, share, oauth_client.
    Stateful,
}

/// Whether `directus_sessions` carries the fork-only `oauth_client`
/// column (2026-12-25 G1): the REBORN fork schema has it, upstream
/// Directus 11.17.4 does not, and selecting/inserting it there 503s
/// refresh/logout. Probed per call from the catalog — no cache, so
/// mixed-schema processes and tests stay correct — and a probe failure
/// propagates (fail closed: never silently drop the oauth guard on a
/// schema that has the column).
pub(crate) async fn sessions_has_oauth_client(db: &Db) -> Result<bool, DbError> {
    use directus_db::Dialect;
    let mut query = match db.dialect() {
        Dialect::Postgres | Dialect::CockroachDb | Dialect::Redshift => Sql::raw(
            "SELECT 1 AS present FROM information_schema.columns              WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?",
        ),
        Dialect::MySql => Sql::raw(
            "SELECT 1 AS present FROM information_schema.columns              WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?",
        ),
        Dialect::Sqlite => Sql::raw("SELECT 1 AS present FROM pragma_table_info(?) WHERE name = ?"),
        Dialect::MsSql => Sql::raw(
            "SELECT 1 AS present FROM INFORMATION_SCHEMA.COLUMNS              WHERE TABLE_NAME = ? AND COLUMN_NAME = ?",
        ),
        Dialect::Oracle => Sql::raw(
            "SELECT 1 AS present FROM USER_TAB_COLUMNS              WHERE TABLE_NAME = ? AND COLUMN_NAME = ?",
        ),
    };
    let (table, column) = if db.dialect() == Dialect::Oracle {
        ("DIRECTUS_SESSIONS", "OAUTH_CLIENT")
    } else {
        ("directus_sessions", "oauth_client")
    };
    query.binds.push(Value::String(table.to_owned()));
    query.binds.push(Value::String(column.to_owned()));
    Ok(!db.fetch_rows(&query).await?.is_empty())
}

/// INSERT column list per write kind, in the fork's declared order.
/// `include_oauth` is the [`sessions_has_oauth_client`] probe result:
/// stateful copies name the column only where the schema carries it.
fn session_insert_sql(db: &Db, kind: SessionKind, include_oauth: bool) -> Sql {
    let mut sql = Sql::raw(format!(
        "INSERT INTO {} (",
        quote_ident(db, "directus_sessions")
    ));

    let columns: &[&str] = match (kind, include_oauth) {
        (SessionKind::Login, _) => &["token", "user", "expires", "ip", "user_agent", "origin"],
        (SessionKind::Stateful, true) => &[
            "token",
            "user",
            "expires",
            "ip",
            "user_agent",
            "origin",
            "share",
            "oauth_client",
        ],
        (SessionKind::Stateful, false) => &[
            "token",
            "user",
            "expires",
            "ip",
            "user_agent",
            "origin",
            "share",
        ],
    };

    for (index, column) in columns.iter().enumerate() {
        if index > 0 {
            sql.push_raw(", ");
        }
        sql.push_raw(&quote_ident(db, column));
    }

    sql.push_raw(") VALUES (");
    sql
}

/// Bind the row values onto an insert fragment, in the same column order as
/// [`session_insert_sql`]. Callers append the closing `)`.
fn row_binds(db: &Db, sql: &mut Sql, row: &SessionRow, kind: SessionKind, include_oauth: bool) {
    sql.push_bind(Value::String(row.token.clone()));
    sql.push_raw(", ");
    // `user` is a uuid column on postgres: sqlx binds TEXT, which the
    // server rejects against uuid (G1 login 503) — cast like every
    // uuid comparison in this module. An empty user is a share session:
    // bind NULL, never '' (which no uuid column accepts).
    if row.user.is_empty() {
        sql.push_bind(Value::Null);
    } else {
        sql.push_bind(Value::String(row.user.clone()));
    }
    sql.push_raw(directus_db::cast_suffix(db.dialect(), "uuid").as_str());
    sql.push_raw(", ");
    push_timestamp(db, sql, row.expires);
    sql.push_raw(", ");
    opt_string_bind(sql, &row.ip);
    sql.push_raw(", ");
    opt_string_bind(sql, &row.user_agent);
    sql.push_raw(", ");
    opt_string_bind(sql, &row.origin);

    if matches!(kind, SessionKind::Stateful) {
        sql.push_raw(", ");
        opt_string_bind(sql, &row.share);
        sql.push_raw(directus_db::cast_suffix(db.dialect(), "uuid").as_str());
        if include_oauth {
            sql.push_raw(", ");
            opt_string_bind(sql, &row.oauth_client);
        }
    }
}

// ── login attempts limiter (the TokenBucket seam) ────────────────────────────

/// Login failure throttle (defensive rung 2026-12-25).
///
/// Replaces the fork's per-user `auth_login_attempts` bucket whose
/// exhaustion SUSPENDED the account — a lockout DoS any
/// unauthenticated caller who knows an email could trigger, and no
/// protection at all against Argon2 CPU/memory exhaustion from one
/// IP rotating accounts. This throttle instead:
///
/// * keys failures by (ip, account-email) — an attacker throttles
///   only their own (ip, account) pair, never the victim's access
///   from elsewhere, and the account is never suspended;
/// * adds a per-ip failure ceiling across accounts (credential
///   stuffing / Argon2 cost protection);
/// * is checked BEFORE password verification, so a throttled
///   attempt costs no Argon2 work;
/// * windows failures (sliding, [`LOGIN_THROTTLE_WINDOW`]) instead
///   of the fork's never-expiring bucket;
/// * clears the (ip, account) bucket on success.
///
/// `auth_login_attempts` (fork install default 25) caps the
/// per-(ip,account) allowance at [`LOGIN_THROTTLE_MAX_PER_PAIR`];
/// NULL/absent no longer disables throttling (fail closed).
/// In-process only: a multi-instance deployment throttles per
/// instance (labelled limit; a shared store is the seam).
#[derive(Debug, Clone, Default)]
pub struct LoginAttemptsLimiter {
    failures: Arc<Mutex<HashMap<String, Vec<Instant>>>>,
}

/// Sliding failure window for the login throttle.
pub const LOGIN_THROTTLE_WINDOW: std::time::Duration = std::time::Duration::from_secs(15 * 60);
/// Hard cap on failures per (ip, account) per window, whatever
/// `auth_login_attempts` says.
pub const LOGIN_THROTTLE_MAX_PER_PAIR: u32 = 10;
/// Failures per ip across all accounts per window.
pub const LOGIN_THROTTLE_MAX_PER_IP: u32 = 50;
/// Bound on tracked throttle keys (memory): when full of live keys,
/// new keys are not tracked — the Argon2 permit still bounds cost.
pub const LOGIN_THROTTLE_MAX_KEYS: usize = 8192;

impl LoginAttemptsLimiter {
    fn pair_key(ip: &str, account: &str) -> String {
        format!("pair\0{}\0{}", ip_key(ip), account.to_lowercase())
    }

    fn ip_key(ip: &str) -> String {
        format!("ip\0{}", ip_key(ip))
    }

    /// Atomically admit one login attempt for (ip, account) and
    /// reserve its throttle stamps. Reservation-at-admit is what
    /// makes the limits exact under concurrency: a check-then-
    /// record split would let a parallel flood all pass the check
    /// before any failure lands. The stamps stand as failures
    /// unless [`Self::record_success`] clears them, so every
    /// non-success outcome (unknown account, bad password, bad
    /// OTP, enforced-no-enrolment) counts without extra bookkeeping.
    /// `allowed_attempts` is the `auth_login_attempts` setting
    /// (`None` = unset → the hard cap applies; throttling is never
    /// disabled).
    pub fn admit(&self, ip: &str, account: &str, allowed_attempts: Option<u32>) -> bool {
        let pair_limit = allowed_attempts
            .unwrap_or(LOGIN_THROTTLE_MAX_PER_PAIR)
            .clamp(1, LOGIN_THROTTLE_MAX_PER_PAIR) as usize;
        let now = Instant::now();
        let mut map = self.failures.lock().expect("throttle map mutex");
        // Sweep fully-expired keys so the bound is on live state.
        map.retain(|_, stamps| {
            stamps.retain(|stamp| now.duration_since(*stamp) < LOGIN_THROTTLE_WINDOW);
            !stamps.is_empty()
        });
        let pair = Self::pair_key(ip, account);
        let ip_bucket = Self::ip_key(ip);
        let pair_count = map.get(&pair).map_or(0, Vec::len);
        let ip_count = map.get(&ip_bucket).map_or(0, Vec::len);
        if pair_count >= pair_limit || ip_count >= LOGIN_THROTTLE_MAX_PER_IP as usize {
            return false;
        }
        for key in [pair, ip_bucket] {
            if map.len() >= LOGIN_THROTTLE_MAX_KEYS && !map.contains_key(&key) {
                continue;
            }
            map.entry(key).or_default().push(now);
        }
        true
    }

    /// Success clears the (ip, account) bucket and releases this
    /// attempt's per-ip stamp (earlier per-ip failures keep their
    /// history: one good login does not launder stuffing, and a
    /// shared-NAT ip is not throttled by its successes).
    pub fn record_success(&self, ip: &str, account: &str) {
        let mut map = self.failures.lock().expect("throttle map mutex");
        map.remove(&Self::pair_key(ip, account));
        if let Some(stamps) = map.get_mut(&Self::ip_key(ip)) {
            stamps.pop();
        }
    }
}

/// Unknown peer (no connect info) shares one bucket: fail-safe for
/// cost, and in-process dispatch is not a network attacker surface.
fn ip_key(ip: &str) -> &str {
    if ip.is_empty() { "unknown" } else { ip }
}

/// Fail-closed SECRET posture for the mint paths (login/refresh). The fork
/// refuses to boot without `SECRET`, so no fork wire bytes exist for this
/// arm; the port's env surface defaults an unset `SECRET` to empty
/// (`crates/api/src/state.rs`), and minting HS256 tokens under an empty,
/// publicly-known key would hand out forgeable credentials that
/// `verify_token` then refuses anyway. Refuse up front — before password
/// verification (no credential oracle) and before any session-row write or
/// rotation — with the same `ServiceUnavailable` shape `verify_token`
/// already uses for this posture.
fn require_signing_secret(config: &AuthConfig) -> Result<(), DirectusError> {
    if config.secret.is_empty() {
        return Err(DirectusError::ServiceUnavailable {
            service: "jwt".into(),
            reason: "Couldn't verify token.".into(),
        });
    }
    Ok(())
}

/// `now + ttl` for session expirations, checked: a TTL near `i64::MAX`
/// (env-parseable) must refuse as a posture failure, never overflow-panic
/// (debug) or wrap into a past expiry (release).
/// `iat + ttl_secs` for the access-token `exp` claim, checked the same
/// way: an env TTL near i64::MAX must refuse, never overflow-panic
/// (debug) or wrap into a past/far-future exp (release).
fn checked_exp_claim(now_unix_ms: i64, ttl_ms: i64) -> Result<i64, DirectusError> {
    now_unix_ms
        .div_euclid(1_000)
        .checked_add(ttl_ms / 1_000)
        .ok_or_else(|| DirectusError::ServiceUnavailable {
            service: "jwt".into(),
            reason: "Couldn't verify token.".into(),
        })
}

fn checked_expiration(now_unix_ms: i64, ttl_ms: i64) -> Result<i64, DirectusError> {
    now_unix_ms
        .checked_add(ttl_ms)
        .ok_or_else(|| DirectusError::ServiceUnavailable {
            service: "jwt".into(),
            reason: "Couldn't verify token.".into(),
        })
}

// ── the login service ────────────────────────────────────────────────────────

/// Which failures the fork stalls before rethrowing (`stall(ms, start)`
/// before the throw at `authentication.ts:101, 131, 199, 212-218, 313`).
/// DB-backed failures (user-row fetch, settings read, session writes, roles /
/// global access) pass through WITHOUT a stall — the fork's try-branches
/// around those queries never stall.
enum Stalling {
    /// Fork stalls before rethrowing (InvalidCredentials/InvalidOtp arms).
    Stall(DirectusError),
    /// Fork rethrows without the stall.
    Pass(Box<DirectusError>),
}

/// `AuthenticationService.login` for the **local** driver — the full fork
/// walk (`api/src/services/authentication.ts:57-321`) in the fork's branch
/// order:
///
/// 1. `getUserID` (local driver: case-insensitive email walk
///    `LOWER(email) = <lowered bind>`; empty/unknown email →
///    [`DirectusError::InvalidCredentials`]),
/// 2. user-row fetch + `status !== 'active' || provider !== 'default'` gate
///    (`:128-133`),
/// 3. per-(ip, account) + per-ip failure throttle
///    ([`LoginAttemptsLimiter`], defensive rung — checked BEFORE
///    Argon2, no account suspension; `auth_login_attempts` caps the
///    pair allowance),
/// 4. argon2 password verify under a bounded concurrency permit
///    (`:195-201` → `local.ts:38-47`),
/// 5. TFA gate — enrolled `tfa_secret` requires a valid TOTP
///    (`:203-220`); an `enforce_tfa` policy with no enrolment
///    refuses InvalidOtp (enrolment surface absent — fail closed),
/// 6. roles tree + policy globals (the same [`fetch_roles_tree`] /
///    [`fetch_policy_globals`] the verify rung uses; `:222-225`),
/// 7. license lock gate — `ResourceRestricted('login')` when locked; the
///    port has no license manager yet (M4+ license milestone), the fork
///    dev/parity posture is unlocked (`:227-231`; seam),
/// 8. token mint — claims `{id, role, app_access, admin_access[, session]
///    [, enforce_tfa]}` with `iat`/`exp`/`iss` appended in
///    jsonwebtoken order (`:233-280`); `enforce_tfa` rides the
///    policy globals and is present only when enforced,
/// 9. the session/activity/touch writes in fork order (`:282-305`),
/// 10. the `LOGIN_STALL_TIME` stall — timing-equal response, success AND the
///     stalling failure arms (`:313`).
///
/// `now_unix_ms` is injected (pure-expiry convention, same as `verify_token`).
pub async fn login_local(
    db: &Db,
    input: &LoginInput,
    options: &LoginOptions,
    context: &LoginContext,
    config: &AuthConfig,
    limiter: &LoginAttemptsLimiter,
    now_unix_ms: i64,
) -> Result<LoginOutcome, DirectusError> {
    require_signing_secret(config)?;
    let start = Instant::now();

    let result = login_local_inner(db, input, options, context, config, limiter, now_unix_ms).await;

    match result {
        Ok(outcome) => {
            stall(config.stall_ms, start).await;
            Ok(outcome)
        }
        Err(Stalling::Stall(error)) => {
            stall(config.stall_ms, start).await;
            Err(error)
        }
        Err(Stalling::Pass(error)) => Err(*error),
    }
}

async fn login_local_inner(
    db: &Db,
    input: &LoginInput,
    options: &LoginOptions,
    context: &LoginContext,
    config: &AuthConfig,
    limiter: &LoginAttemptsLimiter,
    now_unix_ms: i64,
) -> Result<LoginOutcome, Stalling> {
    let ip = context.ip.clone().unwrap_or_default();

    // ── throttle check BEFORE any credential work (defensive rung):
    //    a throttled (ip, account) pair or ip costs no Argon2 and
    //    learns nothing (same stalled InvalidCredentials as a bad
    //    password). The settings read is one cheap query; its
    //    failure refuses loud, never unlimited attempts. ──
    let allowed_attempts = read_auth_login_attempts(db)
        .await
        .map_err(db_error_to_service)
        .map_err(Box::new)
        .map_err(Stalling::Pass)?;
    if !limiter.admit(&ip, &input.email, allowed_attempts) {
        return Err(Stalling::Stall(DirectusError::InvalidCredentials));
    }
    // The admit reservation stands as the failure stamp for every
    // non-success arm below; success clears it.

    // ── provider.getUserID (local.ts:20-36) ──
    if input.email.is_empty() {
        return Err(Stalling::Stall(DirectusError::InvalidCredentials));
    }

    let user_id = match get_user_id_by_email(db, &input.email).await {
        Ok(Some(user_id)) => user_id,
        Ok(None) | Err(_) => return Err(Stalling::Stall(DirectusError::InvalidCredentials)),
    };

    let Some(user) = fetch_login_user(db, &user_id)
        .await
        .map_err(db_error_to_service)
        .map_err(Box::new)
        .map_err(Stalling::Pass)?
    else {
        return Err(Stalling::Stall(DirectusError::InvalidCredentials));
    };

    // ── status/provider gate (authentication.ts:128-133) ──
    if user.status.as_deref() != Some("active")
        || user.provider.as_deref() != Some(DEFAULT_AUTH_PROVIDER)
    {
        return Err(Stalling::Stall(DirectusError::InvalidCredentials));
    }

    // ── provider.login → argon2 verify (authentication.ts:195-201),
    //    reconciled 2026-12-25: defensive-line throttle (above, before
    //    Argon2) and no lockout-suspension kept; lane A's bounded
    //    spawn_blocking gate (4 permits, typed 429 shed) replaces the
    //    synchronous verify under the 8-permit in-flight counter, so
    //    verifies never occupy async workers. Lane A's fork-parity
    //    auth_login_attempts suspension is NOT reintroduced
    //    (lockout-DoS, labelled divergence in the defensive rung). ──
    if let Err(error) = verify_password_bounded(
        input.password.expose_secret().to_owned(),
        user.password.clone(),
    )
    .await
    {
        return Err(Stalling::Stall(error));
    }

    // ── roles tree + policy globals (authentication.ts:222-225),
    //    read before the TFA gate so `enforce_tfa` is honoured at
    //    login, not only claimed. ──
    let roles = fetch_roles_tree(db, user.role.as_deref())
        .await
        .map_err(db_error_to_service)
        .map_err(Box::new)
        .map_err(Stalling::Pass)?;
    let globals = fetch_policy_globals(db, Some(&user.id), &roles, &ip)
        .await
        .map_err(db_error_to_service)
        .map_err(Box::new)
        .map_err(Stalling::Pass)?;
    let (admin, app) = (globals.admin, globals.app);

    // ── TFA gate (authentication.ts:203-220 + enforce_tfa):
    //    enrolled secret → a valid, unreplayed TOTP is required;
    //    enforcing policy + no enrolment → refuse (no enrolment
    //    surface in this rung; minting a full token would silently
    //    waive the policy). Bad/missing OTP counts as a credential
    //    failure for the throttle. ──
    let tfa_secret = user
        .tfa_secret
        .as_deref()
        .map(str::trim)
        .filter(|secret| !secret.is_empty());
    match tfa_secret {
        Some(secret) => {
            let otp_ok = options.otp.as_deref().is_some_and(|otp| {
                crate::hardening::verify_totp(&user.id, secret, otp, now_unix_ms)
            });
            if !otp_ok {
                return Err(Stalling::Stall(DirectusError::InvalidOtp));
            }
        }
        None if globals.enforce_tfa => {
            return Err(Stalling::Stall(DirectusError::InvalidOtp));
        }
        None => {}
    }

    // ── license lock gate (authentication.ts:227-231): documented
    //    seam, unlocked posture (see module docs). ──
    let _ = admin;

    // ── token payload (authentication.ts:233-257) ──
    let refresh_token = nanoid64();
    let refresh_expiration_ms = checked_expiration(now_unix_ms, config.refresh_token_ttl_ms)
        .map_err(Box::new)
        .map_err(Stalling::Pass)?;

    let mut claims = serde_json::Map::new();
    claims.insert("id".into(), Value::String(user.id.clone()));
    claims.insert(
        "role".into(),
        user.role.clone().map(Value::String).unwrap_or(Value::Null),
    );
    claims.insert("app_access".into(), Value::Bool(app));
    claims.insert("admin_access".into(), Value::Bool(admin));
    if globals.enforce_tfa {
        claims.insert("enforce_tfa".into(), Value::Bool(true));
    }

    if options.session {
        claims.insert("session".into(), Value::String(refresh_token.clone()));
    }

    let ttl = if options.session {
        config.session_cookie_ttl_ms
    } else {
        config.access_token_ttl_ms
    };

    let issued_at_s = now_unix_ms.div_euclid(1_000);
    claims.insert("iat".into(), Value::Number(issued_at_s.into()));
    claims.insert(
        "exp".into(),
        Value::Number(
            checked_exp_claim(now_unix_ms, ttl)
                .map_err(Box::new)
                .map_err(Stalling::Pass)?
                .into(),
        ),
    );
    claims.insert("iss".into(), Value::String("directus".into()));

    let access_token = sign_access_jwt(&claims, &config.secret);

    // ── the DB side-effect set (authentication.ts:282-305), fork order ──
    write_login_side_effects(
        db,
        &user.id,
        context,
        refresh_token.as_str(),
        refresh_expiration_ms,
        now_unix_ms,
    )
    .await
    .map_err(db_error_to_service)
    .map_err(Box::new)
    .map_err(Stalling::Pass)?;

    // ── success clears the (ip, account) throttle bucket ──
    limiter.record_success(&ip, &input.email);

    Ok(LoginOutcome {
        access_token,
        refresh_token,
        expires: ttl,
        id: user.id,
    })
}

/// Mint a session for an externally-authenticated (SSO) user —
/// the same claims, session row and side-effects as local login,
/// minus the password check (the IdP proof happened in the OAuth
/// driver). Fail-closed gates, identical posture to local:
/// unknown/inactive user refuses; TFA-enrolled or
/// `enforce_tfa`-policy users refuse `InvalidOtp` (the redirect
/// flow cannot collect an OTP — stricter than minting a full
/// token and waiving the policy; ledgered divergence).
pub async fn mint_external_session(
    db: &Db,
    user_id: &str,
    context: &LoginContext,
    config: &AuthConfig,
    now_unix_ms: i64,
) -> Result<LoginOutcome, DirectusError> {
    require_signing_secret(config)?;
    let user = fetch_login_user(db, user_id)
        .await
        .map_err(db_error_to_service)?
        .ok_or(DirectusError::InvalidCredentials)?;
    if user.status.as_deref() != Some("active") {
        return Err(DirectusError::InvalidCredentials);
    }
    let ip = context.ip.clone().unwrap_or_default();
    let roles = fetch_roles_tree(db, user.role.as_deref())
        .await
        .map_err(db_error_to_service)?;
    let globals = fetch_policy_globals(db, Some(&user.id), &roles, &ip)
        .await
        .map_err(db_error_to_service)?;
    let tfa_enrolled = user
        .tfa_secret
        .as_deref()
        .is_some_and(|secret| !secret.trim().is_empty());
    if tfa_enrolled || globals.enforce_tfa {
        return Err(DirectusError::InvalidOtp);
    }
    let refresh_token = nanoid64();
    let refresh_expiration_ms = checked_expiration(now_unix_ms, config.refresh_token_ttl_ms)?;
    let mut claims = serde_json::Map::new();
    claims.insert("id".into(), Value::String(user.id.clone()));
    claims.insert(
        "role".into(),
        user.role.clone().map(Value::String).unwrap_or(Value::Null),
    );
    claims.insert("app_access".into(), Value::Bool(globals.app));
    claims.insert("admin_access".into(), Value::Bool(globals.admin));
    let ttl = config.access_token_ttl_ms;
    claims.insert(
        "iat".into(),
        Value::Number(now_unix_ms.div_euclid(1_000).into()),
    );
    claims.insert(
        "exp".into(),
        Value::Number(checked_exp_claim(now_unix_ms, ttl)?.into()),
    );
    claims.insert("iss".into(), Value::String("directus".into()));
    let access_token = sign_access_jwt(&claims, &config.secret);
    write_login_side_effects(
        db,
        &user.id,
        context,
        refresh_token.as_str(),
        refresh_expiration_ms,
        now_unix_ms,
    )
    .await
    .map_err(db_error_to_service)?;
    Ok(LoginOutcome {
        access_token,
        refresh_token,
        expires: ttl,
        id: user.id,
    })
}

// ── refresh ──────────────────────────────────────────────────────────────────

/// `AuthenticationService.refresh` for the local driver
/// (`api/src/services/authentication.ts:323-488`). `refresh_token` is the
/// resolved token (the route resolves body / refresh-cookie /
/// session-cookie JWT claim per `getCurrentMode`). `options.session` selects
/// the stateful mode.
///
/// Fork branch order: empty token → InvalidCredentials (`:328-330`); unknown
/// or expired session → InvalidCredentials with NO stall (`:364-366`);
/// inactive user → delete the session row, then UserSuspended /
/// InvalidCredentials, WITH a stall (`:368-378`); claim re-mint; stateless
/// token swap or the stateful grace-period window
/// (`SESSION_REFRESH_GRACE_PERIOD`, fork default 10s; `:412-434, 490-549`);
/// `last_access` touch; expired-session cleanup scoped to the user + share
/// (`:473-480`). A successful refresh does NOT stall (no stall call on that
/// path in the fork).
pub async fn refresh_local(
    db: &Db,
    refresh_token: &str,
    options: &LoginOptions,
    context: &LoginContext,
    config: &AuthConfig,
    now_unix_ms: i64,
) -> Result<LoginOutcome, DirectusError> {
    // Before any session-row mutation: a refresh must never rotate (and
    // thereby invalidate) the presented token only to mint an access token
    // signed with an empty secret that verification then refuses.
    require_signing_secret(config)?;
    if refresh_token.is_empty() {
        return Err(DirectusError::InvalidCredentials);
    }

    let record = fetch_refresh_record(db, refresh_token, now_unix_ms)
        .await
        .map_err(db_error_to_service)?;

    let Some(record) = record else {
        return Err(DirectusError::InvalidCredentials);
    };

    if record.user_id.is_none() && record.share_id.is_none() {
        return Err(DirectusError::InvalidCredentials);
    }

    // Share-session recheck (defensive rung): the session row names
    // a share the join could not find (deleted share) — the date
    // window guards in the select pass on NULL join columns, so
    // without this check a deleted share's session refreshes
    // forever. Refuse and delete the session row.
    if record.session_share.is_some() && record.share_id.is_none() {
        delete_session_by_token(db, refresh_token)
            .await
            .map_err(db_error_to_service)?;
        return Err(DirectusError::InvalidCredentials);
    }

    // fork 368-378: the user-status branch — the ONLY stall in refresh.
    if let Some(user_id) = &record.user_id {
        if record.user_status.as_deref() != Some("active") {
            delete_session_by_token(db, refresh_token)
                .await
                .map_err(db_error_to_service)?;

            stall(config.stall_ms, Instant::now()).await;

            return match record.user_status.as_deref() {
                Some("suspended") => Err(DirectusError::UserSuspended),
                _ => Err(DirectusError::InvalidCredentials),
            };
        }
        let _ = user_id;
    }

    // fork 380-391: roles + global access; the license-lock branch is the
    // same M4+ license-milestone seam as login.
    let roles = fetch_roles_tree(db, record.user_role.as_deref())
        .await
        .map_err(db_error_to_service)?;

    let ip = context.ip.clone().unwrap_or_default();
    let globals = fetch_policy_globals(db, record.user_id.as_deref(), &roles, &ip)
        .await
        .map_err(db_error_to_service)?;
    // enforce_tfa honoured at refresh (defensive rung): a session
    // minted before enforcement does not refresh past it when the
    // user has no TFA enrolled. Refuse + delete the session row.
    if globals.enforce_tfa
        && record.share_id.is_none()
        && let Some(user_id) = record.user_id.as_deref()
        && !user_tfa_enrolled(db, user_id)
            .await
            .map_err(db_error_to_service)?
    {
        delete_session_by_token(db, refresh_token)
            .await
            .map_err(db_error_to_service)?;
        return Err(DirectusError::InvalidOtp);
    }
    // A share session never mints admin/app claims (defensive rung).
    let (admin, app) = if record.share_id.is_some() {
        (false, false)
    } else {
        (globals.admin, globals.app)
    };

    // fork 412-434.
    let session_duration_ms = if options.session {
        config.session_cookie_ttl_ms
    } else {
        config.refresh_token_ttl_ms
    };
    let refresh_expiration_ms = checked_expiration(now_unix_ms, session_duration_ms)?;

    let new_refresh_token = record.session_next_token.clone().unwrap_or_else(nanoid64);

    let carried_session_token = if options.session {
        Some(
            update_stateful_session(
                db,
                StatefulRefresh {
                    record: &record,
                    old_session_token: refresh_token,
                    new_session_token: &new_refresh_token,
                    session_expiration_ms: refresh_expiration_ms,
                    context,
                    grace_period_ms: config.session_refresh_grace_period_ms,
                    now_unix_ms,
                },
            )
            .await?,
        )
    } else {
        // Stateless swap (fork 428-433): UPDATE token + expires WHERE
        // token = old. (`Sql::push_bind` writes its own `?` marker — the
        // raw text never carries literal `?`.)
        let mut swap = Sql::raw(format!(
            "UPDATE {} SET {} = ",
            quote_ident(db, "directus_sessions"),
            quote_ident(db, "token"),
        ));
        swap.push_bind(Value::String(new_refresh_token.clone()));
        swap.push_raw(", ");
        swap.push_raw(&quote_ident(db, "expires"));
        swap.push_raw(" = ");
        push_timestamp(db, &mut swap, refresh_expiration_ms);
        swap.push_raw(" WHERE ");
        swap.push_raw(&quote_ident(db, "token"));
        swap.push_raw(" = ");
        swap.push_bind(Value::String(refresh_token.to_owned()));
        // Harden6b S1 (compare-and-swap): the swap and the proof it
        // landed ride ONE transaction. Previously the UPDATE's effect
        // was never checked, so concurrent presenters of the same
        // token — and a refresh racing logout's delete — each minted
        // an access token plus a phantom refresh token that exists in
        // no session row. If the successor row is absent inside the
        // transaction, another presenter rotated (or logout deleted)
        // first: refuse, mint nothing.
        let mut tx = db.begin_transaction().await.map_err(db_error_to_service)?;
        if let Err(error) = tx.execute(&swap).await {
            tx.rollback().await;
            return Err(db_error_to_service(error));
        }
        let mut proof = Sql::raw(format!(
            "SELECT {} FROM {} WHERE {} = ",
            quote_ident(db, "token"),
            quote_ident(db, "directus_sessions"),
            quote_ident(db, "token"),
        ));
        proof.push_bind(Value::String(new_refresh_token.clone()));
        let landed = match tx.fetch_rows(&proof).await {
            Ok(rows) => !rows.is_empty(),
            Err(error) => {
                tx.rollback().await;
                return Err(db_error_to_service(error));
            }
        };
        if !landed {
            tx.rollback().await;
            return Err(DirectusError::InvalidCredentials);
        }
        tx.commit().await.map_err(db_error_to_service)?;
        None
    };

    // fork 416-421: token payload rebuild. Share sessions strip
    // id/role and carry the share claim instead (defensive rung:
    // previously the user claim set was minted for shares too).
    let mut claims = serde_json::Map::new();
    if let Some(share_id) = &record.share_id {
        claims.insert("share".into(), Value::String(share_id.clone()));
    } else {
        claims.insert(
            "id".into(),
            record
                .user_id
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        claims.insert(
            "role".into(),
            record
                .user_role
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
    }
    claims.insert("app_access".into(), Value::Bool(app));
    claims.insert("admin_access".into(), Value::Bool(admin));
    if globals.enforce_tfa && record.share_id.is_none() {
        claims.insert("enforce_tfa".into(), Value::Bool(true));
    }

    if options.session {
        claims.insert(
            "session".into(),
            Value::String(
                carried_session_token
                    .clone()
                    .unwrap_or_else(|| new_refresh_token.clone()),
            ),
        );
    }

    let ttl = if options.session {
        config.session_cookie_ttl_ms
    } else {
        config.access_token_ttl_ms
    };

    let issued_at_s = now_unix_ms.div_euclid(1_000);
    claims.insert("iat".into(), Value::Number(issued_at_s.into()));
    claims.insert(
        "exp".into(),
        Value::Number(checked_exp_claim(now_unix_ms, ttl)?.into()),
    );
    claims.insert("iss".into(), Value::String("directus".into()));

    let access_token = sign_access_jwt(&claims, &config.secret);

    // fork 469-471 + 473-480.
    if let Some(user_id) = &record.user_id {
        touch_last_access(db, user_id, now_unix_ms)
            .await
            .map_err(db_error_to_service)?;
    }

    cleanup_user_sessions(db, &record.user_id, &record.share_id, now_unix_ms)
        .await
        .map_err(db_error_to_service)?;

    Ok(LoginOutcome {
        access_token,
        refresh_token: carried_session_token.unwrap_or(new_refresh_token),
        expires: ttl,
        id: record.user_id.unwrap_or_default(),
    })
}

/// `updateStatefulSession` port (fork 490-549). Returns the session token the
/// minted JWT carries. `carried` bundles the rotation context (the fork's
/// per-refresh closure state) so the walk stays at the clippy argument budget.
struct StatefulRefresh<'a> {
    record: &'a RefreshRecord,
    old_session_token: &'a str,
    new_session_token: &'a str,
    session_expiration_ms: i64,
    context: &'a LoginContext,
    grace_period_ms: i64,
    now_unix_ms: i64,
}

async fn update_stateful_session(
    db: &Db,
    carried: StatefulRefresh<'_>,
) -> Result<String, DirectusError> {
    let StatefulRefresh {
        record,
        old_session_token,
        new_session_token,
        session_expiration_ms,
        context,
        grace_period_ms,
        now_unix_ms,
    } = carried;

    if record.session_next_token.is_some() {
        // fork 496-506: the old row was already rotated and POINTS at `new`;
        // refresh the new row's timeout and return it.
        let mut bump = Sql::raw(format!(
            "UPDATE {} SET {} = ",
            quote_ident(db, "directus_sessions"),
            quote_ident(db, "expires"),
        ));
        push_timestamp(db, &mut bump, session_expiration_ms);
        bump.push_raw(" WHERE ");
        bump.push_raw(&quote_ident(db, "token"));
        bump.push_raw(" = ");
        bump.push_bind(Value::String(new_session_token.to_owned()));
        // Harden6b S1: prove the continuation row still exists inside
        // the same transaction — a logout that deleted it between the
        // record read and here must not yield a session JWT pointing
        // at a dead row.
        let mut tx = db.begin_transaction().await.map_err(db_error_to_service)?;
        if let Err(error) = tx.execute(&bump).await {
            tx.rollback().await;
            return Err(db_error_to_service(error));
        }
        let mut proof = Sql::raw(format!(
            "SELECT {} FROM {} WHERE {} = ",
            quote_ident(db, "token"),
            quote_ident(db, "directus_sessions"),
            quote_ident(db, "token"),
        ));
        proof.push_bind(Value::String(new_session_token.to_owned()));
        let landed = match tx.fetch_rows(&proof).await {
            Ok(rows) => !rows.is_empty(),
            Err(error) => {
                tx.rollback().await;
                return Err(db_error_to_service(error));
            }
        };
        if !landed {
            tx.rollback().await;
            return Err(DirectusError::InvalidCredentials);
        }
        tx.commit().await.map_err(db_error_to_service)?;
        return Ok(new_session_token.to_owned());
    }

    // fork 509-533: shorten the old row to the grace window and point it at
    // the new token (guarded on `next_token` being null — only when no other
    // refresh pointed it first).
    let mut point = Sql::raw(format!(
        "UPDATE {} SET {} = ",
        quote_ident(db, "directus_sessions"),
        quote_ident(db, "next_token"),
    ));
    point.push_bind(Value::String(new_session_token.to_owned()));
    point.push_raw(", ");
    point.push_raw(&quote_ident(db, "expires"));
    point.push_raw(" = ");
    push_timestamp(
        db,
        &mut point,
        checked_expiration(now_unix_ms, grace_period_ms)?,
    );
    point.push_raw(" WHERE ");
    point.push_raw(&quote_ident(db, "token"));
    point.push_raw(" = ");
    point.push_bind(Value::String(old_session_token.to_owned()));
    point.push_raw(" AND ");
    point.push_raw(&quote_ident(db, "next_token"));
    point.push_raw(" IS NULL");
    db.execute_in_transaction(&[point])
        .await
        .map_err(db_error_to_service)?;

    // knex surfaces updatedCount; the port reads the row back to branch the
    // same way the fork does on updatedCount === 0 (`:520-533`).
    let rows = fetch_next_token(db, old_session_token)
        .await
        .map_err(db_error_to_service)?;
    let pointed = rows
        .first()
        .and_then(|row| row.get("next_token"))
        .and_then(Value::as_str);

    match pointed {
        // The point landed — INSERT the new session row (fork 537-546) and
        // carry the new token in the JWT.
        Some(next) if next == new_session_token => {
            let copy_row = SessionRow {
                token: new_session_token.to_owned(),
                user: record.session_user.clone().unwrap_or_default(),
                expires: session_expiration_ms,
                ip: context.ip.clone(),
                user_agent: context.user_agent.clone(),
                origin: context.origin.clone(),
                share: record.session_share.clone(),
                oauth_client: record.oauth_client.clone(),
            };

            let include_oauth = sessions_has_oauth_client(db)
                .await
                .map_err(db_error_to_service)?;
            let mut insert = session_insert_sql(db, SessionKind::Stateful, include_oauth);
            row_binds(
                db,
                &mut insert,
                &copy_row,
                SessionKind::Stateful,
                include_oauth,
            );
            insert.push_raw(")");

            // Harden6b S1: re-prove the old row still points at this
            // token INSIDE the insert transaction. A logout deleting
            // the old row between the point and the insert previously
            // resurrected the session as the new row.
            let mut tx = db.begin_transaction().await.map_err(db_error_to_service)?;
            let mut proof = Sql::raw(format!(
                "SELECT {} FROM {} WHERE {} = ",
                quote_ident(db, "next_token"),
                quote_ident(db, "directus_sessions"),
                quote_ident(db, "token"),
            ));
            proof.push_bind(Value::String(old_session_token.to_owned()));
            let still_pointed = match tx.fetch_rows(&proof).await {
                Ok(rows) => {
                    rows.first()
                        .and_then(|row| row.get("next_token"))
                        .and_then(Value::as_str)
                        == Some(new_session_token)
                }
                Err(error) => {
                    tx.rollback().await;
                    return Err(db_error_to_service(error));
                }
            };
            if !still_pointed {
                tx.rollback().await;
                return Err(DirectusError::InvalidCredentials);
            }
            if let Err(error) = tx.execute(&insert).await {
                tx.rollback().await;
                return Err(db_error_to_service(error));
            }
            tx.commit().await.map_err(db_error_to_service)?;

            Ok(new_session_token.to_owned())
        }
        // fork 520-533: the row was already pointed by a prior refresh — the
        // continuation token is the pointed one.
        Some(next) => Ok(next.to_owned()),
        // fork 527-530: "The session was deleted (e.g. by a logout) after it
        // was read".
        None => Err(DirectusError::InvalidCredentials),
    }
}

// ── logout ───────────────────────────────────────────────────────────────────

/// `AuthenticationService.logout` port (fork 551-582): find the session joined
/// with its user (`oauth_client` null), write the LOGOUT activity row, delete
/// the session row. An unknown token is a **silent success** (the fork's
/// `if (record)` guard throws nothing), and the route answers 204 with an
/// empty body (the fork's `respond` middleware writes 204 when no payload is
/// set — login/logout responses never carry the LoginResult `id`).
pub async fn logout_local(
    db: &Db,
    refresh_token: &str,
    context: &LoginContext,
    now_unix_ms: i64,
) -> Result<(), DirectusError> {
    let user = fetch_logout_user_id(db, refresh_token)
        .await
        .map_err(db_error_to_service)?;

    let Some(user_id) = user else {
        return Ok(());
    };

    write_activity_row(db, "logout", &user_id, context, now_unix_ms)
        .await
        .map_err(db_error_to_service)?;

    delete_session_by_token(db, refresh_token)
        .await
        .map_err(db_error_to_service)?;

    Ok(())
}

// ── shared SQL pieces ────────────────────────────────────────────────────────

/// The `getUserID` email walk (`local.ts:20-36`): `LOWER(email) = <bind>` —
/// the fork lowercases the PAYLOAD side in JS and relies on the SQL `LOWER`
/// for the column side; the port reproduces both halves instead of
/// normalizing one (the dialect implements `LOWER` — ASCII-only on sqlite,
/// locale-aware on pg — exactly like the fork's engines). Unknown/missing
/// email → `Ok(None)`; the caller throws the InvalidCredentials the fork
/// throws.
pub async fn get_user_id_by_email(db: &Db, email: &str) -> Result<Option<String>, DbError> {
    let mut query = Sql::raw(format!(
        "SELECT {} FROM {} WHERE LOWER({}) = ",
        quote_ident(db, "id"),
        quote_ident(db, "directus_users"),
        quote_ident(db, "email"),
    ));
    query.push_bind(Value::String(email.to_lowercase()));
    query.push_raw(" LIMIT 1");

    let rows = db.fetch_rows(&query).await?;

    Ok(rows
        .first()
        .and_then(|row| row.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned))
}

/// The login user fetch (fork `authentication.ts:105-111`): the EXACT 11
/// columns the fork selects — `id, first_name, last_name, email, password,
/// status, role, tfa_secret, provider, external_identifier, auth_data`.
pub struct LoginUser {
    /// The user id.
    pub id: String,
    /// The stored PHC hash (`''` when NULL).
    pub password: String,
    /// `status`.
    pub status: Option<String>,
    /// `role`.
    pub role: Option<String>,
    /// `tfa_secret`.
    pub tfa_secret: Option<String>,
    /// `provider`.
    pub provider: Option<String>,
}

async fn fetch_login_user(db: &Db, user_id: &str) -> Result<Option<LoginUser>, DbError> {
    let mut query = Sql::raw(format!(
        "SELECT {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {} FROM {} WHERE {} = ",
        quote_ident(db, "id"),
        quote_ident(db, "first_name"),
        quote_ident(db, "last_name"),
        quote_ident(db, "email"),
        quote_ident(db, "password"),
        quote_ident(db, "status"),
        quote_ident(db, "role"),
        quote_ident(db, "tfa_secret"),
        quote_ident(db, "provider"),
        quote_ident(db, "external_identifier"),
        quote_ident(db, "auth_data"),
        quote_ident(db, "directus_users"),
        quote_ident(db, "id"),
    ));
    query.push_bind(Value::String(user_id.to_owned()));
    query.push_raw(directus_db::cast_suffix(db.dialect(), "uuid").as_str());
    query.push_raw(" LIMIT 1");

    let rows = db.fetch_rows(&query).await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };

    Ok(Some(LoginUser {
        id: row
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        password: row
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        status: row.get("status").and_then(Value::as_str).map(str::to_owned),
        role: row.get("role").and_then(Value::as_str).map(str::to_owned),
        tfa_secret: row
            .get("tfa_secret")
            .and_then(Value::as_str)
            .map(str::to_owned),
        provider: row
            .get("provider")
            .and_then(Value::as_str)
            .map(str::to_owned),
    }))
}

/// `settingsService.readSingleton({fields: ['auth_login_attempts']})`
/// (`authentication.ts:140-142`): the first row's value; `None` when the row
/// or value is absent (the fork's `allowedAttempts !== null` gate → limiter
/// off).
pub async fn read_auth_login_attempts(db: &Db) -> Result<Option<u32>, DbError> {
    let query = Sql::raw(format!(
        "SELECT {} FROM {} LIMIT 1",
        quote_ident(db, "auth_login_attempts"),
        quote_ident(db, "directus_settings"),
    ));

    let rows = db.fetch_rows(&query).await?;

    // NULL / absent row = limiter off (fork parity). A PRESENT but
    // malformed value (string, negative, float, bool — type confusion in
    // the settings row) must NOT silently disable the limiter
    // (2026-12-19 sweep): refuse loud as a configuration failure, which
    // the login path surfaces as ServiceUnavailable, never unlimited
    // attempts.
    match rows.first().and_then(|row| row.get("auth_login_attempts")) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .filter(|value| *value > 0)
            .map(|value| Some(u32::try_from(value).unwrap_or(u32::MAX)))
            .ok_or_else(|| {
                DbError::Configuration(format!(
                    "auth_login_attempts is not a positive integer: {value}"
                ))
            }),
    }
}

/// Whether the user has TFA enrolled (non-empty `tfa_secret`).
/// A schema without the column reads as not enrolled — under an
/// enforcing policy that refuses (fail closed).
async fn user_tfa_enrolled(db: &Db, user_id: &str) -> Result<bool, DbError> {
    if !crate::verify::column_exists(db, "directus_users", "tfa_secret").await? {
        return Ok(false);
    }
    let mut query = Sql::raw(format!(
        "SELECT {} FROM {} WHERE {} = ",
        quote_ident(db, "tfa_secret"),
        quote_ident(db, "directus_users"),
        quote_ident(db, "id"),
    ));
    query.push_bind(Value::String(user_id.to_owned()));
    query.push_raw(directus_db::cast_suffix(db.dialect(), "uuid").as_str());
    query.push_raw(" LIMIT 1");
    let rows = db.fetch_rows(&query).await?;
    Ok(rows
        .first()
        .and_then(|row| row.get("tfa_secret"))
        .and_then(Value::as_str)
        .is_some_and(|secret| !secret.trim().is_empty()))
}

/// The login DB side-effect set (fork `authentication.ts:282-305`), in the
/// fork's order: session insert → expired-session cleanup → LOGIN activity →
/// `last_access` touch. The fork auto-commits each knex write; the port wraps
/// the set in one transaction (same end state, atomic on failure).
async fn write_login_side_effects(
    db: &Db,
    user_id: &str,
    context: &LoginContext,
    refresh_token: &str,
    refresh_expiration_ms: i64,
    now_unix_ms: i64,
) -> Result<(), DbError> {
    let row = SessionRow {
        token: refresh_token.to_owned(),
        user: user_id.to_owned(),
        expires: refresh_expiration_ms,
        ip: context.ip.clone(),
        user_agent: context.user_agent.clone(),
        origin: context.origin.clone(),
        share: None,
        oauth_client: None,
    };

    let mut insert = session_insert_sql(db, SessionKind::Login, false);
    row_binds(db, &mut insert, &row, SessionKind::Login, false);
    insert.push_raw(")");

    db.execute_in_transaction(&[
        insert,
        expire_old_sessions_sql(db, now_unix_ms),
        activity_insert_sql(db, "login", user_id, context, now_unix_ms),
        last_access_sql(db, user_id, now_unix_ms),
    ])
    .await?;
    prune_user_sessions(db, user_id).await
}

/// DOS-B-06 (threat hunt 2026-12-25): per-user live-session ceiling.
/// Repeated successful logins previously accumulated session rows
/// until the refresh TTL (7 d default) — one valid account could
/// grow `directus_sessions` without bound (plus a permanent
/// activity row per login; activity retention stays an operator
/// decision, not invented here). Oldest-expiring sessions beyond
/// the ceiling are deleted after each login. 32 is generous for
/// multi-device use; the fork has no ceiling, recorded divergence.
pub const MAX_SESSIONS_PER_USER: usize = 32;

async fn prune_user_sessions(db: &Db, user_id: &str) -> Result<(), DbError> {
    let mut query = Sql::raw(format!(
        "SELECT {} AS {} FROM {} WHERE {} = ",
        quote_ident(db, "token"),
        quote_ident(db, "token"),
        quote_ident(db, "directus_sessions"),
        quote_ident(db, "user"),
    ));
    query.push_bind(Value::String(user_id.to_owned()));
    query.push_raw(directus_db::cast_suffix(db.dialect(), "uuid").as_str());
    query.push_raw(&format!(" ORDER BY {} DESC", quote_ident(db, "expires")));
    let rows = db.fetch_rows(&query).await?;
    if rows.len() <= MAX_SESSIONS_PER_USER {
        return Ok(());
    }
    let mut deletes = Vec::new();
    for row in rows.iter().skip(MAX_SESSIONS_PER_USER) {
        if let Some(token) = row.get("token").and_then(Value::as_str) {
            let mut delete = Sql::raw(format!(
                "DELETE FROM {} WHERE {} = ",
                quote_ident(db, "directus_sessions"),
                quote_ident(db, "token"),
            ));
            delete.push_bind(Value::String(token.to_owned()));
            deletes.push(delete);
        }
    }
    if deletes.is_empty() {
        return Ok(());
    }
    db.execute_in_transaction(&deletes).await
}

/// `delete().where('expires', '<', new Date())` (fork 291) — global
/// expired-session cleanup. sqlite compares the integer-ms column; pg/mysql
/// ride the server clock (`now()`) — the same convention `verify.rs`
/// `verify_session_jwt` uses.
fn expire_old_sessions_sql(db: &Db, now_unix_ms: i64) -> Sql {
    let mut sql = Sql::raw(format!(
        "DELETE FROM {} WHERE {} < ",
        quote_ident(db, "directus_sessions"),
        quote_ident(db, "expires"),
    ));
    match db.dialect() {
        directus_db::Dialect::Postgres | directus_db::Dialect::MySql => sql.push_raw("now()"),
        _ => sql.push_bind(Value::Number(now_unix_ms.into())),
    }
    sql
}

/// The activity INSERT (fork `activityService.createOne`, 293-303 / `:568-578`
/// for logout): the payload the ItemsService writes — `action, user, ip,
/// user_agent, origin, collection, item` — plus the `date-created` special's
/// `timestamp`. Observed reference-DB row for `action='login'`:
/// `{action, user, ip, collection: 'directus_users', item: user.id,
/// timestamp: int ms, user_agent, origin}`.
fn activity_insert_sql(
    db: &Db,
    action: &str,
    user_id: &str,
    context: &LoginContext,
    now_unix_ms: i64,
) -> Sql {
    let mut sql = Sql::raw(format!(
        "INSERT INTO {} ({}, {}, {}, {}, {}, {}, {}, {}) VALUES (",
        quote_ident(db, "directus_activity"),
        quote_ident(db, "action"),
        quote_ident(db, "user"),
        quote_ident(db, "ip"),
        quote_ident(db, "user_agent"),
        quote_ident(db, "origin"),
        quote_ident(db, "collection"),
        quote_ident(db, "item"),
        quote_ident(db, "timestamp"),
    ));
    sql.push_bind(Value::String(action.to_owned()));
    sql.push_raw(", ");
    // directus_activity.user is uuid on postgres (same G1 cast).
    sql.push_bind(Value::String(user_id.to_owned()));
    sql.push_raw(directus_db::cast_suffix(db.dialect(), "uuid").as_str());
    sql.push_raw(", ");
    opt_string_bind(&mut sql, &context.ip);
    sql.push_raw(", ");
    opt_string_bind(&mut sql, &context.user_agent);
    sql.push_raw(", ");
    opt_string_bind(&mut sql, &context.origin);
    sql.push_raw(", ");
    sql.push_bind(Value::String("directus_users".into()));
    sql.push_raw(", ");
    sql.push_bind(Value::String(user_id.to_owned()));
    sql.push_raw(", ");
    push_timestamp(db, &mut sql, now_unix_ms);
    sql.push_raw(")");
    sql
}

/// The logout activity write (fork 568-578).
async fn write_activity_row(
    db: &Db,
    action: &str,
    user_id: &str,
    context: &LoginContext,
    now_unix_ms: i64,
) -> Result<(), DbError> {
    db.execute_in_transaction(&[activity_insert_sql(
        db,
        action,
        user_id,
        context,
        now_unix_ms,
    )])
    .await
}

/// `directus_users.update({last_access: new Date()})` (fork 305 / 470).
fn last_access_sql(db: &Db, user_id: &str, now_unix_ms: i64) -> Sql {
    let mut sql = Sql::raw(format!(
        "UPDATE {} SET {} = ",
        quote_ident(db, "directus_users"),
        quote_ident(db, "last_access"),
    ));
    push_timestamp(db, &mut sql, now_unix_ms);
    sql.push_raw(" WHERE ");
    sql.push_raw(&quote_ident(db, "id"));
    sql.push_raw(" = ");
    sql.push_bind(Value::String(user_id.to_owned()));
    sql.push_raw(directus_db::cast_suffix(db.dialect(), "uuid").as_str());
    sql
}

async fn touch_last_access(db: &Db, user_id: &str, now_unix_ms: i64) -> Result<(), DbError> {
    db.execute_in_transaction(&[last_access_sql(db, user_id, now_unix_ms)])
        .await
}

/// Delete a session row by token (fork refresh `:369` / logout `:580`).
async fn delete_session_by_token(db: &Db, token: &str) -> Result<(), DbError> {
    let mut sql = Sql::raw(format!(
        "DELETE FROM {} WHERE {} = ",
        quote_ident(db, "directus_sessions"),
        quote_ident(db, "token"),
    ));
    sql.push_bind(Value::String(token.to_owned()));
    db.execute_in_transaction(&[sql]).await
}

/// The refresh select (fork 332-362): the joined user/share record with the
/// fork's alias set, unexpired sessions (`expires >= now`), `oauth_client`
/// null and the share date-window guards (`date_end >= now`, `date_start <=
/// now`).
#[derive(Debug, Clone, Default)]
pub struct RefreshRecord {
    /// The refresh continuation pointer (stateful mode).
    pub session_next_token: Option<String>,
    /// The session row's user.
    pub session_user: Option<String>,
    /// The session row's share.
    pub session_share: Option<String>,
    /// The session row's oauth client (null for regular sessions).
    pub oauth_client: Option<String>,
    /// `u.id`.
    pub user_id: Option<String>,
    /// `u.status`.
    pub user_status: Option<String>,
    /// `u.role`.
    pub user_role: Option<String>,
    /// `d.id` — the share id.
    pub share_id: Option<String>,
}

async fn fetch_refresh_record(
    db: &Db,
    token: &str,
    now_unix_ms: i64,
) -> Result<Option<RefreshRecord>, DbError> {
    let has_oauth = sessions_has_oauth_client(db).await?;
    let oauth_select = if has_oauth {
        format!("s.{} AS oauth_client", quote_ident(db, "oauth_client"))
    } else {
        // Upstream schema: no column; a regular session's value is NULL.
        "NULL AS oauth_client".to_owned()
    };
    let mut query = Sql::raw(format!(
        "SELECT s.{} AS session_next_token, s.{} AS session_user, s.{} AS session_share, {oauth_select}, \
         u.{} AS user_id, u.{} AS user_status, u.{} AS user_role, d.{} AS share_id \
         FROM {} s LEFT JOIN {} u ON s.{} = u.{} LEFT JOIN {} d ON s.{} = d.{} WHERE s.{} = ",
        quote_ident(db, "next_token"),
        quote_ident(db, "user"),
        quote_ident(db, "share"),
        quote_ident(db, "id"),
        quote_ident(db, "status"),
        quote_ident(db, "role"),
        quote_ident(db, "id"),
        quote_ident(db, "directus_sessions"),
        quote_ident(db, "directus_users"),
        quote_ident(db, "user"),
        quote_ident(db, "id"),
        quote_ident(db, "directus_shares"),
        quote_ident(db, "share"),
        quote_ident(db, "id"),
        quote_ident(db, "token"),
    ));
    query.push_bind(Value::String(token.to_owned()));

    query.push_raw(format!(" AND s.{} >= ", quote_ident(db, "expires")).as_str());
    push_now_or_bind(db, &mut query, now_unix_ms);

    if has_oauth {
        query.push_raw(format!(" AND s.{} IS NULL", quote_ident(db, "oauth_client")).as_str());
    }
    query.push_raw(" AND (d.date_end IS NULL OR d.date_end >= ");
    push_now_or_bind(db, &mut query, now_unix_ms);
    query.push_raw(")");
    query.push_raw(" AND (d.date_start IS NULL OR d.date_start <= ");
    push_now_or_bind(db, &mut query, now_unix_ms);
    query.push_raw(")");
    query.push_raw(" LIMIT 1");

    let rows = db.fetch_rows(&query).await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };

    Ok(Some(RefreshRecord {
        session_next_token: row
            .get("session_next_token")
            .and_then(Value::as_str)
            .map(str::to_owned),
        session_user: row
            .get("session_user")
            .and_then(Value::as_str)
            .map(str::to_owned),
        session_share: row
            .get("session_share")
            .and_then(Value::as_str)
            .map(str::to_owned),
        oauth_client: row
            .get("oauth_client")
            .and_then(Value::as_str)
            .map(str::to_owned),
        user_id: row
            .get("user_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        user_status: row
            .get("user_status")
            .and_then(Value::as_str)
            .map(str::to_owned),
        user_role: row
            .get("user_role")
            .and_then(Value::as_str)
            .map(str::to_owned),
        share_id: row
            .get("share_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
    }))
}

/// The logout join (fork 552-560): sessions INNER JOIN users, token match,
/// `oauth_client` null.
async fn fetch_logout_user_id(db: &Db, token: &str) -> Result<Option<String>, DbError> {
    let mut query = Sql::raw(format!(
        "SELECT u.{} FROM {} s INNER JOIN {} u ON s.{} = u.{} WHERE s.{} = ",
        quote_ident(db, "id"),
        quote_ident(db, "directus_sessions"),
        quote_ident(db, "directus_users"),
        quote_ident(db, "user"),
        quote_ident(db, "id"),
        quote_ident(db, "token"),
    ));
    query.push_bind(Value::String(token.to_owned()));
    if sessions_has_oauth_client(db).await? {
        query.push_raw(format!(" AND s.{} IS NULL", quote_ident(db, "oauth_client")).as_str());
    }
    query.push_raw(" LIMIT 1");

    let rows = db.fetch_rows(&query).await?;

    Ok(rows
        .first()
        .and_then(|row| row.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned))
}

/// Read the `next_token` of a session row (fork 522-533 read-back).
async fn fetch_next_token(
    db: &Db,
    token: &str,
) -> Result<Vec<serde_json::Map<String, Value>>, DbError> {
    let mut query = Sql::raw(format!(
        "SELECT {} FROM {} WHERE {} = ",
        quote_ident(db, "next_token"),
        quote_ident(db, "directus_sessions"),
        quote_ident(db, "token"),
    ));
    query.push_bind(Value::String(token.to_owned()));
    db.fetch_rows(&query).await
}

/// Expired-session cleanup scoped to the user + share (fork 473-480): the
/// knex object-where compiles NULL record fields to `IS NULL` (verified live
/// against the fork's knex with `useNullAsDefault`).
async fn cleanup_user_sessions(
    db: &Db,
    user_id: &Option<String>,
    share_id: &Option<String>,
    now_unix_ms: i64,
) -> Result<(), DbError> {
    let mut sql = Sql::raw(format!(
        "DELETE FROM {} WHERE ",
        quote_ident(db, "directus_sessions")
    ));

    match (user_id, share_id) {
        (Some(user), Some(share)) => {
            sql.push_raw(format!("{} = ", quote_ident(db, "user")).as_str());
            sql.push_bind(Value::String(user.clone()));
            sql.push_raw(directus_db::cast_suffix(db.dialect(), "uuid").as_str());
            sql.push_raw(format!(" AND {} = ", quote_ident(db, "share")).as_str());
            sql.push_bind(Value::String(share.clone()));
            sql.push_raw(directus_db::cast_suffix(db.dialect(), "uuid").as_str());
        }
        (Some(user), None) => {
            sql.push_raw(format!("{} = ", quote_ident(db, "user")).as_str());
            sql.push_bind(Value::String(user.clone()));
            sql.push_raw(directus_db::cast_suffix(db.dialect(), "uuid").as_str());
            sql.push_raw(format!(" AND {} IS NULL", quote_ident(db, "share")).as_str());
        }
        (None, Some(share)) => {
            sql.push_raw(format!("{} IS NULL", quote_ident(db, "user")).as_str());
            sql.push_raw(format!(" AND {} = ", quote_ident(db, "share")).as_str());
            sql.push_bind(Value::String(share.clone()));
            sql.push_raw(directus_db::cast_suffix(db.dialect(), "uuid").as_str());
        }
        (None, None) => {}
    }

    if user_id.is_none() && share_id.is_none() {
        return Ok(());
    }

    sql.push_raw(format!(" AND {} < ", quote_ident(db, "expires")).as_str());
    push_now_or_bind(db, &mut sql, now_unix_ms);

    db.execute_in_transaction(&[sql]).await
}

// ── dialect helpers ──────────────────────────────────────────────────────────

/// Knex's per-dialect identifier quoting (same helper `verify.rs` uses).
fn quote_ident(db: &Db, identifier: &str) -> String {
    db.dialect().quote_identifier(identifier)
}

/// Bind a nullable string column: `None` → NULL (knex `useNullAsDefault`
/// renders the fork's undefined insert keys as NULL).
fn opt_string_bind(sql: &mut Sql, value: &Option<String>) {
    match value {
        Some(text) => sql.push_bind(Value::String(text.clone())),
        None => sql.push_bind(Value::Null),
    }
}

/// Bind a timestamp: sqlite rides integer unix milliseconds (the fork
/// driver's Date binding — reference DB `typeof='integer'`); postgres binds
/// the ISO-8601 text with the column-family cast suffix (the repo's uuid
/// pattern — text binds need the explicit cast on pg); mysql binds the
/// driver's `YYYY-MM-DD HH:mm:ss.SSS` Date shape (server casts in INSERT).
fn push_timestamp(db: &Db, sql: &mut Sql, unix_ms: i64) {
    match db.dialect() {
        directus_db::Dialect::Postgres => {
            sql.push_bind(Value::String(iso8601_from_unix_ms(unix_ms)));
            sql.push_raw(directus_db::cast_suffix(db.dialect(), "timestamptz").as_str());
        }
        directus_db::Dialect::MySql => {
            sql.push_bind(Value::String(mysql_datetime_from_unix_ms(unix_ms)));
        }
        _ => sql.push_bind(Value::Number(unix_ms.into())),
    }
}

/// Server-clock comparison on pg/mysql (same posture as `verify.rs`), integer
/// ms bind on sqlite (the fork comparison binds `new Date()` → driver epoch
/// ms).
fn push_now_or_bind(db: &Db, sql: &mut Sql, now_unix_ms: i64) {
    match db.dialect() {
        directus_db::Dialect::Postgres | directus_db::Dialect::MySql => sql.push_raw("now()"),
        _ => sql.push_bind(Value::Number(now_unix_ms.into())),
    }
}

/// `Date.toJSON()` — node-pg serializes JS Date params to this UTC shape.
fn iso8601_from_unix_ms(unix_ms: i64) -> String {
    let (year, month, day, hour, minute, second, millis) = civil_parts(unix_ms);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// mysql2's Date binding shape (`YYYY-MM-DD HH:mm:ss.SSS`).
fn mysql_datetime_from_unix_ms(unix_ms: i64) -> String {
    let (year, month, day, hour, minute, second, millis) = civil_parts(unix_ms);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}.{millis:03}")
}

/// Days-since-epoch → civil split (Howard Hinnant's algorithm, the same one
/// `core::envelope` uses for its ISO rendering).
fn civil_parts(unix_ms: i64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let secs = unix_ms.div_euclid(1_000);
    let millis = unix_ms.rem_euclid(1_000) as u32;
    let days = secs.div_euclid(86_400);
    let seconds_of_day = secs.rem_euclid(86_400);

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;

    // March-start calendar: January/February shift the rendered year +1
    // (Hinnant's `m <= 2` correction, matching core::envelope).
    let rendered_year = if month <= 2 { year + 1 } else { year };

    (
        rendered_year,
        month,
        day,
        (seconds_of_day / 3_600) as u32,
        ((seconds_of_day % 3_600) / 60) as u32,
        (seconds_of_day % 60) as u32,
        millis,
    )
}

/// `stall(ms, start)` port (`api/src/utils/stall.ts`): sleep the remaining
/// budget below the start instant (never negative, no-op when already over).
async fn stall(stall_ms: i64, start: Instant) {
    let elapsed_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX);
    let remaining = stall_ms - elapsed_ms;

    if remaining > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(remaining as u64)).await;
    }
}

fn db_error_to_service(error: DbError) -> DirectusError {
    DirectusError::ServiceUnavailable {
        service: "database".into(),
        reason: error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The reference dev DB's admin password hash — the fork runbook's test
    /// credential (`PARITY_HARNESS.md` §1: ADMIN_PASSWORD=directusrspass,
    /// DB `/tmp/opencode/directus-dev.db`), hashed by the fork's
    /// node-argon2@0.44 defaults. Cross-verified against node-argon2
    /// (`argon2.verify(hash, 'directusrspass') === true`) before pinning.
    const FORK_DB_HASH: &str = "$argon2id$v=19$m=65536,t=3,p=4$ojwMRJIkdLXyQGhldRlprQ$AlfhZVlMUzbuHEcFJtN6FhfQBXqcDlXWz7CrrmYspYY";

    /// A second node-argon2-generated hash (live `hash('directusrspass')`
    /// sample) for the cross-implementation matrix — same PHC shape:
    /// `argon2id` v19 m=65536 t=3 p=4.
    const NODE_HASH: &str = "$argon2id$v=19$m=65536,t=3,p=4$MsBsJHTeSJDa7HvnMVoeWg$J1yF6drrqK/ev8ZFvisKEqP9nh48yJyQqg94qamnPjk";

    /// Lane A: with every argon2 permit held, bounded verify sheds
    /// typed 429 after the queue wait instead of running unbounded.
    #[tokio::test]
    async fn argon2_gate_sheds_when_saturated() {
        let mut held = Vec::new();
        for _ in 0..ARGON2_PERMITS {
            held.push(argon2_gate().clone().acquire_owned().await.expect("permit"));
        }
        let err = verify_password_bounded("x".into(), FORK_DB_HASH.into())
            .await
            .expect_err("saturated gate must shed");
        assert_eq!(err.status(), 429);
        drop(held);
    }

    #[test]
    fn verifies_the_fork_db_hash_with_the_runbook_password() {
        assert_eq!(verify_password("directusrspass", FORK_DB_HASH), Ok(()));
    }

    #[test]
    fn verifies_a_fresh_node_argon2_hash() {
        assert_eq!(verify_password("directusrspass", NODE_HASH), Ok(()));
    }

    #[test]
    fn wrong_password_is_invalid_credentials() {
        assert_eq!(
            verify_password("wrong", FORK_DB_HASH),
            Err(DirectusError::InvalidCredentials)
        );
    }

    #[test]
    fn missing_or_malformed_hash_is_invalid_credentials() {
        assert_eq!(
            verify_password("x", ""),
            Err(DirectusError::InvalidCredentials)
        );
        assert_eq!(
            verify_password("x", "not-a-phc"),
            Err(DirectusError::InvalidCredentials)
        );
        // bcrypt-shaped input is not an argon2 PHC string
        assert_eq!(
            verify_password("x", "$2b$10$abcdefghijklmnopqrstuvabcdefghijklmnopqrstuv"),
            Err(DirectusError::InvalidCredentials)
        );
    }

    /// Persona-seeding mint: fork PHC shape, verifies through the same path
    /// fork hashes take, random salt per mint, empty password refuses.
    #[test]
    fn hash_password_mints_the_fork_phc_shape_and_roundtrips() {
        let hash = hash_password("correct horse battery staple").expect("hash");
        assert!(
            hash.starts_with("$argon2id$v=19$m=65536,t=3,p=4$"),
            "fork PHC shape: {hash}"
        );
        assert_eq!(
            verify_password("correct horse battery staple", &hash),
            Ok(())
        );
        assert_eq!(
            verify_password("wrong", &hash),
            Err(DirectusError::InvalidCredentials)
        );
        let second = hash_password("correct horse battery staple").expect("hash");
        assert_ne!(hash, second, "random salt per mint");
        assert!(matches!(
            hash_password(""),
            Err(DirectusError::InvalidPayload { .. })
        ));
    }

    /// Fail-open sweep 2026-12-19: a planted PHC hash with absurd work
    /// factors refuses BEFORE the expensive verify runs.
    #[test]
    fn absurd_argon2_work_factors_refuse_without_verifying() {
        for hash in [
            "$argon2id$v=19$m=4294967295,t=3,p=4$ojwMRJIkdLXyQGhldRlprQ$AlfhZVlMUzbuHEcFJtN6FhfQBXqcDlXWz7CrrmYspYY",
            "$argon2id$v=19$m=65536,t=4294967295,p=4$ojwMRJIkdLXyQGhldRlprQ$AlfhZVlMUzbuHEcFJtN6FhfQBXqcDlXWz7CrrmYspYY",
            "$argon2id$v=19$m=65536,t=3,p=16777215$ojwMRJIkdLXyQGhldRlprQ$AlfhZVlMUzbuHEcFJtN6FhfQBXqcDlXWz7CrrmYspYY",
        ] {
            assert_eq!(
                verify_password("directusrspass", hash),
                Err(DirectusError::InvalidCredentials),
                "{hash}"
            );
        }
    }

    /// Fail-open sweep 2026-12-19: exp arithmetic is checked.
    #[test]
    fn exp_claim_overflow_refuses() {
        // ms inputs are divided by 1000 first, so even maximal now+ttl
        // stays finite in exp-seconds — the checked add proves it rather
        // than assuming it.
        assert!(checked_exp_claim(i64::MAX, i64::MAX).is_ok());
        assert_eq!(
            checked_exp_claim(1_700_000_000_000, 900_000),
            Ok(1_700_000_900)
        );
    }

    /// Fail-open sweep 2026-12-19: malformed auth_login_attempts refuses
    /// loud instead of disabling the limiter; NULL stays limiter-off.
    #[tokio::test]
    async fn malformed_auth_login_attempts_refuses_loud() {
        let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
            .await
            .expect("sqlite pool");
        db.execute_in_transaction(&[
            Sql::raw(
                "CREATE TABLE directus_settings (id INTEGER PRIMARY KEY, auth_login_attempts)",
            ),
            Sql::raw("INSERT INTO directus_settings VALUES (1, NULL)"),
        ])
        .await
        .expect("seed null");
        assert_eq!(read_auth_login_attempts(&db).await.expect("null ok"), None);
        db.execute_in_transaction(&[Sql::raw(
            "UPDATE directus_settings SET auth_login_attempts = 'banana'",
        )])
        .await
        .expect("seed malformed");
        assert!(read_auth_login_attempts(&db).await.is_err());
        db.execute_in_transaction(&[Sql::raw(
            "UPDATE directus_settings SET auth_login_attempts = -5",
        )])
        .await
        .expect("seed negative");
        assert!(read_auth_login_attempts(&db).await.is_err());
        db.execute_in_transaction(&[Sql::raw(
            "UPDATE directus_settings SET auth_login_attempts = 25",
        )])
        .await
        .expect("seed valid");
        assert_eq!(
            read_auth_login_attempts(&db).await.expect("valid ok"),
            Some(25)
        );
    }

    #[test]
    fn nanoid_is_64_chars_from_the_fork_alphabet() {
        let token = nanoid64();
        assert_eq!(token.len(), 64);
        for ch in token.chars() {
            assert!(
                NANOID_ALPHABET.contains(&(ch as u8)),
                "character {ch} is outside nanoid's alphabet"
            );
        }
        assert_ne!(nanoid64(), nanoid64(), "must be random");
    }

    #[test]
    fn parse_duration_ms_matches_the_ms_library_for_the_auth_env_units() {
        // env defaults the fork casts to milliseconds (defaults.ts):
        assert_eq!(AuthConfig::parse_duration_ms("15m"), Some(900_000));
        assert_eq!(AuthConfig::parse_duration_ms("7d"), Some(604_800_000));
        assert_eq!(AuthConfig::parse_duration_ms("1d"), Some(86_400_000));
        assert_eq!(AuthConfig::parse_duration_ms("10s"), Some(10_000));
        // bare numbers pass through
        assert_eq!(AuthConfig::parse_duration_ms("500"), Some(500));
        assert_eq!(AuthConfig::parse_duration_ms("2h"), Some(7_200_000));
        // unknown unit / empty → ms() undefined
        assert_eq!(AuthConfig::parse_duration_ms("15q"), None);
        assert_eq!(AuthConfig::parse_duration_ms(""), None);
        assert_eq!(AuthConfig::parse_duration_ms("abc"), None);
    }

    #[test]
    fn throttle_is_per_ip_and_account_and_never_suspends() {
        let limiter = LoginAttemptsLimiter::default();
        // auth_login_attempts=3 admits exactly 3 attempts for the pair.
        for _ in 0..3 {
            assert!(limiter.admit("203.0.113.1", "victim@example.com", Some(3)));
        }
        // The attacker's pair is throttled…
        assert!(!limiter.admit("203.0.113.1", "victim@example.com", Some(3)));
        // …but the victim from another ip is untouched (no lockout DoS),
        // and case variants of the account share the pair bucket.
        assert!(limiter.admit("198.51.100.2", "victim@example.com", Some(3)));
        assert!(!limiter.admit("203.0.113.1", "Victim@Example.COM", Some(3)));
        // Success clears the pair bucket.
        limiter.record_success("203.0.113.1", "victim@example.com");
        assert!(limiter.admit("203.0.113.1", "victim@example.com", Some(3)));
    }

    #[test]
    fn throttle_ip_ceiling_and_unset_setting_still_throttle() {
        let limiter = LoginAttemptsLimiter::default();
        // NULL auth_login_attempts no longer disables throttling:
        // the hard per-pair cap applies.
        for _ in 0..LOGIN_THROTTLE_MAX_PER_PAIR {
            assert!(limiter.admit("203.0.113.9", "a@example.com", None));
        }
        assert!(!limiter.admit("203.0.113.9", "a@example.com", None));
        // A generous setting is capped at the hard pair limit.
        assert!(!limiter.admit("203.0.113.9", "a@example.com", Some(25)));
        // Per-ip ceiling across accounts (stuffing / Argon2 cost).
        let stuffer = LoginAttemptsLimiter::default();
        for i in 0..LOGIN_THROTTLE_MAX_PER_IP {
            assert!(stuffer.admit("203.0.113.10", &format!("user{i}@example.com"), None));
        }
        assert!(!stuffer.admit("203.0.113.10", "fresh@example.com", None));
        assert!(stuffer.admit("198.51.100.3", "fresh@example.com", None));
        // Successes release their per-ip stamp: a busy shared ip
        // with only good logins never throttles itself.
        let busy = LoginAttemptsLimiter::default();
        for i in 0..(LOGIN_THROTTLE_MAX_PER_IP + 10) {
            let account = format!("ok{i}@example.com");
            assert!(busy.admit("203.0.113.11", &account, None));
            busy.record_success("203.0.113.11", &account);
        }
    }

    /// DOS-B-07 reconciled: the fork bucket limiter is gone
    /// (defensive rung); tracked throttle keys are hard-capped.
    #[test]
    fn limiter_tracked_ids_bounded_and_reset_removes() {
        let limiter = LoginAttemptsLimiter::default();
        for i in 0..(LOGIN_THROTTLE_MAX_KEYS + 100) {
            let _ = limiter.admit("203.0.113.20", &format!("user-{i}@example.com"), None);
        }
        let tracked = limiter.failures.lock().expect("lock").len();
        assert!(
            tracked <= LOGIN_THROTTLE_MAX_KEYS,
            "tracked {tracked} exceeds cap"
        );
    }

    // ── hermetic sqlite write checks (the SessionRow::create shape) ──

    /// The directus_sessions DDL mirror: the fork install seed
    /// (`api/src/database/seeds/12-sessions.yaml` + later ALTERs), the same
    /// shape the shadow fixture carries.
    const SESSIONS_DDL: &str = "CREATE TABLE directus_sessions (token VARCHAR(64) PRIMARY KEY, user VARCHAR(36), expires INTEGER, ip VARCHAR(255), user_agent TEXT, origin VARCHAR(255) NULL, share VARCHAR(36), next_token VARCHAR(64) NULL, oauth_client VARCHAR(255) NULL)";

    async fn sqlite_db() -> Db {
        let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
            .await
            .expect("sqlite pool");
        db.execute_in_transaction(&[Sql::raw(SESSIONS_DDL)])
            .await
            .expect("fixture DDL");
        db
    }

    #[tokio::test]
    async fn session_create_writes_the_exact_login_column_set() {
        let db = sqlite_db().await;

        let row = SessionRow {
            token: "a".repeat(64),
            user: "uid-1".into(),
            expires: 1_797_942_372_839,
            ip: Some("127.0.0.1".into()),
            user_agent: None,
            origin: None,
            share: None,
            oauth_client: None,
        };
        SessionRow::create(&db, &row).await.expect("insert");

        let values = db
            .fetch_rows(&{
                let mut sql = Sql::raw(
                    "SELECT typeof(expires) AS typeof_expires, ip, user_agent, origin, share, next_token, oauth_client, user FROM directus_sessions WHERE token = ",
                );
                sql.push_bind(json!(row.token));
                sql
            })
            .await
            .expect("read");

        let row = &values[0];
        // fork driver semantics: expires stored as integer ms ✓ (typeof)
        assert_eq!(row["typeof_expires"], json!("integer"));
        // NULL posture mirrors knex useNullAsDefault for absent accountability
        // fields (fork dev DB rows: user_agent NULL when no header).
        assert_eq!(row["user_agent"], Value::Null);
        assert_eq!(row["origin"], Value::Null);
        // unwritten columns stay NULL
        assert_eq!(row["share"], Value::Null);
        assert_eq!(row["next_token"], Value::Null);
        assert_eq!(row["oauth_client"], Value::Null);
        assert_eq!(row["user"], json!("uid-1"));
        assert_eq!(row["ip"], json!("127.0.0.1"));
    }

    #[tokio::test]
    async fn timestamp_bind_shapes_per_dialect() {
        // The postgres/mysql bind surface mirrors the JS Date serialization
        // the drivers apply; the sqlite bind stays the epoch-ms integer.
        let ms = 1_797_942_372_839i64;
        assert_eq!(iso8601_from_unix_ms(ms), "2026-12-22T12:26:12.839Z");
        assert_eq!(mysql_datetime_from_unix_ms(ms), "2026-12-22 12:26:12.839");
        let db = sqlite_db().await;
        let mut sql = Sql::raw("SELECT ");
        push_timestamp(&db, &mut sql, ms);
        assert_eq!(sql.binds, vec![json!(ms)]);
    }
}
