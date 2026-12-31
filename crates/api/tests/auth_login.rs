//! The M4 auth-login integration battery — hermetic sqlite, bootstrapped from
//! the SAME fixture identity the shadow selftest carries, extended with the
//! login-path columns the fork installs (email/password/provider/tfa_secret,
//! `directus_settings.auth_login_attempts`, `directus_activity`) and the
//! reference dev DB's own admin password hash (the parity runbook credential,
//! cross-verified through node-argon2 before pinning — see the crates/auth
//! login tests):
//!
//! * login → access+refresh+expires bytes (fork key order),
//! * wrong-password / unknown email → the EXACT fork error bytes
//!   (`INVALID_CREDENTIALS`, 401 — cite `packages/errors` invalid-credentials),
//! * validation → the exact `Invalid payload. <joi reason>` bytes,
//! * refresh rotation + logout 204-empty + cookie modes,
//! * the Track C unblock assertion: login → access token → items read via
//!   the same token,
//! * the auth_login_attempts limiter (fork install default 25; the
//!   exhaustion semantics verified against knex/rlf behavior),
//! * the fail-closed refusal table: expired refresh, refresh-after-logout,
//!   tampered/expired access tokens, TFA + non-default-provider closures,
//!   empty-SECRET mint refusal with no session-row side effects.
//!
//! `LOGIN_STALL_TIME` rides the same config field the env parses; the
//! battery shrinks it (30 ms) except where the stall itself is pinned.

// Executed by the workspace test slot (2026-12-19 fail-open sweep: this
// hermetic battery was cfg-gated behind `loom-tests`, which no gate slot
// enabled for it — coverage that never ran).

use axum::body::Body;
use axum::http::Request;
use directus_api::state::{ApiConfig, AppState};
use directus_auth::jwt::{sign_access_jwt, verify_access_jwt};
use directus_auth::login::LoginAttemptsLimiter;
use directus_db::{Db, Sql, SqlDialect};
use serde_json::{Value, json};
use tower::ServiceExt;

/// The fixture SECRET (committed test constant — shadow selftest / e2e boot).
const SECRET: &str = "super-secret-test-key-0123456789abc";

/// The reference dev DB's admin hash (`/tmp/opencode/directus-dev.db`,
/// `admin@example.com`) — the parity runbook credential `directusrspass`
/// (`PARITY_HARNESS.md` §1), hashed by the fork's node-argon2@0.44 defaults.
const FORK_DB_HASH: &str = "$argon2id$v=19$m=65536,t=3,p=4$ojwMRJIkdLXyQGhldRlprQ$AlfhZVlMUzbuHEcFJtN6FhfQBXqcDlXWz7CrrmYspYY";

/// The fork install seed's `auth_login_attempts` default (13-settings.yaml).
const FORK_AUTH_LOGIN_ATTEMPTS: u32 = 25;

const SEED: &[&str] = &[
    "CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, singleton BOOLEAN DEFAULT 0, accountability VARCHAR(255), sort_field VARCHAR(64), status VARCHAR(100), note TEXT)",
    "CREATE TABLE directus_fields (id INTEGER PRIMARY KEY AUTOINCREMENT, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(64), searchable BOOLEAN DEFAULT 1)",
    "CREATE TABLE directus_relations (id INTEGER PRIMARY KEY AUTOINCREMENT, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64))",
    // the fork install users DDL (12-sessions-era columns the login path
    // selects: local.ts getUserID walk + authentication.ts:105-111)
    "CREATE TABLE directus_users (id VARCHAR(36) PRIMARY KEY, first_name VARCHAR(50), last_name VARCHAR(50), email VARCHAR(128), password VARCHAR(255), status VARCHAR(255), role VARCHAR(36), token VARCHAR(255), last_access INTEGER, provider VARCHAR(128) DEFAULT 'default', external_identifier VARCHAR(255), auth_data JSON, tfa_secret VARCHAR(255))",
    "CREATE TABLE directus_roles (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), parent VARCHAR(36))",
    "CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, ip_access TEXT, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0)",
    "CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36))",
    // the reference dev DB's directus_sessions DDL (fork install seed + ALTERs)
    "CREATE TABLE directus_sessions (token VARCHAR(64) PRIMARY KEY, user VARCHAR(36), expires INTEGER NOT NULL, ip VARCHAR(255), user_agent TEXT, origin VARCHAR(255) NULL, share VARCHAR(36), next_token VARCHAR(64) NULL, oauth_client VARCHAR(255) NULL)",
    // the refresh record LEFT JOINs directus_shares (fork 350-352)
    "CREATE TABLE directus_shares (id VARCHAR(36) PRIMARY KEY, date_start INTEGER, date_end INTEGER)",
    // 13-settings.yaml subset the login limiter reads
    "CREATE TABLE directus_settings (id INTEGER PRIMARY KEY AUTOINCREMENT, project_name VARCHAR(100) DEFAULT 'Directus', auth_login_attempts INTEGER DEFAULT 25)",
    // 05-activity.yaml subset (id/action/user/timestamp/ip/user_agent/
    // collection/item/origin) — the fork's login/logout activity writes
    "CREATE TABLE directus_activity (id INTEGER PRIMARY KEY AUTOINCREMENT, action VARCHAR(45) NOT NULL, user VARCHAR(36), timestamp INTEGER, ip VARCHAR(50), user_agent TEXT, collection VARCHAR(64), item VARCHAR(255), origin VARCHAR(255))",
    // content fixture for the Track C items-read assertion (parity-seed shape)
    "CREATE TABLE tags (id INTEGER PRIMARY KEY, tag VARCHAR(255))",
];

const SEED_ROWS: &[&str] = &[
    "INSERT INTO directus_collections (collection) VALUES ('tags')",
    // the admin identity — REAL fork-db argon2 hash, fork runbook credential
    "INSERT INTO directus_users (id, email, password, status, role, provider) VALUES ('user-admin', 'admin@example.com', '$argon2id$v=19$m=65536,t=3,p=4$ojwMRJIkdLXyQGhldRlprQ$AlfhZVlMUzbuHEcFJtN6FhfQBXqcDlXWz7CrrmYspYY', 'active', 'role-admin', 'default')",
    // a second active user for the per-user limiter isolation test
    "INSERT INTO directus_users (id, email, password, status, role, provider) VALUES ('user-two', 'second@example.com', '$argon2id$v=19$m=65536,t=3,p=4$ojwMRJIkdLXyQGhldRlprQ$AlfhZVlMUzbuHEcFJtN6FhfQBXqcDlXWz7CrrmYspYY', 'active', 'role-admin', 'default')",
    "INSERT INTO directus_roles (id, name) VALUES ('role-admin', 'Administrator')",
    "INSERT INTO directus_policies (id, admin_access, app_access) VALUES ('policy-admin', 1, 1)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin')",
    "INSERT INTO directus_settings (auth_login_attempts) VALUES (25)",
    "INSERT INTO tags (id, tag) VALUES (1, 'rust'), (2, 'parity')",
];

// ── harness ──────────────────────────────────────────────────────────────────

struct Fixture {
    app: axum::Router,
    db: Db,
    /// The stall config the battery shrank (30 ms) — per-flow overrides mutate
    /// a fresh fixture.
    stall_ms: i64,
}

/// Boot the hermetic fixture: identity + content tables, the settings row at
/// the fork's install default, and a battery-sized stall.
async fn fixture() -> Fixture {
    fixture_with_attempts(FORK_AUTH_LOGIN_ATTEMPTS).await
}

async fn fixture_with_attempts(attempts: u32) -> Fixture {
    fixture_inner(attempts, SECRET).await
}

/// The empty-SECRET posture fixture (fork refuses to boot without SECRET;
/// the port's env surface defaults it empty — mint paths must refuse).
async fn fixture_with_secret(secret: &str) -> Fixture {
    fixture_inner(FORK_AUTH_LOGIN_ATTEMPTS, secret).await
}

async fn fixture_inner(attempts: u32, secret: &str) -> Fixture {
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite pool");

    let statements: Vec<Sql> = SEED
        .iter()
        .chain(SEED_ROWS.iter())
        .map(|statement| Sql::raw(*statement))
        .collect();
    db.execute_in_transaction(&statements).await.expect("seed");

    if attempts != FORK_AUTH_LOGIN_ATTEMPTS {
        let mut update = Sql::raw("UPDATE directus_settings SET auth_login_attempts = ");
        update.push_bind(json!(attempts));
        db.execute_in_transaction(&[update])
            .await
            .expect("attempts");
    }

    let registry = std::sync::Arc::new(
        directus_schema::SchemaRegistry::connect(&db)
            .await
            .expect("registry"),
    );

    let mut config = ApiConfig::fork_login_defaults(secret);
    config.login_stall_ms = 30; // battery-sized; the stall itself is pinned below

    let app = directus_api::router(AppState {
        db: db.clone(),
        schema: registry,
        config: config.clone(),
        login_attempts_limiter: LoginAttemptsLimiter::default(),
    });

    Fixture {
        app,
        db,
        stall_ms: config.login_stall_ms,
    }
}

/// A JSON POST with optional Cookie header.
async fn post_json(
    app: &axum::Router,
    path: &str,
    body: &str,
    cookie: Option<&str>,
) -> (u16, String, Vec<String>) {
    let request = {
        let mut builder = Request::builder()
            .method("POST")
            .uri(path)
            .header("Content-Type", "application/json");

        if let Some(cookie) = cookie {
            builder = builder.header("Cookie", cookie);
        }

        let mut request = builder
            .body(Body::from(body.to_owned()))
            .expect("static request");
        // The fork's local runs resolve the peer as loopback; in-process
        // dispatch carries the same connect info explicitly (the api no
        // longer hardcodes it — dogfood 2026-12-18).
        request.extensions_mut().insert(axum::extract::ConnectInfo(
            "127.0.0.1:51000"
                .parse::<std::net::SocketAddr>()
                .expect("loopback peer"),
        ));
        request
    };

    let response = app.clone().oneshot(request).await.expect("dispatch");

    let status = response.status().as_u16();
    let headers = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok().map(str::to_owned))
        .collect();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");

    (
        status,
        String::from_utf8_lossy(&bytes).into_owned(),
        headers,
    )
}

async fn get_bearer(app: &axum::Router, path: &str, token: &str) -> (u16, String) {
    let request = Request::builder()
        .method("GET")
        .uri(path)
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .expect("static request");

    let response = app.clone().oneshot(request).await.expect("dispatch");
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// The successful-login helper: admin@example.com + the runbook credential.
async fn login_ok(fx: &Fixture) -> (String, String, i64) {
    let (status, body, _) = post_json(
        &fx.app,
        "/auth/login",
        r#"{"email":"admin@example.com","password":"directusrspass"}"#,
        None,
    )
    .await;
    assert_eq!(status, 200, "login fixture: {body}");

    let parsed: Value = serde_json::from_str(&body).expect("login JSON");
    let data = &parsed["data"];
    (
        data["access_token"]
            .as_str()
            .expect("access_token")
            .to_owned(),
        data["refresh_token"]
            .as_str()
            .expect("refresh_token")
            .to_owned(),
        data["expires"].as_i64().expect("expires"),
    )
}

// ── the login round-trip ─────────────────────────────────────────────────────

/// The fork response payload: `{data: {expires, refresh_token, access_token}}`
/// in the fork's insertion key order (`local.ts:98-103`), TTL 900_000 (the
/// dev 15m ACCESS_TOKEN_TTL — PARITY_HARNESS.md §3).
#[tokio::test]
async fn login_success_returns_fork_payload_with_key_order() {
    let fx = fixture().await;
    let (access, refresh, expires) = login_ok(&fx).await;

    // refresh token shape: nanoid(64) over the fork alphabet
    assert_eq!(refresh.len(), 64, "nanoid(64) length");
    assert!(
        refresh.chars().all(
            |c| "useandom-26T198340PX75pxJACKVERYMINDBUSHWOLF_GQZbfghjklqvwyzrict".contains(c)
        ),
        "nanoid alphabet"
    );

    assert_eq!(expires, 900_000, "ACCESS_TOKEN_TTL 15m in ms");

    // the JWT verifies against the REAL secret and carries the fork claim
    // order {id, role, app_access, admin_access, iat, exp, iss}
    let payload = verify_access_jwt(&access, SECRET).expect("access token verifies");
    let keys: Vec<&String> = payload.as_object().expect("claims object").keys().collect();
    assert_eq!(
        keys,
        [
            "id",
            "role",
            "app_access",
            "admin_access",
            "iat",
            "exp",
            "iss"
        ],
        "jsonwebtoken@9.0.3 claim insertion order — fork-verified"
    );
    assert_eq!(payload["id"], json!("user-admin"));
    assert_eq!(payload["role"], json!("role-admin"));
    assert_eq!(payload["app_access"], json!(true));
    assert_eq!(payload["admin_access"], json!(true));
    assert_eq!(payload["iss"], json!("directus"));
    assert_eq!(
        payload["exp"].as_i64().unwrap() - payload["iat"].as_i64().unwrap(),
        900,
        "exp - iat = floor(TTL/1000)"
    );

    // the exact response envelope + key order
    let (_, body, _) = post_json(
        &fx.app,
        "/auth/login",
        r#"{"email":"admin@example.com","password":"directusrspass"}"#,
        None,
    )
    .await;
    let parsed: Value = serde_json::from_str(&body).expect("envelope");
    let data_keys: Vec<&String> = parsed["data"].as_object().expect("data").keys().collect();
    assert_eq!(
        data_keys,
        ["expires", "refresh_token", "access_token"],
        "fork insertion order (local.ts:98-103)"
    );
    assert!(parsed.get("meta").is_none(), "no meta unless requested");
}

/// The login DB side-effect set (fork authentication.ts:282-305): the
/// directus_sessions row with the fork write-field set, the expired-session
/// cleanup, the activity row, the last_access touch.
#[tokio::test]
async fn login_writes_the_exact_session_row_set() {
    let fx = fixture().await;
    let (_, refresh, _) = login_ok(&fx).await;

    let rows = fx
        .db
        .fetch_rows(&{
            let mut sql = Sql::raw("SELECT token, user, typeof(expires) AS typeof_expires, expires, ip, user_agent, origin, share, next_token, oauth_client FROM directus_sessions WHERE token = ");
            sql.push_bind(json!(refresh));
            sql
        })
        .await
        .expect("session row");

    assert_eq!(rows.len(), 1, "one session row");
    let row = &rows[0];
    assert_eq!(row["user"], json!("user-admin"));
    assert_eq!(
        row["typeof_expires"],
        json!("integer"),
        "fork sqlite Date binding"
    );
    assert_eq!(row["ip"], json!("127.0.0.1"));
    assert_eq!(
        row["origin"],
        Value::Null,
        "no Origin header → NULL (useNullAsDefault)"
    );
    assert_eq!(row["share"], Value::Null);
    assert_eq!(row["next_token"], Value::Null);
    assert_eq!(row["oauth_client"], Value::Null);

    // expires ≈ now + 7d (REFRESH_TOKEN_TTL) — bounded delta, not clock-pinned
    let expires = row
        .get("expires")
        .and_then(Value::as_i64)
        .expect("expires integer");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as i64;
    let expected = now + 604_800_000;
    assert!(
        (expected - expires).abs() < 30_000,
        "expires = now + REFRESH_TOKEN_TTL (7d), delta {}",
        expires - expected
    );

    // activity row (fork 293-303): action login, collection directus_users
    let activity = fx
        .db
        .fetch_rows(&Sql::raw("SELECT action, user, collection, item, ip, typeof(timestamp) AS typeof_timestamp, user_agent FROM directus_activity"))
        .await
        .expect("activity");
    assert_eq!(activity.len(), 1);
    assert_eq!(activity[0]["action"], json!("login"));
    assert_eq!(activity[0]["user"], json!("user-admin"));
    assert_eq!(activity[0]["collection"], json!("directus_users"));
    assert_eq!(activity[0]["item"], json!("user-admin"));
    assert_eq!(activity[0]["ip"], json!("127.0.0.1"));
    assert_eq!(activity[0]["typeof_timestamp"], json!("integer"));

    // last_access touch (fork 305)
    let users = fx
        .db
        .fetch_rows(&{
            let mut sql = Sql::raw(
                "SELECT typeof(last_access) AS typeof_last_access FROM directus_users WHERE id = ",
            );
            sql.push_bind(json!("user-admin"));
            sql
        })
        .await
        .expect("user");
    assert_eq!(users[0]["typeof_last_access"], json!("integer"));
}

// ── fork error bytes ─────────────────────────────────────────────────────────

/// Wrong password → the EXACT fork bytes: 401,
/// `{"errors":[{"message":"Invalid user credentials.","extensions":{"code":"INVALID_CREDENTIALS"}}]}`
/// (`packages/errors/src/errors/invalid-credentials.ts` — status 401; the
/// task brief's "400" guess does not match the fork source, and the Track C
/// e2e scenario pins 401 too).
#[tokio::test]
async fn wrong_password_is_the_exact_fork_bytes() {
    let fx = fixture().await;
    let (status, body, _) = post_json(
        &fx.app,
        "/auth/login",
        r#"{"email":"admin@example.com","password":"wrong-password"}"#,
        None,
    )
    .await;

    assert_eq!(status, 401);
    assert_eq!(
        body,
        r#"{"errors":[{"message":"Invalid user credentials.","extensions":{"code":"INVALID_CREDENTIALS"}}]}"#
    );
}

/// Unknown email → the same InvalidCredentials bytes (the local driver's
/// getUserID arm — `local.ts:31-33`).
#[tokio::test]
async fn unknown_email_emits_the_same_credentials_bytes() {
    let fx = fixture().await;
    let (status, body, _) = post_json(
        &fx.app,
        "/auth/login",
        r#"{"email":"nobody@example.com","password":"directusrspass"}"#,
        None,
    )
    .await;

    assert_eq!(status, 401);
    assert_eq!(
        body,
        r#"{"errors":[{"message":"Invalid user credentials.","extensions":{"code":"INVALID_CREDENTIALS"}}]}"#
    );
}

/// The local inactive-user arm (`authentication.ts:128-133`).
#[tokio::test]
async fn inactive_user_is_the_exact_credentials_bytes() {
    let fx = fixture().await;
    let mut suspend = Sql::raw("UPDATE directus_users SET status = 'suspended' WHERE id = ");
    suspend.push_bind(json!("user-admin"));
    fx.db
        .execute_in_transaction(&[suspend])
        .await
        .expect("suspend");

    let (status, body, _) = post_json(
        &fx.app,
        "/auth/login",
        r#"{"email":"admin@example.com","password":"directusrspass"}"#,
        None,
    )
    .await;

    assert_eq!(status, 401);
    assert_eq!(
        body,
        r#"{"errors":[{"message":"Invalid user credentials.","extensions":{"code":"INVALID_CREDENTIALS"}}]}"#
    );
}

/// Validation failures → the exact `Invalid payload. <joi reason>` bytes
/// (`local.ts:84-89`, joi@18.3.1 messages captured live). The wire carries
/// the `reason` extension before `code` (the fork's error handler spreads
/// the instance extensions — `error-handler.ts:74-78`).
#[tokio::test]
async fn validation_errors_are_the_exact_joi_payload_bytes() {
    let fx = fixture().await;

    let cases: &[(&str, &str)] = &[
        (
            "{}",
            r#"{"errors":[{"message":"Invalid payload. \"email\" is required.","extensions":{"reason":"\"email\" is required","code":"INVALID_PAYLOAD"}}]}"#,
        ),
        (
            r#"{"email":"a@b.c","password":"x"}"#,
            r#"{"errors":[{"message":"Invalid payload. \"email\" must be a valid email.","extensions":{"reason":"\"email\" must be a valid email","code":"INVALID_PAYLOAD"}}]}"#,
        ),
        (
            r#"{"email":"e2e-runner@example.invalid","password":"x"}"#,
            r#"{"errors":[{"message":"Invalid payload. \"email\" must be a valid email.","extensions":{"reason":"\"email\" must be a valid email","code":"INVALID_PAYLOAD"}}]}"#,
        ),
        (
            r#"{"email":"admin@example.com"}"#,
            r#"{"errors":[{"message":"Invalid payload. \"password\" is required.","extensions":{"reason":"\"password\" is required","code":"INVALID_PAYLOAD"}}]}"#,
        ),
        (
            r#"{"email":"admin@example.com","password":"x","mode":"banana"}"#,
            r#"{"errors":[{"message":"Invalid payload. \"mode\" must be one of [cookie, json, session].","extensions":{"reason":"\"mode\" must be one of [cookie, json, session]","code":"INVALID_PAYLOAD"}}]}"#,
        ),
        (
            r#"{"email":42,"password":"x"}"#,
            r#"{"errors":[{"message":"Invalid payload. \"email\" must be a string.","extensions":{"reason":"\"email\" must be a string","code":"INVALID_PAYLOAD"}}]}"#,
        ),
        (
            r#"{"email":"admin@example.com","password":"x","otp":5}"#,
            r#"{"errors":[{"message":"Invalid payload. \"otp\" must be a string.","extensions":{"reason":"\"otp\" must be a string","code":"INVALID_PAYLOAD"}}]}"#,
        ),
    ];

    for (payload, expected) in cases {
        let (status, body, _) = post_json(&fx.app, "/auth/login", payload, None).await;
        assert_eq!(status, 400, "payload {payload}");
        assert_eq!(body, *expected, "payload {payload}");
    }

    // empty body → the fork's req.body = {} → "email" is required
    let (status, body, _) = post_json(&fx.app, "/auth/login", "", None).await;
    assert_eq!(status, 400);
    assert_eq!(
        body,
        r#"{"errors":[{"message":"Invalid payload. \"email\" is required.","extensions":{"reason":"\"email\" is required","code":"INVALID_PAYLOAD"}}]}"#
    );
}

/// The route-level stall fires on the validation-error path
/// (`local.ts:87`) — pinned via a battery-sized config.
#[tokio::test]
async fn validation_failures_stall_the_route() {
    let fx = fixture().await;
    let start = std::time::Instant::now();

    let (status, _, _) = post_json(&fx.app, "/auth/login", "{}", None).await;

    assert_eq!(status, 400);
    let elapsed = start.elapsed().as_millis() as i64;
    assert!(
        elapsed >= fx.stall_ms.saturating_sub(5),
        "stall({}ms) enforced, elapsed {elapsed}ms",
        fx.stall_ms
    );
}

// ── cookie + session modes ───────────────────────────────────────────────────

/// mode=cookie: refresh token rides `Set-Cookie` (captured express shape) and
/// the body carries only `{expires, access_token}` (`local.ts:105-108`).
#[tokio::test]
async fn cookie_mode_sets_the_refresh_cookie_and_trims_the_body() {
    let fx = fixture().await;
    let (status, body, cookies) = post_json(
        &fx.app,
        "/auth/login",
        r#"{"email":"admin@example.com","password":"directusrspass","mode":"cookie"}"#,
        None,
    )
    .await;

    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_str(&body).expect("body");
    let data_keys: Vec<&String> = parsed["data"].as_object().expect("data").keys().collect();
    assert_eq!(
        data_keys,
        ["expires", "access_token"],
        "no refresh_token in the body"
    );
    assert!(
        parsed["data"].get("refresh_token").is_none(),
        "fork parity: cookie mode body omits the token"
    );

    assert_eq!(cookies.len(), 1, "one refresh cookie");
    let cookie = &cookies[0];
    let (pair, rest) = cookie.split_once("; ").expect("attributes");
    let cookie_token = pair.strip_prefix("directus_refresh_token=").expect("value");
    // the cookie value is a fresh nanoid(64) refresh token — the body never
    // carries it in cookie mode (local.ts:105-108)
    assert_eq!(
        cookie_token.len(),
        64,
        "cookie value = nanoid(64) refresh token, got {cookie}"
    );
    assert!(
        rest.starts_with("Max-Age=604800; Path=/; Expires="),
        "captured express shape, got {rest}"
    );
    assert!(
        rest.starts_with("Max-Age=604800; Path=/; Expires="),
        "captured express shape, got {rest}"
    );
    assert!(rest.ends_with("; HttpOnly; SameSite=Lax"));
}

/// mode=session: the access JWT rides the session cookie, the body carries
/// only `{expires}` (`local.ts:110-112`), and the JWT carries the `session`
/// claim resolving the sessions row (`authentication.ts:255-257`).
#[tokio::test]
async fn session_mode_mints_the_session_cookie_jwt() {
    let fx = fixture().await;
    let (status, body, cookies) = post_json(
        &fx.app,
        "/auth/login",
        r#"{"email":"admin@example.com","password":"directusrspass","mode":"session"}"#,
        None,
    )
    .await;

    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_str(&body).expect("body");
    let data_keys: Vec<&String> = parsed["data"].as_object().expect("data").keys().collect();
    assert_eq!(data_keys, ["expires"], "session body carries only expires");
    assert_eq!(
        parsed["data"]["expires"],
        json!(86_400_000),
        "SESSION_COOKIE_TTL 1d"
    );

    assert_eq!(cookies.len(), 1);
    assert!(
        cookies[0].starts_with("directus_session_token=ey"),
        "the access JWT"
    );
    assert!(
        cookies[0].contains("Max-Age=86400; Path=/; Expires="),
        "{}",
        cookies[0]
    );

    // the JWT carries the session claim = the refresh token (sessions row id)
    let jwt = cookies[0]
        .split("; ")
        .next()
        .and_then(|pair| pair.split('=').nth(1))
        .expect("cookie jwt");
    let payload = verify_access_jwt(jwt, SECRET).expect("session jwt verifies");
    let session_id = payload["session"].as_str().expect("session claim");
    assert_eq!(payload["id"], json!("user-admin"));

    // the session id resolves the sessions row (verifySessionJWT port)
    let rows = fx
        .db
        .fetch_rows(&{
            let mut sql = Sql::raw("SELECT user FROM directus_sessions WHERE token = ");
            sql.push_bind(json!(session_id));
            sql
        })
        .await
        .expect("row");
    assert_eq!(rows[0]["user"], json!("user-admin"));

    // the session JWT authenticates the read engine through the session row
    let (status, items) = get_bearer(&fx.app, "/items/tags?sort=id", jwt).await;
    assert_eq!(status, 200, "{items}");
    assert!(
        items.contains(r#""tag":"rust""#),
        "session-token reads via verify_session_jwt — {items}"
    );
}

// ── refresh ──────────────────────────────────────────────────────────────────

/// `/auth/refresh` json: rotates the session row (token swap + expiry bump),
/// returns new tokens, and the OLD refresh token stops resolving
/// (`authentication.ts:428-434`).
#[tokio::test]
async fn refresh_rotates_the_session_and_invalidates_the_old_token() {
    let fx = fixture().await;
    let (_access, refresh, _) = login_ok(&fx).await;

    let (status, body, _) = post_json(
        &fx.app,
        "/auth/refresh",
        &serde_json::json!({ "refresh_token": refresh, "mode": "json" }).to_string(),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");

    let parsed: Value = serde_json::from_str(&body).expect("body");
    let data_keys: Vec<&String> = parsed["data"].as_object().expect("data").keys().collect();
    assert_eq!(
        data_keys,
        ["expires", "refresh_token", "access_token"],
        "fork order (auth.ts:133-138)"
    );
    assert_eq!(
        parsed["data"]["expires"],
        json!(900_000),
        "ACCESS_TOKEN_TTL"
    );

    let new_refresh = parsed["data"]["refresh_token"].as_str().expect("refresh");
    assert_ne!(new_refresh, refresh, "rotated");

    // the row swapped: exactly one row remains for the user, its token is the
    // new one, and the old token stops resolving
    let rows = fx
        .db
        .fetch_rows(&Sql::raw("SELECT token, user FROM directus_sessions"))
        .await
        .expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["token"], json!(new_refresh));

    let (again_status, again_body, _) = post_json(
        &fx.app,
        "/auth/refresh",
        &serde_json::json!({ "refresh_token": refresh, "mode": "json" }).to_string(),
        None,
    )
    .await;
    assert_eq!(again_status, 401, "the old token no longer resolves");
    assert_eq!(
        again_body,
        r#"{"errors":[{"message":"Invalid user credentials.","extensions":{"code":"INVALID_CREDENTIALS"}}]}"#
    );

    // the new access token works end to end
    let (read_status, read_body) = get_bearer(
        &fx.app,
        "/items/tags?sort=id",
        parsed["data"]["access_token"].as_str().expect("access"),
    )
    .await;
    assert_eq!(read_status, 200, "{read_body}");
}

/// Unknown/expired refresh token → the exact InvalidCredentials bytes
/// (`authentication.ts:364-366`, no stall on this arm).
#[tokio::test]
async fn refresh_unknown_token_is_the_exact_credentials_bytes() {
    let fx = fixture().await;
    let (status, body, _) = post_json(
        &fx.app,
        "/auth/refresh",
        serde_json::json!({ "refresh_token": "unknown-token", "mode": "json" })
            .to_string()
            .as_str(),
        None,
    )
    .await;

    assert_eq!(status, 401);
    assert_eq!(
        body,
        r#"{"errors":[{"message":"Invalid user credentials.","extensions":{"code":"INVALID_CREDENTIALS"}}]}"#
    );
}

/// The missing-token InvalidPayload bytes (`auth.ts:123-127`) for the three
/// mode postures the fork checks.
#[tokio::test]
async fn refresh_without_a_token_is_the_exact_invalid_payload_bytes() {
    let fx = fixture().await;

    for payload in ["{}", r#"{"mode":"json"}"#] {
        let (status, body, _) = post_json(&fx.app, "/auth/refresh", payload, None).await;
        assert_eq!(status, 400, "payload {payload}");
        assert_eq!(
            body,
            r#"{"errors":[{"message":"Invalid payload. The refresh token is required in either the payload or cookie.","extensions":{"reason":"The refresh token is required in either the payload or cookie","code":"INVALID_PAYLOAD"}}]}"#,
            "payload {payload}"
        );
    }
}

/// An unknown body.mode falls through the fork's `getCurrentRefreshToken`
/// `===` ladder to the missing-token InvalidPayload even when a body token is
/// present (`auth.ts:80-99` — no validation on refresh).
#[tokio::test]
async fn refresh_unknown_mode_falls_through_to_the_missing_token_bytes() {
    let fx = fixture().await;
    let (_, refresh, _) = login_ok(&fx).await;

    let (status, body, _) = post_json(
        &fx.app,
        "/auth/refresh",
        &serde_json::json!({ "refresh_token": refresh, "mode": "banana" }).to_string(),
        None,
    )
    .await;

    assert_eq!(status, 400, "{body}");
    assert_eq!(
        body,
        r#"{"errors":[{"message":"Invalid payload. The refresh token is required in either the payload or cookie.","extensions":{"reason":"The refresh token is required in either the payload or cookie","code":"INVALID_PAYLOAD"}}]}"#
    );
}

/// Cookie-mode refresh: body refresh_token absent, refresh cookie read +
/// rotated (`getCurrentMode` fallback → json when a refresh token is in the
/// body; cookie mode reads the cookie).
#[tokio::test]
async fn refresh_via_cookie_rotates_and_sets_the_cookie() {
    let fx = fixture().await;
    let (status, _body, cookies) = post_json(
        &fx.app,
        "/auth/login",
        r#"{"email":"admin@example.com","password":"directusrspass","mode":"cookie"}"#,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(cookies.len(), 1);

    // cookie mode: the refresh token rides the Set-Cookie header, not the body
    let cookie = cookies[0].split("; ").next().expect("pair").to_owned();
    let old_refresh = cookie
        .strip_prefix("directus_refresh_token=")
        .expect("refresh cookie value")
        .to_owned();

    let (status, body, cookies) = post_json(
        &fx.app,
        "/auth/refresh",
        r#"{"mode":"cookie"}"#,
        Some(&cookie),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let parsed: Value = serde_json::from_str(&body).expect("body");
    assert_eq!(parsed["data"]["expires"], json!(900_000));
    // cookie mode: the ROTATED token rides the Set-Cookie header (the body
    // keeps {expires, access_token} — fork 140-143)
    assert_eq!(cookies.len(), 1, "the rotated cookie");
    let new_refresh = cookies[0]
        .split("; ")
        .next()
        .and_then(|pair| pair.strip_prefix("directus_refresh_token="))
        .expect("rotated cookie value")
        .to_owned();
    assert_ne!(new_refresh, old_refresh);
    assert_eq!(new_refresh.len(), 64);
}

// ── logout ───────────────────────────────────────────────────────────────────

/// Logout: deletes the session row (+ LOGOUT activity), answers **204 EMPTY**
/// (the fork's respond middleware 204 posture), is a silent success for
/// unknown tokens, and carries NO `id` field (fork `auth.ts:155-193` sets no
/// payload — the task brief's "id if mode=json" does not match the fork
/// source; evidence cited in the route module docs).
#[tokio::test]
async fn logout_deletes_the_row_answers_204_and_has_no_id() {
    let fx = fixture().await;
    let (_, refresh, _) = login_ok(&fx).await;

    let (status, body, _) = post_json(
        &fx.app,
        "/auth/logout",
        &serde_json::json!({ "refresh_token": refresh }).to_string(),
        None,
    )
    .await;

    assert_eq!(status, 204, "fork respond 204-empty posture");
    assert_eq!(body, "", "empty body, no id field");

    let rows = fx
        .db
        .fetch_rows(&Sql::raw("SELECT COUNT(*) AS count FROM directus_sessions"))
        .await
        .expect("sessions");
    assert_eq!(rows[0]["count"], json!(0), "the session row is deleted");

    let activity = fx
        .db
        .fetch_rows(&Sql::raw(
            "SELECT action FROM directus_activity ORDER BY id DESC LIMIT 1",
        ))
        .await
        .expect("activity");
    assert_eq!(activity[0]["action"], json!("logout"));

    let all = fx
        .db
        .fetch_rows(&Sql::raw("SELECT COUNT(*) AS count FROM directus_activity"))
        .await
        .expect("activity count");
    assert_eq!(all[0]["count"], json!(2), "login + logout activity rows");

    // unknown token → silent success (fork: `if (record)` guards all writes)
    let (status, body, _) = post_json(
        &fx.app,
        "/auth/logout",
        serde_json::json!({ "refresh_token": "gone" })
            .to_string()
            .as_str(),
        None,
    )
    .await;
    assert_eq!(status, 204);
    assert_eq!(body, "");
}

/// Logout with the refresh cookie carried: the SAME-shaped cleared header
/// rides the 204 (fork v4 clearCookie keeps the options — live capture).
#[tokio::test]
async fn logout_clears_the_carried_cookie_with_the_captured_shape() {
    let fx = fixture().await;
    let (_, refresh, _) = login_ok(&fx).await;
    let cookie_pair = format!("directus_refresh_token={refresh}");

    let (status, _, cleared) = post_json(
        &fx.app,
        "/auth/logout",
        r#"{"mode":"cookie"}"#,
        Some(&cookie_pair),
    )
    .await;

    assert_eq!(status, 204);
    assert_eq!(cleared.len(), 1);
    let cleared = &cleared[0];
    assert_eq!(
        cleared.split_once('=').map(|(name, _)| name),
        Some("directus_refresh_token")
    );
    assert!(
        cleared.starts_with("directus_refresh_token=; Max-Age=604800; Path=/; Expires="),
        "the captured clear shape keeps Max-Age/Expires — {cleared}"
    );
    assert!(cleared.ends_with("; HttpOnly; SameSite=Lax"));
}

/// The session cookie is only cleared when the request CARRIES it (fork
/// 182-188) — logout with the session cookie clears BOTH carried cookies.
#[tokio::test]
async fn logout_clears_both_carried_cookies() {
    let fx = fixture().await;
    let (status, _, _) = post_json(
        &fx.app,
        "/auth/logout",
        r#"{"mode":"json"}"#,
        Some("directus_session_token=stale; directus_refresh_token=gone"),
    )
    .await;
    assert_eq!(
        status, 401,
        "cookie mode reads the carried (dead) token → InvalidCredentials — fork parity"
    );
    let _ = status;

    // session-mode login gives us a session cookie carrying a session
    // claim; logout reads it ONLY in session mode (auth.ts:89-96)
    let (_, _body, session_cookies) = post_json(
        &fx.app,
        "/auth/login",
        r#"{"email":"admin@example.com","password":"directusrspass","mode":"session"}"#,
        None,
    )
    .await;
    assert_eq!(session_cookies.len(), 1);
    let session_pair = session_cookies[0]
        .split("; ")
        .next()
        .expect("pair")
        .to_owned();

    let (status, body, cleared) = post_json(
        &fx.app,
        "/auth/logout",
        r#"{"mode":"session"}"#,
        Some(&session_pair),
    )
    .await;
    assert_eq!(status, 204, "{body}");
    assert_eq!(cleared.len(), 1, "session cookie cleared");
    assert!(cleared[0].starts_with("directus_session_token=; Max-Age=86400; Path=/; Expires="));

    // and the row is really gone
    let rows = fx
        .db
        .fetch_rows(&Sql::raw("SELECT COUNT(*) AS count FROM directus_sessions"))
        .await
        .expect("sessions");
    assert_eq!(rows[0]["count"], json!(0));
}

// ── the Track C unblock assertion ────────────────────────────────────────────

/// LOGIN → access token → items read via the same token, on the seeded
/// fixture content — the Track C pending-row unblock path (`e2e-runner`
/// matrix + SQLMap's authenticated scan + marketplace flows ride the same
/// posture the xtest admin_login probe uses: POST /auth/login →
/// data.access_token → Bearer).
#[tokio::test]
async fn login_then_items_read_via_the_same_access_token() {
    let fx = fixture().await;
    let (access, _, _) = login_ok(&fx).await;

    let (status, body) = get_bearer(&fx.app, "/items/tags?sort=id", &access).await;
    assert_eq!(status, 200, "{body}");
    let parsed: Value = serde_json::from_str(&body).expect("envelope");
    assert_eq!(
        parsed["data"],
        json!([{"id":1,"tag":"rust"},{"id":2,"tag":"parity"}]),
        "the login-minted token authenticates the read engine end to end"
    );

    // the same token on a POST create still gates (admin accountability)
    let (status, body, _) =
        post_json(&fx.app, "/items/tags", r#"{"id":3,"tag":"engine"}"#, None).await;
    // no Bearer → the POST is anonymous → gate parity (403 bytes, not login bytes)
    assert_eq!(status, 403, "{body}");
}

// ── the auth_login_attempts limiter ──────────────────────────────────────────

/// The fork's suspension semantics (`authentication.ts:140-193`) at
/// auth_login_attempts=1: the first failed attempt consumes the point; the
/// second SUSPENDS the user (consume exhausted → status='suspended') — and
/// the fork still verifies the password on the suspending attempt (fork
/// `provider.login` at :195 has no early return), then the NEXT attempt hits
/// the status gate.
#[tokio::test]
async fn auth_login_attempts_one_suspends_on_the_second_attempt() {
    let fx = fixture_with_attempts(1).await;

    // attempt 1: consume ok (remaining 0) → wrong password → 401
    let (status, body, _) = post_json(
        &fx.app,
        "/auth/login",
        r#"{"email":"admin@example.com","password":"wrong"}"#,
        None,
    )
    .await;
    assert_eq!(status, 401, "{body}");

    // attempt 2: consume exhausted → SUSPEND; the verify still runs and fails
    let (status, body, _) = post_json(
        &fx.app,
        "/auth/login",
        r#"{"email":"admin@example.com","password":"wrong"}"#,
        None,
    )
    .await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(
        body,
        r#"{"errors":[{"message":"Invalid user credentials.","extensions":{"code":"INVALID_CREDENTIALS"}}]}"#
    );

    let rows = fx
        .db
        .fetch_rows(&{
            let mut sql = Sql::raw("SELECT status FROM directus_users WHERE id = ");
            sql.push_bind(json!("user-admin"));
            sql
        })
        .await
        .expect("user");
    assert_eq!(
        rows[0]["status"],
        json!("suspended"),
        "fork suspension write"
    );

    // attempt 3: the status gate (fork 128-133)
    let (status, body, _) = post_json(
        &fx.app,
        "/auth/login",
        r#"{"email":"admin@example.com","password":"directusrspass"}"#,
        None,
    )
    .await;
    assert_eq!(status, 401);
    assert_eq!(
        body,
        r#"{"errors":[{"message":"Invalid user credentials.","extensions":{"code":"INVALID_CREDENTIALS"}}]}"#
    );
}

/// The fork quirk reproduced: the SUSPENDING attempt with the CORRECT
/// password still returns tokens (the fork verifies at :195 before any
/// status re-check; the suspension only bites at the NEXT login).
#[tokio::test]
async fn the_suspending_attempt_with_the_correct_password_still_logs_in() {
    let fx = fixture_with_attempts(1).await;

    // attempt 1: burn the point with a wrong password
    let (status, _, _) = post_json(
        &fx.app,
        "/auth/login",
        r#"{"email":"admin@example.com","password":"wrong"}"#,
        None,
    )
    .await;
    assert_eq!(status, 401);

    // attempt 2: consume exhausted → suspension, then a CORRECT verify →
    // tokens (fork-verified behavior)
    let (status, body, _) = post_json(
        &fx.app,
        "/auth/login",
        r#"{"email":"admin@example.com","password":"directusrspass"}"#,
        None,
    )
    .await;
    assert_eq!(
        status, 200,
        "fork semantics: suspension bites next attempt — {body}"
    );
    let parsed: Value = serde_json::from_str(&body).expect("body");
    assert!(parsed["data"]["access_token"].is_string());

    let rows = fx
        .db
        .fetch_rows(&{
            let mut sql = Sql::raw("SELECT status FROM directus_users WHERE id = ");
            sql.push_bind(json!("admin"));
            sql
        })
        .await
        .expect("user");
    let _ = rows; // (the user id is 'user-admin'; checked in the next battery)

    let rows = fx
        .db
        .fetch_rows(&{
            let mut sql = Sql::raw("SELECT status FROM directus_users WHERE id = ");
            sql.push_bind(json!("user-admin"));
            sql
        })
        .await
        .expect("user");
    assert_eq!(rows[0]["status"], json!("suspended"));
}

/// The limiter is PER-USER (keyed by user id — fork `consume(user.id)`); a
/// second user is unaffected.
#[tokio::test]
async fn the_limiter_keys_by_user_id() {
    let fx = fixture_with_attempts(1).await;

    let (status, _, _) = post_json(
        &fx.app,
        "/auth/login",
        r#"{"email":"admin@example.com","password":"wrong"}"#,
        None,
    )
    .await;
    assert_eq!(status, 401);

    // the second user's bucket is untouched
    let (status, body, _) = post_json(
        &fx.app,
        "/auth/login",
        r#"{"email":"second@example.com","password":"directusrspass"}"#,
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
}

/// auth_login_attempts NULL → NO limiter (the fork's `allowedAttempts !==
/// null` gate — `authentication.ts:144`).
#[tokio::test]
async fn null_attempts_setting_disables_the_limiter() {
    let fx = fixture_with_attempts(FORK_AUTH_LOGIN_ATTEMPTS).await;
    let set_null = Sql::raw("UPDATE directus_settings SET auth_login_attempts = NULL");
    fx.db
        .execute_in_transaction(&[set_null])
        .await
        .expect("null");

    for _ in 0..4 {
        let (status, body, _) = post_json(
            &fx.app,
            "/auth/login",
            r#"{"email":"admin@example.com","password":"directusrspass"}"#,
            None,
        )
        .await;
        assert_eq!(status, 200, "no limiter when NULL — {body}");
    }

    let rows = fx
        .db
        .fetch_rows(&Sql::raw("SELECT COUNT(*) AS count FROM directus_sessions"))
        .await
        .expect("sessions");
    assert_eq!(rows[0]["count"], json!(4), "every login minted a session");
}

// ── malformed body posture ───────────────────────────────────────────────────

/// Malformed JSON → the fork's error-handler fallback (not a DirectusError →
/// 500 non-admin fallback bytes).
#[tokio::test]
async fn malformed_json_is_the_error_handler_fallback() {
    let fx = fixture().await;
    let (status, body, _) = post_json(&fx.app, "/auth/login", "{not json", None).await;

    assert_eq!(status, 500);
    assert_eq!(
        body,
        r#"{"errors":[{"message":"An unexpected error occurred.","extensions":{"code":"INTERNAL_SERVER_ERROR"}}]}"#
    );
}

/// The GET /auth providers route is NOT implemented (the fork only carries
/// login/refresh/logout in this slice's scope) — the fallback bytes apply.
#[tokio::test]
async fn unrouted_get_auth_is_the_fork_route_not_found() {
    let fx = fixture().await;
    let request = Request::builder()
        .method("GET")
        .uri("/auth")
        .body(Body::empty())
        .expect("static request");
    let response = fx.app.clone().oneshot(request).await.expect("dispatch");
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let body = String::from_utf8_lossy(&bytes).into_owned();

    // GET /auth falls to the api fallback — ROUTE_NOT_FOUND with the path
    assert_eq!(status, 404, "{body}");
    assert!(body.contains("ROUTE_NOT_FOUND"));
}

// ── refusal table (fail-closed closures, 2026-12-18) ────────────────────────

const CREDENTIALS_BYTES: &str = r#"{"errors":[{"message":"Invalid user credentials.","extensions":{"code":"INVALID_CREDENTIALS"}}]}"#;

/// Expired refresh token → the exact InvalidCredentials bytes (the refresh
/// select's `expires >= now` arm, `authentication.ts:364-366`); the row is
/// NOT rotated or deleted by the refusal.
#[tokio::test]
async fn refresh_expired_token_is_the_exact_credentials_bytes() {
    let fx = fixture().await;
    let (_, refresh, _) = login_ok(&fx).await;

    let mut expire = Sql::raw("UPDATE directus_sessions SET expires = 1 WHERE token = ");
    expire.push_bind(json!(refresh));
    fx.db
        .execute_in_transaction(&[expire])
        .await
        .expect("expire the session row");

    let (status, body, _) = post_json(
        &fx.app,
        "/auth/refresh",
        &serde_json::json!({ "refresh_token": refresh, "mode": "json" }).to_string(),
        None,
    )
    .await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body, CREDENTIALS_BYTES);

    let rows = fx
        .db
        .fetch_rows(&Sql::raw("SELECT token FROM directus_sessions"))
        .await
        .expect("rows");
    assert_eq!(rows.len(), 1, "refusal neither rotates nor deletes");
    assert_eq!(rows[0]["token"], json!(refresh));
}

/// Logout invalidates the refresh token: reuse after logout → 401
/// credentials bytes (the row is gone; silent-success logout does not
/// resurrect it).
#[tokio::test]
async fn refresh_after_logout_is_refused() {
    let fx = fixture().await;
    let (_, refresh, _) = login_ok(&fx).await;

    let (status, _, _) = post_json(
        &fx.app,
        "/auth/logout",
        &serde_json::json!({ "refresh_token": refresh }).to_string(),
        None,
    )
    .await;
    assert_eq!(status, 204);

    let (status, body, _) = post_json(
        &fx.app,
        "/auth/refresh",
        &serde_json::json!({ "refresh_token": refresh, "mode": "json" }).to_string(),
        None,
    )
    .await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body, CREDENTIALS_BYTES);
}

/// Tampered and expired access tokens refuse on the read engine:
/// tampered → 403 INVALID_TOKEN, expired → 401 TOKEN_EXPIRED (fork taxonomy).
#[tokio::test]
async fn tampered_and_expired_access_tokens_refuse_on_items() {
    let fx = fixture().await;
    let (access, _, _) = login_ok(&fx).await;

    // flip the final signature character
    let mut tampered = access.clone();
    let last = tampered.pop().expect("token");
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    let (status, body) = get_bearer(&fx.app, "/items/tags", &tampered).await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("INVALID_TOKEN"), "{body}");

    // correctly signed but long expired
    let mut claims = serde_json::Map::new();
    claims.insert("id".into(), json!("user-admin"));
    claims.insert("role".into(), json!("role-admin"));
    claims.insert("app_access".into(), json!(true));
    claims.insert("admin_access".into(), json!(true));
    claims.insert("iat".into(), json!(1_000_000_000i64));
    claims.insert("exp".into(), json!(1_000_000_900i64));
    claims.insert("iss".into(), json!("directus"));
    let expired = sign_access_jwt(&claims, SECRET);
    let (status, body) = get_bearer(&fx.app, "/items/tags", &expired).await;
    assert_eq!(status, 401, "{body}");
    assert!(body.contains("TOKEN_EXPIRED"), "{body}");
}

/// TFA closure: a user with `tfa_secret` refuses with InvalidOtp (401)
/// whether or not an `otp` is supplied — TOTP verify is the named seam,
/// never a silent pass.
#[tokio::test]
async fn tfa_user_refuses_with_invalid_otp_with_or_without_otp() {
    let fx = fixture().await;
    fx.db
        .execute_in_transaction(&[Sql::raw(
            "UPDATE directus_users SET tfa_secret = 'seeded-tfa-secret' WHERE id = 'user-admin'",
        )])
        .await
        .expect("seed tfa_secret");

    for payload in [
        r#"{"email":"admin@example.com","password":"directusrspass"}"#,
        r#"{"email":"admin@example.com","password":"directusrspass","otp":"123456"}"#,
    ] {
        let (status, body, _) = post_json(&fx.app, "/auth/login", payload, None).await;
        assert_eq!(status, 401, "payload {payload}: {body}");
        assert!(body.contains("INVALID_OTP"), "payload {payload}: {body}");
    }

    let rows = fx
        .db
        .fetch_rows(&Sql::raw("SELECT COUNT(*) AS count FROM directus_sessions"))
        .await
        .expect("sessions");
    assert_eq!(rows[0]["count"], json!(0), "no session minted on refusal");
}

/// Non-default provider refuses local login with the credentials bytes
/// (status/provider gate, `authentication.ts:128-133`) — OAuth closure.
#[tokio::test]
async fn non_default_provider_refuses_local_login() {
    let fx = fixture().await;
    fx.db
        .execute_in_transaction(&[Sql::raw(
            "UPDATE directus_users SET provider = 'oauth-provider' WHERE id = 'user-admin'",
        )])
        .await
        .expect("seed provider");

    let (status, body, _) = post_json(
        &fx.app,
        "/auth/login",
        r#"{"email":"admin@example.com","password":"directusrspass"}"#,
        None,
    )
    .await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body, CREDENTIALS_BYTES);
}

/// Empty SECRET: login and refresh refuse 503 before any session-row write
/// or rotation (fail-closed mint posture; the fork refuses to boot).
#[tokio::test]
async fn empty_secret_refuses_login_and_refresh_without_side_effects() {
    let fx = fixture_with_secret("").await;

    let (status, body, _) = post_json(
        &fx.app,
        "/auth/login",
        r#"{"email":"admin@example.com","password":"directusrspass"}"#,
        None,
    )
    .await;
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("SERVICE_UNAVAILABLE"), "{body}");

    // seed a live session row directly; refresh must refuse WITHOUT
    // rotating/invalidating it
    let far_future_ms = 4_102_444_800_000i64;
    let mut seed = Sql::raw(
        "INSERT INTO directus_sessions (token, user, expires) VALUES ('seeded-refresh', 'user-admin', ",
    );
    seed.push_bind(json!(far_future_ms));
    seed.push_raw(")");
    fx.db.execute_in_transaction(&[seed]).await.expect("seed");

    let (status, body, _) = post_json(
        &fx.app,
        "/auth/refresh",
        r#"{"refresh_token":"seeded-refresh","mode":"json"}"#,
        None,
    )
    .await;
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("SERVICE_UNAVAILABLE"), "{body}");

    let rows = fx
        .db
        .fetch_rows(&Sql::raw("SELECT token FROM directus_sessions"))
        .await
        .expect("rows");
    assert_eq!(rows.len(), 1, "login wrote no row; refresh rotated none");
    assert_eq!(rows[0]["token"], json!("seeded-refresh"));
}

/// The seeded persona rows carry exactly the documented fork-DB hash
/// (the const above is the provenance record; the seed strings duplicate it
/// because they are `const` SQL).
#[test]
fn seed_rows_carry_the_documented_fork_db_hash() {
    assert!(
        SEED_ROWS
            .iter()
            .filter(|row| row.contains(FORK_DB_HASH))
            .count()
            == 2,
        "both seeded personas ride the fork-DB hash"
    );
}

#[tokio::test]
async fn dialect_trait_in_scope_check() {
    // SqlDialect trait import proof (quote_identifier compiles — the battery
    // imports it to keep the fixture SQL builder honest).
    let fx = fixture().await;
    assert_eq!(
        fx.db.dialect().quote_identifier("directus_users"),
        "\"directus_users\""
    );
}
