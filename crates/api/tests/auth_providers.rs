//! Auth-providers lane battery (2026-12-25): provider discovery/config
//! refusal, TFA enrol/disable, reset/invite token lifecycle, register
//! gate. Hermetic sqlite, loopback-shaped in-process dispatch only.
//!
//! Differential posture: Node route shapes from the parity packs
//! (`GET /auth`, `/auth/login/:provider`, password request/reset,
//! invite/accept, register, `/users/me/tfa/*`); error bytes are our
//! typed taxonomy where fork bytes were never captured (labelled in
//! the lane report). Controls: unknown provider, wrong OTP, replayed
//! token, expired token, non-admin invite, anon TFA, disabled
//! register — each must refuse typed, never fake-succeed.

use axum::body::Body;
use axum::http::Request;
use directus_api::state::{ApiConfig, AppState};
use directus_auth::login::LoginAttemptsLimiter;
use directus_db::{Db, Sql};
use serde_json::{Value, json};
use tower::ServiceExt;

const SECRET: &str = "super-secret-test-key-0123456789abc";
const HASH: &str = "$argon2id$v=19$m=65536,t=3,p=4$ojwMRJIkdLXyQGhldRlprQ$AlfhZVlMUzbuHEcFJtN6FhfQBXqcDlXWz7CrrmYspYY";
const PASSWORD: &str = "directusrspass";

const SEED: &[&str] = &[
    "CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, singleton BOOLEAN DEFAULT 0, accountability VARCHAR(255), sort_field VARCHAR(64), status VARCHAR(100), note TEXT)",
    "CREATE TABLE directus_fields (id INTEGER PRIMARY KEY AUTOINCREMENT, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(64), searchable BOOLEAN DEFAULT 1)",
    "CREATE TABLE directus_relations (id INTEGER PRIMARY KEY AUTOINCREMENT, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64))",
    "CREATE TABLE directus_users (id VARCHAR(36) PRIMARY KEY, first_name VARCHAR(50), last_name VARCHAR(50), email VARCHAR(128), password VARCHAR(255), status VARCHAR(255), role VARCHAR(36), token VARCHAR(255), last_access INTEGER, provider VARCHAR(128) DEFAULT 'default', external_identifier VARCHAR(255), auth_data JSON, tfa_secret VARCHAR(255))",
    "CREATE TABLE directus_roles (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), parent VARCHAR(36))",
    "CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, ip_access TEXT, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0, enforce_tfa BOOLEAN DEFAULT 0)",
    "CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36))",
    "CREATE TABLE directus_sessions (token VARCHAR(64) PRIMARY KEY, user VARCHAR(36), expires INTEGER NOT NULL, ip VARCHAR(255), user_agent TEXT, origin VARCHAR(255) NULL, share VARCHAR(36), next_token VARCHAR(64) NULL, oauth_client VARCHAR(255) NULL)",
    "CREATE TABLE directus_shares (id VARCHAR(36) PRIMARY KEY, date_start INTEGER, date_end INTEGER)",
    "CREATE TABLE directus_settings (id INTEGER PRIMARY KEY AUTOINCREMENT, project_name VARCHAR(100) DEFAULT 'Directus', auth_login_attempts INTEGER DEFAULT 25)",
    "CREATE TABLE directus_activity (id INTEGER PRIMARY KEY AUTOINCREMENT, action VARCHAR(45) NOT NULL, user VARCHAR(36), timestamp INTEGER, ip VARCHAR(50), user_agent TEXT, collection VARCHAR(64), item VARCHAR(255), origin VARCHAR(255))",
];

struct Fixture {
    app: axum::Router,
    db: Db,
    plain_id: String,
}

async fn fixture(configure: impl FnOnce(&mut ApiConfig)) -> Fixture {
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite pool");
    let mut statements: Vec<Sql> = SEED.iter().map(|s| Sql::raw(*s)).collect();
    // Unique ids per fixture: the process-global token-revocation
    // registry is keyed by user id, so parallel tests sharing an
    // id revoke each other's tokens.
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let plain_id = format!("user-plain-{suffix}");
    statements.push(Sql::raw(format!(
        "INSERT INTO directus_users (id, email, password, status, role, provider) VALUES ('user-admin-{suffix}','admin@example.com','{HASH}','active','role-admin','default'),('{plain_id}','plain@example.com','{HASH}','active',NULL,'default')"
    )));
    statements.push(Sql::raw(
        "INSERT INTO directus_roles (id, name) VALUES ('role-admin','Administrator')",
    ));
    statements.push(Sql::raw(
        "INSERT INTO directus_policies (id, admin_access, app_access) VALUES ('policy-admin',1,1)",
    ));
    statements.push(Sql::raw(
        "INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin','role-admin','policy-admin')",
    ));
    statements.push(Sql::raw(
        "INSERT INTO directus_settings (auth_login_attempts) VALUES (25)",
    ));
    db.execute_in_transaction(&statements).await.expect("seed");
    let schema = std::sync::Arc::new(
        directus_schema::SchemaRegistry::connect(&db)
            .await
            .expect("registry"),
    );
    let mut config = ApiConfig::fork_login_defaults(SECRET);
    config.login_stall_ms = 1;
    configure(&mut config);
    let app = directus_api::router(AppState {
        db: db.clone(),
        schema,
        config,
        login_attempts_limiter: LoginAttemptsLimiter::default(),
    });
    Fixture { app, db, plain_id }
}

async fn call(
    app: &axum::Router,
    method: &str,
    path: &str,
    body: Option<&str>,
    bearer: Option<&str>,
) -> (u16, String) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = bearer {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    let mut request = builder
        .header("Content-Type", "application/json")
        .body(Body::from(body.unwrap_or("").to_owned()))
        .expect("request");
    request.extensions_mut().insert(axum::extract::ConnectInfo(
        "127.0.0.1:51000".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let response = app.clone().oneshot(request).await.expect("dispatch");
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn login(app: &axum::Router, email: &str, password: &str) -> (u16, String) {
    call(
        app,
        "POST",
        "/auth/login",
        Some(&json!({ "email": email, "password": password }).to_string()),
        None,
    )
    .await
}

async fn access_token(app: &axum::Router, email: &str) -> String {
    let (status, body) = login(app, email, PASSWORD).await;
    assert_eq!(status, 200, "login {email}: {body}");
    // Same-second JWT refusal (ledgered divergence): wait out the
    // issuing second so the token verifies on the next request.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(
        1050 - now.subsec_millis() as u64,
    ))
    .await;
    serde_json::from_str::<Value>(&body).unwrap()["data"]["access_token"]
        .as_str()
        .unwrap()
        .to_owned()
}

// ── provider discovery / config refusal ─────────────────────────────────────

#[tokio::test]
async fn discovery_lists_local_only_when_unconfigured_and_unknown_provider_404s() {
    let fx = fixture(|_| {}).await;
    let (status, body) = call(&fx.app, "GET", "/auth", None, None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        json!({ "data": [], "disableDefault": false })
    );
    for path in [
        "/auth/login/corp",
        "/auth/login/corp/callback",
        "/auth/login/default",
    ] {
        let (status, body) = call(&fx.app, "GET", path, None, None).await;
        assert_eq!(status, 404, "{path}: {body}");
        assert!(body.contains("ROUTE_NOT_FOUND"), "{path}: {body}");
    }
}

#[tokio::test]
async fn configured_provider_discovers_without_secret_and_unreachable_idp_valves_503() {
    let fx = fixture(|config| {
        config.auth_providers = directus_auth::parse_providers(|key| match key {
            "AUTH_PROVIDERS" => Some("corp".into()),
            "AUTH_CORP_DRIVER" => Some("openid".into()),
            "AUTH_CORP_CLIENT_ID" => Some("cid".into()),
            "AUTH_CORP_CLIENT_SECRET" => Some("s3cr3t-value".into()),
            "AUTH_CORP_ISSUER_URL" => Some("https://idp.example.com".into()),
            _ => None,
        })
        .unwrap();
    })
    .await;
    let (status, body) = call(&fx.app, "GET", "/auth", None, None).await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("\"corp\"") && body.contains("\"openid\""),
        "{body}"
    );
    assert!(!body.contains("s3cr3t-value"), "secret leaked: {body}");
    assert!(!body.contains("idp.example.com"), "endpoint leaked: {body}");
    // Configured driver, unreachable issuer: loud valve, never a
    // fake session (discovery fetch fails closed).
    let (status, body) = call(&fx.app, "GET", "/auth/login/corp", None, None).await;
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("SERVICE_UNAVAILABLE"), "{body}");
    assert!(!body.contains("s3cr3t-value"), "{body}");
}

// ── password reset lifecycle ────────────────────────────────────────────────

#[tokio::test]
async fn reset_request_is_enumeration_safe_and_token_single_use_expiring_hashed() {
    let fx = fixture(|_| {}).await;
    for email in ["plain@example.com", "ghost@example.com"] {
        let (status, body) = call(
            &fx.app,
            "POST",
            "/auth/password/request",
            Some(&json!({ "email": email }).to_string()),
            None,
        )
        .await;
        assert_eq!(status, 204, "{email}: {body}");
        assert!(body.is_empty(), "{email}: {body}");
    }
    // Token row exists for the real user, hashed only.
    let rows = fx
        .db
        .fetch_rows(&Sql::raw(
            "SELECT token_hash, purpose FROM directus_auth_tokens",
        ))
        .await
        .expect("tokens");
    assert_eq!(rows.len(), 1, "only the real user got a token");
    assert_eq!(rows[0]["purpose"], json!("password_reset"));
    let stored = rows[0]["token_hash"].as_str().unwrap();
    assert_eq!(stored.len(), 64);
    assert!(stored.bytes().all(|b| b.is_ascii_hexdigit()));

    // Drive reset with a known token issued through the same lifecycle.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let token = directus_auth::issue_one_time_token(
        &fx.db,
        &fx.plain_id,
        "password_reset",
        directus_auth::RESET_TOKEN_TTL_MS,
        now,
    )
    .await
    .unwrap();
    assert_ne!(directus_auth::hash_one_time_token(&token), token);
    let (status, body) = call(
        &fx.app,
        "POST",
        "/auth/password/reset",
        Some(&json!({ "token": token, "password": "new-password-1" }).to_string()),
        None,
    )
    .await;
    assert_eq!(status, 204, "{body}");
    // Replay refuses; new password logs in, old does not.
    let (status, _) = call(
        &fx.app,
        "POST",
        "/auth/password/reset",
        Some(&json!({ "token": token, "password": "another-password" }).to_string()),
        None,
    )
    .await;
    assert_eq!(status, 403, "replay is INVALID_TOKEN (oracle-captured)");
    assert_eq!(
        login(&fx.app, "plain@example.com", "new-password-1")
            .await
            .0,
        200
    );
    assert_eq!(login(&fx.app, "plain@example.com", PASSWORD).await.0, 401);

    // Expired token refuses identically.
    let expired =
        directus_auth::issue_one_time_token(&fx.db, &fx.plain_id, "password_reset", -1, now)
            .await
            .unwrap();
    let (status, _) = call(
        &fx.app,
        "POST",
        "/auth/password/reset",
        Some(&json!({ "token": expired, "password": "whatever-pass" }).to_string()),
        None,
    )
    .await;
    assert_eq!(status, 403, "expired is INVALID_TOKEN (oracle-captured)");
}

// ── invite + register privilege matrix ──────────────────────────────────────

#[tokio::test]
async fn invite_admin_only_accept_activates_and_register_gated() {
    let fx = fixture(|_| {}).await;
    let plain = access_token(&fx.app, "plain@example.com").await;
    let admin = access_token(&fx.app, "admin@example.com").await;

    // Missing role validates before permission (oracle-captured:
    // app actor without role is 400, not 403).
    let (status, body) = call(
        &fx.app,
        "POST",
        "/users/invite",
        Some(&json!({ "email": "new@example.com" }).to_string()),
        Some(&admin),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains(r#"\"role\" is required"#), "{body}");
    // Anon + plain (403 collection, oracle) cannot
    // invite with role; admin can.
    for (bearer, expected) in [(None, 403), (Some(plain.as_str()), 403)] {
        let (status, body) = call(
            &fx.app,
            "POST",
            "/users/invite",
            Some(&json!({ "email": "new@example.com", "role": "role-admin" }).to_string()),
            bearer,
        )
        .await;
        assert_eq!(status, expected, "{body}");
    }
    let (status, body) = call(
        &fx.app,
        "POST",
        "/users/invite",
        Some(&json!({ "email": "new@example.com", "role": "role-admin" }).to_string()),
        Some(&admin),
    )
    .await;
    assert_eq!(status, 204, "{body}");
    // Invited user cannot log in before accepting.
    assert_eq!(login(&fx.app, "new@example.com", PASSWORD).await.0, 401);
    // Duplicate invite refuses typed.
    let (status, _) = call(
        &fx.app,
        "POST",
        "/users/invite",
        Some(&json!({ "email": "new@example.com", "role": "role-admin" }).to_string()),
        Some(&admin),
    )
    .await;
    assert_eq!(status, 400);

    // Accept via lifecycle-issued token for the invited row.
    let rows = fx
        .db
        .fetch_rows(&Sql::raw(
            "SELECT id FROM directus_users WHERE email = 'new@example.com'",
        ))
        .await
        .unwrap();
    let invited_id = rows[0]["id"].as_str().unwrap().to_owned();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let token = directus_auth::issue_one_time_token(
        &fx.db,
        &invited_id,
        "invite",
        directus_auth::INVITE_TOKEN_TTL_MS,
        now,
    )
    .await
    .unwrap();
    // Wrong-purpose use (as reset) refuses and does not consume.
    let (status, _) = call(
        &fx.app,
        "POST",
        "/auth/password/reset",
        Some(&json!({ "token": token, "password": "chosen-password" }).to_string()),
        None,
    )
    .await;
    assert_eq!(status, 403, "wrong purpose is INVALID_TOKEN");
    let (status, body) = call(
        &fx.app,
        "POST",
        "/users/invite/accept",
        Some(&json!({ "token": token, "password": "chosen-password" }).to_string()),
        None,
    )
    .await;
    assert_eq!(status, 204, "{body}");
    assert_eq!(
        login(&fx.app, "new@example.com", "chosen-password").await.0,
        200
    );

    // Register disabled by default: typed refusal, no user created.
    let (status, body) = call(
        &fx.app,
        "POST",
        "/users/register",
        Some(&json!({ "email": "reg@example.com", "password": "chosen-password" }).to_string()),
        None,
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(
        login(&fx.app, "reg@example.com", "chosen-password").await.0,
        401
    );
}

#[tokio::test]
async fn register_enabled_creates_roleless_active_user() {
    let fx = fixture(|config| config.public_registration_enabled = true).await;
    let (status, body) = call(
        &fx.app,
        "POST",
        "/users/register",
        Some(&json!({ "email": "reg@example.com", "password": "chosen-password", "first_name": "Reg" }).to_string()),
        None,
    )
    .await;
    assert_eq!(status, 204, "{body}");
    assert_eq!(
        login(&fx.app, "reg@example.com", "chosen-password").await.0,
        200
    );
    let rows = fx
        .db
        .fetch_rows(&Sql::raw(
            "SELECT role, status FROM directus_users WHERE email = 'reg@example.com'",
        ))
        .await
        .unwrap();
    assert!(
        rows[0]["role"].is_null(),
        "self-register must not grant a role"
    );
    assert_eq!(rows[0]["status"], json!("active"));
}

// ── TFA enrol / disable ─────────────────────────────────────────────────────

#[tokio::test]
async fn tfa_enrol_requires_auth_password_and_valid_otp_then_gates_login() {
    let fx = fixture(|_| {}).await;
    // Anon refuses.
    let (status, _) = call(&fx.app, "POST", "/users/me/tfa/generate", Some("{}"), None).await;
    assert_eq!(
        status, 401,
        "anon TFA generate is INVALID_CREDENTIALS (oracle)"
    );

    let plain = access_token(&fx.app, "plain@example.com").await;
    let (status, body) = call(
        &fx.app,
        "POST",
        "/users/me/tfa/generate",
        Some("{}"),
        Some(&plain),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let secret = serde_json::from_str::<Value>(&body).unwrap()["data"]["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(secret.len(), 32);
    // Generate alone persists nothing: login still works without OTP.
    assert_eq!(login(&fx.app, "plain@example.com", PASSWORD).await.0, 200);

    // Wrong password and wrong OTP both refuse, nothing persisted.
    // (Re-login: the probe login above rotated the session.)
    let plain = access_token(&fx.app, "plain@example.com").await;
    let code = totp_now(&secret);
    for (payload, expected) in [
        (
            json!({ "secret": secret, "otp": code, "password": "wrong-password" }),
            401,
        ),
        // Bad OTP bytes are oracle-captured 400 INVALID_PAYLOAD.
        (
            json!({ "secret": secret, "otp": "000000", "password": PASSWORD }),
            400,
        ),
    ] {
        let (status, body) = call(
            &fx.app,
            "POST",
            "/users/me/tfa/enable",
            Some(&payload.to_string()),
            Some(&plain),
        )
        .await;
        assert_eq!(status, expected, "{body}");
    }

    // Correct proof enrols; login now demands OTP (defensive rung).
    // Distinct counters per step (replay registry): enable +1
    // window, login current, disable -1 window.
    let code = totp_at(&secret, now_secs() + 30);
    let (status, body) = call(
        &fx.app,
        "POST",
        "/users/me/tfa/enable",
        Some(&json!({ "secret": secret, "otp": code, "password": PASSWORD }).to_string()),
        Some(&plain),
    )
    .await;
    assert_eq!(status, 204, "{body}");
    assert_eq!(login(&fx.app, "plain@example.com", PASSWORD).await.0, 401);
    let next = totp_now(&secret);
    let (status, body) = call(
        &fx.app,
        "POST",
        "/auth/login",
        Some(
            &json!({ "email": "plain@example.com", "password": PASSWORD, "otp": next }).to_string(),
        ),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // Disable needs a fresh valid OTP; then login is password-only.
    // Wait out the issuing second (same-second JWT refusal).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(
        1050 - now.subsec_millis() as u64,
    ))
    .await;
    let token = serde_json::from_str::<Value>(&body).unwrap()["data"]["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, _) = call(
        &fx.app,
        "POST",
        "/users/me/tfa/disable",
        Some(&json!({ "otp": "000000" }).to_string()),
        Some(&token),
    )
    .await;
    assert_eq!(status, 401);
    let code = totp_at(&secret, now_secs() - 30);
    let (status, body) = call(
        &fx.app,
        "POST",
        "/users/me/tfa/disable",
        Some(&json!({ "otp": code }).to_string()),
        Some(&token),
    )
    .await;
    assert_eq!(status, 204, "{body}");
    assert_eq!(login(&fx.app, "plain@example.com", PASSWORD).await.0, 200);
}

// Test-local TOTP (RFC 4226/6238) so the battery can act as the
// authenticator app. SHA-1 below is test-only.
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn totp_now(secret_b32: &str) -> String {
    totp_at(secret_b32, now_secs())
}

fn totp_at(secret_b32: &str, at_secs: i64) -> String {
    let secret = base32_decode(secret_b32);
    let counter = (at_secs.div_euclid(30)) as u64;
    let mut key = secret;
    key.resize(64, 0);
    let ipad: Vec<u8> = key.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = key.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = ipad;
    inner.extend_from_slice(&counter.to_be_bytes());
    let inner_hash = sha1(&inner);
    let mut outer = opad;
    outer.extend_from_slice(&inner_hash);
    let digest = sha1(&outer);
    let offset = (digest[19] & 0x0f) as usize;
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    format!("{:06}", binary % 1_000_000)
}

fn base32_decode(raw: &str) -> Vec<u8> {
    let mut bits: u32 = 0;
    let mut count: u32 = 0;
    let mut out = Vec::new();
    for ch in raw.chars() {
        let value = match ch {
            'A'..='Z' => ch as u32 - 'A' as u32,
            '2'..='7' => ch as u32 - '2' as u32 + 26,
            _ => continue,
        };
        bits = (bits << 5) | value;
        count += 5;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    out
}

fn sha1(input: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let bit_len = (input.len() as u64) * 8;
    let mut msg = input.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}
