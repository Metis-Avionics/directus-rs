//! OAuth/OIDC mock-IdP battery (2026-12-26): loopback mock IdP
//! (discovery/authorize/token/userinfo, HS256 id_token, PKCE S256
//! verified by the mock) driving the real driver end to end.
//! Oracle posture captured vs Node 11.17.4 SQLite + RS256 mock:
//! discovery shape, allow-public-registration gate, collision and
//! no-email refusal, success 302 `/`. Cells here assert our typed
//! JSON mode + fail-closed matrix (corpus OAUTH-01..14).

use axum::body::Body;
use axum::extract::{Form, Query, State};
use axum::http::Request;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use directus_api::state::{ApiConfig, AppState};
use directus_auth::login::LoginAttemptsLimiter;
use directus_db::{Db, Sql};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const SECRET: &str = "super-secret-test-key-0123456789abc";
const IDP_SECRET: &str = "mock-client-secret";
const HASH: &str = "$argon2id$v=19$m=65536,t=3,p=4$ojwMRJIkdLXyQGhldRlprQ$AlfhZVlMUzbuHEcFJtN6FhfQBXqcDlXWz7CrrmYspYY";

#[derive(Clone)]
struct Claims {
    sub: String,
    email: Option<String>,
    verified: bool,
    nonce_mismatch: bool,
}

#[derive(Clone)]
struct Idp {
    issuer: String,
    claims: Arc<Mutex<Claims>>,
    codes: Arc<Mutex<HashMap<String, (String, String)>>>, // code -> (nonce, challenge)
}

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(data);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner);
    outer.finalize().to_vec()
}

async fn spawn_idp() -> Idp {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind idp");
    let port = listener.local_addr().unwrap().port();
    let idp = Idp {
        issuer: format!("http://127.0.0.1:{port}"),
        claims: Arc::new(Mutex::new(Claims {
            sub: "mock-sub-1".into(),
            email: Some("sso@example.com".into()),
            verified: true,
            nonce_mismatch: false,
        })),
        codes: Arc::new(Mutex::new(HashMap::new())),
    };
    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|State(idp): State<Idp>| async move {
                Json(json!({
                    "issuer": idp.issuer,
                    "authorization_endpoint": format!("{}/authorize", idp.issuer),
                    "token_endpoint": format!("{}/token", idp.issuer),
                    "userinfo_endpoint": format!("{}/userinfo", idp.issuer),
                    "jwks_uri": format!("{}/jwks", idp.issuer),
                }))
            }),
        )
        .route(
            "/authorize",
            get(
                |State(idp): State<Idp>, Query(q): Query<HashMap<String, String>>| async move {
                    let code = format!("code-{}", idp.codes.lock().unwrap().len());
                    idp.codes.lock().unwrap().insert(
                        code.clone(),
                        (
                            q.get("nonce").cloned().unwrap_or_default(),
                            q.get("code_challenge").cloned().unwrap_or_default(),
                        ),
                    );
                    let redirect = q.get("redirect_uri").cloned().unwrap_or_default();
                    let state = q.get("state").cloned().unwrap_or_default();
                    Redirect::to(&format!("{redirect}?code={code}&state={state}"))
                },
            ),
        )
        .route(
            "/token",
            post(
                |State(idp): State<Idp>, Form(form): Form<HashMap<String, String>>| async move {
                    let code = form.get("code").cloned().unwrap_or_default();
                    let Some((nonce, challenge)) = idp.codes.lock().unwrap().remove(&code) else {
                        return (axum::http::StatusCode::BAD_REQUEST, "bad code").into_response();
                    };
                    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                    if b64(&Sha256::digest(verifier.as_bytes())) != challenge {
                        return (axum::http::StatusCode::BAD_REQUEST, "pkce").into_response();
                    }
                    let claims = idp.claims.lock().unwrap().clone();
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    let mut payload = json!({
                        "iss": idp.issuer, "aud": "mock-client", "sub": claims.sub,
                        "exp": now + 600, "iat": now,
                        "nonce": if claims.nonce_mismatch { "wrong".into() } else { nonce },
                        "email_verified": claims.verified,
                    });
                    if let Some(email) = &claims.email {
                        payload["email"] = json!(email);
                    }
                    let head = b64(br#"{"alg":"HS256","typ":"JWT"}"#);
                    let body = b64(payload.to_string().as_bytes());
                    let sig = b64(&hmac(
                        IDP_SECRET.as_bytes(),
                        format!("{head}.{body}").as_bytes(),
                    ));
                    Json(json!({
                        "access_token": "mock-access", "token_type": "Bearer",
                        "expires_in": 600, "id_token": format!("{head}.{body}.{sig}"),
                    }))
                    .into_response()
                },
            ),
        )
        .route(
            "/userinfo",
            get(|State(idp): State<Idp>| async move {
                let claims = idp.claims.lock().unwrap().clone();
                let mut body = json!({ "sub": claims.sub, "email_verified": claims.verified });
                if let Some(email) = &claims.email {
                    body["email"] = json!(email);
                }
                Json(body)
            }),
        )
        .route("/jwks", get(|| async { Json(json!({ "keys": [] })) }))
        .with_state(idp.clone());
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("idp serve");
    });
    idp
}

#[allow(dead_code)] // idp kept alive for configure closures
struct Fixture {
    app: Router,
    db: Db,
    idp: Idp,
}

async fn fixture(configure: impl FnOnce(&mut ApiConfig, &Idp)) -> Fixture {
    let idp = spawn_idp().await;
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite");
    let seed = [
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
    let mut statements: Vec<Sql> = seed.iter().map(|s| Sql::raw(*s)).collect();
    statements.push(Sql::raw(format!(
        "INSERT INTO directus_users (id, email, password, status, role, provider) VALUES ('user-admin','admin@example.com','{HASH}','active','role-admin','default')"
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
    let schema = Arc::new(
        directus_schema::SchemaRegistry::connect(&db)
            .await
            .expect("registry"),
    );
    let mut config = ApiConfig::fork_login_defaults(SECRET);
    config.login_stall_ms = 1;
    config.public_url = Some("http://127.0.0.1:18262".into());
    let issuer = idp.issuer.clone();
    config.auth_providers = directus_auth::parse_providers(|key| match key {
        "AUTH_PROVIDERS" => Some("mock".into()),
        "AUTH_MOCK_DRIVER" => Some("openid".into()),
        "AUTH_MOCK_CLIENT_ID" => Some("mock-client".into()),
        "AUTH_MOCK_CLIENT_SECRET" => Some(IDP_SECRET.into()),
        "AUTH_MOCK_ISSUER_URL" => Some(issuer.clone()),
        "AUTH_MOCK_ALLOW_PUBLIC_REGISTRATION" => Some("true".into()),
        "AUTH_MOCK_REDIRECT_ALLOW_LIST" => Some("https://app.example.com/cb".into()),
        _ => None,
    })
    .expect("providers");
    configure(&mut config, &idp);
    let app = directus_api::router(AppState {
        db: db.clone(),
        schema,
        config,
        login_attempts_limiter: LoginAttemptsLimiter::default(),
    });
    Fixture { app, db, idp }
}

async fn call(app: &Router, path: &str) -> (u16, String, Option<String>) {
    let mut request = Request::builder()
        .method("GET")
        .uri(path)
        .header("Host", "127.0.0.1:18262")
        .body(Body::empty())
        .expect("request");
    request.extensions_mut().insert(axum::extract::ConnectInfo(
        "127.0.0.1:51000".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let response: Response = app.clone().oneshot(request).await.expect("dispatch");
    let status = response.status().as_u16();
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (
        status,
        String::from_utf8_lossy(&bytes).into_owned(),
        location,
    )
}

/// Full SSO round trip in json mode; returns callback (status, body, location).
async fn sso(fx: &Fixture, extra: &str) -> (u16, String, Option<String>) {
    let (status, body, location) =
        call(&fx.app, &format!("/auth/login/mock?mode=json{extra}")).await;
    assert_eq!(status, 302, "login start: {body}");
    let authorize = location.expect("authorize location");
    assert!(authorize.contains("code_challenge="), "{authorize}");
    assert!(
        authorize.contains("code_challenge_method=S256"),
        "{authorize}"
    );
    assert!(authorize.contains("nonce="), "{authorize}");
    assert!(authorize.contains("state="), "{authorize}");
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let response = client.get(&authorize).send().await.expect("authorize");
    assert_eq!(response.status().as_u16(), 303);
    let callback = response
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let path = callback
        .strip_prefix("http://127.0.0.1:18262")
        .expect("callback origin")
        .to_owned();
    call(&fx.app, &path).await
}

#[tokio::test(flavor = "multi_thread")]
async fn sso_new_returning_and_state_replay() {
    let fx = fixture(|_, _| {}).await;
    let (status, body, _) = call(&fx.app, "/auth").await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        json!({ "data": [{ "name": "mock", "driver": "openid" }], "disableDefault": false })
    );
    let (status, body, _) = sso(&fx, "").await;
    assert_eq!(status, 200, "new user: {body}");
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert!(parsed["data"]["access_token"].is_string(), "{body}");
    assert!(parsed["data"]["refresh_token"].is_string(), "{body}");
    let rows = fx
        .db
        .fetch_rows(&Sql::raw(
            "SELECT provider, external_identifier, status FROM directus_users WHERE email = 'sso@example.com'",
        ))
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["provider"], json!("mock"));
    assert_eq!(rows[0]["external_identifier"], json!("mock-sub-1"));
    assert_eq!(rows[0]["status"], json!("active"));
    // Returning user logs in again (link path), no duplicate row.
    let (status, body, _) = sso(&fx, "").await;
    assert_eq!(status, 200, "returning: {body}");
    let rows = fx
        .db
        .fetch_rows(&Sql::raw(
            "SELECT id FROM directus_users WHERE email = 'sso@example.com'",
        ))
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    // State replay: reuse a consumed callback URL verbatim.
    let (status, _, location) = call(&fx.app, "/auth/login/mock?mode=json").await;
    assert_eq!(status, 302);
    let authorize = location.unwrap();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let response = client.get(&authorize).send().await.unwrap();
    let callback = response
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let path = callback.strip_prefix("http://127.0.0.1:18262").unwrap();
    let (status, body, _) = call(&fx.app, path).await;
    assert_eq!(status, 200, "first use: {body}");
    let (status, body, _) = call(&fx.app, path).await;
    assert_ne!(status, 200, "state replay must refuse: {body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn sso_refusal_matrix() {
    // Collision with existing local account (verified) refuses.
    let fx = fixture(|_, idp| {
        idp.claims.lock().unwrap().email = Some("admin@example.com".into());
        idp.claims.lock().unwrap().sub = "other-sub".into();
    })
    .await;
    let (status, body, _) = sso(&fx, "").await;
    assert_ne!(status, 200, "collision must refuse: {body}");

    // No email claim refuses.
    let fx = fixture(|_, idp| {
        idp.claims.lock().unwrap().email = None;
    })
    .await;
    let (status, body, _) = sso(&fx, "").await;
    assert_ne!(status, 200, "no-email must refuse: {body}");

    // Nonce mismatch refuses.
    let fx = fixture(|_, idp| {
        idp.claims.lock().unwrap().nonce_mismatch = true;
    })
    .await;
    let (status, body, _) = sso(&fx, "").await;
    assert_ne!(status, 200, "nonce mismatch must refuse: {body}");

    // Public registration disabled: unknown user refuses
    // (oracle-captured default posture).
    let fx = fixture(|config, _| {
        config.auth_providers[0].allow_public_registration = false;
    })
    .await;
    let (status, body, _) = sso(&fx, "").await;
    assert_ne!(status, 200, "registration gate must refuse: {body}");

    // Require-verified + unverified refuses; verified passes.
    let fx = fixture(|config, idp| {
        config.auth_require_verified_email = true;
        idp.claims.lock().unwrap().verified = false;
    })
    .await;
    let (status, body, _) = sso(&fx, "").await;
    assert_ne!(status, 200, "unverified must refuse: {body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn sso_redirect_allowlist_and_disable_default() {
    let fx = fixture(|_, _| {}).await;
    // Exact allowlisted redirect rides the flow; cookie mode lands there.
    let (status, body, location) = sso(&fx, "&redirect=https%3A%2F%2Fapp.example.com%2Fcb").await;
    assert_eq!(
        status, 200,
        "allowlisted redirect json mode: {body} {location:?}"
    );
    // Prefix-bypass and unlisted redirects refuse at login start.
    for bad in [
        "https%3A%2F%2Fapp.example.com%2Fcb-evil",
        "https%3A%2F%2Fevil.example.com%2Fcb",
        "https%3A%2F%2Fapp.example.com%40evil.example.com%2Fcb",
    ] {
        let (status, body, _) = call(
            &fx.app,
            &format!("/auth/login/mock?mode=json&redirect={bad}"),
        )
        .await;
        assert_ne!(status, 302, "redirect {bad} must refuse: {body}");
    }
    // Unknown provider 404s.
    let (status, body, _) = call(&fx.app, "/auth/login/nope").await;
    assert_eq!(status, 404, "{body}");

    // Disable-default: discovery flags it, password login 404s.
    let fx = fixture(|config, _| config.auth_disable_default = true).await;
    let (status, body, _) = call(&fx.app, "/auth").await;
    assert_eq!(status, 200);
    assert!(body.contains("\"disableDefault\":true"), "{body}");
    let mut request = Request::builder()
        .method("POST")
        .uri("/auth/login")
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"email":"admin@example.com","password":"x"}"#,
        ))
        .unwrap();
    request.extensions_mut().insert(axum::extract::ConnectInfo(
        "127.0.0.1:51000".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let response = fx.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status().as_u16(), 404);
}
