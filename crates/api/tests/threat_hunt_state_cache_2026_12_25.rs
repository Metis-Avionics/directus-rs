//! Threat-hunt lane B (2026-12-25): state growth + cache poisoning
//! regressions. Each test names its DOS-B corpus case; controls pin
//! anon / plain non-admin refusal alongside the app/admin paths.

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use directus_api::state::{ApiConfig, AppState};
use directus_db::{Db, Sql};
use directus_schema::SchemaRegistry;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use tower::ServiceExt;

const SECRET: &str = "lane-b-fixture-secret";
const ADMIN_TOKEN: &str = "lane-b-admin-token";
const APP_TOKEN: &str = "lane-b-app-token";
const PLAIN_TOKEN: &str = "lane-b-plain-token";
const FORK_DB_HASH: &str = "$argon2id$v=19$m=65536,t=3,p=4$ojwMRJIkdLXyQGhldRlprQ$AlfhZVlMUzbuHEcFJtN6FhfQBXqcDlXWz7CrrmYspYY";

struct Fixture {
    app: axum::Router,
    db: Db,
    root: PathBuf,
}

const SEED: &[&str] = &[
    "CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, singleton BOOLEAN DEFAULT 0, accountability VARCHAR(255), sort_field VARCHAR(64), status VARCHAR(100), note TEXT)",
    "CREATE TABLE directus_fields (id INTEGER PRIMARY KEY AUTOINCREMENT, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(64), searchable BOOLEAN DEFAULT 1)",
    "CREATE TABLE directus_relations (id INTEGER PRIMARY KEY AUTOINCREMENT, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64))",
    "CREATE TABLE directus_users (id VARCHAR(36) PRIMARY KEY, first_name VARCHAR(50), last_name VARCHAR(50), email VARCHAR(128), password VARCHAR(255), status VARCHAR(255), role VARCHAR(36), token VARCHAR(255), last_access INTEGER, provider VARCHAR(128) DEFAULT 'default', external_identifier VARCHAR(255), auth_data JSON, tfa_secret VARCHAR(255))",
    "CREATE TABLE directus_roles (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), parent VARCHAR(36))",
    "CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, name VARCHAR(100), ip_access TEXT, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0)",
    "CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36))",
    "CREATE TABLE directus_sessions (token VARCHAR(64) PRIMARY KEY, user VARCHAR(36), expires INTEGER NOT NULL, ip VARCHAR(255), user_agent TEXT, origin VARCHAR(255) NULL, share VARCHAR(36), next_token VARCHAR(64) NULL, oauth_client VARCHAR(255) NULL)",
    "CREATE TABLE directus_shares (id VARCHAR(36) PRIMARY KEY, date_start INTEGER, date_end INTEGER)",
    "CREATE TABLE directus_settings (id INTEGER PRIMARY KEY AUTOINCREMENT, project_name VARCHAR(100) DEFAULT 'Directus', auth_login_attempts INTEGER DEFAULT 25, ai_openai_api_key VARCHAR(255), ai_openai_compatible_headers TEXT, license_key VARCHAR(255), license_token VARCHAR(255))",
    "CREATE TABLE directus_activity (id INTEGER PRIMARY KEY AUTOINCREMENT, action VARCHAR(45) NOT NULL, user VARCHAR(36), timestamp INTEGER, ip VARCHAR(50), user_agent TEXT, collection VARCHAR(64), item VARCHAR(255), origin VARCHAR(255))",
    "CREATE TABLE directus_permissions (id INTEGER PRIMARY KEY AUTOINCREMENT, policy VARCHAR(36) NOT NULL, collection VARCHAR(64) NOT NULL, action VARCHAR(255) NOT NULL, fields TEXT, permissions JSON, validation JSON)",
    "CREATE TABLE directus_files (id VARCHAR(36) PRIMARY KEY, storage VARCHAR(64), filename_disk VARCHAR(255), filename_download VARCHAR(255), title VARCHAR(255), type VARCHAR(255), folder VARCHAR(36), uploaded_by VARCHAR(36), uploaded_on VARCHAR(64), modified_by VARCHAR(36), modified_on VARCHAR(64), charset VARCHAR(64), filesize INTEGER, width INTEGER, height INTEGER, duration INTEGER, embed VARCHAR(255), description TEXT, location VARCHAR(255), tags JSON, metadata JSON)",
    "CREATE TABLE posts (id INTEGER PRIMARY KEY, title VARCHAR(255))",
];

async fn fixture(name: &str) -> Fixture {
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite");
    let mut statements: Vec<Sql> = SEED.iter().map(|s| Sql::raw(*s)).collect();
    for row in [
        "INSERT INTO directus_collections (collection, status) VALUES ('posts', 'active')",
        "INSERT INTO directus_roles (id, name) VALUES ('role-admin', 'Administrator'), ('role-app', 'App'), ('role-plain', 'Plain')",
        "INSERT INTO directus_policies (id, name, admin_access, app_access) VALUES ('policy-admin', 'Admin', 1, 1), ('policy-app', 'App', 0, 1), ('policy-plain', 'Plain', 0, 0)",
        "INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin'), ('acc-app', 'role-app', 'policy-app'), ('acc-plain', 'role-plain', 'policy-plain')",
        "INSERT INTO directus_settings (auth_login_attempts, ai_openai_api_key, ai_openai_compatible_headers, license_key, license_token) VALUES (25, 'canary-key', '{\"Authorization\":\"canary-hdr\"}', 'canary-lic', 'canary-tok')",
        "INSERT INTO posts (id, title) VALUES (1, 'one')",
    ] {
        statements.push(Sql::raw(row));
    }
    statements.push(Sql::raw(format!(
        "INSERT INTO directus_users (id, email, password, status, role, token, provider) VALUES \
         ('user-admin', 'admin@example.com', '{FORK_DB_HASH}', 'active', 'role-admin', '{ADMIN_TOKEN}', 'default'), \
         ('user-app', 'app@example.com', '{FORK_DB_HASH}', 'active', 'role-app', '{APP_TOKEN}', 'default'), \
         ('user-plain', 'plain@example.com', '{FORK_DB_HASH}', 'active', 'role-plain', '{PLAIN_TOKEN}', 'default'), \
         ('user-victim', 'victim@example.com', '{FORK_DB_HASH}', 'active', 'role-admin', NULL, 'default')"
    )));
    db.execute_in_transaction(&statements).await.expect("seed");
    let registry = Arc::new(SchemaRegistry::connect(&db).await.expect("registry"));
    let root = std::env::temp_dir().join(format!(
        "lane-b-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let mut config = ApiConfig::fork_login_defaults(SECRET);
    config.login_stall_ms = 1;
    config.storage_local_root = root.to_string_lossy().into_owned();
    let app = directus_api::router(AppState {
        db: db.clone(),
        schema: registry,
        config,
        login_attempts_limiter: directus_auth::login::LoginAttemptsLimiter::default(),
    });
    Fixture { app, db, root }
}

async fn send_raw(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> (u16, Vec<u8>, Vec<(String, String)>) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    if let Some(ct) = content_type {
        builder = builder.header("Content-Type", ct);
    }
    let mut request = builder.body(Body::from(body)).expect("request");
    request.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:51000"
            .parse::<std::net::SocketAddr>()
            .expect("loopback"),
    ));
    let response = app.clone().oneshot(request).await.expect("dispatch");
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or_default().to_owned()))
        .collect();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (status, bytes.to_vec(), headers)
}

async fn send_json(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    let (status, bytes, _) = send_raw(
        app,
        method,
        path,
        token,
        Some("application/json"),
        body.map(|b| b.to_string().into_bytes()).unwrap_or_default(),
    )
    .await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn multipart(filename: &str, content_type: &str, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(
        format!(
            "--BOUND\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {content_type}\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend(data);
    body.extend(b"\r\n--BOUND--\r\n");
    body
}

fn disk_stats(root: &PathBuf) -> (usize, u64) {
    let mut count = 0;
    let mut bytes = 0;
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            count += 1;
            bytes += entry.metadata().map(|m| m.len()).unwrap_or(0);
        }
    }
    (count, bytes)
}

/// DOS-B-01: multipart replacement must not orphan the previous blob.
/// A non-admin app user varying the extension each PATCH previously
/// leaked one full-size file per replacement (row count stayed 1,
/// DELETE removed only the current name). Controls: anon/plain 403.
#[tokio::test]
async fn dos_b01_file_replacement_does_not_orphan_blobs() {
    let fx = fixture("orphan").await;
    let payload = vec![b'x'; 10_000];
    for token in [None, Some(PLAIN_TOKEN)] {
        let (status, _, _) = send_raw(
            &fx.app,
            "POST",
            "/files",
            token,
            Some("multipart/form-data; boundary=BOUND"),
            multipart("a.txt", "text/plain", &payload),
        )
        .await;
        assert_eq!(status, 403, "anon/plain upload refused");
    }
    let (status, body, _) = send_raw(
        &fx.app,
        "POST",
        "/files",
        Some(APP_TOKEN),
        Some("multipart/form-data; boundary=BOUND"),
        multipart("a.e0", "text/plain", &payload),
    )
    .await;
    assert_eq!(
        status,
        200,
        "app upload: {}",
        String::from_utf8_lossy(&body)
    );
    let created: Value = serde_json::from_slice(&body).expect("json");
    let id = created["data"]["id"].as_str().expect("id").to_owned();
    for i in 1..=20 {
        let (status, body, _) = send_raw(
            &fx.app,
            "PATCH",
            &format!("/files/{id}"),
            Some(APP_TOKEN),
            Some("multipart/form-data; boundary=BOUND"),
            multipart(&format!("a.e{i}"), "text/plain", &payload),
        )
        .await;
        assert_eq!(
            status,
            200,
            "replace {i}: {}",
            String::from_utf8_lossy(&body)
        );
    }
    let (count, bytes) = disk_stats(&fx.root);
    assert_eq!(count, 1, "one live blob, no orphans (bytes={bytes})");
    assert!(bytes <= 10_000, "disk bytes bounded by live blob: {bytes}");
    let (status, body, _) = send_raw(
        &fx.app,
        "GET",
        &format!("/assets/{id}"),
        Some(APP_TOKEN),
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body.len(), 10_000);
    let _ = std::fs::remove_dir_all(&fx.root);
}

/// DOS-B-02: asset transform output/input pixel caps. A tiny stored
/// image must not upscale to tens of megapixels per request.
#[tokio::test]
async fn dos_b02_asset_transform_pixel_caps() {
    let fx = fixture("transform").await;
    let img = image::RgbaImage::from_pixel(8, 4, image::Rgba([255, 0, 0, 255]));
    let mut png = std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageRgba8(img)
        .write_to(&mut png, image::ImageFormat::Png)
        .expect("png");
    let (status, body, _) = send_raw(
        &fx.app,
        "POST",
        "/files",
        Some(APP_TOKEN),
        Some("multipart/form-data; boundary=BOUND"),
        multipart("dot.png", "image/png", &png.into_inner()),
    )
    .await;
    assert_eq!(status, 200, "upload: {}", String::from_utf8_lossy(&body));
    let created: Value = serde_json::from_slice(&body).expect("json");
    let id = created["data"]["id"].as_str().expect("id").to_owned();
    let (status, _, _) = send_raw(
        &fx.app,
        "GET",
        &format!("/assets/{id}?width=4"),
        Some(APP_TOKEN),
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, 200, "modest transform");
    for query in [
        "width=6000&height=6000&fit=cover",
        "width=10000&height=10000&fit=outside",
        "width=10000&height=10000",
    ] {
        let (status, body, _) = send_raw(
            &fx.app,
            "GET",
            &format!("/assets/{id}?{query}"),
            Some(APP_TOKEN),
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(
            status,
            400,
            "upscale refused ({query}): {} bytes",
            body.len()
        );
    }
    let _ = std::fs::remove_dir_all(&fx.root);
}

/// DOS-B-03: management list reads are bounded. `GET /activity`
/// previously returned the whole table to any app user.
#[tokio::test]
async fn dos_b03_management_list_reads_bounded() {
    let fx = fixture("activity").await;
    let mut statements = Vec::new();
    for i in 0..1500 {
        statements.push(Sql::raw(format!(
            "INSERT INTO directus_activity (action, user, timestamp, collection, item) VALUES ('login', 'user-app', {i}, 'directus_users', 'user-app')"
        )));
    }
    fx.db
        .execute_in_transaction(&statements)
        .await
        .expect("seed activity");
    for token in [None, Some(PLAIN_TOKEN)] {
        let (status, _) = send_json(&fx.app, "GET", "/activity", token, None).await;
        assert_eq!(status, 403, "anon/plain activity refused");
    }
    // Reconciled: defensive line made activity admin-only (THC),
    // stricter than lane B's app-capped read. App refuses; admin
    // control still serves, capped.
    let (status, _) = send_json(&fx.app, "GET", "/activity", Some(APP_TOKEN), None).await;
    assert_eq!(status, 403, "app activity admin-only after reconciliation");
    let (status, body) = send_json(&fx.app, "GET", "/activity", Some(ADMIN_TOKEN), None).await;
    assert_eq!(status, 200);
    let rows = body["data"].as_array().expect("rows").len();
    assert!(rows <= 1000, "list read capped, got {rows}");
    assert!(rows > 0, "control: rows still served");
}

/// DOS-B-04: authenticated API responses must not be shared-cacheable.
#[tokio::test]
async fn dos_b04_authenticated_responses_not_shared_cacheable() {
    let fx = fixture("cachehdr").await;
    let (status, _, headers) =
        send_raw(&fx.app, "GET", "/files", Some(APP_TOKEN), None, Vec::new()).await;
    assert_eq!(status, 200);
    let get = |name: &str| {
        headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .collect::<Vec<_>>()
            .join(",")
            .to_ascii_lowercase()
    };
    let cache_control = get("cache-control");
    assert!(
        cache_control.contains("private") || cache_control.contains("no-store"),
        "Cache-Control must forbid shared storage, got {cache_control:?}"
    );
    let vary = get("vary");
    assert!(
        vary.contains("authorization") && vary.contains("cookie"),
        "Vary must name credential headers, got {vary:?}"
    );
}

/// DOS-B-05: identity-cache invalidation covers every privilege
/// mutation path, not just exact `/permissions`/`/policies`.
#[tokio::test]
async fn dos_b05_demotion_invalidates_identity_cache_immediately() {
    let fx = fixture("demote").await;
    let (status, body) = send_json(
        &fx.app,
        "POST",
        "/auth/login",
        None,
        Some(json!({"email": "victim@example.com", "password": "directusrspass"})),
    )
    .await;
    assert_eq!(status, 200, "victim login: {body}");
    let victim_token = body["data"]["access_token"]
        .as_str()
        .expect("access token")
        .to_owned();
    let (status, body) =
        send_json(&fx.app, "GET", "/server/health", Some(&victim_token), None).await;
    assert_eq!(status, 200);
    assert!(
        body.get("releaseId").is_some(),
        "admin health detail pre-demotion: {body}"
    );
    let (status, body) = send_json(
        &fx.app,
        "PATCH",
        "/users/user-victim",
        Some(ADMIN_TOKEN),
        Some(json!({"role": "role-plain"})),
    )
    .await;
    assert_eq!(status, 200, "demote: {body}");
    let (status, body) =
        send_json(&fx.app, "GET", "/server/health", Some(&victim_token), None).await;
    assert_eq!(status, 200);
    assert!(
        body.get("releaseId").is_none(),
        "stale admin identity served after demotion: {body}"
    );
}

/// DOS-B-06: sessions per user are capped. Seeded live sessions
/// plus one real login must prune to the ceiling (the login path
/// is the prune trigger; seeding avoids 37 argon2 verifies).
#[tokio::test]
async fn dos_b06_sessions_per_user_capped() {
    let fx = fixture("sessions").await;
    let far_future = 4_102_444_800_000_i64; // 2100-01-01 ms
    let mut statements = Vec::new();
    for i in 0..35 {
        statements.push(Sql::raw(format!(
            "INSERT INTO directus_sessions (token, user, expires) VALUES ('seed-token-{i}', 'user-app', {})",
            far_future + i
        )));
    }
    fx.db
        .execute_in_transaction(&statements)
        .await
        .expect("seed sessions");
    let (status, body) = send_json(
        &fx.app,
        "POST",
        "/auth/login",
        None,
        Some(json!({"email": "app@example.com", "password": "directusrspass"})),
    )
    .await;
    assert_eq!(status, 200, "login: {body}");
    let rows = fx
        .db
        .fetch_rows(&Sql::raw(
            "SELECT COUNT(*) AS n FROM directus_sessions WHERE user = 'user-app'",
        ))
        .await
        .expect("count sessions");
    let n = rows[0]["n"].as_i64().expect("count");
    assert!(n <= 32, "sessions capped per user, got {n}");
    assert!(n > 0, "control: live sessions remain");
}

/// NODECVE-02/03 reconciled: settings credentials never serve;
/// headers hidden from app (GHSA-r9xq-xp38-j4j3 shape), admin
/// control keeps headers, plain/anon refused.
#[tokio::test]
async fn settings_masking_app_admin_controls() {
    let fx = fixture("settings-mask").await;
    for token in [None, Some(PLAIN_TOKEN)] {
        let (status, _) = send_json(&fx.app, "GET", "/settings", token, None).await;
        assert_eq!(status, 403, "anon/plain settings refused");
    }
    let (status, body) = send_json(&fx.app, "GET", "/settings", Some(APP_TOKEN), None).await;
    assert_eq!(status, 200, "app settings read control");
    let text = body.to_string();
    assert!(!text.contains("canary"), "app settings leak: {text}");
    assert_eq!(body["data"]["project_name"], "Directus");
    let (status, body) = send_json(&fx.app, "GET", "/settings", Some(ADMIN_TOKEN), None).await;
    assert_eq!(status, 200, "admin settings read control");
    let text = body.to_string();
    assert!(!text.contains("canary-key") && !text.contains("canary-lic"));
    assert!(
        !text.contains("canary-tok"),
        "admin credential leak: {text}"
    );
    assert!(text.contains("canary-hdr"), "admin keeps own headers");
}
