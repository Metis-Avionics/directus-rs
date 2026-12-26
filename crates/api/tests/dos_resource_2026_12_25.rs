//! Lane A DoS/resource regressions (2026-12-25): query complexity and
//! limit caps, batch caps, explicit body limits with pre-body upload
//! authorisation, and the bounded serve loop's header timeout.
//! Hermetic sqlite, in-process dispatch (plus one loopback socket
//! test for slowloris). Each case failed on the base tip 6ebadd9
//! (unbounded 200 / 503-from-DB / 413-on-legit-upload / held socket).

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use directus_api::state::{ApiConfig, AppState};
use directus_db::{Db, Sql};
use directus_schema::SchemaRegistry;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::sync::Arc;
use tower::ServiceExt;

const SECRET: &str = "dos-lane-a-fixture-secret";
const ADMIN: &str = "dos-admin-token";
const WRITER: &str = "dos-writer-token";

const SEED: &[&str] = &[
    "CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, singleton BOOLEAN DEFAULT 0, accountability VARCHAR(255), sort_field VARCHAR(64), status VARCHAR(100), note TEXT)",
    "CREATE TABLE directus_fields (id INTEGER PRIMARY KEY AUTOINCREMENT, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(64), searchable BOOLEAN DEFAULT 1)",
    "CREATE TABLE directus_relations (id INTEGER PRIMARY KEY AUTOINCREMENT, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64))",
    "CREATE TABLE directus_roles (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), parent VARCHAR(36))",
    "CREATE TABLE directus_users (id VARCHAR(36) PRIMARY KEY, status VARCHAR(255), role VARCHAR(36), token VARCHAR(255))",
    "CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, name VARCHAR(100), ip_access TEXT, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0)",
    "CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36))",
    "CREATE TABLE directus_sessions (token VARCHAR(255) PRIMARY KEY, user VARCHAR(36), expires INTEGER, ip VARCHAR(64), user_agent VARCHAR(255), share VARCHAR(36), origin VARCHAR(255), next_token VARCHAR(255), oauth_client VARCHAR(64))",
    "CREATE TABLE directus_permissions (id INTEGER PRIMARY KEY AUTOINCREMENT, policy VARCHAR(36) NOT NULL, collection VARCHAR(64) NOT NULL, action VARCHAR(255) NOT NULL, fields TEXT, permissions JSON, validation JSON)",
    "CREATE TABLE directus_files (id VARCHAR(36) PRIMARY KEY, storage VARCHAR(64), filename_disk VARCHAR(255), filename_download VARCHAR(255), title VARCHAR(255), type VARCHAR(128), filesize INTEGER, width INTEGER, height INTEGER, metadata JSON, uploaded_by VARCHAR(36), uploaded_on VARCHAR(64), modified_by VARCHAR(36))",
    "CREATE TABLE posts (id INTEGER PRIMARY KEY, title VARCHAR(255), views INTEGER)",
    "INSERT INTO directus_collections (collection, status) VALUES ('posts', 'active'), ('directus_files', 'active')",
    "INSERT INTO directus_roles (id, name) VALUES ('role-admin', 'Administrator'), ('role-writer', 'Writer')",
    "INSERT INTO directus_users (id, status, role, token) VALUES ('user-admin', 'active', 'role-admin', 'dos-admin-token'), ('user-writer', 'active', 'role-writer', 'dos-writer-token')",
    "INSERT INTO directus_policies (id, name, admin_access, app_access) VALUES ('policy-admin', 'Administrator', 1, 1), ('policy-writer', 'Writer', 0, 0)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin'), ('acc-writer', 'role-writer', 'policy-writer')",
    "INSERT INTO directus_permissions (policy, collection, action, fields) VALUES ('policy-writer', 'posts', 'read', 'id,title,views'), ('policy-writer', 'posts', 'update', 'id,title,views'), ('policy-writer', 'posts', 'delete', 'id,title,views')",
    "INSERT INTO posts (id, title, views) VALUES (1, 'one', 10), (2, 'two', 20), (3, 'three', 30), (4, 'four', 40), (5, 'five', 50)",
];

async fn app() -> axum::Router {
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite pool");
    let statements: Vec<Sql> = SEED.iter().map(|s| Sql::raw(*s)).collect();
    db.execute_in_transaction(&statements).await.expect("seed");
    let registry = Arc::new(SchemaRegistry::connect(&db).await.expect("registry"));
    let mut config = ApiConfig::fork_login_defaults(SECRET);
    config.login_stall_ms = 0;
    config.storage_local_root = std::env::temp_dir()
        .join("dos-lane-a-uploads")
        .to_string_lossy()
        .into_owned();
    directus_api::router(AppState {
        db,
        schema: registry,
        config,
        login_attempts_limiter: directus_auth::login::LoginAttemptsLimiter::default(),
    })
}

async fn send(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Vec<u8>>,
    content_type: &str,
) -> (u16, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    let mut request = match body {
        Some(body) => builder
            .header("Content-Type", content_type)
            .body(Body::from(body))
            .expect("request"),
        None => builder.body(Body::empty()).expect("request"),
    };
    request.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:51002"
            .parse::<std::net::SocketAddr>()
            .expect("loopback peer"),
    ));
    let response = app.clone().oneshot(request).await.expect("dispatch");
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn limit_and_complexity_caps_refuse_typed() {
    let app = app().await;
    for path in [
        "/items/posts?fields=id&limit=-1",
        "/items/posts?fields=id&limit=10001",
    ] {
        let (status, _) = send(&app, "GET", path, Some(ADMIN), None, "").await;
        assert_eq!(status, 400, "{path}");
    }
    // Filter breadth: typed 400, never a DB expression-tree 503.
    let branches: Vec<Value> = (0..1000).map(|i| json!({"views": {"_eq": i}})).collect();
    let filter = json!({"_or": branches}).to_string();
    let encoded: String = filter
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect();
    let (status, _) = send(
        &app,
        "GET",
        &format!("/items/posts?fields=id&limit=1&filter={encoded}"),
        Some(ADMIN),
        None,
        "",
    )
    .await;
    assert_eq!(status, 400, "filter breadth");
    // Sort breadth.
    let sort = vec!["views"; 100].join(",");
    let (status, _) = send(
        &app,
        "GET",
        &format!("/items/posts?fields=id&limit=1&sort={sort}"),
        Some(ADMIN),
        None,
        "",
    )
    .await;
    assert_eq!(status, 400, "sort breadth");
    // Aggregate/groupBy honours limit.
    let (status, body) = send(
        &app,
        "GET",
        "/items/posts?aggregate[count]=id&groupBy=views&limit=2",
        Some(ADMIN),
        None,
        "",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"].as_array().expect("rows").len(), 2);
}

#[tokio::test]
async fn batch_caps_refuse_before_per_key_work() {
    let app = app().await;
    let keys: Vec<i64> = (0..1001).collect();
    let (status, _) = send(
        &app,
        "PATCH",
        "/items/posts",
        Some(WRITER),
        Some(
            json!({"keys": keys, "data": {"title": "x"}})
                .to_string()
                .into_bytes(),
        ),
        "application/json",
    )
    .await;
    assert_eq!(status, 400, "patch batch cap");
    let keys: Vec<i64> = (0..1001).collect();
    let (status, _) = send(
        &app,
        "DELETE",
        "/items/posts",
        Some(WRITER),
        Some(json!({"keys": keys}).to_string().into_bytes()),
        "application/json",
    )
    .await;
    assert_eq!(status, 400, "delete batch cap");
}

#[tokio::test]
async fn body_limits_and_pre_body_upload_gate() {
    let app = app().await;
    // JSON body over the explicit 2 MiB cap: 413.
    let big = format!(
        "{{\"email\":\"a@b.com\",\"password\":\"{}\"}}",
        "x".repeat(3 * 1024 * 1024)
    );
    let (status, _) = send(
        &app,
        "POST",
        "/auth/login",
        None,
        Some(big.into_bytes()),
        "application/json",
    )
    .await;
    assert_eq!(status, 413, "json body cap");

    // Multipart 3 MiB: anon refused 403 BEFORE body buffering
    // (pre-body gate); admin upload within the configured cap works
    // (previously the implicit extractor cap 413'd it).
    let payload = vec![b'A'; 3 * 1024 * 1024];
    let mut mp = Vec::new();
    mp.extend(b"--BOUND\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\n");
    mp.extend(&payload);
    mp.extend(b"\r\n--BOUND--\r\n");
    let (status, _) = send(
        &app,
        "POST",
        "/files",
        None,
        Some(mp.clone()),
        "multipart/form-data; boundary=BOUND",
    )
    .await;
    assert_eq!(status, 403, "anon upload pre-body gate");
    let (status, body) = send(
        &app,
        "POST",
        "/files",
        Some(ADMIN),
        Some(mp),
        "multipart/form-data; boundary=BOUND",
    )
    .await;
    assert_eq!(status, 200, "admin 3MiB upload within cap: {body}");
}

/// Slowloris: a partial-header connection is closed by the header
/// timeout, and the server keeps serving afterwards (server-side
/// completion/recovery, not just client timeout).
#[tokio::test]
async fn slowloris_header_timeout_and_recovery() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let app = axum::Router::new().route("/server/ping", axum::routing::get(|| async { "pong" }));
    let server = tokio::spawn(directus_api::server::serve_with_limits(
        listener,
        app,
        std::time::Duration::from_millis(300),
        16,
    ));

    let closed = tokio::task::spawn_blocking(move || {
        let mut sock = std::net::TcpStream::connect(addr).expect("connect");
        sock.write_all(b"GET /server/ping HTTP/1.1\r\nHost: x\r\nX-Slow: ")
            .expect("write partial headers");
        sock.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("timeout");
        let start = std::time::Instant::now();
        let mut buf = [0u8; 1024];
        loop {
            match sock.read(&mut buf) {
                Ok(0) => break true,
                Ok(_) => continue,
                Err(_) => break start.elapsed() < std::time::Duration::from_secs(5),
            }
        }
    })
    .await
    .expect("join");
    assert!(closed, "partial-header connection must be closed");

    // Recovery: a normal request still completes.
    let pong = tokio::task::spawn_blocking(move || {
        let mut sock = std::net::TcpStream::connect(addr).expect("connect");
        sock.write_all(b"GET /server/ping HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .expect("write");
        let mut text = String::new();
        sock.read_to_string(&mut text).expect("read");
        text
    })
    .await
    .expect("join");
    assert!(pong.contains("pong"), "recovery ping: {pong}");
    server.abort();
}
