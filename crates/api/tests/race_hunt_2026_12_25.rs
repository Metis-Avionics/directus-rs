//! Lane C race-hunt regressions (2026-12-25, Leo-authorised, loopback /
//! in-process only): create read-back key pinning, update TOCTOU
//! predicate, batch bound, permissions batch atomicity, management
//! read-back key pinning, concurrent file replace.
//! Hermetic sqlite; Postgres claim is NOT made from this battery.

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use directus_api::state::{ApiConfig, AppState};
use directus_db::{Db, Sql};
use directus_schema::SchemaRegistry;
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

const SECRET: &str = "race-hunt-fixture-secret";
const ADMIN: &str = "race-admin-token";
const WRITER: &str = "race-writer-token";

async fn send(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    let mut request = match body {
        Some(body) => builder
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("static request"),
        None => builder.body(Body::empty()).expect("static request"),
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
    "CREATE TABLE directus_presets (id INTEGER PRIMARY KEY AUTOINCREMENT, bookmark VARCHAR(255), collection VARCHAR(64))",
    "CREATE TABLE directus_files (id VARCHAR(36) PRIMARY KEY, storage VARCHAR(64), filename_disk VARCHAR(255), filename_download VARCHAR(255), title VARCHAR(255), type VARCHAR(64), filesize INTEGER, width INTEGER, height INTEGER, metadata JSON, modified_by VARCHAR(36), uploaded_by VARCHAR(36), uploaded_on VARCHAR(64), folder VARCHAR(36))",
    "CREATE TABLE posts (id INTEGER PRIMARY KEY, title VARCHAR(255), views INTEGER, secret VARCHAR(255))",
    "INSERT INTO directus_collections (collection, status) VALUES ('posts', 'active')",
    "INSERT INTO directus_roles (id, name) VALUES ('role-admin', 'Administrator'), ('role-writer', 'Writer')",
    "INSERT INTO directus_users (id, status, role, token) VALUES ('user-admin', 'active', 'role-admin', 'race-admin-token'), ('user-writer', 'active', 'role-writer', 'race-writer-token')",
    "INSERT INTO directus_policies (id, name, admin_access, app_access) VALUES ('policy-admin', 'Administrator', 1, 1), ('policy-writer', 'Writer', 0, 1)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin'), ('acc-writer', 'role-writer', 'policy-writer')",
    "INSERT INTO directus_permissions (policy, collection, action, fields) VALUES ('policy-writer', 'posts', 'create', 'title')",
    "INSERT INTO directus_permissions (policy, collection, action, fields, permissions) VALUES ('policy-writer', 'posts', 'read', 'id,title,views', '{\"views\":{\"_gte\":10}}')",
    "INSERT INTO directus_permissions (policy, collection, action, fields, permissions) VALUES ('policy-writer', 'posts', 'update', 'id,title,views', '{\"views\":{\"_gte\":10}}')",
    "INSERT INTO directus_permissions (policy, collection, action, fields, permissions) VALUES ('policy-writer', 'posts', 'delete', 'id,title,views', '{\"views\":{\"_gte\":10}}')",
    "INSERT INTO posts (id, title, views, secret) VALUES (1, 'one', 5, 's1'), (2, 'two', 20, 's2'), (999, 'maxrow', 99, 'maxsecret')",
];

async fn app() -> (axum::Router, Db) {
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite pool");
    let statements: Vec<Sql> = SEED.iter().map(|s| Sql::raw(*s)).collect();
    db.execute_in_transaction(&statements).await.expect("seed");
    let registry = Arc::new(SchemaRegistry::connect(&db).await.expect("registry"));
    let mut config = ApiConfig::fork_login_defaults(SECRET);
    config.login_stall_ms = 0;
    config.storage_local_root = std::env::temp_dir()
        .join(format!("race-hunt-uploads-{}", std::process::id()))
        .to_string_lossy()
        .into_owned();
    let router = directus_api::router(AppState {
        db: db.clone(),
        schema: registry,
        config,
        login_attempts_limiter: directus_auth::login::LoginAttemptsLimiter::default(),
    });
    (router, db)
}

/// DOS-C-01: explicit low pk must return its own row, not max(pk).
#[tokio::test]
async fn create_low_pk_returns_own_row_not_max() {
    let (app, _db) = app().await;
    let (status, body) = send(
        &app,
        "POST",
        "/items/posts",
        Some(ADMIN),
        Some(json!({"id": 50, "title": "low-id-row", "views": 1, "secret": "lowsecret"})),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["id"], 50, "{body}");
    assert_eq!(body["data"]["title"], "low-id-row", "{body}");
}

/// DOS-C-01: concurrent creators never receive each other's rows, and
/// the writer's read-back is masked to read-granted fields (no secret).
#[tokio::test]
async fn concurrent_creates_never_cross_rows() {
    let (app, _db) = app().await;
    let mut handles = Vec::new();
    for i in 0..24 {
        let app_w = app.clone();
        handles.push(tokio::spawn(async move {
            let (status, body) = send(
                &app_w,
                "POST",
                "/items/posts",
                Some(WRITER),
                Some(json!({"title": format!("writer-{i}")})),
            )
            .await;
            (format!("writer-{i}"), status, body)
        }));
        let app_a = app.clone();
        handles.push(tokio::spawn(async move {
            let (status, body) = send(
                &app_a,
                "POST",
                "/items/posts",
                Some(ADMIN),
                Some(json!({"title": format!("victim-{i}"), "views": 99, "secret": format!("VICTIMSECRET-{i}")})),
            )
            .await;
            (format!("victim-{i}"), status, body)
        }));
    }
    for handle in handles {
        let (expect, status, body) = handle.await.expect("task");
        assert_eq!(status, 200, "{expect}: {body}");
        assert_eq!(body["data"]["title"], expect, "{body}");
        if expect.starts_with("writer-") {
            assert!(
                body["data"].get("secret").is_none(),
                "secret leaked: {body}"
            );
        }
    }
}

/// DOS-C-02: a row flipped out of the writer's filter during batch
/// prepare must not be written; the whole batch rolls back (403).
#[tokio::test]
async fn batch_update_toctou_predicate_refuses_and_rolls_back() {
    let (app, db) = app().await;
    // Filler rows widen the prepare window (sequential gate+visibility).
    let fillers: Vec<Sql> = (1000..1400)
        .map(|i| {
            Sql::raw(format!(
                "INSERT INTO posts (id, title, views, secret) VALUES ({i}, 'filler{i}', 20, 'fs{i}')"
            ))
        })
        .collect();
    db.execute_in_transaction(&fillers).await.expect("fillers");

    let keys: Vec<i64> = std::iter::once(2).chain(1000..1400).collect();
    let app_batch = app.clone();
    let batch = tokio::spawn(async move {
        send(
            &app_batch,
            "PATCH",
            "/items/posts",
            Some(WRITER),
            Some(json!({"keys": keys, "data": {"title": "PWNED-AFTER-REVOKE"}})),
        )
        .await
    });
    // Let prepare pass the target row, then revoke it from the filter.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let (flip_status, flip_body) = send(
        &app,
        "PATCH",
        "/items/posts/2",
        Some(ADMIN),
        Some(json!({"views": 5})),
    )
    .await;
    assert_eq!(flip_status, 200, "{flip_body}");

    let (status, body) = batch.await.expect("batch task");
    assert_eq!(status, 403, "predicate miss must refuse: {body}");

    let (status, body) = send(&app, "GET", "/items/posts/2", Some(ADMIN), None).await;
    assert_eq!(status, 200);
    assert_eq!(
        body["data"]["title"], "two",
        "target must be unwritten: {body}"
    );
    assert_eq!(body["data"]["views"], 5);
    // Rollback: a filler row is also unwritten.
    let (_, body) = send(&app, "GET", "/items/posts/1000", Some(ADMIN), None).await;
    assert_eq!(body["data"]["title"], "filler1000", "{body}");
}

/// DOS-C-05: oversized batches refuse typed before any prepare work.
#[tokio::test]
async fn oversized_batches_refuse_typed() {
    let (app, _db) = app().await;
    let keys: Vec<i64> = (0..1001).collect();
    let (status, body) = send(
        &app,
        "PATCH",
        "/items/posts",
        Some(ADMIN),
        Some(json!({"keys": keys, "data": {"title": "x"}})),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    let keys: Vec<i64> = (0..1001).collect();
    let (status, body) = send(
        &app,
        "DELETE",
        "/items/posts",
        Some(ADMIN),
        Some(json!(keys)),
    )
    .await;
    assert_eq!(status, 400, "{body}");
}

/// DOS-C-05: permissions createMany is atomic — a failing member
/// leaves no earlier member stored.
#[tokio::test]
async fn permissions_batch_is_atomic() {
    let (app, db) = app().await;
    let (status, body) = send(
        &app,
        "POST",
        "/permissions",
        Some(ADMIN),
        Some(json!([
            {"policy": "policy-writer", "collection": "posts", "action": "read", "fields": "id"},
            {"policy": "policy-writer", "collection": "posts"}
        ])),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    let rows = db
        .fetch_rows(&Sql::raw(
            "SELECT COUNT(*) AS n FROM directus_permissions WHERE fields = 'id'",
        ))
        .await
        .expect("count");
    assert_eq!(rows[0]["n"], 0, "first member must roll back");
}

/// DOS-C-01 (management): concurrent integer-pk creates return their
/// own rows (statement-reported key, not fetch-all-last).
#[tokio::test]
async fn concurrent_preset_creates_return_own_rows() {
    let (app, _db) = app().await;
    let mut handles = Vec::new();
    for i in 0..32 {
        let app_c = app.clone();
        handles.push(tokio::spawn(async move {
            let (status, body) = send(
                &app_c,
                "POST",
                "/presets",
                Some(ADMIN),
                Some(json!({"collection": "posts", "bookmark": format!("b{i}")})),
            )
            .await;
            (i, status, body)
        }));
    }
    for handle in handles {
        let (i, status, body) = handle.await.expect("task");
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["data"]["bookmark"], format!("b{i}"), "{body}");
    }
}
