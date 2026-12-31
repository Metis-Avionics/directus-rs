//! Item update/delete rung regressions (2026-12-25, Leo-authorised):
//! PATCH/DELETE one + batch parity slice with privilege matrix,
//! permission-row filter visibility, validation filters, writer gate
//! admission, and batch atomicity (refused batch writes nothing).
//! Hermetic sqlite; Postgres proof rides the pack differential.

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use directus_api::state::{ApiConfig, AppState};
use directus_db::{Db, Sql};
use directus_schema::SchemaRegistry;
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

const SECRET: &str = "item-update-delete-fixture-secret";
const ADMIN: &str = "iud-admin-token";
const WRITER: &str = "iud-writer-token";
const READER: &str = "iud-reader-token";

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
        "127.0.0.1:51001"
            .parse::<std::net::SocketAddr>()
            .expect("loopback peer"),
    ));
    let response = app.clone().oneshot(request).await.expect("dispatch");
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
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
    "CREATE TABLE posts (id INTEGER PRIMARY KEY, title VARCHAR(255), views INTEGER, secret VARCHAR(255))",
    "INSERT INTO directus_collections (collection, status) VALUES ('posts', 'active')",
    "INSERT INTO directus_roles (id, name) VALUES ('role-admin', 'Administrator'), ('role-writer', 'Writer'), ('role-reader', 'Reader')",
    "INSERT INTO directus_users (id, status, role, token) VALUES ('user-admin', 'active', 'role-admin', 'iud-admin-token'), ('user-writer', 'active', 'role-writer', 'iud-writer-token'), ('user-reader', 'active', 'role-reader', 'iud-reader-token')",
    "INSERT INTO directus_policies (id, name, admin_access, app_access) VALUES ('policy-admin', 'Administrator', 1, 1), ('policy-writer', 'Writer', 0, 1), ('policy-reader', 'Reader', 0, 1)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin'), ('acc-writer', 'role-writer', 'policy-writer'), ('acc-reader', 'role-reader', 'policy-reader')",
    // Writer: read/update/delete posts, fields id,title,views (NOT secret),
    // row filter views >= 10, validation title _nempty on update.
    "INSERT INTO directus_permissions (policy, collection, action, fields, permissions, validation) VALUES ('policy-writer', 'posts', 'read', 'id,title,views', '{\"views\":{\"_gte\":10}}', NULL)",
    "INSERT INTO directus_permissions (policy, collection, action, fields, permissions, validation) VALUES ('policy-writer', 'posts', 'update', 'id,title,views', '{\"views\":{\"_gte\":10}}', '{\"title\":{\"_nempty\":true}}')",
    "INSERT INTO directus_permissions (policy, collection, action, fields, permissions, validation) VALUES ('policy-writer', 'posts', 'delete', 'id,title,views', '{\"views\":{\"_gte\":10}}', NULL)",
    // Reader: read only.
    "INSERT INTO directus_permissions (policy, collection, action, fields) VALUES ('policy-reader', 'posts', 'read', 'id,title,views')",
    "INSERT INTO posts (id, title, views, secret) VALUES (1, 'one', 5, 's1'), (2, 'two', 20, 's2'), (3, 'three', 30, 's3'), (4, 'four', 40, 's4')",
];

async fn app() -> axum::Router {
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite pool");
    let statements: Vec<Sql> = SEED.iter().map(|s| Sql::raw(*s)).collect();
    db.execute_in_transaction(&statements).await.expect("seed");
    let registry = Arc::new(SchemaRegistry::connect(&db).await.expect("registry"));
    let mut config = ApiConfig::fork_login_defaults(SECRET);
    config.login_stall_ms = 30;
    directus_api::router(AppState {
        db,
        schema: registry,
        config,
        login_attempts_limiter: directus_auth::login::LoginAttemptsLimiter::default(),
    })
}

#[tokio::test]
async fn patch_one_privilege_matrix_and_row_filter() {
    let app = app().await;

    // Admin updates any row, read-back envelope.
    let (status, body) = send(
        &app,
        "PATCH",
        "/items/posts/1",
        Some(ADMIN),
        Some(json!({"title": "one-updated"})),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["title"], "one-updated");
    assert_eq!(body["data"]["id"], 1);

    // Writer updates a granted row (views >= 10).
    let (status, body) = send(
        &app,
        "PATCH",
        "/items/posts/2",
        Some(WRITER),
        Some(json!({"title": "two-updated"})),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["title"], "two-updated");
    // Read-back masked to read-granted fields: secret never leaks.
    assert!(body["data"].get("secret").is_none(), "{body}");

    // Writer cannot touch the filtered-out row (views 5): 403 with
    // oracle update-field reason bytes.
    let (status, body) = send(
        &app,
        "PATCH",
        "/items/posts/1",
        Some(WRITER),
        Some(json!({"title": "nope"})),
    )
    .await;
    assert_eq!(status, 403);
    assert!(
        body["errors"][0]["message"]
            .as_str()
            .is_some_and(|m| m.contains("permissions to perform")),
        "{body}"
    );

    // Writer cannot write an ungranted field.
    let (status, _) = send(
        &app,
        "PATCH",
        "/items/posts/2",
        Some(WRITER),
        Some(json!({"secret": "leak"})),
    )
    .await;
    assert_eq!(status, 403);

    // Validation filter: empty title refused for writer.
    let (status, _) = send(
        &app,
        "PATCH",
        "/items/posts/2",
        Some(WRITER),
        Some(json!({"title": ""})),
    )
    .await;
    assert!(status == 400 || status == 422, "validation status {status}");

    // Reader (read-only) and anon cannot update.
    for token in [Some(READER), None] {
        let (status, _) = send(
            &app,
            "PATCH",
            "/items/posts/2",
            token,
            Some(json!({"title": "nope"})),
        )
        .await;
        assert_eq!(status, 403);
    }

    // Missing row: admin silent 204 no-op (oracle); writer 403.
    let (status, _) = send(
        &app,
        "PATCH",
        "/items/posts/999",
        Some(ADMIN),
        Some(json!({"title": "ghost"})),
    )
    .await;
    assert_eq!(status, 204);
    let (status, _) = send(
        &app,
        "PATCH",
        "/items/posts/999",
        Some(WRITER),
        Some(json!({"title": "ghost"})),
    )
    .await;
    assert_eq!(status, 403);

    // Unknown field dropped for admin (oracle 200 unchanged);
    // unknown collection refused; system refused.
    let (status, body) = send(
        &app,
        "PATCH",
        "/items/posts/2",
        Some(ADMIN),
        Some(json!({"nope_field": 1})),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, _) = send(
        &app,
        "PATCH",
        "/items/nope/1",
        Some(ADMIN),
        Some(json!({"title": "x"})),
    )
    .await;
    assert_eq!(status, 403);
    let (status, _) = send(
        &app,
        "PATCH",
        "/items/directus_users/user-admin",
        Some(ADMIN),
        Some(json!({"status": "suspended"})),
    )
    .await;
    assert_eq!(status, 403);
}

#[tokio::test]
async fn patch_batch_forms_and_atomicity() {
    let app = app().await;

    // Array form.
    let (status, body) = send(
        &app,
        "PATCH",
        "/items/posts",
        Some(ADMIN),
        Some(json!([{"id": 2, "title": "two-batch"}, {"id": 3, "title": "three-batch"}])),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"].as_array().map(Vec::len), Some(2));

    // Keys+data form.
    let (status, body) = send(
        &app,
        "PATCH",
        "/items/posts",
        Some(WRITER),
        Some(json!({"keys": [3, 4], "data": {"views": 99}})),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"][0]["views"], 99);

    // Atomicity: batch touching a filtered-out row writes NOTHING.
    let (status, _) = send(
        &app,
        "PATCH",
        "/items/posts",
        Some(WRITER),
        Some(json!([{"id": 2, "title": "should-not-stick"}, {"id": 1, "title": "nope"}])),
    )
    .await;
    assert_eq!(status, 403);
    let (status, body) = send(&app, "GET", "/items/posts/2", Some(ADMIN), None).await;
    assert_eq!(status, 200);
    assert_eq!(body["data"]["title"], "two-batch");

    // Empty batch: oracle 200 {data:[]}.
    let (status, body) = send(&app, "PATCH", "/items/posts", Some(ADMIN), Some(json!([]))).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"].as_array().map(Vec::len), Some(0));

    // Query-body form.
    let (status, body) = send(
        &app,
        "PATCH",
        "/items/posts",
        Some(ADMIN),
        Some(json!({"query": {"filter": {"views": {"_gte": 90}}}, "data": {"title": "query-hit"}})),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"].as_array().map(Vec::len), Some(2));
}

#[tokio::test]
async fn delete_one_and_batch_privilege_matrix() {
    let app = app().await;

    // Reader/anon cannot delete.
    for token in [Some(READER), None] {
        let (status, _) = send(&app, "DELETE", "/items/posts/2", token, None).await;
        assert_eq!(status, 403);
    }

    // Writer cannot delete filtered-out row.
    let (status, _) = send(&app, "DELETE", "/items/posts/1", Some(WRITER), None).await;
    assert_eq!(status, 403);

    // Writer deletes granted row: 204, then gone.
    let (status, _) = send(&app, "DELETE", "/items/posts/2", Some(WRITER), None).await;
    assert_eq!(status, 204);
    let (status, _) = send(&app, "GET", "/items/posts/2", Some(ADMIN), None).await;
    assert_eq!(status, 403);

    // Missing row delete: admin silent 204 (oracle); writer 403.
    let (status, _) = send(&app, "DELETE", "/items/posts/999", Some(ADMIN), None).await;
    assert_eq!(status, 204);
    let (status, _) = send(&app, "DELETE", "/items/posts/999", Some(WRITER), None).await;
    assert_eq!(status, 403);

    // Batch array form (admin).
    let (status, _) = send(
        &app,
        "DELETE",
        "/items/posts",
        Some(ADMIN),
        Some(json!([3])),
    )
    .await;
    assert_eq!(status, 204);

    // Batch keys form (writer, granted row).
    let (status, _) = send(
        &app,
        "DELETE",
        "/items/posts",
        Some(WRITER),
        Some(json!({"keys": [4]})),
    )
    .await;
    assert_eq!(status, 204);

    // Empty batch: oracle 204; row 1 survives everything.
    let (status, _) = send(&app, "DELETE", "/items/posts", Some(ADMIN), Some(json!([]))).await;
    assert_eq!(status, 204);
    let (status, body) = send(&app, "GET", "/items/posts/1", Some(ADMIN), None).await;
    assert_eq!(status, 200);
    assert_eq!(body["data"]["title"], "one");
}
