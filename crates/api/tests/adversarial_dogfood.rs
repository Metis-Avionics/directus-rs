//! Adversarial dogfood battery (2026-12-18, worker B): hermetic sqlite,
//! in-process router, throwaway fixture identities only. Each test pins a
//! candidate class from the dogfood campaign as verified-fixed or refuted:
//! privilege-escalation create gate, search/deep field-oracle, and
//! ip_access enforcement against the real peer address (never a hardcoded
//! loopback, never a spoofable forwarded header).

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use directus_api::state::{ApiConfig, AppState};
use directus_db::{Db, Sql};
use directus_schema::SchemaRegistry;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use tower::ServiceExt;

const SECRET: &str = "adversarial-dogfood-fixture-secret";
const ADMIN_TOKEN: &str = "dogfood-admin-token";
const READER_TOKEN: &str = "dogfood-reader-token";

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
    "CREATE TABLE authors (id INTEGER PRIMARY KEY, name VARCHAR(255), secret VARCHAR(255))",
    "CREATE TABLE posts (id INTEGER PRIMARY KEY, title VARCHAR(255), secret VARCHAR(255), author INTEGER)",
];

const SEED_ROWS: &[&str] = &[
    "INSERT INTO directus_collections (collection, status) VALUES ('authors', 'active'), ('posts', 'active')",
    "INSERT INTO directus_relations (many_collection, many_field, one_collection) VALUES ('posts', 'author', 'authors')",
    "INSERT INTO directus_roles (id, name) VALUES ('role-admin', 'Administrator'), ('role-reader', 'Reader')",
    "INSERT INTO directus_users (id, status, role, token) VALUES ('user-admin', 'active', 'role-admin', 'dogfood-admin-token'), ('user-reader', 'active', 'role-reader', 'dogfood-reader-token')",
    // Admin policy is ip-restricted to loopback: a remote peer must not
    // inherit admin_access, however the request claims to arrive.
    "INSERT INTO directus_policies (id, name, ip_access, admin_access, app_access) VALUES ('policy-admin', 'Administrator', '127.0.0.1', 1, 1), ('policy-reader', 'Reader', NULL, 0, 1)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin'), ('acc-reader', 'role-reader', 'policy-reader')",
    // Reader: posts id/title/author only, authors id/name only. The secret
    // columns exist and are searchable in schema terms, but no permission
    // row grants them.
    "INSERT INTO directus_permissions (policy, collection, action, fields) VALUES ('policy-reader', 'posts', 'read', 'id,title,author'), ('policy-reader', 'authors', 'read', 'id,name')",
    "INSERT INTO authors (id, name, secret) VALUES (1, 'Ada', 'author-needle-secret')",
    "INSERT INTO posts (id, title, secret, author) VALUES (1, 'public title', 'post-needle-secret', 1)",
];

struct Fixture {
    app: axum::Router,
    db: Db,
}

async fn fixture() -> Fixture {
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite pool");
    let statements: Vec<Sql> = SEED
        .iter()
        .chain(SEED_ROWS.iter())
        .map(|statement| Sql::raw(*statement))
        .collect();
    db.execute_in_transaction(&statements).await.expect("seed");
    let registry = Arc::new(SchemaRegistry::connect(&db).await.expect("registry"));
    let app = directus_api::router(AppState {
        db: db.clone(),
        schema: registry,
        config: ApiConfig::fork_login_defaults(SECRET),
        login_attempts_limiter: directus_auth::login::LoginAttemptsLimiter::default(),
    });
    Fixture { app, db }
}

async fn send(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
    peer: Option<SocketAddr>,
    forwarded_for: Option<&str>,
) -> (u16, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    if let Some(forwarded) = forwarded_for {
        builder = builder.header("x-forwarded-for", forwarded);
    }
    let mut request = match body {
        Some(body) => builder
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_owned()))
            .expect("static request"),
        None => builder.body(Body::empty()).expect("static request"),
    };
    if let Some(peer) = peer {
        request.extensions_mut().insert(ConnectInfo(peer));
    }
    let response = app.clone().oneshot(request).await.expect("dispatch");
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

/// The GRC privilege-escalation candidate, current behaviour: a read-only
/// principal POSTing itself a create permission row is refused and no row
/// lands (paired-capture cell, regression-gated here as well as CO-G).
#[tokio::test]
async fn read_only_principal_cannot_mint_itself_a_permission_row() {
    let fix = fixture().await;
    let probe = json!({
        "policy": "policy-reader",
        "collection": "posts",
        "action": "create",
        "fields": "*",
    });
    let (status, body) = send(
        &fix.app,
        "POST",
        "/permissions",
        Some(READER_TOKEN),
        Some(&probe.to_string()),
        None,
        None,
    )
    .await;
    assert_eq!(status, 403, "read-only create must refuse: {body}");
    let rows = fix
        .db
        .fetch_rows(&Sql::raw(
            "SELECT count(*) AS n FROM directus_permissions WHERE action = 'create'",
        ))
        .await
        .expect("count");
    assert_eq!(rows[0]["n"], json!(0), "no permission row may land");
}

/// Search must not become a substring oracle over fields the permission
/// rows never granted: searching the secret's needle returns nothing,
/// searching a granted field still works.
#[tokio::test]
async fn search_does_not_oracle_ungranted_fields() {
    let fix = fixture().await;
    let (status, body) = send(
        &fix.app,
        "GET",
        "/items/posts?fields=id,title&search=post-needle-secret",
        Some(READER_TOKEN),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["data"],
        json!([]),
        "search matched an ungranted field: {body}"
    );

    let (status, body) = send(
        &fix.app,
        "GET",
        "/items/posts?fields=id,title&search=public",
        Some(READER_TOKEN),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"].as_array().map(Vec::len), Some(1), "{body}");
}

/// Deep sub-parameters ride the same field gate as root filter/sort: a
/// deep _filter/_sort over an ungranted child field refuses, it does not
/// silently oracle the child row's presence.
#[tokio::test]
async fn deep_filter_and_sort_ride_the_field_gate() {
    let fix = fixture().await;
    for path in [
        "/items/posts?fields=id,author.name&deep[author][_filter][secret][_eq]=author-needle-secret",
        "/items/posts?fields=id,author.name&deep[author][_sort]=secret",
    ] {
        let (status, body) =
            send(&fix.app, "GET", path, Some(READER_TOKEN), None, None, None).await;
        assert_eq!(status, 403, "deep probe must refuse ({path}): {body}");
    }

    // The granted deep shape still serves.
    let (status, body) = send(
        &fix.app,
        "GET",
        "/items/posts?fields=id,author.name&deep[author][_filter][name][_eq]=Ada",
        Some(READER_TOKEN),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"][0]["author"]["name"], json!("Ada"), "{body}");
}

/// ip_access is enforced against the real peer: the loopback-restricted
/// admin policy grants admin from 127.0.0.1, not from a remote peer, and
/// a spoofed x-forwarded-for does not change that. An unknown peer (no
/// connect info) fails closed for restricted policies.
#[tokio::test]
async fn ip_access_enforced_against_real_peer_not_headers() {
    let fix = fixture().await;
    let probe = json!({"collection": "dogfood_ip_probe", "schema": {}}).to_string();

    let remote: SocketAddr = "203.0.113.9:51000".parse().expect("addr");
    let (status, body) = send(
        &fix.app,
        "POST",
        "/collections",
        Some(ADMIN_TOKEN),
        Some(&probe),
        Some(remote),
        Some("127.0.0.1"),
    )
    .await;
    assert_eq!(
        status, 403,
        "remote peer + spoofed XFF must not inherit loopback admin: {body}"
    );

    let (status, body) = send(
        &fix.app,
        "POST",
        "/collections",
        Some(ADMIN_TOKEN),
        Some(&probe),
        None,
        Some("127.0.0.1"),
    )
    .await;
    assert_eq!(status, 403, "unknown peer must fail closed: {body}");

    let loopback: SocketAddr = "127.0.0.1:51000".parse().expect("addr");
    let (status, body) = send(
        &fix.app,
        "POST",
        "/collections",
        Some(ADMIN_TOKEN),
        Some(&probe),
        Some(loopback),
        None,
    )
    .await;
    assert_eq!(status, 200, "loopback peer keeps admin: {body}");
}
