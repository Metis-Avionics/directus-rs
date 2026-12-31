//! Migration-gap regressions (2026-12-25, Leo-authorised fix lane):
//!
//! * C1 — anonymous/non-admin `aggregate[count]=*` leaked existence +
//!   cardinality of any non-system collection (the field-map gate skipped
//!   `*` and dropped the selection, so no permission row was ever
//!   required). Every aggregate form must ride the same read permission
//!   as a plain items read.
//! * G1 — auth login/refresh/logout 503 on Postgres: session/activity
//!   inserts bound user ids as TEXT into uuid columns, and refresh/logout
//!   selected the fork-only `oauth_client` column that upstream
//!   directus_sessions does not carry.
//! * G4 — `POST /policies` required a client-supplied id (the oracle
//!   generates the uuid) and a dangling-policy `POST /permissions`
//!   rendered an untyped 500 instead of 400 INVALID_FOREIGN_KEY (same
//!   TEXT-into-uuid bind root as G1).
//!
//! The sqlite battery is hermetic. The Postgres battery is gated on
//! `DIRECTUS_PG_MIGRATION_TEST` + `DIRECTUS_PG_MIGRATION_URL` pointing at a
//! THROWAWAY database (it drops/recreates its fixture tables) shaped like
//! upstream 11.17.4: uuid id columns, timestamptz session expiry, and NO
//! `oauth_client` column.

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use directus_api::state::{ApiConfig, AppState};
use directus_db::{Db, Sql};
use directus_schema::SchemaRegistry;
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

const SECRET: &str = "migration-gaps-fixture-secret";
const ADMIN_TOKEN: &str = "migfix-admin-token";
const READER_TOKEN: &str = "migfix-reader-token";
/// The auth_login.rs fixture hash (runbook credential `directusrspass`).
const FORK_DB_HASH: &str = "$argon2id$v=19$m=65536,t=3,p=4$ojwMRJIkdLXyQGhldRlprQ$AlfhZVlMUzbuHEcFJtN6FhfQBXqcDlXWz7CrrmYspYY";

async fn send(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    let (status, body, _) = send_full(app, method, path, token, body, None).await;
    (status, body)
}

async fn send_full(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
    cookie: Option<&str>,
) -> (u16, Value, Vec<String>) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    if let Some(cookie) = cookie {
        builder = builder.header("Cookie", cookie);
    }
    let mut request = match body {
        Some(body) => builder
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("static request"),
        None => builder.body(Body::empty()).expect("static request"),
    };
    request.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:51000"
            .parse::<std::net::SocketAddr>()
            .expect("loopback peer"),
    ));
    let response = app.clone().oneshot(request).await.expect("dispatch");
    let status = response.status().as_u16();
    let cookies = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok().map(str::to_owned))
        .collect();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed, cookies)
}

fn app_for(db: Db, registry: Arc<SchemaRegistry>) -> axum::Router {
    let mut config = ApiConfig::fork_login_defaults(SECRET);
    config.login_stall_ms = 30;
    directus_api::router(AppState {
        db,
        schema: registry,
        config,
        login_attempts_limiter: directus_auth::login::LoginAttemptsLimiter::default(),
    })
}

// ── C1: aggregate gate (hermetic sqlite) ────────────────────────────────────

const SQLITE_SEED: &[&str] = &[
    "CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, singleton BOOLEAN DEFAULT 0, accountability VARCHAR(255), sort_field VARCHAR(64), status VARCHAR(100), note TEXT)",
    "CREATE TABLE directus_fields (id INTEGER PRIMARY KEY AUTOINCREMENT, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(64), searchable BOOLEAN DEFAULT 1)",
    "CREATE TABLE directus_relations (id INTEGER PRIMARY KEY AUTOINCREMENT, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64))",
    "CREATE TABLE directus_roles (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), parent VARCHAR(36))",
    "CREATE TABLE directus_users (id VARCHAR(36) PRIMARY KEY, status VARCHAR(255), role VARCHAR(36), token VARCHAR(255))",
    "CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, name VARCHAR(100), ip_access TEXT, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0)",
    "CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36))",
    "CREATE TABLE directus_sessions (token VARCHAR(255) PRIMARY KEY, user VARCHAR(36), expires INTEGER, ip VARCHAR(64), user_agent VARCHAR(255), share VARCHAR(36), origin VARCHAR(255), next_token VARCHAR(255), oauth_client VARCHAR(64))",
    "CREATE TABLE directus_permissions (id INTEGER PRIMARY KEY AUTOINCREMENT, policy VARCHAR(36) NOT NULL, collection VARCHAR(64) NOT NULL, action VARCHAR(255) NOT NULL, fields TEXT, permissions JSON, validation JSON)",
    "CREATE TABLE posts (id INTEGER PRIMARY KEY, title VARCHAR(255), views INTEGER)",
    "CREATE TABLE tags (id INTEGER PRIMARY KEY, tag VARCHAR(255))",
    "INSERT INTO directus_collections (collection, status) VALUES ('posts', 'active'), ('tags', 'active')",
    "INSERT INTO directus_roles (id, name) VALUES ('role-admin', 'Administrator'), ('role-reader', 'Reader')",
    "INSERT INTO directus_users (id, status, role, token) VALUES ('user-admin', 'active', 'role-admin', 'migfix-admin-token'), ('user-reader', 'active', 'role-reader', 'migfix-reader-token')",
    "INSERT INTO directus_policies (id, name, admin_access, app_access) VALUES ('policy-admin', 'Administrator', 1, 1), ('policy-reader', 'Reader', 0, 1)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin'), ('acc-reader', 'role-reader', 'policy-reader')",
    // Reader may read posts (id/title) but has NO tags permission at all.
    "INSERT INTO directus_permissions (policy, collection, action, fields) VALUES ('policy-reader', 'posts', 'read', 'id,title')",
    "INSERT INTO posts (id, title, views) VALUES (1, 'one', 10), (2, 'two', 20)",
    "INSERT INTO tags (id, tag) VALUES (1, 'a'), (2, 'b'), (3, 'c')",
];

async fn sqlite_app() -> axum::Router {
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite pool");
    let statements: Vec<Sql> = SQLITE_SEED.iter().map(|s| Sql::raw(*s)).collect();
    db.execute_in_transaction(&statements).await.expect("seed");
    let registry = Arc::new(SchemaRegistry::connect(&db).await.expect("registry"));
    app_for(db, registry)
}

/// C1 regression: count(*) — and every other aggregate form — requires the
/// collection read permission. Controls: plain read 403 for the same
/// principals; admin and the authorised reader still get counts.
#[tokio::test]
async fn aggregate_requires_collection_read_permission() {
    let app = sqlite_app().await;

    // Plain-read controls.
    for token in [None, Some(READER_TOKEN)] {
        let (status, body) = send(&app, "GET", "/items/tags", token, None).await;
        assert_eq!(status, 403, "plain tags read control: {body}");
    }

    // The leak: anon + non-admin without the permission, every form.
    for path in [
        "/items/tags?aggregate[count]=*",
        "/items/tags?aggregate[count]=id",
        "/items/tags?aggregate[countDistinct]=tag",
        "/items/posts?aggregate[count]=*",
        "/items/posts?aggregate[sum]=*",
        "/items/posts?aggregate[avg]=views",
        "/items/tags?aggregate[count]=*&groupBy=tag",
        "/items/tags?meta=total_count&aggregate[count]=*",
    ] {
        let (status, body) = send(&app, "GET", path, None, None).await;
        assert_eq!(status, 403, "anon aggregate must refuse ({path}): {body}");
    }
    for path in [
        "/items/tags?aggregate[count]=*",
        "/items/tags?aggregate[sum]=*",
    ] {
        let (status, body) = send(&app, "GET", path, Some(READER_TOKEN), None).await;
        assert_eq!(
            status, 403,
            "ungranted reader aggregate must refuse ({path}): {body}"
        );
    }

    // Authorised reader (posts read grant) and admin still count.
    let (status, body) = send(
        &app,
        "GET",
        "/items/posts?aggregate[count]=*",
        Some(READER_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "authorised count: {body}");
    assert_eq!(body["data"][0]["count"], json!(2), "{body}");

    let (status, body) = send(
        &app,
        "GET",
        "/items/tags?aggregate[count]=*",
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "admin count: {body}");
    assert_eq!(body["data"][0]["count"], json!(3), "{body}");
}

// ── G1 + G4: real Postgres, upstream schema shape ───────────────────────────

const PG_ADMIN_ID: &str = "11111111-1111-4111-8111-111111111111";
const PG_ROLE_ID: &str = "22222222-2222-4222-8222-222222222222";
const PG_POLICY_ID: &str = "33333333-3333-4333-8333-333333333333";
const PG_ACCESS_ID: &str = "44444444-4444-4444-8444-444444444444";
const PG_DANGLING_POLICY: &str = "99999999-9999-4999-8999-999999999999";

fn pg_statements() -> Vec<String> {
    let drops = [
        "directus_permissions",
        "directus_sessions",
        "directus_activity",
        "directus_access",
        "directus_users",
        "directus_policies",
        "directus_roles",
        "directus_shares",
        "directus_settings",
        "directus_relations",
        "directus_fields",
        "directus_collections",
        "tags",
    ];
    let mut statements: Vec<String> = drops
        .iter()
        .map(|table| format!("DROP TABLE IF EXISTS {table} CASCADE"))
        .collect();
    statements.extend(
        [
            "CREATE TABLE directus_collections (collection varchar(64) PRIMARY KEY, singleton boolean DEFAULT false, accountability varchar(255), sort_field varchar(64), status varchar(100), note text)",
            "CREATE TABLE directus_fields (id serial PRIMARY KEY, collection varchar(64), field varchar(64), special varchar(64), searchable boolean DEFAULT true)",
            "CREATE TABLE directus_relations (id serial PRIMARY KEY, many_collection varchar(64), many_field varchar(64), one_collection varchar(64), one_field varchar(64), junction_field varchar(64))",
            "CREATE TABLE directus_roles (id uuid PRIMARY KEY, name varchar(255), parent uuid)",
            "CREATE TABLE directus_users (id uuid PRIMARY KEY, first_name varchar(50), last_name varchar(50), email varchar(128), password varchar(255), status varchar(255), role uuid, token varchar(255), last_access timestamptz, provider varchar(128) DEFAULT 'default', external_identifier varchar(255), auth_data jsonb, tfa_secret varchar(255))",
            "CREATE TABLE directus_policies (id uuid PRIMARY KEY, name varchar(100) NOT NULL, ip_access text, admin_access boolean DEFAULT false, app_access boolean DEFAULT false)",
            "CREATE TABLE directus_access (id uuid PRIMARY KEY, role uuid, \"user\" uuid, policy uuid)",
            // Upstream 11.17.4 shape: NO oauth_client column.
            "CREATE TABLE directus_sessions (token varchar(64) PRIMARY KEY, \"user\" uuid, expires timestamptz NOT NULL, ip varchar(255), user_agent text, origin varchar(255), share uuid, next_token varchar(64))",
            "CREATE TABLE directus_shares (id uuid PRIMARY KEY, date_start timestamptz, date_end timestamptz)",
            "CREATE TABLE directus_settings (id serial PRIMARY KEY, project_name varchar(100) DEFAULT 'Directus', auth_login_attempts integer DEFAULT 25)",
            "CREATE TABLE directus_activity (id serial PRIMARY KEY, action varchar(45) NOT NULL, \"user\" uuid, timestamp timestamptz, ip varchar(50), user_agent text, collection varchar(64), item varchar(255), origin varchar(255))",
            "CREATE TABLE directus_permissions (id serial PRIMARY KEY, policy uuid NOT NULL REFERENCES directus_policies(id), collection varchar(64) NOT NULL, action varchar(255) NOT NULL, fields text, permissions jsonb, validation jsonb, presets jsonb)",
            "CREATE TABLE tags (id serial PRIMARY KEY, tag varchar(255))",
            "INSERT INTO directus_collections (collection, status) VALUES ('tags', 'active')",
            "INSERT INTO tags (tag) VALUES ('a'), ('b'), ('c')",
            "INSERT INTO directus_settings (auth_login_attempts) VALUES (25)",
        ]
        .iter()
        .map(|s| (*s).to_owned()),
    );
    statements.push(format!(
        "INSERT INTO directus_roles (id, name) VALUES ('{PG_ROLE_ID}', 'Administrator')"
    ));
    statements.push(format!(
        "INSERT INTO directus_users (id, email, password, status, role, token, provider) VALUES ('{PG_ADMIN_ID}', 'admin@example.com', '{FORK_DB_HASH}', 'active', '{PG_ROLE_ID}', '{ADMIN_TOKEN}', 'default')"
    ));
    statements.push(format!(
        "INSERT INTO directus_policies (id, name, admin_access, app_access) VALUES ('{PG_POLICY_ID}', 'Administrator', true, true)"
    ));
    statements.push(format!(
        "INSERT INTO directus_access (id, role, policy) VALUES ('{PG_ACCESS_ID}', '{PG_ROLE_ID}', '{PG_POLICY_ID}')"
    ));
    statements
}

/// G1/G4 regression on real Postgres. Gated: needs a throwaway database.
#[tokio::test]
async fn postgres_upstream_schema_auth_and_policy_writes() {
    if std::env::var("DIRECTUS_PG_MIGRATION_TEST").is_err() {
        eprintln!("pg migration-gap battery skipped: DIRECTUS_PG_MIGRATION_TEST unset");
        return;
    }
    let url = std::env::var("DIRECTUS_PG_MIGRATION_URL")
        .expect("DIRECTUS_PG_MIGRATION_TEST set but DIRECTUS_PG_MIGRATION_URL unset");
    let db = Db::connect(directus_db::Dialect::Postgres, &url)
        .await
        .expect("pg pool");
    for statement in pg_statements() {
        db.execute_in_transaction(&[Sql::raw(statement)])
            .await
            .expect("pg fixture statement");
    }
    let registry = Arc::new(SchemaRegistry::connect(&db).await.expect("registry"));
    let app = app_for(db.clone(), registry);

    // Credential-parity control: wrong password still 401.
    let (status, body) = send(
        &app,
        "POST",
        "/auth/login",
        None,
        Some(json!({"email": "admin@example.com", "password": "wrong"})),
    )
    .await;
    assert_eq!(status, 401, "wrong-password control: {body}");

    // G1 login (session insert: uuid user column).
    let (status, body) = send(
        &app,
        "POST",
        "/auth/login",
        None,
        Some(json!({"email": "admin@example.com", "password": "directusrspass"})),
    )
    .await;
    assert_eq!(status, 200, "pg login: {body}");
    let refresh = body["data"]["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned();

    // G1 refresh, json mode (record select without oauth_client + swap).
    let (status, body) = send(
        &app,
        "POST",
        "/auth/refresh",
        None,
        Some(json!({"refresh_token": refresh, "mode": "json"})),
    )
    .await;
    assert_eq!(status, 200, "pg refresh: {body}");
    let refresh = body["data"]["refresh_token"]
        .as_str()
        .expect("rotated refresh_token")
        .to_owned();

    // G1 logout (join without oauth_client + activity insert).
    let (status, body) = send(
        &app,
        "POST",
        "/auth/logout",
        None,
        Some(json!({"refresh_token": refresh})),
    )
    .await;
    assert_eq!(status, 204, "pg logout: {body}");

    // Session-mode login + stateful refresh (insert copy without
    // oauth_client) + session JWT verify on an items read.
    let (status, body, cookies) = send_full(
        &app,
        "POST",
        "/auth/login",
        None,
        Some(
            json!({"email": "admin@example.com", "password": "directusrspass", "mode": "session"}),
        ),
        None,
    )
    .await;
    assert_eq!(status, 200, "pg session login: {body}");
    let session_cookie = cookies
        .first()
        .and_then(|cookie| cookie.split(';').next())
        .expect("session cookie")
        .to_owned();
    // Session mode: the access JWT rides the session cookie (body is
    // {expires} only).
    let access = session_cookie
        .split_once('=')
        .map(|(_, value)| value.to_owned())
        .expect("session cookie value");
    let (status, body) = send(&app, "GET", "/items/tags", Some(&access), None).await;
    assert_eq!(status, 200, "session JWT items read: {body}");

    let (status, body, _) = send_full(
        &app,
        "POST",
        "/auth/refresh",
        None,
        Some(json!({"mode": "session"})),
        Some(&session_cookie),
    )
    .await;
    assert_eq!(status, 200, "pg stateful session refresh: {body}");

    // C1 on PG too: anon count refuses, admin counts.
    let (status, body) = send(&app, "GET", "/items/tags?aggregate[count]=*", None, None).await;
    assert_eq!(status, 403, "anon pg count: {body}");
    let (status, body) = send(
        &app,
        "GET",
        "/items/tags?aggregate[count]=*",
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "admin pg count: {body}");
    // PG count rides as text (node oracle shape [{count:'4'}], G6).
    assert_eq!(body["data"][0]["count"], json!("3"), "{body}");

    // G4: policies POST without client id — server generates the uuid.
    let (status, body) = send(
        &app,
        "POST",
        "/policies",
        Some(ADMIN_TOKEN),
        Some(json!({"name": "Generated", "admin_access": false, "app_access": true})),
    )
    .await;
    assert_eq!(status, 200, "policy create without id: {body}");
    let generated = body["data"]["id"].as_str().expect("generated id");
    assert_eq!(generated.len(), 36, "generated uuid shape: {body}");

    // G4: dangling policy FK — typed 400, not 500.
    let (status, body) = send(
        &app,
        "POST",
        "/permissions",
        Some(ADMIN_TOKEN),
        Some(json!({
            "policy": PG_DANGLING_POLICY,
            "collection": "tags",
            "action": "read",
            "fields": "*",
        })),
    )
    .await;
    assert_eq!(status, 400, "dangling policy FK: {body}");
    assert_eq!(
        body["errors"][0]["extensions"]["code"],
        json!("INVALID_FOREIGN_KEY"),
        "{body}"
    );

    // Valid permission create still lands (uuid + jsonb binds).
    let (status, body) = send(
        &app,
        "POST",
        "/permissions",
        Some(ADMIN_TOKEN),
        Some(json!({
            "policy": PG_POLICY_ID,
            "collection": "tags",
            "action": "read",
            "fields": "*",
            "permissions": null,
            "validation": null,
        })),
    )
    .await;
    assert_eq!(status, 200, "valid permission create: {body}");
}
