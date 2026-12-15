//! Bench harness shared module: the seeded in-process boot (e2e + sealed).
//!
//! Boots `directus_api::router` over an in-memory sqlite seeded with the
//! shadow-selftest fixture shape (bootstrap identity tables + parity-seed
//! rows), and mints the fork-shaped admin session JWT. The DDL here is the
//! shadow_selftest seed — that test file is feature-gated (`loom-tests`) and
//! a bench target cannot import test-only code, so the seed lives here as the
//! bench authority, byte-identical to the selftest's.
//!
//! Included via `#[path]` by benches/e2e.rs, benches/rss_capture.rs, and the
//! standalone sealed bench crate — ONE boot, several consumers.

use axum::Router;
use directus_api::state::{ApiConfig, AppState};
use directus_auth::jwt::sign_access_jwt;
use directus_db::{Db, Dialect, Sql};

const SECRET: &str = "super-secret-test-key-0123456789abc";

const SEED: &[&str] = &[
    "CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, singleton BOOLEAN DEFAULT 0, accountability VARCHAR(255), sort_field VARCHAR(64), status VARCHAR(100), note TEXT)",
    "CREATE TABLE directus_fields (id INTEGER PRIMARY KEY AUTOINCREMENT, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(64), searchable BOOLEAN DEFAULT 1)",
    "CREATE TABLE directus_relations (id INTEGER PRIMARY KEY AUTOINCREMENT, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64))",
    "CREATE TABLE directus_roles (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), parent VARCHAR(36))",
    "CREATE TABLE directus_users (id VARCHAR(36) PRIMARY KEY, status VARCHAR(255), role VARCHAR(36), token VARCHAR(255))",
    "CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, ip_access TEXT, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0)",
    "CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36))",
    "CREATE TABLE directus_sessions (token VARCHAR(255) PRIMARY KEY, user VARCHAR(36), expires INTEGER, ip VARCHAR(64), user_agent VARCHAR(255), share VARCHAR(36), origin VARCHAR(255), next_token VARCHAR(255), oauth_client VARCHAR(64))",
    "CREATE TABLE directus_permissions (id INTEGER PRIMARY KEY AUTOINCREMENT, policy VARCHAR(36), collection VARCHAR(64), action VARCHAR(10), fields TEXT, permissions TEXT)",
    "CREATE TABLE authors (id INTEGER PRIMARY KEY, name VARCHAR(255), country VARCHAR(255))",
    "CREATE TABLE blog_posts (id INTEGER PRIMARY KEY, title VARCHAR(255), views INTEGER, published BOOLEAN DEFAULT 0, author INTEGER)",
    "CREATE TABLE tags (id INTEGER PRIMARY KEY, tag VARCHAR(255))",
    "CREATE TABLE blog_posts_tags (id INTEGER PRIMARY KEY, post INTEGER, tag INTEGER)",
];

const SEED_ROWS: &[&str] = &[
    "INSERT INTO directus_collections (collection) VALUES ('authors'), ('blog_posts'), ('tags'), ('blog_posts_tags')",
    "INSERT INTO directus_relations (many_collection, many_field, one_collection, one_field, junction_field) VALUES ('blog_posts','author','authors',NULL,NULL), ('blog_posts_tags','post','blog_posts',NULL,NULL), ('blog_posts_tags','tag','tags',NULL,NULL)",
    "INSERT INTO directus_roles (id, name) VALUES ('role-admin', 'Administrator')",
    "INSERT INTO directus_users (id, status, role, token) VALUES ('user-admin', 'active', 'role-admin', 'static-admin-token')",
    "INSERT INTO directus_policies (id, admin_access, app_access) VALUES ('policy-admin', 1, 1)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin')",
    "INSERT INTO authors (id, name, country) VALUES (1, 'Ada', 'UK'), (2, 'Grace', 'US'), (3, 'Linus', 'FI'), (4, 'Margaret', 'US')",
    "INSERT INTO blog_posts (id, title, views, published, author) VALUES (1, 'parity alpha', 10, 1, 1), (2, 'parity beta', 20, 1, 2), (3, 'parity gamma', 30, 0, 1), (4, 'parity delta', 40, 1, 3), (5, 'parity epsilon', 50, 0, NULL)",
    "INSERT INTO tags (id, tag) VALUES (1, 'rust'), (2, 'parity'), (3, 'engine')",
    "INSERT INTO blog_posts_tags (post, tag) VALUES (1, 1), (1, 2), (2, 1), (2, 3)",
];

/// Boot the seeded router: (Router, admin token). Deterministic DB state —
/// every bench process starts here, both plain and sealed.
pub async fn seeded_router() -> (Router, String) {
    let db = Db::connect(Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("bench sqlite pool");

    let statements: Vec<Sql> = SEED
        .iter()
        .chain(SEED_ROWS.iter())
        .map(|statement| Sql::raw(*statement))
        .collect();
    db.execute_in_transaction(&statements)
        .await
        .expect("bench seed");

    // Mint the fork-shape session JWT (selftest posture: session claim that
    // resolves a fixture directus_sessions row).
    let session_token = "bench-session-1";
    let expires = 4_102_444_800_000i64; // far-future unix ms

    db.execute_in_transaction(&[Sql::raw(format!(
        "INSERT INTO directus_sessions (token, user, expires) VALUES ('{session_token}', 'user-admin', {expires})"
    ))])
    .await
    .expect("session row");

    let mut claims = serde_json::Map::new();
    claims.insert("id".to_owned(), serde_json::json!("user-admin"));
    claims.insert("role".to_owned(), serde_json::json!("role-admin"));
    claims.insert("app_access".to_owned(), serde_json::json!(true));
    claims.insert("admin_access".to_owned(), serde_json::json!(true));
    claims.insert("iss".to_owned(), serde_json::json!("directus"));
    claims.insert("session".to_owned(), serde_json::json!(session_token));
    claims.insert("exp".to_owned(), serde_json::json!(4_102_444_800i64));
    let admin_token = sign_access_jwt(&claims, SECRET);

    let registry = std::sync::Arc::new(
        directus_schema::SchemaRegistry::connect(&db)
            .await
            .expect("registry"),
    );

    let state = AppState {
        db,
        schema: registry,
        config: ApiConfig::fork_login_defaults(SECRET),
        login_attempts_limiter: directus_auth::login::LoginAttemptsLimiter::default(),
    };

    (directus_api::router(state), admin_token)
}
