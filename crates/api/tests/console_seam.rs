//! The api-side console seam battery: the real `directus_api::router` merged
//! the Track C console — the scaffold-documented one-call hook — and proves
//! the merge contract ON THE LIVE ROUTER (crates/web/tests/router_seam.rs
//! proves the same contract on the web crate's replica):
//!
//! * the console serves its SSR landing inside `/console`,
//! * api routes survive byte-identical (`/server/ping` → `pong`),
//! * the fork's `ROUTE_NOT_FOUND` fallback stays intact outside the scope,
//! * unknown in-scope paths render the console's own 404 shell,
//! * the parity-health page SSRs its probe battery through the merged
//!   router (probes = loud transport failures when the consumer base is an
//!   unreachable port — degradation is loud, never blank),
//! * anonymous `/server/health` keeps the fork-gated 403 envelope bytes
//!   (the auth middleware still guards the API routes).
//!
//! Fixture: the selftest-family sqlite shape, mirrored from
//! `xtask/src/tasks/scan_target.rs` (which is itself machine-pinned to
//! `crates/api/tests/shadow_selftest.rs`) — pinned here by
//! [`seed_statements_mirror_the_scan_target_fixture`].
//!
//! `#![cfg(feature = "console")]`: the whole battery is about the console
//! merge; on `--no-default-features` builds it compiles out (and the
//! remaining router surface is proven by shadow_selftest).

#![cfg(feature = "console")]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use directus_api::state::{ApiConfig, AppState};
use directus_db::{Db, Sql};
use serde_json::Value;
use tower::ServiceExt;

const SECRET: &str = "super-secret-test-key-0123456789abc";

// The fixture seed — byte-identical mirror of the scan-target fixture (which
// mirrors the selftest). Mirror-checked against the xtask source below.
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

/// The seed mirror is machine-checked against the scan-target task source:
/// every statement this battery writes must appear verbatim in
/// `xtask/src/tasks/scan_target.rs` (which is itself mirrored & pinned to
/// the conformance selftest — the chain closes on one fixture identity).
#[test]
fn seed_statements_mirror_the_scan_target_fixture() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let scan_target = std::path::Path::new(manifest).join("../../xtask/src/tasks/scan_target.rs");
    let source =
        std::fs::read_to_string(&scan_target).expect("scan_target.rs readable for the mirror");
    for statement in SEED.iter().chain(SEED_ROWS.iter()) {
        assert!(
            source.contains(statement),
            "seed statement is NOT in the scan-target fixture — re-mirror from \
             xtask/src/tasks/scan_target.rs:\n{statement}"
        );
    }
    assert!(source.contains(SECRET), "fixture SECRET drifted");
}

/// The merged router under test, built exactly as the binary builds it.
async fn merged_router() -> axum::Router {
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite pool");
    let statements: Vec<Sql> = SEED
        .iter()
        .chain(SEED_ROWS.iter())
        .map(|statement| Sql::raw(*statement))
        .collect();
    db.execute_in_transaction(&statements).await.expect("seed");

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

    directus_api::router(state)
}

async fn body_html(response: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    String::from_utf8_lossy(bytes.as_ref()).into_owned()
}

async fn body_json(response: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    serde_json::from_slice(bytes.as_ref()).expect("envelope json")
}

fn get_request(path: &str) -> Request<Body> {
    Request::builder()
        .uri(path)
        .body(Body::empty())
        .expect("static request shape")
}

/// The console landing SSRs through the REAL api router.
#[tokio::test]
async fn the_console_landing_serves_through_the_api_router() {
    let response = merged_router()
        .await
        .oneshot(get_request("/console"))
        .await
        .expect("in-memory call");
    assert_eq!(response.status(), StatusCode::OK);
    let html = body_html(response).await;
    assert!(html.contains("data-testid=\"console-landing\""));
    assert!(html.contains("directus-rs console"));
}

/// API routes survive the merge untouched (byte-equal `pong`).
#[tokio::test]
async fn api_routes_survive_the_console_merge() {
    let response = merged_router()
        .await
        .oneshot(get_request("/server/ping"))
        .await
        .expect("in-memory call");
    assert_eq!(response.status(), StatusCode::OK);
    let html = body_html(response).await;
    assert_eq!(html, "pong");
}

/// Out-of-scope unknown paths keep the fork's ROUTE_NOT_FOUND envelope.
#[tokio::test]
async fn out_of_scope_paths_keep_the_fork_404_envelope() {
    let response = merged_router()
        .await
        .oneshot(get_request("/definitely/not/a/route"))
        .await
        .expect("in-memory call");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let value = body_json(response).await;
    assert_eq!(value["errors"][0]["extensions"]["code"], "ROUTE_NOT_FOUND");
    assert_eq!(
        value["errors"][0]["message"],
        "Route /definitely/not/a/route doesn't exist."
    );
}

/// In-scope unknown paths render the console's own not-found shell.
#[tokio::test]
async fn in_scope_unknown_paths_render_the_console_404_shell() {
    let response = merged_router()
        .await
        .oneshot(get_request("/console/nope/nothing"))
        .await
        .expect("in-memory call");
    assert_eq!(response.status(), StatusCode::OK);
    let html = body_html(response).await;
    assert!(html.contains("data-testid=\"console-not-found\""));
    assert!(html.contains("/nope/nothing"));
}

/// Anonymous `/server/health` keeps the fork-gated envelope through the
/// merged router (the auth middleware still guards the API routes; the
/// envelope is byte-shaped like the xtest `health_forbidden_anonymously`
/// fixture: message, extensions, code last).
#[tokio::test]
async fn anonymous_health_stays_fork_gated_through_the_merge() {
    let response = merged_router()
        .await
        .oneshot(get_request("/server/health"))
        .await
        .expect("in-memory call");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let value = body_json(response).await;
    assert_eq!(value["errors"][0]["extensions"]["code"], "FORBIDDEN");
}

/// The parity-health page SSRs its probe battery through the merged router:
/// the consumer base here is an unreachable port (no live stack in-process),
/// so every probe degrades LOUDLY to the typed transport-failure surface —
/// the page renders the report shell plus the failure panels, never blank.
#[tokio::test]
async fn parity_health_page_ssr_s_through_the_merge_with_loud_transport_degradation() {
    // The override channel is once-per-process: this is the only test in this
    // binary that consumes it. Pointing at a closed loopback port keeps the
    // battery hermetic — no external server, loud degradation (AGENTS §5).
    directus_web::api::set_api_base_override("http://127.0.0.1:9".to_owned());

    let response = merged_router()
        .await
        .oneshot(get_request("/console/parity-health"))
        .await
        .expect("in-memory call");
    assert_eq!(response.status(), StatusCode::OK);
    let html = body_html(response).await;
    assert!(html.contains("data-testid=\"parity-report\""));
    assert!(
        html.contains("data-testid=\"envelope-transport-failure\""),
        "each unreachable probe renders the loud transport panel — no silent blank"
    );
    assert!(
        html.contains("The API is unreachable"),
        "the transport-failure surface carries its heading"
    );
}
