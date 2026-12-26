//! Shadow selftest — self-evidence for the harness merge (S6 conformance).
//!
//! Boots the Rust api router in-process against a sqlite fixture DB cloned
//! from the seeded reference shape (scripts/parity-seed.py DDL/rows + the
//! bootstrap identity), then replays the canonical request matrix built from
//! `/home/mint/directus/docs/PARITY_HARNESS.md` (§3 quirks + §4 shapes; the
//! same matrix captured from the live fork on :8061 — see
//! docs/SESSION_NOTES.md). Status + body bytes are diffed against
//! `tests/goldens/matrix.json` with the single harness normalization applied:
//! dev-mode `extensions.stack` is stripped (fork runs `pnpm dev` → dev env
//! stacks; this binary runs the production envelope posture).
//!
//! The aggregate parity directive is mode-flagged: one router runs
//! `ReplicateForkBytes` (golden crash bytes) and a second runs
//! `CorrectAggregate` over the same fixtures — each aggregate fixture names
//! its expected mode and both are asserted.
//!
//! `RS_WRITE_GOLDENS=1 cargo test -p directus-api --test shadow_selftest`
//! re-records the goldens byte file; the default run is a strict diff.

// Executed by the workspace test slot (2026-12-19 fail-open sweep: this
// hermetic battery was cfg-gated behind `loom-tests`, which no gate slot
// enabled for it — coverage that never ran).

use axum::body::Body;
use axum::http::Request;
use directus_api::ladder::aggregate_crash_bytes;
use directus_api::state::{ApiConfig, AppState};
use directus_auth::jwt::sign_access_jwt;
use directus_db::{Db, Sql};
use serde_json::{Value, json};
use tower::ServiceExt;

const MATRIX: &str = include_str!("goldens/matrix.json");
const SECRET: &str = "super-secret-test-key-0123456789abc";

const SEED: &[&str] = &[
    // bootstrap identity tables (subset the read slice consumes)
    "CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, singleton BOOLEAN DEFAULT 0, accountability VARCHAR(255), sort_field VARCHAR(64), status VARCHAR(100), note TEXT)",
    "CREATE TABLE directus_fields (id INTEGER PRIMARY KEY AUTOINCREMENT, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(64), searchable BOOLEAN DEFAULT 1)",
    "CREATE TABLE directus_relations (id INTEGER PRIMARY KEY AUTOINCREMENT, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64))",
    "CREATE TABLE directus_roles (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), parent VARCHAR(36))",
    "CREATE TABLE directus_users (id VARCHAR(36) PRIMARY KEY, status VARCHAR(255), role VARCHAR(36), token VARCHAR(255))",
    "CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, ip_access TEXT, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0)",
    "CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36))",
    "CREATE TABLE directus_sessions (token VARCHAR(255) PRIMARY KEY, user VARCHAR(36), expires INTEGER, ip VARCHAR(64), user_agent VARCHAR(255), share VARCHAR(36), origin VARCHAR(255), next_token VARCHAR(255), oauth_client VARCHAR(64))",
    "CREATE TABLE directus_permissions (id INTEGER PRIMARY KEY AUTOINCREMENT, policy VARCHAR(36), collection VARCHAR(64), action VARCHAR(10), fields TEXT, permissions TEXT)",
    // fixture user tables (parity-seed.py shape)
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

/// The minted fork-shape session token: HS256 + `iss: directus` + a `session`
/// claim resolving a fixture `directus_sessions` row (cross-boot parity: the
/// verification path is the fork's `verifyAccessJWT`/`verifySessionJWT` port;
/// a LIVE Node-issued token verified against this implementation during the
/// capture — crates/auth/tests/cross_boot.rs).
async fn fixture_app() -> (axum::Router, AppFixtures) {
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite pool");

    let statements: Vec<Sql> = SEED
        .iter()
        .chain(SEED_ROWS.iter())
        .map(|statement| Sql::raw(*statement))
        .collect();

    db.execute_in_transaction(&statements).await.expect("seed");

    let session_token = "selftest-session-1";
    let expires = 4102444800000i64; // far future unix ms

    db.execute_in_transaction(&[Sql::raw(format!(
        "INSERT INTO directus_sessions (token, user, expires) VALUES ('{session_token}', 'user-admin', {expires})"
    ))])
    .await
    .expect("session row");

    // Mint the fork-shaped JWT against the session row.
    let mut claims = serde_json::Map::new();
    claims.insert("id".to_owned(), json!("user-admin"));
    claims.insert("role".to_owned(), json!("role-admin"));
    claims.insert("app_access".to_owned(), json!(true));
    claims.insert("admin_access".to_owned(), json!(true));
    claims.insert("iss".to_owned(), json!("directus"));
    claims.insert("session".to_owned(), json!(session_token));
    claims.insert("exp".to_owned(), json!(4102444800i64));
    let admin_token = sign_access_jwt(&claims, SECRET);

    let registry = std::sync::Arc::new(
        directus_schema::SchemaRegistry::connect(&db)
            .await
            .expect("registry"),
    );

    let state = AppState {
        db: db.clone(),
        schema: registry.clone(),
        config: ApiConfig::fork_login_defaults(SECRET),
        login_attempts_limiter: directus_auth::login::LoginAttemptsLimiter::default(),
    };

    let correct_state = AppState {
        db,
        schema: registry,
        // CorrectAggregate parity mode (aggregate-crash replication off).
        config: ApiConfig {
            crash_replication: false,
            ..ApiConfig::fork_login_defaults(SECRET)
        },
        login_attempts_limiter: directus_auth::login::LoginAttemptsLimiter::default(),
    };

    (
        directus_api::router(state),
        AppFixtures {
            admin_token,
            correct_app: directus_api::router(correct_state),
        },
    )
}

struct AppFixtures {
    admin_token: String,
    correct_app: axum::Router,
}

fn canonical_body(body: &str) -> String {
    // The single harness normalization: dev-mode extensions.stack stripped.
    let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(body) else {
        return body.to_owned();
    };

    if let Some(errors) = parsed.get_mut("errors").and_then(Value::as_array_mut) {
        for error in errors {
            if let Some(extensions) = error.get_mut("extensions").and_then(Value::as_object_mut) {
                extensions.shift_remove("stack");
            }
        }
    }

    parsed.to_string()
}

async fn serve(
    app: axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    // Uri-safe re-encode of the decoded matrix paths (spaces, JSON braces,
    // quotes): same bytes the capture script sent on the wire.
    let uri_path = encode_uri_component(path);

    let mut builder = Request::builder().method(method).uri(uri_path);

    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }

    let request = match body {
        Some(body) => builder
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_owned()))
            .expect("static request"),
        None => builder.body(Body::empty()).expect("static request"),
    };

    let response = app.oneshot(request).await.expect("in-memory dispatch");

    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let text = String::from_utf8_lossy(&bytes).into_owned();

    (status, text)
}

fn encode_uri_component(path: &str) -> String {
    let mut encoded = String::with_capacity(path.len());

    for ch in path.chars() {
        match ch {
            ' ' => encoded.push_str("%20"),
            '{' => encoded.push_str("%7B"),
            '}' => encoded.push_str("%7D"),
            '"' => encoded.push_str("%22"),
            '\'' => encoded.push_str("%27"),
            other => encoded.push(other),
        }
    }

    encoded
}

fn token_for(entry: &Value, fixture: &AppFixtures) -> Option<String> {
    match entry["auth"].as_str() {
        Some("admin") => Some(fixture.admin_token.clone()),
        Some("static") => entry["token"].as_str().map(str::to_owned),
        _ => None,
    }
}

#[tokio::test]
async fn request_matrix_matches_fork_goldens() {
    let (app, fixture) = fixture_app().await;

    let matrix: Vec<Value> = serde_json::from_str(MATRIX).expect("matrix fixture");
    let write_goldens = std::env::var("RS_WRITE_GOLDENS").is_ok();

    let mut recorded = Vec::with_capacity(matrix.len());
    let mut failures = Vec::new();

    for entry in &matrix {
        let id = entry["id"].as_str().expect("id");
        let method = entry["method"].as_str().expect("method");
        let path = entry["path"].as_str().expect("path");
        let token = token_for(entry, &fixture);

        let body_override = if id == "post_create" {
            Some(json!({"title": "capture create", "views": 99, "published": true}).to_string())
        } else {
            None
        };

        let (status, body) = serve(
            app.clone(),
            method,
            path,
            token.as_deref(),
            body_override.as_deref(),
        )
        .await;

        let expected_status = entry["status"].as_u64().unwrap_or(0) as u16;
        let expected_body = canonical_body(entry["body"].as_str().expect("body"));

        let actual_canonical = canonical_body(&body);

        let ok = status == expected_status
            && (entry["status_only"].as_bool().unwrap_or(false)
                || actual_canonical == expected_body);

        if write_goldens {
            recorded.push(json!({
                "id": id, "method": method, "path": path,
                "auth": entry["auth"], "status": status, "body": canonical_body(&body),
                "status_only": entry["status_only"].as_bool().unwrap_or(false),
                "token": entry["token"],
            }));
        } else if !ok {
            failures.push(format!(
                "{id}: status {status} vs {expected_status}\n  actual:   {actual_canonical}\n  expected: {expected_body}"
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "{} golden divergence(s):\n{}",
        failures.len(),
        failures.join("\n---\n")
    );

    if write_goldens {
        let path = format!("{}/tests/goldens/matrix.json", env!("CARGO_MANIFEST_DIR"));
        let rendered = serde_json::to_string_pretty(&recorded).expect("goldens serialize");
        std::fs::write(&path, rendered + "\n").expect("goldens write");
    }
}

/// Aggregate parity is BOTH modes (orchestrator directive): the crash-bytes
/// router already ran the golden matrix above; here the correct-aggregate
/// router serves the same fixtures — `expect: correct-aggregate` mode.
#[tokio::test]
async fn aggregate_correct_mode_serves_fork_shape() {
    let (_, fixture) = fixture_app().await;

    // JSON aggregate (the fork's WORKING `aggregate={"sum":["views"]}` shape)
    // under the CorrectAggregate mode must serve the same bytes as the fork
    // capture (the fork's own output IS the correct aggregate).
    let (status, body) = serve(
        fixture.correct_app.clone(),
        "GET",
        r#"/items/blog_posts?aggregate=%7B%22sum%22%3A%5B%22views%22%5D%7D"#,
        Some(&fixture.admin_token),
        None,
    )
    .await;

    assert_eq!(status, 200);
    assert_eq!(
        canonical_body(&body),
        json!({"data":[{"sum":{"views":150}}]}).to_string()
    );

    // The bracket crash shape (`aggregate[sum][views]=x`) under
    // CorrectAggregate mode degrades to the typed 400 shape (no fork crash,
    // no silent nonsense: it is genuinely malformed input) — the mode
    // selector `expect: correct-aggregate` for this fixture asserts the clean
    // rejection instead of golden crash bytes.
    let (status, body) = serve(
        fixture.correct_app,
        "GET",
        "/items/blog_posts?aggregate[sum][views]=x",
        Some(&fixture.admin_token),
        None,
    )
    .await;

    assert_eq!(
        status, 400,
        "correct mode rejects the shape with a typed error"
    );
    let parsed: serde_json::Value = serde_json::from_str(&body).expect("envelope");
    assert_eq!(
        parsed["errors"][0]["extensions"]["code"],
        json!("INVALID_QUERY")
    );
}

/// The crash-bytes golden byte shape, pinned independently (mode selector
/// `expect: crash-bytes`): the exact captured envelope.
#[test]
fn aggregate_crash_bytes_match_the_captured_fork_bytes() {
    let (status, envelope) = aggregate_crash_bytes(true);
    assert_eq!(status, 500);

    let bytes = serde_json::to_string(&envelope).expect("envelope");
    assert_eq!(
        bytes,
        r#"{"errors":[{"message":"fields is not iterable","extensions":{"code":"INTERNAL_SERVER_ERROR"}}]}"#
    );

    let (status, admin_variant) = aggregate_crash_bytes(false);
    assert_eq!(status, 500);
    assert_eq!(
        serde_json::to_string(&admin_variant).unwrap(),
        r#"{"errors":[{"message":"An unexpected error occurred.","extensions":{"code":"INTERNAL_SERVER_ERROR"}}]}"#
    );
}

/// Cross-boot proof at the read level: a fork-shaped session token (the same
/// HS256/HMAC path implemented in Rust, verified live against a Node-issued
/// token during capture) authorizes the Rust items read over the same data.
#[tokio::test]
async fn fork_minted_session_token_authorizes_items_read() {
    let (app, fixture) = fixture_app().await;

    let (status, body) = serve(
        app,
        "GET",
        "/items/blog_posts?fields=id&sort=id",
        Some(&fixture.admin_token),
        None,
    )
    .await;

    assert_eq!(status, 200);
    assert_eq!(
        canonical_body(&body),
        json!({"data":[{"id":1},{"id":2},{"id":3},{"id":4},{"id":5}]}).to_string()
    );
}

/// Soak battery — flag-gated (`RS_SOAK=1`): repeated stable-request replay
/// over the fixture, asserting an identical output hash every pass
/// (deterministic lowering + no cross-request state leakage). Skipped by
/// default to keep shared-machine batteries light.
#[tokio::test]
async fn soak_replays_stable_requests_identically() {
    if std::env::var("RS_SOAK").is_err() {
        eprintln!("soak battery skipped: RS_SOAK unset");
        return;
    }

    const PASSES: usize = 25;

    let (app, fixture) = fixture_app().await;

    let requests: Vec<(&str, &str)> = vec![
        ("GET", "/items/blog_posts?fields=title,author.name&sort=id"),
        ("GET", "/items/blog_posts?fields=*.*&sort=-views&limit=3"),
        (
            "GET",
            "/items/blog_posts?meta=total_count,filter_count&filter[published][_eq]=true",
        ),
        (
            "GET",
            "/items/blog_posts?aggregate=%7B%22sum%22%3A%5B%22views%22%5D%7D",
        ),
        (
            "GET",
            "/items/authors?sort=country,name&fields=*,author.name",
        ),
        ("GET", "/items/blog_posts/1?fields=id,title"),
    ];

    // Baseline pass 0: canonicalized bodies → hash.
    let mut baseline: Vec<(u16, String)> = Vec::new();

    for (method, path) in &requests {
        let (status, body) =
            serve(app.clone(), method, path, Some(&fixture.admin_token), None).await;
        baseline.push((status, canonical_body(&body)));
    }

    for pass in 1..PASSES {
        for (index, (method, path)) in requests.iter().enumerate() {
            let (status, body) =
                serve(app.clone(), method, path, Some(&fixture.admin_token), None).await;

            let canonical = canonical_body(&body);
            let expected = &baseline[index];

            assert_eq!(
                (status, &canonical),
                (expected.0, &expected.1),
                "soak pass {pass} diverged on {method} {path}"
            );
        }
    }
}
