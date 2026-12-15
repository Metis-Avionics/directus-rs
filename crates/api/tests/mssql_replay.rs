//! MSSQL-rung golden replay — the mssql matrix (`goldens/mssql/matrix.json`,
//! captured from the live fork against mssql/server:2025) is replayed through
//! the in-process api router against the SAME mssql and diffed.
//!
//! The single harness normalization applies: dev-mode `extensions.stack` is
//! stripped (the capture ran `NODE_ENV=development`; this process runs the
//! production envelope posture).
//!
//! Flag-gated (`DIRECTUS_MSSQL_TEST=1`) — the default battery stays hermetic.
//! Required env: `RS_NODE_TOKEN` + `RS_NODE_SECRET` (a fork-issued admin
//! token — login to the fork per dialect-stack-runbook §11 with the mssql env
//! block; this doubles as the cross-boot proof that the engine's HTTP layer
//! accepts live fork tokens over the uniqueidentifier-bearing mssql schema).
//! Runbook mssql defaults apply (`RS_MSSQL_*` overridable): 127.0.0.1:5103,
//! db `directus_dev_mssq`, user `mssq_rung`.
//!
//! Fixture discipline: the seeded parity database must hold the fork-seeded
//! fixtures (4 authors / 5 posts / 3 tags / 4 junction rows). The self-driving
//! `post_create` fixture is counter-normalized with the mssql IDENTITY tidy
//! (see `tidy_fixture`), then tidies up after itself so reruns are
//! byte-stable on a counter-drifted database.
//!
//! Compile gates: the house loom-tests gate (heavier live battery, off by
//! default so the hermetic default never builds it) AND the rung's TDS
//! bridge feature (workspace `mssql`).

#![cfg(all(feature = "loom-tests", feature = "mssql"))]

use axum::body::Body;
use axum::http::Request;
use directus_api::state::{ApiConfig, AppState};
use directus_db::{Db, Dialect};
use serde_json::{Value, json};
use tower::ServiceExt;

const MSSQL_MATRIX: &str = include_str!("goldens/mssql/matrix.json");
const CREATED_ROW_TITLE: &str = "capture create";
/// The fork's create consumed id 6 (seed occupies 1-5; the counter started
/// clean at capture time, matching the sqlite golden's position). The create
/// fixture pins the counter so replays emit the captured id.
const CAPTURE_SEQUENCE: i64 = 6;
const SECRET: &str = "super-secret-test-key-0123456789abc";

fn mssql_location() -> String {
    let host = std::env::var("RS_MSSQL_HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
    let port = std::env::var("RS_MSSQL_PORT").unwrap_or_else(|_| "5103".to_owned());
    let db = std::env::var("RS_MSSQL_DATABASE").unwrap_or_else(|_| "directus_dev_mssq".to_owned());
    let user = std::env::var("RS_MSSQL_USER").unwrap_or_else(|_| "mssq_rung".to_owned());
    let password = std::env::var("RS_MSSQL_PASSWORD").unwrap_or_else(|_| "RungTest@123".to_owned());
    // URL credentials must percent-encode reserved characters (`@` in the runbook
    // password); the bridge parses the mssql:// scheme with FromStr.
    let password = password.replace('@', "%40").replace(':', "%3A");
    format!("mssql://{user}:{password}@{host}:{port}/{db}?trust_certificate=true")
}

async fn tidy_fixture(db: &Db) {
    // MSSQL IDENTITY counter reality (verified live on 2025): `DBCC CHECKIDENT
    // (…, RESEED, n)` lowers freely and unconditionally (unlike mysql's
    // raise-only ALTER TABLE — the mysql rung needed the TRUNCATE rebuild);
    // deleting the fixture-create rows (id >= 6) never happens on a seeded
    // rerun, so the tidy is: cascade-safe junction delete first (the FKs are
    // enforced deletes — no FOREIGN_KEY_CHECKS knob exists on mssql), then
    // the posts, then the unconditional reseed. The seeded junction rows
    // (posts 1-5) stay intact across reruns.
    db.execute_in_transaction(&[
        directus_db::Sql::raw("DELETE FROM [blog_posts_tags] WHERE [post] >= 6"),
        directus_db::Sql::raw("DELETE FROM [blog_posts] WHERE [id] >= 6"),
        directus_db::Sql::raw("DBCC CHECKIDENT ('blog_posts', RESEED, 5)"),
    ])
    .await
    .expect("fixture tidy (cascade-safe delete + unconditional IDENTITY reseed)");

    // Postcondition: IDENT_CURRENT('blog_posts') sits at the capture position
    // 5 (the next INSERT hands 6, the captured id; verified live alongside the
    // spike). IDENT_CURRENT is `numeric(18,0)` → the DECIMAL-as-exact-text
    // decode arm surfaces "5".
    let rows = db
        .fetch_rows(&directus_db::Sql::raw(
            "SELECT IDENT_CURRENT('blog_posts') AS cur",
        ))
        .await
        .expect("IDENTITY probe");
    assert_eq!(
        rows[0].get("cur"),
        Some(&json!("5")),
        "blog_posts IDENTITY did not sit at the capture base (5 → next 6) — \
         the RESEED tidy did not land"
    );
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

/// The 56-fixture mssql matrix: engine bytes must match the live fork's mssql
/// bytes (headline parity number for the mssql rung).
#[tokio::test]
async fn mssql_replay_matches_fork_mssql_goldens() {
    if std::env::var("DIRECTUS_MSSQL_TEST").is_err() {
        eprintln!("mssql golden replay skipped: DIRECTUS_MSSQL_TEST unset");
        return;
    }

    let Ok(token) = std::env::var("RS_NODE_TOKEN") else {
        panic!(
            "DIRECTUS_MSSQL_TEST set but RS_NODE_TOKEN unset — login to the fork first (dialect-stack-runbook §11, mssql env block)"
        );
    };
    let secret = std::env::var("RS_NODE_SECRET").unwrap_or_else(|_| SECRET.to_owned());

    let db = Db::connect(Dialect::MsSql, &mssql_location())
        .await
        .expect("mssql pool (runbook stack on 127.0.0.1:5103)");
    tidy_fixture(&db).await;

    let schema = std::sync::Arc::new(
        directus_schema::SchemaRegistry::connect(&db)
            .await
            .expect("registry"),
    );

    let state = AppState {
        db: db.clone(),
        schema,
        config: ApiConfig {
            secret,
            crash_replication: true,
        },
    };

    let app = directus_api::router(state);

    let matrix: Vec<Value> = serde_json::from_str(MSSQL_MATRIX).expect("mssql matrix fixture");

    let mut failures = Vec::new();

    for entry in &matrix {
        let id = entry["id"].as_str().expect("id");
        let method = entry["method"].as_str().expect("method");
        let path = entry["path"].as_str().expect("path");

        let token_ref = match entry["auth"].as_str() {
            Some("admin") => Some(token.as_str()),
            Some("static") => entry["token"].as_str(),
            _ => None,
        };

        let body_override = if id == "post_create" {
            Some(json!({"title": CREATED_ROW_TITLE, "views": 99, "published": true}).to_string())
        } else {
            None
        };

        let (status, body) = serve(
            app.clone(),
            method,
            path,
            token_ref,
            body_override.as_deref(),
        )
        .await;

        let expected_status = entry["status"].as_u64().unwrap_or(0) as u16;
        let expected_body = entry["body"].as_str().map(canonical_body);

        let ok = status == expected_status
            && (entry["status_only"].as_bool().unwrap_or(false)
                || expected_body.is_none_or(|expected| canonical_body(&body) == expected));

        if !ok {
            failures.push(format!(
                "{id}: status {status} vs {expected_status}\n  actual:   {}\n  expected: {}",
                canonical_body(&body),
                entry["body"].as_str().unwrap_or_default()
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "{} mssql golden divergence(s):\n{}",
        failures.len(),
        failures.join("\n---\n")
    );

    // Mode-contract probes ride the same test (shared parity database; cargo
    // runs test fns concurrently — the fixture state must not interleave).
    correct_aggregate_probes(&db, &token).await;
}

/// Correct-aggregate parity on the live mssql database (`shadow_selftest.rs`
/// mode contract): with `parity.crash_replication=false` the `aggregate` code
/// path serves typed/correct shapes — on mssql the fork's own working JSON
/// aggregate serves **T-SQL int arithmetic**: `AVG(int)` truncates to INT
/// (verified live fork bytes over views 10..50 + 99: `41`, not 41.5 — the
/// mssql AVG-int-truncation family, unlike mysql's DECIMAL text `41.5000` or
/// pg's numeric text), `SUM(int)` stays a JS number `249` (no DECIMAL-as-text
/// family on mssql aggregates), and group-by bit groups ride booleans.
/// Runs INSIDE the replay test: both in-process tests share the one parity
/// database, and cargo runs test fns concurrently — the fork-verified fixture
/// state must not interleave.
async fn correct_aggregate_probes(db: &Db, token: &str) {
    // Own tidy first: the replay battery's create above advanced the counter.
    tidy_fixture(db).await;

    let secret = std::env::var("RS_NODE_SECRET").unwrap_or_else(|_| SECRET.to_owned());

    let schema = std::sync::Arc::new(
        directus_schema::SchemaRegistry::connect(db)
            .await
            .expect("registry"),
    );

    let state = AppState {
        db: db.clone(),
        schema,
        config: ApiConfig {
            secret,
            crash_replication: false,
        },
    };

    let app = directus_api::router(state);

    // Recreate the capture-time fixture row (the live fork verified these
    // aggregate bytes over the created row too: views 10..50 + 99).
    let (_, create_body) = serve(
        app.clone(),
        "POST",
        "/items/blog_posts",
        Some(token),
        Some(json!({"title": CREATED_ROW_TITLE, "views": 99, "published": true}).to_string())
            .as_deref(),
    )
    .await;

    assert_eq!(
        canonical_body(&create_body),
        "{\"data\":{\"id\":6,\"title\":\"capture create\",\"views\":99,\"published\":true,\"author\":null}}"
            .to_owned(),
        "mssql create read-back surfaces registry field order + BIT booleans"
    );

    // The fork's own working JSON aggregate shape (the bracket crash shape is
    // 500 in both modes): `aggregate={"avg":["views"]}` over the seeded rows
    // (views 10..50 + the created 99 row) → mssql AVG(int) truncates to INT.
    let (status, avg_body) = serve(
        app.clone(),
        "GET",
        "/items/blog_posts?aggregate={\"avg\":[\"views\"]}",
        Some(token),
        None,
    )
    .await;

    assert_eq!(status, 200);
    assert_eq!(
        canonical_body(&avg_body),
        "{\"data\":[{\"avg\":{\"views\":41}}]}".to_owned(),
        "mssql avg rides T-SQL AVG(int) int-truncation (41, not 41.5)"
    );

    let (status, sum_body) = serve(
        app.clone(),
        "GET",
        "/items/blog_posts?aggregate={\"sum\":[\"views\"]}",
        Some(token),
        None,
    )
    .await;

    assert_eq!(status, 200);
    assert_eq!(
        canonical_body(&sum_body),
        "{\"data\":[{\"sum\":{\"views\":249}}]}".to_owned(),
        "mssql sum(int) rides a JS number (no DECIMAL-as-text family on mssql aggregates)"
    );

    // Group ordering: injected `sort = group[0]` (fork get-allowed-sort) must
    // hold on mssql (groups ride the injected group-field sort, ordering
    // bit groups false<true — the T-SQL ORDER BY over the bit column).
    let (status, group_body) = serve(
        app,
        "GET",
        "/items/blog_posts?groupBy=published&fields=published",
        Some(token),
        None,
    )
    .await;

    assert_eq!(status, 200);
    assert_eq!(
        canonical_body(&group_body),
        "{\"data\":[{\"published\":false},{\"published\":true}]}".to_owned(),
        "group-by groups ride the injected group-field sort (mssql bit groups as booleans)"
    );

    // Scope tidy: remove the created row again (RESEED rides tidy_fixture).
    tidy_fixture(db).await;
}
