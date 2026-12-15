//! Postgres-rung golden replay — the pg matrix (`goldens/pg/matrix.json`,
//! captured from the live fork against the shared Postgres) is replayed
//! through the in-process api router against the SAME postgres and diffed.
//!
//! The single harness normalization applies: dev-mode `extensions.stack` is
//! stripped (the capture ran `NODE_ENV=development`; this process runs the
//! production envelope posture).
//!
//! Flag-gated (`DIRECTUS_PG_TEST=1`) — the default battery stays hermetic.
//! Required env: `RS_NODE_TOKEN` + `RS_NODE_SECRET` (a fork-issued admin
//! token — login to the fork per dialect-stack-runbook §7; this doubles as the
//! cross-boot proof that the engine's HTTP layer accepts live fork tokens over
//! the uuid-bearing pg schema). Runbook pg defaults apply (`RS_PG_*` over-
//! ridable): 127.0.0.1:5100, db `directus_dev_pg`, user `postgres`, pw `secret`.
//!
//! Fixture discipline: the seeded parity database must hold the fork-seeded
//! fixtures (4 authors / 5 posts / 3 tags / 4 junction rows). The self-driving
//! `post_create` fixture is sequence-normalized: the test deletes leftover
//! `capture create` rows and restarts `blog_posts_id_seq` to the capture-time
//! value, then tidies up after itself so reruns are byte-stable.

#![cfg(feature = "loom-tests")]

use axum::body::Body;
use axum::http::Request;
use directus_api::state::{ApiConfig, AppState};
use directus_db::{Db, Dialect};
use serde_json::{Value, json};
use tower::ServiceExt;

const PG_MATRIX: &str = include_str!("goldens/pg/matrix.json");
const CREATED_ROW_TITLE: &str = "capture create";
/// The fork's create consumed id 7 (seed occupies 1-5; one earlier create ran
/// during the capture wave). The create fixture pins the sequence so replays
/// emit the captured id.
const CAPTURE_SEQUENCE: i64 = 7;
const SECRET: &str = "super-secret-test-key-0123456789abc";

fn pg_location() -> String {
    let host = std::env::var("RS_PG_HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
    let port = std::env::var("RS_PG_PORT").unwrap_or_else(|_| "5100".to_owned());
    let db = std::env::var("RS_PG_DATABASE").unwrap_or_else(|_| "directus_dev_pg".to_owned());
    let user = std::env::var("RS_PG_USER").unwrap_or_else(|_| "postgres".to_owned());
    let password = std::env::var("RS_PG_PASSWORD").unwrap_or_else(|_| "secret".to_owned());
    format!("postgres://{user}:{password}@{host}:{port}/{db}")
}

async fn tidy_fixture(db: &Db) {
    // Two statements: postgres prepared statements reject multi-command text
    // (`cannot insert multiple commands into a prepared statement`), unlike
    // sqlite's exec. The transaction scope keeps the pair atomic.
    db.execute_in_transaction(&[
        directus_db::Sql::raw(format!(
            "DELETE FROM blog_posts WHERE title = '{CREATED_ROW_TITLE}'"
        )),
        directus_db::Sql::raw(format!(
            "ALTER SEQUENCE blog_posts_id_seq RESTART WITH {CAPTURE_SEQUENCE}"
        )),
    ])
    .await
    .expect("fixture reset (seeded parity db per dialect-stack-runbook)");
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

/// The 56-fixture pg matrix: engine bytes must match the live fork's pg bytes
/// (headline parity number for the postgres rung).
#[tokio::test]
async fn postgres_replay_matches_fork_pg_goldens() {
    if std::env::var("DIRECTUS_PG_TEST").is_err() {
        eprintln!("pg golden replay skipped: DIRECTUS_PG_TEST unset");
        return;
    }

    let Ok(token) = std::env::var("RS_NODE_TOKEN") else {
        panic!(
            "DIRECTUS_PG_TEST set but RS_NODE_TOKEN unset — login to the fork first (dialect-stack-runbook §7)"
        );
    };
    let secret = std::env::var("RS_NODE_SECRET").unwrap_or_else(|_| SECRET.to_owned());

    let db = Db::connect(Dialect::Postgres, &pg_location())
        .await
        .expect("pg pool (runbook stack on 127.0.0.1:5100)");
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

    let matrix: Vec<Value> = serde_json::from_str(PG_MATRIX).expect("pg matrix fixture");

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

    tidy_fixture(&db).await;

    assert!(
        failures.is_empty(),
        "{} pg golden divergence(s):\n{}",
        failures.len(),
        failures.join("\n---\n")
    );
}
