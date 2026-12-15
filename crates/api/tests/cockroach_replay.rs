//! Cockroach-rung golden replay — the cockroach matrix
//! (`goldens/cockroach/matrix.json`, captured from the live fork booted
//! `DB_CLIENT=cockroachdb` on :8064 against the runbook CockroachDB v25.4) is
//! replayed through the in-process api router against the SAME cockroach and
//! diffed.
//!
//! Cockroach presents as the pg wire and reports pg-spelled
//! `information_schema` types, so the engine boots its postgres dialect against
//! it (`Dialect::Postgres`). The single harness normalization applies: dev-mode
//! `extensions.stack` is stripped (the capture ran `NODE_ENV=development`).
//!
//! Flag-gated (`DIRECTUS_CRANK_TEST=1`) — the default battery stays hermetic.
//! Required env: `RS_NODE_TOKEN` + `RS_NODE_SECRET` (a fork-issued admin token
//! from the :8064 fork-on-cockroach boot — the cross-boot credential). Runbook
//! cockroach defaults apply (`RS_CRANK_*` overridable): 127.0.0.1:5113, db
//! `directus_dev_crank`, user `crank`, pw `crankpass` (insecure single-node —
//! passwords are accepted-but-unenforced at the wire).
//!
//! Fixture discipline: the seeded parity database must hold the fork-seeded
//! fixtures (4 authors / 5 posts / 3 tags / 4 junction rows). The self-driving
//! `post_create` fixture is sequence-normalized: the test deletes leftover
//! `capture create` rows and restarts `blog_posts_id_seq` to the capture-time
//! value (6 on cockroach), then tidies up after itself so reruns are
//! byte-stable.

#![cfg(feature = "loom-tests")]

use axum::body::Body;
use axum::http::Request;
use directus_api::state::{ApiConfig, AppState};
use directus_db::{Db, Dialect};
use serde_json::{Value, json};
use tower::ServiceExt;

const CRANK_MATRIX: &str = include_str!("goldens/cockroach/matrix.json");
const CREATED_ROW_TITLE: &str = "capture create";
/// The fork's create consumed id 6 on cockroach (seed occupies 1-5; the
/// cockroach capture wave began from a freshly tidied sequence position). The
/// create fixture pins the sequence so replays emit the captured id.
const CAPTURE_SEQUENCE: i64 = 6;
const SECRET: &str = "super-secret-test-key-0123456789abc";

fn crank_location() -> String {
    let host = std::env::var("RS_CRANK_HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
    let port = std::env::var("RS_CRANK_PORT").unwrap_or_else(|_| "5113".to_owned());
    let db = std::env::var("RS_CRANK_DATABASE").unwrap_or_else(|_| "directus_dev_crank".to_owned());
    let user = std::env::var("RS_CRANK_USER").unwrap_or_else(|_| "crank".to_owned());
    let password = std::env::var("RS_CRANK_PASSWORD").unwrap_or_else(|_| "crankpass".to_owned());
    format!("postgres://{user}:{password}@{host}:{port}/{db}")
}

async fn tidy_fixture(db: &Db) {
    // Two statements: cockroach prepared statements reject multi-command text
    // like postgres (`cannot insert multiple commands into a prepared
    // statement`), unlike sqlite's exec. The transaction scope keeps the pair
    // atomic. `ALTER SEQUENCE ... RESTART WITH` is live-verified on
    // cockroach v25.4 (next nextval hands the restarted value).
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

/// The 56-fixture cockroach matrix: engine bytes must match the live fork's
/// cockroach bytes (headline parity number for the cockroach rung).
#[tokio::test]
async fn cockroach_replay_matches_fork_cockroach_goldens() {
    if std::env::var("DIRECTUS_CRANK_TEST").is_err() {
        eprintln!("cockroach golden replay skipped: DIRECTUS_CRANK_TEST unset");
        return;
    }

    let Ok(token) = std::env::var("RS_NODE_TOKEN") else {
        panic!(
            "DIRECTUS_CRANK_TEST set but RS_NODE_TOKEN unset — login to the fork-on-cockroach first (dialect-stack-runbook cockroach section)"
        );
    };
    let secret = std::env::var("RS_NODE_SECRET").unwrap_or_else(|_| SECRET.to_owned());

    let db = Db::connect(Dialect::Postgres, &crank_location())
        .await
        .expect("cockroach pool (runbook stack on 127.0.0.1:5113)");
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

    let matrix: Vec<Value> = serde_json::from_str(CRANK_MATRIX).expect("cockroach matrix fixture");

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
        "{} cockroach golden divergence(s):\n{}",
        failures.len(),
        failures.join("\n---\n")
    );
}

/// Cross-boot: the fork-on-cockroach issues the admin token; the engine
/// resolves the FULL identity (roles tree ⋈ policies ⋈ access) against the
/// SAME cockroach — proves the uuid-bearing cockroach schema rides the pg
/// dialect's cast surface end-to-end (auth + permissions paths).
#[tokio::test]
async fn cross_boot_fork_token_resolves_identity_on_cockroach() {
    if std::env::var("DIRECTUS_CRANK_TEST").is_err() {
        eprintln!("cockroach cross-boot skipped: DIRECTUS_CRANK_TEST unset");
        return;
    }

    let Ok(token) = std::env::var("RS_NODE_TOKEN") else {
        panic!("DIRECTUS_CRANK_TEST set but RS_NODE_TOKEN unset");
    };

    let db = Db::connect(Dialect::Postgres, &crank_location())
        .await
        .expect("cockroach pool");
    let schema = std::sync::Arc::new(
        directus_schema::SchemaRegistry::connect(&db)
            .await
            .expect("registry"),
    );

    let state = AppState {
        db: db.clone(),
        schema,
        config: ApiConfig {
            secret: std::env::var("RS_NODE_SECRET").unwrap_or_else(|_| SECRET.to_owned()),
            crash_replication: true,
        },
    };

    let app = directus_api::router(state);

    let (status, body) = serve(
        app,
        "GET",
        "/items/blog_posts?sort=id&limit=1",
        Some(&token),
        None,
    )
    .await;

    assert_eq!(status, 200, "cross-boot read failed: {body}");
    let parsed: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(
        parsed["data"][0]["views"], 10,
        "fork-issued token resolving its identity on cockroach must read seeded bytes"
    );
}

/// CorrectAggregate mode under cockroach: the fork's own bytes, captured live
/// from the :8064 fork boot (`DB_CLIENT=cockroachdb`, same db) — pinned as the
/// mode-flagged replay target (CONTRACT aggregate_parity rule:
/// ReplicateForkBytes = default mode; CorrectAggregate = flag off).
///
/// The NUMERIC delta family: cockroach's `avg(int)` DIVIDES in DECIMAL and
/// pads to dscale 18 (`30.000000000000000000`) where pg's numeric avg pads to
/// dscale 16 (`30.0000000000000000`) — the engine's numeric wire decode
/// reproduces each server's exact text without a single dialect branch.
#[tokio::test]
async fn cockroach_correct_aggregate_serves_the_fork_cockroach_bytes() {
    if std::env::var("DIRECTUS_CRANK_TEST").is_err() {
        eprintln!("cockroach correct-aggregate pin skipped: DIRECTUS_CRANK_TEST unset");
        return;
    }

    let Ok(token) = std::env::var("RS_NODE_TOKEN") else {
        panic!("DIRECTUS_CRANK_TEST set but RS_NODE_TOKEN unset");
    };

    let db = Db::connect(Dialect::Postgres, &crank_location())
        .await
        .expect("cockroach pool");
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
            secret: std::env::var("RS_NODE_SECRET").unwrap_or_else(|_| SECRET.to_owned()),
            crash_replication: false,
        },
    };

    let app = directus_api::router(state);

    // avg rides NUMERIC → cockroach DSDECIMAL dscale-18 text through the
    // engine's numeric_out-mirroring wire decode.
    let (status, body) = serve(
        app.clone(),
        "GET",
        r#"/items/blog_posts?aggregate=%7B%22avg%22%3A%5B%22views%22%5D%7D"#,
        Some(&token),
        None,
    )
    .await;
    assert_eq!(status, 200, "correct-mode avg: {body}");
    assert_eq!(
        canonical_body(&body),
        r#"{"data":[{"avg":{"views":"30.000000000000000000"}}]}"#
    );

    // int8-as-string family on cockroach: count/sum ride strings (node-pg
    // keeps int8 text), min/max stay int4 numbers.
    let (status, body) = serve(
        app,
        "GET",
        r#"/items/blog_posts?aggregate=%7B%22count%22%3A%5B%22*%22%5D%2C%22sum%22%3A%5B%22views%22%5D%2C%22min%22%3A%5B%22views%22%5D%2C%22max%22%3A%5B%22views%22%5D%7D"#,
        Some(&token),
        None,
    )
    .await;
    assert_eq!(status, 200, "correct-mode joint aggregates: {body}");
    assert_eq!(
        canonical_body(&body),
        r#"{"data":[{"count":"5","sum":{"views":"150"},"min":{"views":10},"max":{"views":50}}]}"#
    );

    tidy_fixture(&db).await;
}
