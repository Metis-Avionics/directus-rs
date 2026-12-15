//! Oracle-rung golden replay — the oracle matrix
//! (`goldens/oracle/matrix.json`, captured from the live fork booted
//! `DB_CLIENT=oracledb` on :8068 against the runbook Oracle Free 23
//! (gvenzl/oracle-free:23-slim, 127.0.0.1:5104 service `FREEPDB1`) is replayed
//! through the in-process api router against the SAME database and diffed.
//!
//! The engine boots its Oracle dialect over **Oracle's own pure-Rust thin
//! driver** (`oracledb` crate — github.com/oracle/rust-oracledb, the
//! node-oracledb lineage the fork's knex client rides; sqlx 0.9.1 ships no
//! oracle database). The single harness normalization applies: dev-mode
//! `extensions.stack` is stripped (the capture ran `NODE_ENV=development`, the
//! same posture that carried the 15 dev-stack fixtures on every fork-captured
//! sibling matrix).
//!
//! Flag-gated (`DIRECTUS_ORACLE_TEST=1`) — the default battery stays hermetic.
//! Required env: `RS_NODE_TOKEN` + `RS_NODE_SECRET` (a fork-issued admin token
//! from the :8068 fork-on-oracle boot — the cross-boot credential). Runbook
//! oracle defaults apply (`RS_ORACLE_*` overridable): 127.0.0.1:5104, service
//! `FREEPDB1`, user `secretsysuser`, pw `secretpassword`.
//!
//! Fixture discipline: the seeded parity schema must hold the fork-seeded
//! fixtures (4 authors / 5 posts / 3 tags / 4 junction rows). The self-driving
//! `post_create` fixture is sequence-normalized like the cockroach rung: the
//! test deletes leftover `capture create` rows and restarts `blog_posts_seq`
//! ( knex-oracle rides `<table>_seq` sequences + BEFORE-INSERT triggers — no
//! identity columns) to the capture-time value (6), then tidies up after
//! itself so reruns are byte-stable.

#![cfg(all(feature = "loom-tests", feature = "oracle"))]

use axum::body::Body;
use axum::http::Request;
use directus_api::state::{ApiConfig, AppState};
use directus_db::{Db, Dialect};
use serde_json::{Value, json};
use tower::ServiceExt;

const ORACLE_MATRIX: &str = include_str!("goldens/oracle/matrix.json");
const CREATED_ROW_TITLE: &str = "capture create";
/// The fork's create consumed id 6 on oracle (seed occupies 1-5; the oracle
/// capture began from a freshly restarted sequence position). The create
/// fixture pins the sequence so replays emit the captured id.
const CAPTURE_SEQUENCE: i64 = 6;
const SECRET: &str = "super-secret-test-key-0123456789abc";

fn oracle_location() -> String {
    let host = std::env::var("RS_ORACLE_HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
    let port = std::env::var("RS_ORACLE_PORT").unwrap_or_else(|_| "5104".to_owned());
    let service = std::env::var("RS_ORACLE_SERVICE").unwrap_or_else(|_| "FREEPDB1".to_owned());
    let user = std::env::var("RS_ORACLE_USER").unwrap_or_else(|_| "secretsysuser".to_owned());
    let password =
        std::env::var("RS_ORACLE_PASSWORD").unwrap_or_else(|_| "secretpassword".to_owned());
    format!("oracle://{user}:{password}@{host}:{port}/{service}")
}

async fn tidy_fixture(db: &Db) {
    // The fork's knex-oracle schema is quoted-lowercase throughout
    // (knex quotes every identifier on oracle); the DDL rides
    // `<table>_seq` sequences with BEFORE-INSERT trigger increments —
    // `ALTER SEQUENCE ... RESTART START WITH` is live-verified on
    // oracle 23.26.4 (next nextval hands the restarted value).
    db.execute_in_transaction(&[
        directus_db::Sql::raw(format!(
            r#"DELETE FROM "blog_posts" WHERE "title" = '{CREATED_ROW_TITLE}'"#
        )),
        directus_db::Sql::raw(format!(
            r#"ALTER SEQUENCE "blog_posts_seq" RESTART START WITH {CAPTURE_SEQUENCE}"#
        )),
    ])
    .await
    .expect("fixture reset (seeded parity schema per dialect-stack-runbook)");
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

/// The 56-fixture oracle matrix: engine bytes must match the live fork's
/// oracle bytes (headline parity number for the oracle rung).
#[tokio::test]
async fn oracle_replay_matches_fork_oracle_goldens() {
    if std::env::var("DIRECTUS_ORACLE_TEST").is_err() {
        eprintln!("oracle golden replay skipped: DIRECTUS_ORACLE_TEST unset");
        return;
    }

    let Ok(token) = std::env::var("RS_NODE_TOKEN") else {
        panic!(
            "DIRECTUS_ORACLE_TEST set but RS_NODE_TOKEN unset — login to the fork-on-oracle first (dialect-stack-runbook oracle section)"
        );
    };
    let secret = std::env::var("RS_NODE_SECRET").unwrap_or_else(|_| SECRET.to_owned());

    let db = Db::connect(Dialect::Oracle, &oracle_location())
        .await
        .expect("oracle pool (runbook stack on 127.0.0.1:5104)");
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

    let matrix: Vec<Value> = serde_json::from_str(ORACLE_MATRIX).expect("oracle matrix fixture");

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
        "{} oracle golden divergence(s):\n{}",
        failures.len(),
        failures.join("\n---\n")
    );
}

/// Cross-boot: the fork-on-oracle issues the admin token; the engine resolves
/// the FULL identity (roles tree ⋈ policies ⋈ access) against the SAME
/// oracle schema — proves the quoted-lowercase fork schema rides the engine's
/// dialect quoting + `SYSDATE` session-expiry surface end-to-end (auth +
/// permissions paths; `expires` is TIMESTAMP WITH LOCAL TIME ZONE compared
/// against server-side SYSDATE per the fork's request-time posture).
#[tokio::test]
async fn cross_boot_fork_token_resolves_identity_on_oracle() {
    if std::env::var("DIRECTUS_ORACLE_TEST").is_err() {
        eprintln!("oracle cross-boot skipped: DIRECTUS_ORACLE_TEST unset");
        return;
    }

    let Ok(token) = std::env::var("RS_NODE_TOKEN") else {
        panic!("DIRECTUS_ORACLE_TEST set but RS_NODE_TOKEN unset");
    };

    let db = Db::connect(Dialect::Oracle, &oracle_location())
        .await
        .expect("oracle pool");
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
        "fork-issued token resolving its identity on oracle must read seeded bytes"
    );
}

/// CorrectAggregate mode under oracle: the fork's own bytes, captured live
/// from the :8068 fork boot (`DB_CLIENT=oracledb`, same schema, seeded state)
/// — pinned as the mode-flagged replay target (CONTRACT aggregate_parity
/// rule: ReplicateForkBytes = default mode; CorrectAggregate = flag off).
///
/// The NUMBER delta family: oracle's `avg(NUMBER)` divides exactly and
/// node-oracledb decodes NUMBER to JS numbers — `30` on the seeded state
/// (10..50) as an integral number, not text; count/sum/min/max stay numbers
/// too (unlike mysql's DECIMAL-as-text sum and cockroach/pg's int8-as-text
/// count/sum — the fork's knex oracledb `prepBindings`/fetch posture carries
/// no string casts).
#[tokio::test]
async fn oracle_correct_aggregate_serves_the_fork_oracle_bytes() {
    if std::env::var("DIRECTUS_ORACLE_TEST").is_err() {
        eprintln!("oracle correct-aggregate pin skipped: DIRECTUS_ORACLE_TEST unset");
        return;
    }

    let Ok(token) = std::env::var("RS_NODE_TOKEN") else {
        panic!("DIRECTUS_ORACLE_TEST set but RS_NODE_TOKEN unset");
    };

    let db = Db::connect(Dialect::Oracle, &oracle_location())
        .await
        .expect("oracle pool");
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

    // Correct-mode avg: the fork's live oracle avg over the seeded state
    // (captured: {"data":[{"avg":{"views":30}}]}) — NUMBER → JS number.
    let (status, body) = serve(
        app.clone(),
        "GET",
        r#"/items/blog_posts?aggregate=%7B%22avg%22%3A%5B%22views%22%5D%7D"#,
        Some(&token),
        None,
    )
    .await;
    assert_eq!(status, 200, "correct-mode avg: {body}");
    assert_eq!(canonical_body(&body), r#"{"data":[{"avg":{"views":30}}]}"#);

    // Joint aggregates: count/sum/min/max all ride NUMBER → JS numbers
    // (captured: {"data":[{"count":5,"sum":{"views":150},"min":{"views":10},
    // "max":{"views":50}}]}).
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
        r#"{"data":[{"count":5,"sum":{"views":150},"min":{"views":10},"max":{"views":50}}]}"#
    );

    tidy_fixture(&db).await;
}
