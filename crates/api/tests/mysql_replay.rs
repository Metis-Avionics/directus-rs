//! MySQL-rung golden replay — the mysql matrix (`goldens/mysql/matrix.json`,
//! captured from the live fork against the shared MySQL 9.7) is replayed
//! through the in-process api router against the SAME mysql and diffed.
//!
//! The single harness normalization applies: dev-mode `extensions.stack` is
//! stripped (the capture ran `NODE_ENV=development`; this process runs the
//! production envelope posture).
//!
//! Flag-gated (`DIRECTUS_MYSQL_TEST=1`) — the default battery stays hermetic.
//! Required env: `RS_NODE_TOKEN` + `RS_NODE_SECRET` (a fork-issued admin
//! token — login to the fork per dialect-stack-runbook §7 with the mysql env
//! block; this doubles as the cross-boot proof that the engine's HTTP layer
//! accepts live fork tokens over the char(36)-bearing mysql schema). Runbook
//! mysql defaults apply (`RS_MYSQL_*` overridable): 127.0.0.1:5101, db
//! `directus_dev_mysql`, user `root`, pw `secret`.
//!
//! Fixture discipline: the seeded parity database must hold the fork-seeded
//! fixtures (4 authors / 5 posts / 3 tags / 4 junction rows). The self-driving
//! `post_create` fixture is counter-normalized with a TRUNCATE-based rebuild
//! of `blog_posts` (see `tidy_fixture`), then tidies up after itself so reruns
//! are byte-stable even on a counter-drifted database.
//!
//! MySQL scope note: each tidy statement shares one tx scope —
//! `FOREIGN_KEY_CHECKS` is session-scoped — and MySQL DDL implicitly commits
//! inside that scope ("do not mix transactions and DDL"); the scope exists so
//! the rebuild cannot interleave with a concurrent reader.

#![cfg(feature = "loom-tests")]

use axum::body::Body;
use axum::http::Request;
use directus_api::state::{ApiConfig, AppState};
use directus_db::{Db, Dialect};
use serde_json::{Value, json};
use tower::ServiceExt;

const MYSQL_MATRIX: &str = include_str!("goldens/mysql/matrix.json");
const CREATED_ROW_TITLE: &str = "capture create";
/// The fork's create consumed id 6 (seed occupies 1-5; the counter started
/// clean at capture time, matching the sqlite golden's position). The create
/// fixture pins the counter so replays emit the captured id.
const CAPTURE_SEQUENCE: i64 = 6;
const SECRET: &str = "super-secret-test-key-0123456789abc";

fn mysql_location() -> String {
    let host = std::env::var("RS_MYSQL_HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
    let port = std::env::var("RS_MYSQL_PORT").unwrap_or_else(|_| "5101".to_owned());
    let db = std::env::var("RS_MYSQL_DATABASE").unwrap_or_else(|_| "directus_dev_mysql".to_owned());
    let user = std::env::var("RS_MYSQL_USER").unwrap_or_else(|_| "root".to_owned());
    let password = std::env::var("RS_MYSQL_PASSWORD").unwrap_or_else(|_| "secret".to_owned());
    format!("mysql://{user}:{password}@{host}:{port}/{db}")
}

async fn tidy_fixture(db: &Db) {
    // MySQL counter reality (verified live on 9.7): deleting rows never resets
    // the persisted InnoDB counter, restart doesn't reset it on 8+, and
    // `ALTER TABLE … AUTO_INCREMENT` raises only — there is no pg `RESTART
    // WITH` analog. The fork resets counters its own way (fresh installs /
    // collection re-creation DDL), so the tidy mirrors that deterministically:
    // TRUNCATE resets the counter to 1 even mid-drift, and re-inserting the
    // seeded rows under explicit ids 1..5 lands the counter at the capture
    // position (6). TRUNCATE on a parent table is only allowed with
    // FOREIGN_KEY_CHECKS off — and that SET is session-scoped, so every
    // statement shares ONE tx scope (one pooled connection). DDL inside the
    // scope implicitly commits per MySQL's "do not mix transactions and DDL"
    // posture; the scope keeps the rebuild atomic to readers.
    db.execute_in_transaction(&[
        directus_db::Sql::raw("SET FOREIGN_KEY_CHECKS = 0"),
        directus_db::Sql::raw("TRUNCATE TABLE blog_posts"),
        directus_db::Sql::raw("SET FOREIGN_KEY_CHECKS = 1"),
        directus_db::Sql::raw(
            "INSERT INTO blog_posts (id, title, views, published, author) VALUES \
             (1, 'parity alpha', 10, 1, 1), \
             (2, 'parity beta', 20, 1, 2), \
             (3, 'parity gamma', 30, 0, 1), \
             (4, 'parity delta', 40, 1, 3), \
             (5, 'parity epsilon', 50, 0, NULL)",
        ),
    ])
    .await
    .expect("fixture rebuild (capture-time counter discipline; junction FKs ride by name)");

    // Postcondition: the counter sits at the capture position (TRUNCATE reset
    // the dictionary to 1, explicit ids 1..5 advanced it to 6). The dictionary
    // (SHOW CREATE TABLE) is the exact source — information_schema.AUTO_INCREMENT
    // is a dynamic InnoDB estimate that lags after churn (verified live: DDL
    // counter 6 while the estimate read 8, which false-panicked the probe).
    let rows = db
        .fetch_rows(&directus_db::Sql::raw("SHOW CREATE TABLE `blog_posts`"))
        .await
        .expect("DDL probe");
    let ddl = rows[0]
        .get("Create Table")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let counter: Option<i64> = ddl.split("AUTO_INCREMENT=").nth(1).and_then(|tail| {
        let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse().ok()
    });

    if counter != Some(CAPTURE_SEQUENCE) {
        panic!(
            "blog_posts counter {counter:?} != capture position {CAPTURE_SEQUENCE} — \
             the TRUNCATE-based fixture rebuild did not land"
        );
    }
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

/// The 56-fixture mysql matrix: engine bytes must match the live fork's mysql
/// bytes (headline parity number for the mysql rung).
#[tokio::test]
async fn mysql_replay_matches_fork_mysql_goldens() {
    if std::env::var("DIRECTUS_MYSQL_TEST").is_err() {
        eprintln!("mysql golden replay skipped: DIRECTUS_MYSQL_TEST unset");
        return;
    }

    let Ok(token) = std::env::var("RS_NODE_TOKEN") else {
        panic!(
            "DIRECTUS_MYSQL_TEST set but RS_NODE_TOKEN unset — login to the fork first (dialect-stack-runbook §7, mysql env block)"
        );
    };
    let secret = std::env::var("RS_NODE_SECRET").unwrap_or_else(|_| SECRET.to_owned());

    let db = Db::connect(Dialect::MySql, &mysql_location())
        .await
        .expect("mysql pool (runbook stack on 127.0.0.1:5101)");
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

    let matrix: Vec<Value> = serde_json::from_str(MYSQL_MATRIX).expect("mysql matrix fixture");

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
        "{} mysql golden divergence(s):\n{}",
        failures.len(),
        failures.join("\n---\n")
    );

    // Mode-contract probes ride the same test (shared parity database; cargo
    // runs test fns concurrently — the fixture state must not interleave).
    correct_aggregate_probes(&db, &token).await;
}

/// Correct-aggregate parity on the live mysql database (`shadow_selftest.rs`
/// mode contract): with `parity.crash_replication=false` the `aggregate` code
/// path serves typed/correct shapes — on mysql the avg/sum DECIMAL text forms
/// must surface exactly as the fork's own working JSON aggregate serves them
/// (`avg(int) → "41.5000"`, `sum → `"249"` (mysql2's `decimalNumbers`-off
/// casting). Runs INSIDE the replay test: both in-process tests share the one
/// parity database, and cargo runs test fns concurrently — the fork-verified
/// fixture state must not interleave.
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
        "{\"data\":{\"author\":null,\"id\":6,\"published\":1,\"title\":\"capture create\",\"views\":99}}"
            .to_owned(),
        "mysql create read-back surfaces registry field order + TINYINT(1) numbers"
    );

    // The fork's own working JSON aggregate shape (the bracket crash shape is
    // 500 in both modes): `aggregate={"avg":["views"]}` over the seeded rows
    // (views 10..50 + the created 99 row) → mysql DECIMAL(…,4) text.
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
        "{\"data\":[{\"avg\":{\"views\":\"41.5000\"}}]}".to_owned(),
        "mysql avg rides DECIMAL scale-4 text (mysql2 decimalNumbers-off)"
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
        "{\"data\":[{\"sum\":{\"views\":\"249\"}}]}".to_owned(),
        "mysql sum(int) rides DECIMAL(32,0) text — the mysql DECIMAL-as-string family"
    );

    // Group ordering: injected `sort = group[0]` (fork get-allowed-sort) must
    // hold on mysql where GROUP BY no longer implicitly sorts.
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
        "{\"data\":[{\"published\":0},{\"published\":1}]}".to_owned(),
        "group-by groups ride the injected group-field sort (mysql groups unsorted)"
    );

    // Scope tidy: remove the created row again (counter reset rides tidy_fixture).
    tidy_fixture(db).await;
}
