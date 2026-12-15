//! Cross-boot token proof: a token issued by the live Node reference must
//! verify in the Rust port. Requires a running fork (runbook port 8061) and
//! env `RS_NODE_TOKEN` + `RS_NODE_SECRET`; skipped (non-failing) when unset so
//! the default battery stays hermetic.
//!
//! Procedure used during the M1 capture (see docs/SESSION_NOTES.md): login to
//! the reference (`POST /auth/login`), then run
//! `RS_NODE_TOKEN=<access_token> RS_NODE_SECRET=<SECRET> cargo test -p
//! directus-auth --test cross_boot`.
//!
//! Postgres rung (`DIRECTUS_PG_TEST=1`): the same fork-issued token is verified
//! through the FULL identity-resolution path against the shared Postgres
//! (`127.0.0.1:5100`, db `directus_dev_pg` — the fork's bootstrapped schema
//! with uuid identity columns). This is the dialect ladder's first rung cross-
//! boot proof: uuid role-tree/policy reads must resolve the fork's uuid claims
//! (see `crates/api/tests/goldens/pg/` for the pg golden matrix).
//!
//! MySQL rung (`DIRECTUS_MYSQL_TEST=1`): the same proof against the shared
//! MySQL (`127.0.0.1:5101`, db `directus_dev_mysql`), where the fork's identity
//! tables carry char(36) uuid spellings (not native uuid columns like pg) —
//! text binds compare bare, the session-expiry filter rides `now()`, and every
//! identifier lowers to backticks (see `crates/api/tests/goldens/mysql/`).

#![cfg(feature = "loom-tests")]

use directus_auth::jwt::verify_access_jwt;

fn pg_location() -> String {
    let host = std::env::var("RS_PG_HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
    let port = std::env::var("RS_PG_PORT").unwrap_or_else(|_| "5100".to_owned());
    let db = std::env::var("RS_PG_DATABASE").unwrap_or_else(|_| "directus_dev_pg".to_owned());
    let user = std::env::var("RS_PG_USER").unwrap_or_else(|_| "postgres".to_owned());
    let password = std::env::var("RS_PG_PASSWORD").unwrap_or_else(|_| "secret".to_owned());
    format!("postgres://{user}:{password}@{host}:{port}/{db}")
}

fn mysql_location() -> String {
    let host = std::env::var("RS_MYSQL_HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
    let port = std::env::var("RS_MYSQL_PORT").unwrap_or_else(|_| "5101".to_owned());
    let db = std::env::var("RS_MYSQL_DATABASE").unwrap_or_else(|_| "directus_dev_mysql".to_owned());
    let user = std::env::var("RS_MYSQL_USER").unwrap_or_else(|_| "root".to_owned());
    let password = std::env::var("RS_MYSQL_PASSWORD").unwrap_or_else(|_| "secret".to_owned());
    format!("mysql://{user}:{password}@{host}:{port}/{db}")
}

fn mssql_location() -> String {
    let host = std::env::var("RS_MSSQL_HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
    let port = std::env::var("RS_MSSQL_PORT").unwrap_or_else(|_| "5103".to_owned());
    let db = std::env::var("RS_MSSQL_DATABASE").unwrap_or_else(|_| "directus_dev_mssq".to_owned());
    let user = std::env::var("RS_MSSQL_USER").unwrap_or_else(|_| "mssq_rung".to_owned());
    let password = std::env::var("RS_MSSQL_PASSWORD").unwrap_or_else(|_| "RungTest@123".to_owned());
    let password = password.replace('@', "%40").replace(':', "%3A");
    format!("mssql://{user}:{password}@{host}:{port}/{db}?trust_certificate=true")
}

#[tokio::test]
async fn node_issued_access_token_verifies() {
    let Ok(token) = std::env::var("RS_NODE_TOKEN") else {
        eprintln!("cross-boot proof skipped: RS_NODE_TOKEN unset");
        return;
    };
    let secret = std::env::var("RS_NODE_SECRET").unwrap_or_default();

    let payload = verify_access_jwt(&token, &secret)
        .expect("Node-issued access token must verify in the Rust port (HS256 + iss directus)");

    assert_eq!(
        payload.get("iss").and_then(serde_json::Value::as_str),
        Some("directus")
    );
    assert!(
        payload.get("session").is_some() || payload.get("id").is_some(),
        "fork access tokens carry a session or id claim"
    );
}

/// Postgres-rung cross-boot: the fork-issued token resolves through the REAL
/// fork schema on postgres — uuid `directus_roles.id`/`directus_access.role`
/// comparisons against the token's uuid claims, and the admin/app merge. Flag-
/// gated (`DIRECTUS_PG_TEST=1`; runbook creds used by default, `RS_PG_*` over-
/// ridable) so the default suite never touches network servers.
#[tokio::test]
async fn node_issued_token_resolves_identity_on_postgres() {
    if std::env::var("DIRECTUS_PG_TEST").is_err() {
        eprintln!("pg cross-boot skipped: DIRECTUS_PG_TEST unset");
        return;
    }

    let Ok(token) = std::env::var("RS_NODE_TOKEN") else {
        panic!(
            "DIRECTUS_PG_TEST set but RS_NODE_TOKEN unset — login to the fork first (dialect-stack-runbook §7)"
        );
    };
    let secret = std::env::var("RS_NODE_SECRET").unwrap_or_default();

    let db = directus_db::Db::connect(directus_db::Dialect::Postgres, &pg_location())
        .await
        .expect("pg pool for cross-boot (runbook stack on 127.0.0.1:5100)");

    let identity = directus_auth::verify::verify_token(&db, Some(&token), &secret, 0, "127.0.0.1")
        .await
        .expect("fork-issued token must resolve its identity against the pg schema");

    assert!(
        identity.admin,
        "the fork admin token resolves admin access over uuid policy joins"
    );
    assert!(identity.app);
    assert!(
        identity.role.is_some_and(|role| !role.is_empty()),
        "role claim resolves from the fork's uuid role id"
    );
    assert!(
        !identity.roles.is_empty(),
        "roles tree walks the fork's uuid parent chain"
    );
}

/// MySQL-rung cross-boot (`DIRECTUS_MYSQL_TEST=1`): the fork-issued token
/// resolves through the REAL fork schema on mysql — char(36) uuid identity
/// columns compare bare (the fork's mysql DDL has no uuid column family), the
/// TIMESTAMP session-expiry filter rides `now()` like pg, and backquoted
/// identifiers parse where pg-style double quotes would be string literals.
#[tokio::test]
async fn node_issued_token_resolves_identity_on_mysql() {
    if std::env::var("DIRECTUS_MYSQL_TEST").is_err() {
        eprintln!("mysql cross-boot skipped: DIRECTUS_MYSQL_TEST unset");
        return;
    }

    let Ok(token) = std::env::var("RS_NODE_TOKEN") else {
        panic!(
            "DIRECTUS_MYSQL_TEST set but RS_NODE_TOKEN unset — login to the fork first (dialect-stack-runbook §7, mysql env block)"
        );
    };
    let secret = std::env::var("RS_NODE_SECRET").unwrap_or_default();

    let db = directus_db::Db::connect(directus_db::Dialect::MySql, &mysql_location())
        .await
        .expect("mysql pool for cross-boot (runbook stack on 127.0.0.1:5101)");

    let identity = directus_auth::verify::verify_token(&db, Some(&token), &secret, 0, "127.0.0.1")
        .await
        .expect("fork-issued token must resolve its identity against the mysql schema");

    assert!(
        identity.admin,
        "the fork admin token resolves admin access over char(36) policy joins"
    );
    assert!(identity.app);
    assert!(
        identity.role.is_some_and(|role| !role.is_empty()),
        "role claim resolves from the fork's char(36) role id"
    );
    assert!(
        !identity.roles.is_empty(),
        "roles tree walks the fork's parent chain"
    );
}

/// MSSQL-rung cross-boot (`DIRECTUS_MSSQL_TEST=1`): the fork-issued token
/// resolves through the REAL fork schema on mssql/server:2025 — UNIQUEIDENTIFIER
/// identity columns compare against NVARCHAR-bound param spellings (the
/// T-SQL implicit varchar→uniqueidentifier comparison, verified live on the
/// fork's own bootstrapped schema), the DATETIME2 session-expiry filter rides
/// `GETDATE()` under the fork's `useUTC:false` posture, and
/// square-bracket-quoted identifiers parse where pg backticks would be
/// string literals. The registry path also proves the sys.*-catalog
/// introspection (fork mssql `overview()` mirror) resolves the identity
/// tables' fields exactly.
#[tokio::test]
async fn node_issued_token_resolves_identity_on_mssql() {
    if std::env::var("DIRECTUS_MSSQL_TEST").is_err() {
        eprintln!("mssql cross-boot skipped: DIRECTUS_MSSQL_TEST unset");
        return;
    }

    let Ok(token) = std::env::var("RS_NODE_TOKEN") else {
        panic!(
            "DIRECTUS_MSSQL_TEST set but RS_NODE_TOKEN unset — login to the fork first (dialect-stack-runbook §11, mssql env block)"
        );
    };
    let secret = std::env::var("RS_NODE_SECRET").unwrap_or_default();

    let db = directus_db::Db::connect(directus_db::Dialect::MsSql, &mssql_location())
        .await
        .expect("mssql pool for cross-boot (runbook stack on 127.0.0.1:5103)");

    let identity = directus_auth::verify::verify_token(&db, Some(&token), &secret, 0, "127.0.0.1")
        .await
        .expect("fork-issued token must resolve its identity against the mssql schema");

    assert!(
        identity.admin,
        "the fork admin token resolves admin access over uniqueidentifier policy joins"
    );
    assert!(identity.app);
    assert!(
        identity.role.is_some_and(|role| !role.is_empty()),
        "role claim resolves from the fork's uniqueidentifier role id"
    );
    assert!(
        !identity.roles.is_empty(),
        "roles tree walks the fork's parent chain"
    );
}
