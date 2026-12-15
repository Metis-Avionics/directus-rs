//! Session/static-token resolution against a fixture DB carrying the fork's
//! `directus_users`/`directus_sessions`/`directus_roles`/`directus_access`/
//! `directus_policies` semantics (captured from the reference bootstrap).

use directus_auth::{fetch_roles_tree, verify_token};
use directus_core::error::DirectusError;
use directus_db::{Db, Sql};
use serde_json::Value;

/// The capture-run identity: fork bootstrap values (admin user + Administrator
/// role + its policy + the public policy) matching the seeded reference DB.
async fn fixture_db() -> Db {
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite");

    db.execute_in_transaction(&[
        Sql::raw(
            "CREATE TABLE directus_roles (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), parent VARCHAR(36))",
        ),
        Sql::raw(
            "CREATE TABLE directus_users (id VARCHAR(36) PRIMARY KEY, status VARCHAR(255), role VARCHAR(36), token VARCHAR(255))",
        ),
        Sql::raw(
            "CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, ip_access TEXT, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0)",
        ),
        Sql::raw(
            "CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36))",
        ),
        Sql::raw(
            "CREATE TABLE directus_sessions (token VARCHAR(255) PRIMARY KEY, user VARCHAR(36), expires INTEGER, ip VARCHAR(64), user_agent VARCHAR(255), share VARCHAR(36), origin VARCHAR(255), next_token VARCHAR(255), oauth_client VARCHAR(64))",
        ),
    ])
    .await
    .expect("ddl");

    db.execute_in_transaction(&[
        Sql::raw("INSERT INTO directus_roles (id, name) VALUES ('role-admin', 'Administrator')"),
        Sql::raw("INSERT INTO directus_roles (id, name, parent) VALUES ('role-child', 'Child', 'role-admin')"),
        Sql::raw("INSERT INTO directus_users (id, status, role, token) VALUES ('user-admin', 'active', 'role-admin', 'static-admin-token')"),
        Sql::raw("INSERT INTO directus_users (id, status, role, token) VALUES ('user-suspended', 'suspended', 'role-admin', 'static-suspended')"),
        Sql::raw("INSERT INTO directus_policies (id, admin_access, app_access) VALUES ('policy-public', 0, 0)"),
        Sql::raw("INSERT INTO directus_policies (id, admin_access, app_access) VALUES ('policy-admin', 1, 1)"),
        Sql::raw("INSERT INTO directus_access (id, policy) VALUES ('acc-public', 'policy-public')"),
        Sql::raw("INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin')"),
        Sql::raw("INSERT INTO directus_sessions (token, user, expires) VALUES ('session-token-1', 'user-admin', 4102444800000)"),
        Sql::raw("INSERT INTO directus_sessions (token, user, expires) VALUES ('session-expired', 'user-admin', 1000000000000)"),
    ])
    .await
    .expect("seed");

    db
}

const SECRET: &str = "cross-boot-secret";

fn fork_session_jwt(session: &str, user: &str, role: &str) -> String {
    let mut claims = serde_json::Map::new();
    claims.insert("id".into(), Value::String(user.to_owned()));
    claims.insert("role".into(), Value::String(role.to_owned()));
    claims.insert("app_access".into(), Value::Bool(true));
    claims.insert("admin_access".into(), Value::Bool(true));
    claims.insert("iss".into(), Value::String("directus".into()));
    claims.insert("session".into(), Value::String(session.to_owned()));
    // far-future exp — the session row drives expiry (verifySessionJWT)
    claims.insert("exp".into(), Value::from(4102444800i64));
    directus_auth::sign_access_jwt(&claims, SECRET)
}

#[tokio::test]
async fn no_token_yields_public_accountability() {
    let db = fixture_db().await;
    let identity = verify_token(&db, None, SECRET, 1_700_000_000_000, "127.0.0.1")
        .await
        .unwrap();
    assert_eq!(
        identity,
        directus_auth::VerifiedIdentity::public("127.0.0.1")
    );
    assert!(!identity.admin);
    assert_eq!(identity.roles, Vec::<String>::new());
}

#[tokio::test]
async fn empty_secret_degrades_to_service_unavailable() {
    let db = fixture_db().await;
    assert!(matches!(
        verify_token(&db, Some("tok"), "", 1, "ip").await,
        Err(DirectusError::ServiceUnavailable { .. })
    ));
}

#[tokio::test]
async fn session_jwt_resolves_through_directus_sessions() {
    let db = fixture_db().await;
    let token = fork_session_jwt("session-token-1", "user-admin", "role-admin");

    let identity = verify_token(&db, Some(&token), SECRET, 1_700_000_000_000, "127.0.0.1")
        .await
        .expect("valid session jwt");

    assert_eq!(identity.user.as_deref(), Some("user-admin"));
    assert_eq!(identity.role.as_deref(), Some("role-admin"));
    assert_eq!(identity.session.as_deref(), Some("session-token-1"));
    assert_eq!(identity.roles, vec!["role-admin".to_string()]);
    assert!(identity.admin, "policy-admin has admin_access 1");
    assert!(identity.app);
}

#[tokio::test]
async fn expired_session_row_rejects_with_invalid_credentials() {
    let db = fixture_db().await;
    let token = fork_session_jwt("session-expired", "user-admin", "role-admin");

    assert!(matches!(
        verify_token(&db, Some(&token), SECRET, 1_700_000_000_000, "127.0.0.1").await,
        Err(DirectusError::InvalidCredentials)
    ));
}

#[tokio::test]
async fn unknown_session_row_rejects_with_invalid_credentials() {
    let db = fixture_db().await;
    let token = fork_session_jwt("no-such-session", "user-admin", "role-admin");

    assert!(matches!(
        verify_token(&db, Some(&token), SECRET, 1_700_000_000_000, "127.0.0.1").await,
        Err(DirectusError::InvalidCredentials)
    ));
}

#[tokio::test]
async fn static_token_resolves_the_user_row() {
    let db = fixture_db().await;
    let identity = verify_token(&db, Some("static-admin-token"), SECRET, 1, "10.0.0.1")
        .await
        .expect("static token");
    assert_eq!(identity.user.as_deref(), Some("user-admin"));
    assert_eq!(identity.role.as_deref(), Some("role-admin"));
    assert!(identity.admin);
}

#[tokio::test]
async fn static_token_on_suspended_user_fails() {
    let db = fixture_db().await;
    assert!(matches!(
        verify_token(&db, Some("static-suspended"), SECRET, 1, "10.0.0.1").await,
        Err(DirectusError::InvalidCredentials)
    ));
}

#[tokio::test]
async fn unknown_static_token_is_invalid_credentials() {
    let db = fixture_db().await;
    assert!(matches!(
        verify_token(&db, Some("not-a-token"), SECRET, 1, "10.0.0.1").await,
        Err(DirectusError::InvalidCredentials)
    ));
}

#[tokio::test]
async fn public_policy_leaves_no_admin_access() {
    let db = fixture_db().await;
    // No token: public accountability — the policies table exists but the
    // user/role rows are empty, so no access rows match.
    let identity = verify_token(&db, None, SECRET, 1, "10.0.0.1")
        .await
        .unwrap();
    assert!(!identity.admin);
    assert!(!identity.app);
}

#[tokio::test]
async fn role_tree_walks_parents_root_first() {
    let db = fixture_db().await;

    assert_eq!(
        fetch_roles_tree(&db, Some("role-child")).await.unwrap(),
        vec!["role-admin".to_string(), "role-child".to_string()]
    );
    assert_eq!(
        fetch_roles_tree(&db, Some("role-admin")).await.unwrap(),
        vec!["role-admin".to_string()]
    );
    assert!(fetch_roles_tree(&db, None).await.unwrap().is_empty());
    // Unknown role id terminates the walk.
    assert!(
        fetch_roles_tree(&db, Some("nope"))
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn ip_access_restrictions_gate_policy_rows() {
    let db = fixture_db().await;

    // Restrict the admin policy to 10.8.0.0/24-ish exact literal.
    db.execute_in_transaction(&[Sql::raw(
        "UPDATE directus_policies SET ip_access = '127.0.0.1,10.9.9.9' WHERE id = 'policy-admin'",
    )])
    .await
    .expect("update");

    // Matching ip keeps admin access.
    let identity = verify_token(&db, Some("static-admin-token"), SECRET, 1, "127.0.0.1")
        .await
        .expect("ip match");
    assert!(identity.admin);

    // Non-matching ip drops it.
    let identity = verify_token(&db, Some("static-admin-token"), SECRET, 1, "10.0.0.1")
        .await
        .expect("ip mismatch");
    assert!(!identity.admin);
    assert!(!identity.app);
}
