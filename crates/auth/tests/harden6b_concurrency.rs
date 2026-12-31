//! Hardening round 6 lane B (2026-12-19): concurrent login/refresh/logout
//! races + stateless-JWT recheck posture. Pre-registered in
//! docs/HARDEN6B-PREREGISTRATION-2026-12-19.md (S1, S7).
//! Authorised own-code, in-process sqlite fixtures only.

use std::sync::Arc;

use directus_auth::login::{
    AuthConfig, LoginAttemptsLimiter, LoginContext, LoginOptions, logout_local, refresh_local,
};
use directus_auth::{
    invalidate_identity_cache, sign_access_jwt, verify_token, verify_token_cached_read,
};
use directus_core::error::DirectusError;
use directus_db::{Db, Sql};
use serde_json::Value;

const NOW: i64 = 1_700_000_000_000;
const SECRET: &str = "harden6b-secret";

fn config() -> AuthConfig {
    AuthConfig {
        secret: SECRET.to_owned(),
        stall_ms: 0,
        ..AuthConfig::default()
    }
}

async fn fixture_db() -> Db {
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite");
    db.execute_in_transaction(&[
        Sql::raw("CREATE TABLE directus_roles (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), parent VARCHAR(36))"),
        Sql::raw("CREATE TABLE directus_users (id VARCHAR(36) PRIMARY KEY, status VARCHAR(255), role VARCHAR(36), token VARCHAR(255), last_access INTEGER)"),
        Sql::raw("CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, ip_access TEXT, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0)"),
        Sql::raw("CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36))"),
        Sql::raw("CREATE TABLE directus_sessions (token VARCHAR(255) PRIMARY KEY, user VARCHAR(36), expires INTEGER, ip VARCHAR(64), user_agent VARCHAR(255), share VARCHAR(36), origin VARCHAR(255), next_token VARCHAR(255), oauth_client VARCHAR(64))"),
        Sql::raw("CREATE TABLE directus_shares (id VARCHAR(36) PRIMARY KEY, date_start INTEGER, date_end INTEGER)"),
        Sql::raw("CREATE TABLE directus_activity (id INTEGER PRIMARY KEY, action VARCHAR(255), user VARCHAR(36), ip VARCHAR(64), user_agent VARCHAR(255), origin VARCHAR(255), collection VARCHAR(255), item VARCHAR(255), timestamp INTEGER)"),
        Sql::raw("INSERT INTO directus_roles (id, name) VALUES ('role-admin', 'Administrator')"),
        Sql::raw("INSERT INTO directus_roles (id, name) VALUES ('role-reader', 'Reader')"),
        Sql::raw("INSERT INTO directus_users (id, status, role) VALUES ('user-1', 'active', 'role-admin')"),
        Sql::raw("INSERT INTO directus_policies (id, admin_access, app_access) VALUES ('policy-admin', 1, 1)"),
        Sql::raw("INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin')"),
    ])
    .await
    .expect("fixture");
    db
}

async fn seed_session(db: &Db, token: &str) {
    let mut sql = Sql::raw("INSERT INTO directus_sessions (token, user, expires) VALUES (");
    sql.push_bind(Value::String(token.to_owned()));
    sql.push_raw(", 'user-1', ");
    sql.push_bind(Value::Number((NOW + 3_600_000).into()));
    sql.push_raw(")");
    db.execute_in_transaction(&[sql])
        .await
        .expect("seed session");
}

async fn session_exists(db: &Db, token: &str) -> bool {
    let mut sql = Sql::raw("SELECT token FROM directus_sessions WHERE token = ");
    sql.push_bind(Value::String(token.to_owned()));
    !db.fetch_rows(&sql).await.expect("read").is_empty()
}

/// S1: the same stateless refresh token presented concurrently mints
/// exactly one successor. Every other presenter is refused — never a
/// second access token, never a phantom refresh token absent from the DB.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn harden6b_concurrent_stateless_refresh_mints_exactly_one_successor() {
    let db = fixture_db().await;
    seed_session(&db, "refresh-race-token").await;
    let barrier = Arc::new(tokio::sync::Barrier::new(16));
    let mut handles = Vec::new();
    for _ in 0..16 {
        let (db, barrier) = (db.clone(), barrier.clone());
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            refresh_local(
                &db,
                "refresh-race-token",
                &LoginOptions::default(),
                &LoginContext::default(),
                &config(),
                NOW,
            )
            .await
        }));
    }
    let mut successes = Vec::new();
    for handle in handles {
        if let Ok(outcome) = handle.await.expect("task") {
            successes.push(outcome);
        }
    }
    assert_eq!(
        successes.len(),
        1,
        "exactly one concurrent refresh may succeed, got {}",
        successes.len()
    );
    assert!(
        session_exists(&db, &successes[0].refresh_token).await,
        "the returned refresh token must exist in directus_sessions"
    );
}

/// S1: logout racing refresh must not resurrect: if refresh reports
/// success, its successor row must actually exist (no phantom token
/// minted after the session row was deleted).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn harden6b_logout_racing_refresh_never_mints_phantom_token() {
    for round in 0..20 {
        let db = fixture_db().await;
        seed_session(&db, "refresh-logout-token").await;
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let (db_r, barrier_r) = (db.clone(), barrier.clone());
        let refresh = tokio::spawn(async move {
            barrier_r.wait().await;
            refresh_local(
                &db_r,
                "refresh-logout-token",
                &LoginOptions::default(),
                &LoginContext::default(),
                &config(),
                NOW,
            )
            .await
        });
        let (db_l, barrier_l) = (db.clone(), barrier.clone());
        let logout = tokio::spawn(async move {
            barrier_l.wait().await;
            logout_local(&db_l, "refresh-logout-token", &LoginContext::default(), NOW).await
        });
        let refreshed = refresh.await.expect("refresh task");
        logout.await.expect("logout task").expect("logout ok");
        if let Ok(outcome) = refreshed {
            assert!(
                session_exists(&db, &outcome.refresh_token).await,
                "round {round}: refresh succeeded but successor row is absent (phantom)"
            );
        }
    }
}

/// S1 held pin: concurrent stateful (session-mode) refresh converges on
/// ONE carried token (the grace-period design) whose row exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn harden6b_concurrent_stateful_refresh_converges_on_one_token() {
    let db = fixture_db().await;
    seed_session(&db, "session-race-token").await;
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let (db, barrier) = (db.clone(), barrier.clone());
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            refresh_local(
                &db,
                "session-race-token",
                &LoginOptions {
                    session: true,
                    otp: None,
                },
                &LoginContext::default(),
                &config(),
                NOW,
            )
            .await
        }));
    }
    let mut carried = Vec::new();
    for handle in handles {
        if let Ok(outcome) = handle.await.expect("task") {
            carried.push(outcome.refresh_token);
        }
    }
    assert!(
        !carried.is_empty(),
        "at least one stateful refresh succeeds"
    );
    assert!(
        carried.iter().all(|token| token == &carried[0]),
        "all stateful successes carry the same token: {carried:?}"
    );
    assert!(session_exists(&db, &carried[0]).await);
}

/// S1 held pin (defensive rung shape): the login throttle admits
/// exactly `allowed` concurrent attempts for one (ip, account)
/// pair before throttling (mutex-atomic admit-and-reserve).
#[test]
fn harden6b_limiter_concurrent_consume_admits_exactly_allowed() {
    let limiter = Arc::new(LoginAttemptsLimiter::default());
    let mut handles = Vec::new();
    for _ in 0..32 {
        let limiter = limiter.clone();
        handles.push(std::thread::spawn(move || {
            limiter.admit("203.0.113.1", "user-1@example.com", Some(5))
        }));
    }
    let admitted = handles
        .into_iter()
        .map(|h| h.join().expect("thread"))
        .filter(|ok| *ok)
        .count();
    assert_eq!(admitted, 5);
}

fn access_jwt(user: &str, role: &str) -> String {
    let mut claims = serde_json::Map::new();
    claims.insert("id".into(), Value::String(user.to_owned()));
    claims.insert("role".into(), Value::String(role.to_owned()));
    claims.insert("app_access".into(), Value::Bool(true));
    claims.insert("admin_access".into(), Value::Bool(true));
    claims.insert("iss".into(), Value::String("directus".into()));
    claims.insert("exp".into(), Value::from(4_102_444_800i64));
    sign_access_jwt(&claims, SECRET)
}

/// S7: a stateless access JWT for a since-suspended user must not keep
/// verifying until exp — status is rechecked (static tokens already are).
#[tokio::test]
async fn harden6b_jwt_for_suspended_user_is_refused() {
    let db = fixture_db().await;
    db.execute_in_transaction(&[Sql::raw(
        "UPDATE directus_users SET status = 'suspended' WHERE id = 'user-1'",
    )])
    .await
    .expect("suspend");
    let token = access_jwt("user-1", "role-admin");
    assert!(matches!(
        verify_token(&db, Some(&token), SECRET, NOW, "127.0.0.1").await,
        Err(DirectusError::InvalidCredentials)
    ));
}

/// S7: a stateless access JWT for a deleted user must not verify.
#[tokio::test]
async fn harden6b_jwt_for_deleted_user_is_refused() {
    let db = fixture_db().await;
    let token = access_jwt("ghost-user", "role-admin");
    assert!(matches!(
        verify_token(&db, Some(&token), SECRET, NOW, "127.0.0.1").await,
        Err(DirectusError::InvalidCredentials)
    ));
}

/// S7: role revocation is effective immediately — the identity carries
/// the DB role, not the stale claim, and admin access follows the DB.
#[tokio::test]
async fn harden6b_jwt_role_claim_does_not_outlive_revocation() {
    let db = fixture_db().await;
    db.execute_in_transaction(&[Sql::raw(
        "UPDATE directus_users SET role = 'role-reader' WHERE id = 'user-1'",
    )])
    .await
    .expect("demote");
    let token = access_jwt("user-1", "role-admin");
    let identity = verify_token(&db, Some(&token), SECRET, NOW, "127.0.0.1")
        .await
        .expect("active user still verifies");
    assert_eq!(identity.role.as_deref(), Some("role-reader"));
    assert!(!identity.admin, "admin must follow the revoked DB role");
}

/// Identity-recheck cache (Leo decision 2026-12-25): reads may ride
/// the ≤5 s cache; mutation-path verify (fresh) refuses a suspended
/// user immediately AND refreshes the cache so the next read refuses
/// too; explicit invalidation also ends the window at once.
#[tokio::test]
async fn jwt_identity_cache_revocation_window_bounded() {
    let db = fixture_db().await;
    let token = access_jwt("user-1", "role-admin");
    // Prime the read cache while active.
    let identity = verify_token_cached_read(&db, Some(&token), SECRET, NOW, "127.0.0.2")
        .await
        .expect("active verifies");
    assert!(identity.admin);

    // Suspend: fresh (mutation) verify refuses immediately…
    db.execute_in_transaction(&[Sql::raw(
        "UPDATE directus_users SET status = 'suspended' WHERE id = 'user-1'",
    )])
    .await
    .expect("suspend");
    assert!(matches!(
        verify_token(&db, Some(&token), SECRET, NOW, "127.0.0.2").await,
        Err(DirectusError::InvalidCredentials)
    ));
    // …and invalidation ends any remaining read window at once.
    invalidate_identity_cache(Some("user-1"));
    assert!(matches!(
        verify_token_cached_read(&db, Some(&token), SECRET, NOW, "127.0.0.2").await,
        Err(DirectusError::InvalidCredentials)
    ));

    // Demotion: fresh verify carries the DB role, not the claim.
    db.execute_in_transaction(&[Sql::raw(
        "UPDATE directus_users SET status = 'active', role = 'role-reader' WHERE id = 'user-1'",
    )])
    .await
    .expect("demote");
    let identity = verify_token(&db, Some(&token), SECRET, NOW, "127.0.0.2")
        .await
        .expect("active demoted verifies");
    assert_eq!(identity.role.as_deref(), Some("role-reader"));
    assert!(!identity.admin);
    invalidate_identity_cache(None);
}
