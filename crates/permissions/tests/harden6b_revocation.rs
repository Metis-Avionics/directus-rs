//! Hardening round 6 lane B (2026-12-19): permission revocation
//! mid-request (S2). fetch_policies and fetch_permissions are separate
//! queries; a revocation landing between them must not be honoured
//! from the stale policy list. Deterministic interleaving simulation:
//! fetch policies, revoke, then fetch permissions.

use directus_db::{Db, Sql};
use directus_permissions::Accountability;
use directus_permissions::policy::{fetch_permissions, fetch_policies};

async fn fixture_db() -> Db {
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite");
    db.execute_in_transaction(&[
        Sql::raw("CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, ip_access TEXT, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0)"),
        Sql::raw("CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36))"),
        Sql::raw("CREATE TABLE directus_permissions (id INTEGER PRIMARY KEY, policy TEXT, collection TEXT, action TEXT, fields TEXT, permissions TEXT, validation TEXT)"),
        Sql::raw("INSERT INTO directus_policies (id) VALUES ('policy-reader')"),
        Sql::raw("INSERT INTO directus_access (id, role, policy) VALUES ('acc-1', 'role-reader', 'policy-reader')"),
        Sql::raw("INSERT INTO directus_permissions VALUES (1, 'policy-reader', 'posts', 'read', 'id,title', NULL, NULL)"),
    ])
    .await
    .expect("fixture");
    db
}

fn reader() -> Accountability {
    Accountability::from_identity(
        Some("user-1".to_owned()),
        Some("role-reader".to_owned()),
        vec!["role-reader".to_owned()],
        false,
        true,
        None,
        None,
        "127.0.0.1",
    )
}

#[tokio::test]
async fn harden6b_access_revoked_between_policy_and_permission_fetch_denies() {
    let db = fixture_db().await;
    let identity = reader();
    let policies = fetch_policies(&db, &identity).await.expect("policies");
    assert_eq!(policies, vec!["policy-reader".to_owned()]);

    // Revocation lands mid-request, after the policy list was read.
    db.execute_in_transaction(&[Sql::raw("DELETE FROM directus_access WHERE id = 'acc-1'")])
        .await
        .expect("revoke");

    let rows = fetch_permissions(&db, &identity, &policies, "read", None)
        .await
        .expect("permissions");
    assert!(
        rows.is_empty(),
        "revoked access must not yield permission rows, got {}",
        rows.len()
    );
}

#[tokio::test]
async fn harden6b_ip_access_tightened_between_fetches_denies() {
    let db = fixture_db().await;
    let identity = reader();
    let policies = fetch_policies(&db, &identity).await.expect("policies");
    assert_eq!(policies.len(), 1);

    db.execute_in_transaction(&[Sql::raw(
        "UPDATE directus_policies SET ip_access = '10.9.9.9' WHERE id = 'policy-reader'",
    )])
    .await
    .expect("tighten");

    let rows = fetch_permissions(&db, &identity, &policies, "read", None)
        .await
        .expect("permissions");
    assert!(
        rows.is_empty(),
        "ip_access tightening mid-request must deny, got {} rows",
        rows.len()
    );
}

#[tokio::test]
async fn harden6b_unrevoked_access_still_yields_rows() {
    let db = fixture_db().await;
    let identity = reader();
    let policies = fetch_policies(&db, &identity).await.expect("policies");
    let rows = fetch_permissions(&db, &identity, &policies, "read", None)
        .await
        .expect("permissions");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].collection, "posts");
}
