//! GRC-2 apply-path control battery — the write path's control objectives
//! through the live router (in-process, hermetic sqlite), byte-pinned against
//! the fork: `goldens/grc/apply-path-captures.json` (the :8070 capture wave)
//! and `goldens/grc/apply-path-fork-replay.json` (the private :8074 boot the
//! wave re-verified on run; fork head 4302fe6ea) plus the fork's own vitest
//! specs (`process-payload.test.ts`, `assert-collection-active.test.ts`, the
//! `@directus/errors` class specs) — the vitest-envelope oracle evidence.
//!
//! ## The write path's control-objective map
//!
//! | CO | surface | control | fork citation | 800-53 (Rev. 5) | ontology |
//! |----|---------|---------|---------------|-----------------|----------|
//! | A | POST /collections, /relations | the admin-only service gate (no 200 to a non-admin create, ever — the 200-answered incident class) | services/collections.ts:67, services/relations.ts:193 | AC-3 · AC-6(2) · CM-5(1) | CWE-862 · CWE-285 · CAPEC-1 · T1068 |
//! | B | POST /collections | protected `directus_` prefix + identifier shape validation | collections.ts:70-91 | CM-5(1) · SI-10 | CWE-20 · CAPEC-240 |
//! | C | POST /collections | batch createMany = ONE transaction scope (rollback on member failure) | collections.ts:113-121 (`transaction`) | CM-5(1) · SI-6 | CWE-754 |
//! | D | POST /relations | referential integrity: collection/field/pk/duplicate/related chain + the FK constraint | relations.ts:204-288 | AC-3 · SI-10 | CWE-20 · CWE-862 |
//! | E | POST /permissions | the vertical escalation ladder: no create row → 403; create-only → 204 no-payload read-back; +read row → 200 (CSV cast) | process-payload.ts:47-64, controllers/permissions.ts:21-51 | AC-3 · AC-6(2) | CWE-862 · CWE-288 · CAPEC-1 · T1098 |
//! | F | POST /permissions | the horizontal fields-allowlist gate (`fieldsAllowed` ⊇ payload keys) | process-payload.ts:55-64 | AC-4 · AC-6(2) | CWE-285 · CAPEC-212 |
//! | G | all three POSTs | the systematic 200-answered regression gate: every non-entitled principal answers 4xx with the captured envelope class, never 200 | (the worked precedent — grc-pack wave 1 findings) | AC-3 · AC-6(2) | CWE-862 · CAPEC-1 · T1068 |
//! | H | all POSTs | the body gate: strict-mode literal families (`null`/`true`/numbers/strings rejected, object/array/empty pass) — byte families live-replayed | body-parser@2.4.0 lib/types/json.js:75-131 | SI-10 · SI-11 · AC-3 | CWE-20 · CWE-754 |
//! | I | POST /policies | required-field presence (`_submitted`/`_nnull` → FAILED_VALIDATION bytes) | process-payload.ts:66-113, validation failed-validation.ts | SI-10 · SI-11 | CWE-20 |
//! | J | permission-row reads | the `directus_permissions.fields` cast-csv system field (CSV stored, array rendered) | services/permissions.ts + system-data special | SI-6 | — |
//!
//! Personas (the five adversarial identities the capture wave pinned):
//! `plain` (app-access policy, NO permission rows), `read` (read-row-only),
//! `service` (the ladder principal — its policy gains rows THROUGH the
//! rung's own gate), `anonymous` (no header), `bad-token` (bogus bearer);
//! admin is the control persona. Fork-anchored static tokens.
//!
//! Hermetic sqlite; the pg variant of the apply rung rides the schema-apply
//! pg battery (`schema_apply_pg.rs` patterns).

use axum::body::Body;
use axum::http::Request;
use directus_api::state::{ApiConfig, AppState};
use directus_db::{Db, Sql};
use directus_schema::SchemaRegistry;
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

const SECRET: &str = "super-secret-test-key-0123456789abc";
const ADMIN_TOKEN: &str = "static-admin-token";
const PLAIN_TOKEN: &str = "grc2-token-plain";
const READ_TOKEN: &str = "grc2-token-read";
const SERVICE_TOKEN: &str = "grc2-token-service";
const BOGUS_TOKEN: &str = "grc2-bogus-token";

const PLAIN_POLICY: &str = "grc2-policy-plain";
const READ_POLICY: &str = "grc2-policy-read";
const SERVICE_POLICY: &str = "grc2-policy-service";

/// The identity bootstrap — the capture wave's persona shapes (fork static
/// token branch: `SELECT id, role FROM directus_users WHERE token = ? AND
/// status = 'active'`), subset to what this battery's personas ride.
const SEED_TABLES: &[&str] = &[
    "CREATE TABLE directus_collections (collection varchar(64) NOT NULL, icon varchar(64), note text, display_template varchar(255), hidden boolean NOT NULL DEFAULT '0', singleton boolean NOT NULL DEFAULT '0', accountability varchar(255) DEFAULT 'all', sort integer, sort_field varchar(64), \"group\" varchar(64), status varchar(255) not null default 'active', PRIMARY KEY (\"collection\"), FOREIGN KEY (\"group\") REFERENCES directus_collections (\"collection\"))",
    "CREATE TABLE directus_fields (id integer PRIMARY KEY AUTOINCREMENT NOT NULL, collection varchar(64) NOT NULL, field varchar(64) NOT NULL, special varchar(64), interface varchar(64), options json, display varchar(64), readonly boolean NOT NULL DEFAULT '0', hidden boolean NOT NULL DEFAULT '0', sort integer, width varchar(30) DEFAULT 'full', required boolean DEFAULT '0', \"group\" varchar(64), searchable boolean not null default '1')",
    "CREATE TABLE directus_relations (id integer PRIMARY KEY AUTOINCREMENT NOT NULL, many_collection varchar(64) NOT NULL, many_field varchar(64) NOT NULL, one_collection varchar(64), one_field varchar(64), one_collection_field varchar(64), one_allowed_collections text, junction_field varchar(64), sort_field varchar(64), one_deselect_action varchar(255) NOT NULL DEFAULT 'nullify')",
    "CREATE TABLE directus_roles (id varchar(36) PRIMARY KEY, name varchar(255), parent varchar(36))",
    "CREATE TABLE directus_users (id varchar(36) PRIMARY KEY, status varchar(255), role varchar(36), email varchar(128), password varchar(255), token varchar(255), last_access INTEGER)",
    // fork-faithful DDL (the current fork's migrations — the capture wave's
    // sqlite shapes: policies.name and permissions.policy are NOT NULL)
    "CREATE TABLE directus_policies (id char(36) PRIMARY KEY, name varchar(100) NOT NULL, description text, ip_access text, enforce_tfa boolean not null default '0', admin_access boolean not null default '0', app_access boolean not null default '0')",
    "CREATE TABLE directus_access (id varchar(36) PRIMARY KEY, role varchar(36), user varchar(36), policy char(36))",
    "CREATE TABLE directus_settings (id integer PRIMARY KEY AUTOINCREMENT, project_name varchar(100) DEFAULT 'Directus', auth_login_attempts INTEGER DEFAULT 25)",
    "CREATE TABLE directus_permissions (id integer PRIMARY KEY AUTOINCREMENT, policy varchar(36) NOT NULL, collection varchar(64) NOT NULL, action varchar(255) NOT NULL, fields text, permissions json, validation json, FOREIGN KEY (policy) REFERENCES directus_policies (id))",
];

const SEED_ROWS: &[&str] = &[
    // the control persona (the identity rung's shapes)
    "INSERT INTO directus_users (id, email, status, role, token) VALUES ('user-admin', 'admin@example.com', 'active', 'role-admin', 'static-admin-token')",
    "INSERT INTO directus_roles (id, name) VALUES ('role-admin', 'Administrator')",
    "INSERT INTO directus_policies (id, name, admin_access, app_access) VALUES ('policy-admin', 'Administrator', 1, 1)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin')",
    // plain: app-access policy, NO permission rows (the capture wave's
    // `policy-plain-v2` shape)
    "INSERT INTO directus_users (id, email, status, role, token) VALUES ('user-plain', 'plain@directus-rs-dev.com', 'active', 'role-plain', 'grc2-token-plain')",
    "INSERT INTO directus_roles (id, name) VALUES ('role-plain', 'Plain')",
    "INSERT INTO directus_policies (id, name, admin_access, app_access) VALUES ('grc2-policy-plain', 'Plain policy', 0, 1)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('acc-plain', 'role-plain', 'grc2-policy-plain')",
    // read: read-row-only principal (rows granted through the rung below)
    "INSERT INTO directus_users (id, email, status, role, token) VALUES ('user-read', 'read@directus-rs-dev.com', 'active', 'role-read', 'grc2-token-read')",
    "INSERT INTO directus_roles (id, name) VALUES ('role-read', 'Read')",
    "INSERT INTO directus_policies (id, name, admin_access, app_access) VALUES ('grc2-policy-read', 'Read policy', 0, 1)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('acc-read', 'role-read', 'grc2-policy-read')",
    // service: the ladder principal
    "INSERT INTO directus_users (id, email, status, role, token) VALUES ('user-service', 'service@directus-rs-dev.com', 'active', 'role-service', 'grc2-token-service')",
    "INSERT INTO directus_roles (id, name) VALUES ('role-service', 'Service')",
    "INSERT INTO directus_policies (id, name, admin_access, app_access) VALUES ('grc2-policy-service', 'Service policy', 0, 1)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('acc-service', 'role-service', 'grc2-policy-service')",
];

struct Fixture {
    app: axum::Router,
    db: Db,
}

async fn fixture() -> Fixture {
    fixture_entitled(true).await
}

/// Fixture with an explicit entitlement posture (licensed staging default;
/// `false` = the fork's unlicensed restricted-resource posture).
async fn fixture_entitled(custom_permission_rules_enabled: bool) -> Fixture {
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite pool");

    let statements: Vec<Sql> = SEED_TABLES
        .iter()
        .chain(SEED_ROWS.iter())
        .map(|statement| Sql::raw(*statement))
        .collect();
    db.execute_in_transaction(&statements).await.expect("seed");

    let registry = Arc::new(SchemaRegistry::connect(&db).await.expect("registry"));

    let app = directus_api::router(AppState {
        db: db.clone(),
        schema: registry,
        config: ApiConfig {
            custom_permission_rules_enabled,
            ..ApiConfig::fork_login_defaults(SECRET)
        },
        login_attempts_limiter: directus_auth::login::LoginAttemptsLimiter::default(),
    });

    Fixture { app, db }
}

/// POST with an optional bearer + a raw body (the body-literal families ride
/// raw bytes; JSON payloads ride strings).
async fn post_bearer(
    app: &axum::Router,
    path: &str,
    body: &str,
    token: Option<&str>,
) -> (u16, String) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(path)
        .header("Content-Type", "application/json");

    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }

    let request = builder
        .body(Body::from(body.to_owned()))
        .expect("static request");
    let response = app.clone().oneshot(request).await.expect("dispatch");
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// The first error of the fork's envelope (the captures normalize
/// `extensions.stack` away; the rung renders none in-process).
fn first_error(body: &str) -> (String, Value) {
    let parsed: Value = serde_json::from_str(body).expect("envelope json");
    let error = &parsed["errors"][0];
    (
        error["message"].as_str().unwrap_or_default().to_owned(),
        error["extensions"].clone(),
    )
}

fn ext(extensions: &Value, key: &str) -> Value {
    extensions.get(key).cloned().unwrap_or(Value::Null)
}

async fn scalar(db: &Db, sql: &str) -> Value {
    let rows = db.fetch_rows(&Sql::raw(sql)).await.expect("read");
    let Some(row) = rows.into_iter().next() else {
        return Value::Null;
    };
    row.values().next().cloned().unwrap_or(Value::Null)
}

async fn grant_permission(
    fix: &Fixture,
    policy: &str,
    collection: &str,
    action: &str,
    fields: &str,
) -> String {
    let body = json!({
        "policy": policy,
        "collection": collection,
        "action": action,
        "fields": fields,
        "permissions": Value::Null,
        "validation": Value::Null,
    });
    let (status, text) = post_bearer(
        &fix.app,
        "/permissions",
        &body.to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "admin grant must ride the gate: {text}");
    let parsed: Value = serde_json::from_str(&text).expect("data row");
    parsed["data"]["id"].as_i64().expect("row id").to_string()
}

/// CO-A — the admin-only service gate on the schema-apply POSTs
/// (services/collections.ts:67 `ForbiddenError()`, services/relations.ts:193):
/// every non-entitled principal answers the captured envelope class, the
/// plain app-access principal renders bare `You don't have permission to
/// access this.` (reasonless FORBIDDEN), the bad token rides the
/// credentials class, and the anonymous principal rides the same 403 class
/// the fork renders for unauthenticated schema creates.
///
/// 800-53: AC-3 (Access Enforcement), AC-6(2) (Least Privilege —
/// non-privileged users), CM-5(1) (Access Restrictions for Change — the
/// collection create is the application-installation surface).
/// Ontology: CWE-862 (Missing Authorization), CWE-285 (Improper
/// Authorization), CAPEC-1 (Accessing Functionality Not Properly Constrained
/// During ACL Activity), ATT&CK T1068 (Exploitation for Privilege
/// Escalation).
#[tokio::test]
async fn co_a_admin_only_gates_on_collections_and_relations() {
    let fix = fixture().await;
    let collection_probe = json!({"collection": "grc2_plain_try", "schema": {}});
    let relation_probe = json!({"collection": "ghost", "field": "x"});

    for (route, probe) in [
        ("/collections", collection_probe),
        ("/relations", relation_probe),
    ] {
        for (persona, token) in [
            ("plain", Some(PLAIN_TOKEN)),
            ("read", Some(READ_TOKEN)),
            ("service", Some(SERVICE_TOKEN)),
            ("anonymous", None),
        ] {
            let (status, body) = post_bearer(&fix.app, route, &probe.to_string(), token).await;
            assert_eq!(status, 403, "{persona} must not create on {route}: {body}");
            let (message, extensions) = first_error(&body);
            assert_eq!(
                message, "You don't have permission to access this.",
                "{persona} {route} the service-gate byte (fork collections.ts:67)"
            );
            assert_eq!(ext(&extensions, "code"), json!("FORBIDDEN"));
            // the reasonless fork class carries NO reason extension
            assert!(extensions.get("reason").is_none(), "{body}");
        }
    }

    // the bad token rides the credentials class (the identity gate)
    let (status, body) = post_bearer(
        &fix.app,
        "/collections",
        &json!({"collection": "grc2_badtok", "schema": {}}).to_string(),
        Some(BOGUS_TOKEN),
    )
    .await;
    assert_eq!(status, 401);
    let (message, extensions) = first_error(&body);
    assert_eq!(message, "Invalid user credentials.");
    assert_eq!(ext(&extensions, "code"), json!("INVALID_CREDENTIALS"));
}

/// CO-B — the protected prefix + identifier shape validation on
/// `/collections` (fork collections.ts:70-91): the `directus_` prefix, the
/// `/` character, padded names, whitespace-only names, non-string shapes,
/// the exists-check, and the schema/meta requirement — every reason
/// byte-exact with the INVALID_PAYLOAD envelope (reason extension rides
/// `code` last).
///
/// 800-53: CM-5(1) (application installation/modification restrictions),
/// SI-10 (Information Input Validation).
/// Ontology: CWE-20 (Improper Input Validation), CAPEC-240 (Resource
/// Injection — the identifier controls block DDL identifier injection).
#[tokio::test]
async fn co_b_collections_protected_prefix_and_identifier_shapes() {
    let fix = fixture().await;

    let cases: &[(&Value, &str)] = &[
        (
            &json!({"collection": "directus_evil", "schema": {}}),
            "\"collection\" can't start with \"directus_\"",
        ),
        (
            &json!({"collection": "grc2/evil", "schema": {}}),
            "\"collection\" can't contain \"/\"",
        ),
        (
            &json!({"collection": " grc2_pad ", "schema": {}}),
            "\"collection\" can't start or end with whitespace",
        ),
        (
            &json!({"collection": "   ", "schema": {}}),
            "\"collection\" must be a non-empty string",
        ),
        (&json!({"schema": {}}), "\"collection\" is required"),
        (
            &json!({"collection": 42, "schema": {}}),
            "\"collection\" must be a non-empty string",
        ),
        (
            &json!({"collection": "grc2_nosm"}),
            "\"schema\" or \"meta\" is required",
        ),
    ];

    for (probe, reason) in cases {
        let (status, body) = post_bearer(
            &fix.app,
            "/collections",
            &probe.to_string(),
            Some(ADMIN_TOKEN),
        )
        .await;
        assert_eq!(
            status, 400,
            "probe {probe} must 400 (fork collections.ts:70-91): {body}"
        );
        let (message, extensions) = first_error(&body);
        assert_eq!(message, format!("Invalid payload. {reason}."), "{body}");
        assert_eq!(ext(&extensions, "reason"), json!(reason));
        assert_eq!(ext(&extensions, "code"), json!("INVALID_PAYLOAD"));
    }

    // the exists-check rides the registry (the dupe byte, capture row 13)
    let (status, body) = post_bearer(
        &fix.app,
        "/collections",
        &json!({"collection": "grc2_authors", "schema": {}, "fields": [{"field": "id", "type": "integer", "schema": {"is_primary_key": true}}]}).to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = post_bearer(
        &fix.app,
        "/collections",
        &json!({"collection": "grc2_authors", "schema": {}}).to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 400);
    let (message, _extensions) = first_error(&body);
    assert_eq!(
        message,
        "Invalid payload. Collection \"grc2_authors\" already exists."
    );
}

/// CO-C — the batch createMany rides ONE transaction scope (fork
/// collections.ts:113-121): a member that fails the prefix gate rolls the
/// WHOLE batch back — nothing is half-applied (capture rows 73/74). The
/// proofs ride the API (the dupe re-post proves existence: the
/// already-exists 400 cannot render for a rolled-back name) plus the
/// physical `sqlite_master`/table set (the meta-less create correctly
/// writes NO `directus_collections` row — meta rows ride only `meta`
/// payloads — so the physical tables are the state surface).
///
/// 800-53: CM-5(1), SI-6 (the rollback is a security-function verification
/// surface). Ontology: CWE-754 (Improper Check for Unusual or Exceptional
/// Conditions — partial application).
#[tokio::test]
async fn co_c_collections_batch_transaction_rollback() {
    let fix = fixture().await;

    let (status, _body) = post_bearer(
        &fix.app,
        "/collections",
        &json!([
            {"collection": "grc2_batch_a", "schema": {}, "fields": [{"field": "id", "type": "integer", "schema": {"is_primary_key": true}}]},
            {"collection": "grc2_batch_b", "schema": {}, "fields": [{"field": "id", "type": "integer", "schema": {"is_primary_key": true}}]}
        ])
        .to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200);

    // physical proof: both tables exist after the commit
    let names = table_names(&fix.db).await;
    assert!(names.contains(&"grc2_batch_a".to_owned()), "{names:?}");
    assert!(names.contains(&"grc2_batch_b".to_owned()), "{names:?}");
    // api-level proof: each name is now taken (the exists-check 400)
    for name in ["grc2_batch_a", "grc2_batch_b"] {
        let (status, body) = post_bearer(
            &fix.app,
            "/collections",
            &json!({"collection": name, "schema": {}}).to_string(),
            Some(ADMIN_TOKEN),
        )
        .await;
        assert_eq!(
            status, 400,
            "{name} must exist after the clean batch: {body}"
        );
        let (message, _extensions) = first_error(&body);
        assert_eq!(
            message,
            format!("Invalid payload. Collection \"{name}\" already exists.")
        );
    }

    let (status, body) = post_bearer(
        &fix.app,
        "/collections",
        &json!([
            {"collection": "grc2_batch_c", "schema": {}, "fields": [{"field": "id", "type": "integer", "schema": {"is_primary_key": true}}]},
            {"collection": "directus_rollback_probe", "schema": {}}
        ])
        .to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    let (message, _extensions) = first_error(&body);
    assert_eq!(
        message,
        "Invalid payload. \"collection\" can't start with \"directus_\"."
    );

    // physical proof: the failed batch rolled back WHOLE
    let names = table_names(&fix.db).await;
    assert!(!names.contains(&"grc2_batch_c".to_owned()), "{names:?}");
    assert!(
        !names.contains(&"directus_rollback_probe".to_owned()),
        "{names:?}"
    );
    // api-level proof: grc2_batch_c is CREABLE again (nothing half-applied)
    let (status, body) = post_bearer(
        &fix.app,
        "/collections",
        &json!({"collection": "grc2_batch_c", "schema": {}, "fields": [{"field": "id", "type": "integer", "schema": {"is_primary_key": true}}]}).to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "the rolled-back name is reproducible: {body}");
}

async fn table_names(db: &Db) -> Vec<String> {
    let rows = db
        .fetch_rows(&Sql::raw(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
        ))
        .await
        .expect("read");
    rows.iter()
        .filter_map(|row| row.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect()
}

/// CO-D — the /relations referential-integrity chain (fork relations.ts:204+
/// validation battery) + the FK constraint probe: collection/field
/// existence, primary-key protection, related-collection existence, the
/// duplicate-relation check, and the physical FK that rejects orphans
/// (capture rows 16-28 + the items FK probe row 42).
///
/// 800-53: AC-3 (the admin gate), SI-10 (input validation). Ontology:
/// CWE-20, CWE-862.
#[tokio::test]
async fn co_d_relations_referential_integrity_chain() {
    let fix = fixture().await;

    // the admin gate rides CO-A's class
    let (status, body) = post_bearer(
        &fix.app,
        "/relations",
        &json!({"collection": "grc2_authors", "field": "name", "related_collection": "grc2_authors"}).to_string(),
        Some(SERVICE_TOKEN),
    )
    .await;
    assert_eq!(status, 403, "{body}");

    // the two collections the chain walks
    for create in [
        json!({"collection": "grc2_authors", "schema": {}, "fields": [
            {"field": "id", "type": "integer", "schema": {"is_primary_key": true, "has_auto_increment": true}},
            {"field": "name", "type": "string"},
            {"field": "editor_id", "type": "integer"}]}),
        json!({"collection": "grc2_articles", "schema": {}, "fields": [
            {"field": "id", "type": "integer", "schema": {"is_primary_key": true, "has_auto_increment": true}},
            {"field": "title", "type": "string"},
            {"field": "author_id", "type": "integer"}]}),
    ] {
        let (status, body) = post_bearer(
            &fix.app,
            "/collections",
            &create.to_string(),
            Some(ADMIN_TOKEN),
        )
        .await;
        assert_eq!(status, 200, "{body}");
    }

    let cases: &[(&Value, &str)] = &[
        (
            &json!({"collection": "ghost", "field": "x", "related_collection": "grc2_authors"}),
            "Collection \"ghost\" doesn't exist",
        ),
        (
            &json!({"collection": "grc2_articles", "field": "ghost", "related_collection": "grc2_authors"}),
            "Field \"ghost\" doesn't exist in collection \"grc2_articles\"",
        ),
        (
            &json!({"collection": "grc2_articles", "field": "id", "related_collection": "grc2_authors"}),
            "Field \"id\" in collection \"grc2_articles\" is a primary key",
        ),
        (
            &json!({"collection": "grc2_articles", "field": "author_id", "related_collection": "ghost2"}),
            "Collection \"ghost2\" doesn't exist",
        ),
    ];

    for (probe, reason) in cases {
        let (status, body) = post_bearer(
            &fix.app,
            "/relations",
            &probe.to_string(),
            Some(ADMIN_TOKEN),
        )
        .await;
        assert_eq!(status, 400, "probe {probe}: {body}");
        let (message, _extensions) = first_error(&body);
        assert_eq!(message, format!("Invalid payload. {reason}."), "{body}");
    }

    // the first create rides, the duplicate-relation check rejects the
    // second (relations.ts existingRelation probe)
    let (status, body) = post_bearer(
        &fix.app,
        "/relations",
        &json!({"collection": "grc2_articles", "field": "author_id", "related_collection": "grc2_authors", "schema": {"on_delete": "CASCADE"}}).to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    let (status, body) = post_bearer(
        &fix.app,
        "/relations",
        &json!({"collection": "grc2_articles", "field": "author_id", "related_collection": "grc2_authors", "schema": {"on_delete": "CASCADE"}}).to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    let (message, _extensions) = first_error(&body);
    assert_eq!(
        message,
        "Invalid payload. Field \"author_id\" in collection \"grc2_articles\" already has an associated relationship."
    );

    // the physical FK: an orphan article rides the InvalidForeignKey class
    // (capture row 42 — the fork's sqlite dialect FK translation)
    let (authors_status, _body) = post_bearer(
        &fix.app,
        "/items/grc2_authors",
        &json!({"name": "ada"}).to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(authors_status, 200, "the seed author rides the items gate");
    let (status, body) = post_bearer(
        &fix.app,
        "/items/grc2_articles",
        &json!({"title": "orphan", "author_id": 98765}).to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    let (message, extensions) = first_error(&body);
    assert_eq!(message, "Invalid foreign key.");
    assert_eq!(ext(&extensions, "code"), json!("INVALID_FOREIGN_KEY"));
}

/// CO-E — the /permissions vertical escalation ladder (the 403-answered
/// create-gate class worked precedent): a principal with NO create row on
/// `directus_permissions` gets the collection-forbidden bytes; a
/// create-only row turns the whole response into the fork's 204 no-payload
/// read-back (the controller's `catch Forbidden → next()` translation);
/// adding the read row restores the 200 row (CSV-cast fields).
///
/// 800-53: AC-3, AC-6(2). Ontology: CWE-862 (Missing Authorization),
/// CWE-288 (Authentication Bypass by Alternative Logic — the entitlement
/// row is the alternative logic), CAPEC-1, ATT&CK T1098.
#[tokio::test]
async fn co_e_permissions_vertical_escalation_ladder() {
    let fix = fixture().await;

    // stage 1 — NO create row: the collection-forbidden byte (capture row 76)
    let probe = json!({"policy": SERVICE_POLICY, "collection": "grc2_authors", "action": "create", "fields": "*", "permissions": Value::Null, "validation": Value::Null});
    let (status, body) = post_bearer(
        &fix.app,
        "/permissions",
        &probe.to_string(),
        Some(SERVICE_TOKEN),
    )
    .await;
    assert_eq!(status, 403, "stage 1: {body}");
    let (message, extensions) = first_error(&body);
    assert_eq!(
        message,
        "You don't have permission to access collection \"directus_permissions\" or it does not exist. Queried in root."
    );
    assert_eq!(
        ext(&extensions, "reason"),
        json!(
            "You don't have permission to access collection \"directus_permissions\" or it does not exist. Queried in root."
        )
    );
    assert_eq!(ext(&extensions, "code"), json!("FORBIDDEN"));

    // stage 2 — the admin grants create "fields": "*" through the rung:
    // the service create answers 204 with NO payload (the read-back is
    // read-gated; capture row 94)
    let granted = json!({"policy": SERVICE_POLICY, "collection": "directus_permissions", "action": "create", "fields": "*", "permissions": Value::Null, "validation": Value::Null});
    let (status, body) = post_bearer(
        &fix.app,
        "/permissions",
        &granted.to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "admin grant stage 2: {body}");
    let (status, body) = post_bearer(
        &fix.app,
        "/permissions",
        &probe.to_string(),
        Some(SERVICE_TOKEN),
    )
    .await;
    assert_eq!(
        status, 204,
        "stage 2: create-only rides but the read-back is forbidden → 204 (capture row 94): {body}"
    );
    assert!(body.is_empty(), "the 204 carries NO envelope");

    // the write landed (the row exists)
    let stored = scalar(
        &fix.db,
        "SELECT count(*) FROM directus_permissions WHERE policy = 'grc2-policy-service'",
    )
    .await;
    assert_eq!(stored, json!(2), "both rows stored");

    // stage 3 — the +read row restores the 200 (capture row 96 with the
    // cast-csv row shape)
    let read_grant = json!({"policy": SERVICE_POLICY, "collection": "directus_permissions", "action": "read", "fields": "*", "permissions": Value::Null, "validation": Value::Null});
    let (status, body) = post_bearer(
        &fix.app,
        "/permissions",
        &read_grant.to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "admin grant stage 3: {body}");
    let delete_probe = json!({"policy": SERVICE_POLICY, "collection": "grc2_authors", "action": "delete", "fields": "*", "permissions": Value::Null, "validation": Value::Null});
    let (status, body) = post_bearer(
        &fix.app,
        "/permissions",
        &delete_probe.to_string(),
        Some(SERVICE_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "stage 3: {body}");
    let parsed: Value = serde_json::from_str(&body).expect("data envelope");
    let row = &parsed["data"];
    assert_eq!(
        row["fields"],
        json!(["*"]),
        "the cast-csv read-back (capture rows 38/96): {body}"
    );
    assert_eq!(row["collection"], json!("grc2_authors"));
    assert_eq!(row["action"], json!("delete"));
    assert_eq!(row["policy"], json!(SERVICE_POLICY));
    assert_eq!(row["permissions"], json!(Value::Null));
}

/// CO-F — the horizontal fields gate: a principal granted a create row with
/// NARROWED fields gets the fields-forbidden envelope the moment the payload
/// carries an ungranted key (the rung's port of
/// `createFieldsForbiddenError` — singular/plural joins pinned in
/// `field_map`'s units; the LIVE fork preempts this staging with its
/// entitlement gate, the documented restricted residual — see CO-I).
///
/// 800-53: AC-4 (Information Flow Enforcement — the field allowlist is the
/// flow control), AC-6(2). Ontology: CWE-285, CAPEC-212 (Functionality
/// Misuse at the field level).
#[tokio::test]
async fn co_f_permissions_horizontal_fields_gate() {
    let fix = fixture().await;

    // grant create narrowed to the `collection` + `action` columns (the CSV
    // write cast rides this very row)
    grant_permission(
        &fix,
        SERVICE_POLICY,
        "directus_permissions",
        "create",
        "collection,action",
    )
    .await;

    // the payload carries `policy` — ungranted → the SINGULAR bytes
    let probe = json!({"policy": SERVICE_POLICY, "collection": "grc2_authors", "action": "read"});
    let (status, body) = post_bearer(
        &fix.app,
        "/permissions",
        &probe.to_string(),
        Some(SERVICE_TOKEN),
    )
    .await;
    assert_eq!(status, 403, "the singular fields-forbidden byte: {body}");
    let (message, extensions) = first_error(&body);
    assert_eq!(
        message,
        "You don't have permission to access field \"policy\" in collection \"directus_permissions\" or it does not exist. Queried in root."
    );
    assert_eq!(ext(&extensions, "code"), json!("FORBIDDEN"));

    // two ungranteed keys → the plural ", " join (the fork's singular/plural
    // split — createFieldsForbiddenError)
    let probe = json!({"policy": SERVICE_POLICY, "collection": "grc2_authors", "action": "read", "validation": Value::Null});
    let (status, body) = post_bearer(
        &fix.app,
        "/permissions",
        &probe.to_string(),
        Some(SERVICE_TOKEN),
    )
    .await;
    assert_eq!(status, 403);
    let (message, _extensions) = first_error(&body);
    assert_eq!(
        message,
        "You don't have permission to access fields \"policy\", \"validation\" in collection \"directus_permissions\" or they do not exist. Queried in root."
    );

    // a payload riding ONLY the granted keys passes the fields gate (the
    // required-field rules reject the missing policy column instead — see
    // CO-I: policy is not-nullable + NULL default)
    let granted_probe = json!({"collection": "grc2_authors", "action": "read"});
    let (status, body) = post_bearer(
        &fix.app,
        "/permissions",
        &granted_probe.to_string(),
        Some(SERVICE_TOKEN),
    )
    .await;
    assert_eq!(
        status, 400,
        "the required-column gate is byte-pinned separately: {body}"
    );
    let (message, extensions) = first_error(&body);
    assert_eq!(
        message,
        "Validation failed for field \"policy\". Value is required."
    );
    assert_eq!(ext(&extensions, "code"), json!("FAILED_VALIDATION"));

    // the row's stored fields CSV proves the write-side cast
    let stored_fields = scalar(&fix.db, "SELECT fields FROM directus_permissions WHERE collection = 'directus_permissions' AND action = 'create'").await;
    assert_eq!(
        stored_fields,
        json!("collection,action"),
        "the CSV is stored verbatim on the write"
    );
}

/// CO-G — the 200-answered regression gate (the worked precedent: wave 1's
/// create gate ran with action `read` and read-row-only principals could
/// WRITE, answered 200 — fixed to action `create` per fork
/// services/items.ts:123). This pins the fix SYSTEMATICALLY: for every
/// non-entitled principal × every schema-apply create route the response is
/// 4xx of the captured class — a 200 here re-opens the incident.
///
/// 800-53: AC-3, AC-6(2). Ontology: CWE-862, CAPEC-1, ATT&CK T1068.
#[tokio::test]
async fn co_g_no_200_answered_to_unauthorized_creates() {
    let fix = fixture().await;

    let bodies: Vec<(&str, String)> = vec![
        (
            "/collections",
            json!({"collection": "grc2_probe", "schema": {}}).to_string(),
        ),
        (
            "/relations",
            json!({"collection": "grc2_probe", "field": "x"}).to_string(),
        ),
        (
            "/permissions",
            json!({"policy": PLAIN_POLICY, "collection": "directus_permissions", "action": "create", "fields": "*"}).to_string(),
        ),
        (
            "/policies",
            json!({"name": "policy-minted-by-nonadmin", "admin_access": true}).to_string(),
        ),
    ];

    for (route, body_str) in &bodies {
        for (persona, token) in [
            ("plain", PLAIN_TOKEN),
            ("read", READ_TOKEN),
            ("service", SERVICE_TOKEN),
        ] {
            let (status, body) = post_bearer(&fix.app, route, body_str, Some(token)).await;
            assert!(
                status >= 400,
                "INCIDENT CLASS: {persona} answered {status} on {route} — body {body}"
            );
            // the admin-gate routes render the bare forbidden; the
            // permission-row routes render the collection-forbidden class —
            // both FORBIDDEN-coded
            let (_message, extensions) = first_error(&body);
            assert_eq!(
                ext(&extensions, "code"),
                json!("FORBIDDEN"),
                "{persona} {route}: {body}"
            );
        }
    }

    // the batch createMany lane answers the same class (capture row 65:
    // plain POST /permissions with an array body → 403 collection-forbidden)
    let (status, body) = post_bearer(
        &fix.app,
        "/permissions",
        &json!([{"policy": PLAIN_POLICY, "collection": "directus_permissions", "action": "read", "fields": "*"}]).to_string(),
        Some(PLAIN_TOKEN),
    )
    .await;
    assert_eq!(
        status, 403,
        "the batch lane rides the same gate (capture row 65): {body}"
    );
    let (message, _extensions) = first_error(&body);
    assert_eq!(
        message,
        "You don't have permission to access collection \"directus_permissions\" or it does not exist. Queried in root."
    );
}

/// CO-H — the body gate's literal families (body-parser@2.4.0
/// lib/types/json.js:75-131, live-replayed per
/// `apply-path-fork-replay.json` rows 3-14): the strict first-char gate
/// rejects every non-object/array JSON literal with the fabricated
/// first-char bytes, empty bodies parse to `{}`, whitespace-only bodies +
/// abrupt mid-value EOFs ride the EOF family, deeper structural EOFs ride
/// the positioned family (serde/V8 text mapping = the documented residual),
/// array bodies ride the createMany lane.
///
/// 800-53: AC-3 (the gate precedes the accountability), SI-10, SI-11.
/// Ontology: CWE-20, CWE-754.
#[tokio::test]
async fn co_h_body_literal_families() {
    let fix = fixture().await;

    // the strict-gate fabrications (byte-exact, live rows 3-5)
    for raw in ["null", "true", "false", "5", "\"str\""] {
        let (status, body) = post_bearer(&fix.app, "/collections", raw, Some(ADMIN_TOKEN)).await;
        assert_eq!(status, 400, "literal {raw}");
        let token_char = raw.chars().next().expect("non-empty literal");
        let (message, _extensions) = first_error(&body);
        assert_eq!(
            message,
            format!(
                "Invalid payload. Unexpected token '{token_char}', \"{raw}\" is not valid JSON."
            ),
            "the strict bytes for {raw} (live rows 3-5; body-parser createStrictSyntaxError)"
        );
    }

    // empty body → {} → the collection-required check
    let (status, body) = post_bearer(&fix.app, "/collections", "", Some(ADMIN_TOKEN)).await;
    assert_eq!(status, 400);
    let (message, _extensions) = first_error(&body);
    assert_eq!(message, "Invalid payload. \"collection\" is required.");

    // whitespace-only + abrupt mid-value EOF → the EOF family
    for raw in ["  ", "\t\n ", "{\"a\":"] {
        let (status, body) = post_bearer(&fix.app, "/collections", raw, Some(ADMIN_TOKEN)).await;
        assert_eq!(status, 400, "eof family {raw}");
        let (message, _extensions) = first_error(&body);
        assert_eq!(message, "Invalid payload. Unexpected end of JSON input.");
    }

    // Empty array refuses typed (Leo-approved intentional divergence,
    // 2026-12-25: an empty batch must not ride the schema invalidate).
    let (status, body) = post_bearer(&fix.app, "/collections", "[]", Some(ADMIN_TOKEN)).await;
    assert_eq!(status, 400, "empty array: {body}");
    let (message, _extensions) = first_error(&body);
    assert_eq!(
        message,
        "Invalid payload. \"collections\" must be a non-empty array."
    );

    // the two recorded positioned families render V8's text byte-exact
    // (replay row 9; the `[1,2` capture) — the 2026-12-18 narrowing of the
    // body-positioned-text residual; unrecorded families keep serde text.
    for (raw, message) in [
        (
            "{\"a\" 1",
            "Invalid payload. Expected ':' after property name in JSON at position 5 (line 1 column 6).",
        ),
        (
            "[1,2",
            "Invalid payload. Expected ',' or ']' after array element in JSON at position 4 (line 1 column 5).",
        ),
    ] {
        let (status, body) = post_bearer(&fix.app, "/collections", raw, Some(ADMIN_TOKEN)).await;
        assert_eq!(status, 400, "positioned family {raw}: {body}");
        let (rendered, extensions) = first_error(&body);
        assert_eq!(rendered, message, "V8 bytes for {raw}");
        assert_eq!(ext(&extensions, "code"), json!("INVALID_PAYLOAD"));
    }
}

/// CO-I — the required-field presence gate on `/policies`: the fork's
/// `processPayload` fieldValidationRules (the `_submitted`/`_nnull` slice of
/// the non-nullable + NULL-default columns — `directus_policies.name`) and
/// its `FAILED_VALIDATION` envelope bytes, live replay row 13. The
/// RESTRICTED-RESOURCE residual is also pinned here as DOCUMENTATION: the
/// fork's entitlement gate (custom_permission_rules_enabled) renders 403
/// for custom-rule rows live (`apply-path-fork-replay.json` rows 12/48) —
/// this rung deliberately does not render a licence gate (no entitlement
/// substrate; the fork citation and the residual are in the findings
/// register), so a rule-carrying row rides the gates it owns.
///
/// 800-53: SI-10, SI-11 (Error Handling — the message controls). Ontology:
/// CWE-20.
#[tokio::test]
async fn co_i_policies_required_field_presence() {
    let fix = fixture().await;

    // {} → the name-presence byte (live row 13)
    let (status, body) = post_bearer(&fix.app, "/policies", "{}", Some(ADMIN_TOKEN)).await;
    assert_eq!(status, 400, "{body}");
    let (message, extensions) = first_error(&body);
    assert_eq!(
        message,
        "Validation failed for field \"name\". Value is required."
    );
    assert_eq!(ext(&extensions, "field"), json!("name"));
    assert_eq!(ext(&extensions, "path"), json!([]));
    assert_eq!(ext(&extensions, "type"), json!("required"));
    assert_eq!(ext(&extensions, "code"), json!("FAILED_VALIDATION"));

    // an explicit NULL name rides the nnull family
    let (status, body) = post_bearer(
        &fix.app,
        "/policies",
        &json!({"name": Value::Null}).to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    let (message, _extensions) = first_error(&body);
    assert_eq!(
        message,
        "Validation failed for field \"name\". Value can't be null."
    );

    // a named policy rides (200 + the row read-back)
    let (status, body) = post_bearer(
        &fix.app,
        "/policies",
        &json!({"name": "grc2-policy-created-by-the-battery", "app_access": true}).to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // the residual pin: the restricted-resource class stays upstream-only
    // (fork live bytes: {"message":"custom_permission_rules_enabled is a
    // restricted resource.","extensions":{"category":"custom_permission_rules_enabled","code":"RESOURCE_RESTRICTED"}})
    // — the rung's taxonomy carries the class (ResourceRestrictedError) for
    // the rungs that render it; the licence surface is a documented
    // residual, reproduced hermetically in
    // `residual_entitlement_gate_divergence_pinned` below.
}

/// RESIDUAL (narrowed 2026-12-18) — licensed-posture pin for
/// `grc2-restricted-resource-entitlement-gate-residual`: the entitlement
/// seam has landed (`custom_permission_rules_enabled`); this battery's
/// default fixture rides the LICENSED posture so CO-F/CO-J narrowed-fields
/// staging keeps working, and these cases pin that posture. The
/// unlicensed posture rendering the fork bytes is pinned by
/// `entitlement_unlicensed_renders_fork_restricted_bytes` below. What
/// stays residual: real licence-verification substrate (posture is
/// explicit config, not a verified licence) and the unrecorded
/// `validation`/`presets` trigger bytes.
#[tokio::test]
async fn residual_entitlement_gate_divergence_pinned() {
    let fix = fixture().await;

    // admin + non-null permissions rule → fork replay row 48: 403
    // RESOURCE_RESTRICTED; current port: 200, row stored.
    let probe = json!({"policy": SERVICE_POLICY, "collection": "directus_permissions", "action": "create", "fields": "*", "permissions": {"name": {"_eq": "x"}}, "validation": Value::Null});
    let (status, body) = post_bearer(
        &fix.app,
        "/permissions",
        &probe.to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "RESIDUAL: entitlement gate absent: {body}");

    // admin + narrowed fields → fork captures row 39: 403
    // RESOURCE_RESTRICTED; current port: 200.
    let probe = json!({"policy": SERVICE_POLICY, "collection": "grc2_authors", "action": "create", "fields": "name", "permissions": Value::Null, "validation": Value::Null});
    let (status, body) = post_bearer(
        &fix.app,
        "/permissions",
        &probe.to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "RESIDUAL: narrowed fields ungated: {body}");

    // admin + empty body → fork replay row 12: 403 RESOURCE_RESTRICTED
    // (entitlement fires before processPayload); current port: the
    // required-presence slice answers 400 FAILED_VALIDATION instead.
    let (status, body) = post_bearer(&fix.app, "/permissions", "", Some(ADMIN_TOKEN)).await;
    assert_eq!(status, 400, "RESIDUAL: presence slice preempts: {body}");
    let (message, extensions) = first_error(&body);
    assert_eq!(
        message,
        "Validation failed for field \"policy\". Value is required."
    );
    assert_eq!(ext(&extensions, "code"), json!("FAILED_VALIDATION"));

    // plain + custom rule → fork captures row 87: 403 RESOURCE_RESTRICTED
    // (entitlement precedes the create gate); current port: 403
    // collection-forbidden FORBIDDEN — same status, different class.
    let probe = json!({"policy": PLAIN_POLICY, "collection": "grc2_authors", "action": "read", "fields": "*", "permissions": {"status": {"_eq": "published"}}, "validation": Value::Null});
    let (status, body) = post_bearer(
        &fix.app,
        "/permissions",
        &probe.to_string(),
        Some(PLAIN_TOKEN),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    let (_message, extensions) = first_error(&body);
    assert_eq!(
        ext(&extensions, "code"),
        json!("FORBIDDEN"),
        "RESIDUAL: fork renders RESOURCE_RESTRICTED here: {body}"
    );
}

/// CLOSED 2026-12-19 (fail-open sweep): `processPayload`'s validation
/// FILTER rules are now enforced on items create (presets application
/// remains unported). No fork bytes for the filter family are recorded
/// in the goldens, so the refusal shape is the taxonomy's
/// FailedValidation family, not oracle-settled bytes.
/// The permission row is seeded by direct SQL because the apply path's
/// entitlement residual (above) is a separate divergence. Presets are
/// absent one level deeper: `PermissionRow` (crates/permissions/src/
/// policy.rs) carries no `presets` field and this fixture's
/// `directus_permissions` DDL has no `presets` column.
#[tokio::test]
async fn validation_filter_is_enforced_on_create() {
    let fix = fixture().await;

    let (status, body) = post_bearer(
        &fix.app,
        "/collections",
        &json!({"collection": "grc2_authors", "schema": {}, "fields": [
            {"field": "id", "type": "integer", "schema": {"is_primary_key": true, "has_auto_increment": true}},
            {"field": "name", "type": "string"}]}).to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // plain may create authors, but only rows satisfying name = 'ada'
    // under the fork's validation filter.
    fix.db
        .execute_in_transaction(&[Sql::raw(
            "INSERT INTO directus_permissions (policy, collection, action, fields, permissions, validation) \
             VALUES ('grc2-policy-plain', 'grc2_authors', 'create', '*', NULL, '{\"name\":{\"_eq\":\"ada\"}}')",
        )])
        .await
        .expect("seed validation row");

    // The filter IS evaluated — 'eve' refuses with FailedValidation and
    // nothing is stored; the conforming 'ada' create passes.
    let (status, body) = post_bearer(
        &fix.app,
        "/items/grc2_authors",
        &json!({"name": "eve"}).to_string(),
        Some(PLAIN_TOKEN),
    )
    .await;
    assert_eq!(status, 400, "validation filter enforced: {body}");
    let stored = scalar(
        &fix.db,
        "SELECT count(*) FROM grc2_authors WHERE name = 'eve'",
    )
    .await;
    assert_eq!(stored, json!(0), "the unvalidated row must not land");
    let (status, body) = post_bearer(
        &fix.app,
        "/items/grc2_authors",
        &json!({"name": "ada"}).to_string(),
        Some(PLAIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "conforming create passes: {body}");
}

/// Paired capture for the privilege candidate
/// `grc2-create-gate-read-action-403-parity`, current-port side: the read
/// persona (read row on `grc2_authors`, no create row on
/// `directus_permissions` — seeding pinned in the fixture) probes
/// `POST /permissions` exactly as captures row 60 recorded against the
/// fork. The hermetic dispatch must reproduce the fixture's port capture
/// byte-for-byte, and the port body must equal the recorded oracle body
/// (stack-stripped normalization) — current-port parity for THIS cell.
/// The historical pre-fix port capture remains absent (named in the
/// fixture); per mitred's verification layer the historical claim stays
/// Inconclusive, and this test mints no Verified verdict.
#[tokio::test]
async fn privilege_candidate_paired_capture_current_port() {
    let fix = fixture().await;

    // seeding: the read persona's read row, granted through the rung.
    grant_permission(&fix, READ_POLICY, "grc2_authors", "read", "*").await;

    let probe = json!({"policy": READ_POLICY, "collection": "grc2_authors", "action": "create", "fields": "*", "permissions": Value::Null, "validation": Value::Null});
    let (status, body) = post_bearer(
        &fix.app,
        "/permissions",
        &probe.to_string(),
        Some(READ_TOKEN),
    )
    .await;

    let fixture_raw = include_str!("goldens/grc/privilege-candidate-paired-capture.json");
    let paired: Value = serde_json::from_str(fixture_raw).expect("paired fixture parses");
    assert_eq!(paired["schema"], "mitred.findings/v1");
    // mitred.findings/v1 has no capture-pair structure (additionalProperties
    // = false; validator-verified), so the pair rides scan_meta as a JSON
    // string — the encoding is named in the fixture itself.
    let capture: Value = serde_json::from_str(
        paired["scan_meta"]["paired_capture_json"]
            .as_str()
            .expect("paired_capture_json string"),
    )
    .expect("paired capture parses");
    let capture = &capture;
    assert_eq!(
        capture["candidate_id"],
        "grc2-create-gate-read-action-403-parity"
    );

    // the port side is a real capture of this dispatch, not prose.
    assert_eq!(capture["port_capture"]["status"], json!(status));
    assert_eq!(capture["port_capture"]["body"], json!(body));

    // current-port parity for this cell: status and normalized body equal
    // the recorded oracle capture (captures row 60).
    assert_eq!(capture["oracle_capture"]["status"], json!(status));
    assert_eq!(capture["oracle_capture"]["body_normalized"], json!(body));

    // the absences stay named — never silently dropped.
    let absent = capture["absent"].as_array().expect("absent list");
    assert!(
        absent.iter().any(|row| row
            .as_str()
            .unwrap_or_default()
            .contains("pre-fix port capture")),
        "the historical absence must stay named: {absent:?}"
    );
}

/// CO-J — the `directus_permissions.fields` cast-csv system field: CSV text
/// stored on the write, the ARRAY read-back on every read (capture rows
/// 38/96; the fork's system-data special) — and the raw storage byte proves
/// the write side.
///
/// 800-53: SI-6 (Security and Privacy System Verification — the oracle
/// byte-pinning). Ontology: none (a byte-fidelity control).
#[tokio::test]
async fn co_j_permission_fields_csv_cast_readback() {
    let fix = fixture().await;

    let grant = json!({"policy": READ_POLICY, "collection": "grc2_authors", "action": "read", "fields": "*", "permissions": Value::Null, "validation": Value::Null});
    let (status, body) = post_bearer(
        &fix.app,
        "/permissions",
        &grant.to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let parsed: Value = serde_json::from_str(&body).expect("data envelope");
    assert_eq!(
        parsed["data"]["fields"],
        json!(["*"]),
        "the read-back array byte: {body}"
    );

    let stored = scalar(&fix.db, "SELECT fields FROM directus_permissions WHERE policy = 'grc2-policy-read' AND action = 'read'").await;
    assert_eq!(stored, json!("*"), "the raw storage is the CSV text");

    // a narrowed CSV rides both sides (the rung's field gates widen it)
    let grant = json!({"policy": READ_POLICY, "collection": "directus_permissions", "action": "create", "fields": "collection,action", "permissions": Value::Null, "validation": Value::Null});
    let (status, body) = post_bearer(
        &fix.app,
        "/permissions",
        &grant.to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let parsed: Value = serde_json::from_str(&body).expect("data envelope");
    assert_eq!(
        parsed["data"]["fields"],
        json!(["collection", "action"]),
        "the narrowed CSV renders the array byte: {body}"
    );
}

/// The CONTRACT-apply-path machine-check (include_str! → toml parse): every
/// control row carries id/routes/gate/fork_cite/80053/ontology/tests, the
/// five adversarial personas ride the battery's tokens, the residuals point
/// at findings rows, and the findings register lists every fixed/residual
/// row the wave claims. A contract edit that drops a control, a citation,
/// or its battery linkage fails the gate here — the map cannot silently
/// drift from the tests or the findings register.
#[test]
fn contract_apply_path_controls() {
    let raw = include_str!("../CONTRACT-apply-path.toml");
    let contract: Value = toml::from_str(raw).expect("the contract parses");

    assert_eq!(contract["schema"], "grc.apply-path-controls/v1");
    assert_eq!(
        contract["fork_head"],
        "4302fe6eafc81c15edf74f57789a123af2f1d085"
    );

    let controls = contract["controls"].as_array().expect("[[controls]] rows");
    let ids: Vec<&str> = controls
        .iter()
        .map(|row| row["id"].as_str().expect("id"))
        .collect();
    assert_eq!(ids, vec!["A", "B", "C", "D", "E", "F", "G", "H", "I", "J"]);

    for row in controls {
        let id = row["id"].as_str().expect("id");
        for field in ["routes", "gate", "fork_cite", "80053", "tests"] {
            assert!(
                !row[field].to_string().is_empty(),
                "control {id} must carry {field}"
            );
        }
        // the 800-53 citation rides the SP 800-53 Rev.5 vocabulary
        for citation in row["80053"].as_array().expect("citations") {
            let code = citation.as_str().expect("control code");
            assert!(
                code.starts_with("AC-")
                    || code.starts_with("CM-")
                    || code.starts_with("SI-")
                    || code.starts_with("AU-")
                    || code.starts_with("SC-"),
                "control {id}: non-800-53 citation {code}"
            );
        }
        // the fork citation names the fork surface (path:line or module)
        let fork_cite = row["fork_cite"].as_str().expect("fork_cite");
        assert!(fork_cite.contains("api/"), "control {id}: {fork_cite}");
    }

    // the battery test names in the contract really exist in this file
    let this_body = include_str!("grc2_apply_path.rs");
    for row in controls {
        for test in row["tests"].as_array().expect("tests") {
            let name = test.as_str().expect("test name");
            assert!(
                this_body.contains(&format!("async fn {name}(")),
                "contract cites a battery test that does not exist: {name}"
            );
        }
    }

    // the personas ride the battery's token constants (the anonymous
    // persona declares `no_header` — it sends no bearer at all)
    let personas = contract["personas"].as_array().expect("[[personas]]");
    assert_eq!(personas.len(), 5, "the five adversarial personas");
    for persona in personas {
        let no_header = persona["no_header"].as_bool().unwrap_or(false);

        if no_header {
            assert_eq!(
                persona["id"].as_str().expect("id"),
                "anonymous",
                "only the anonymous persona rides no header"
            );

            continue;
        }

        let token = persona["token"].as_str().expect("token");
        assert!(
            this_body.contains(token),
            "persona {} token {} is not seeded in the battery",
            persona["id"].as_str().unwrap_or_default(),
            token
        );
    }

    // the residuals point at findings rows and carry a decision note
    let residuals = contract["residuals"].as_array().expect("[[residuals]]");
    for residual in residuals {
        assert!(!residual["finding"].as_str().expect("finding").is_empty());
        assert!(!residual["note"].as_str().expect("note").is_empty());
    }

    // the findings register: every fixed/residual claim is a real
    // observation row (schema-valid per the scanning contract)
    let findings_raw = include_str!("goldens/grc/findings-apply-path.json");
    let findings: Value = serde_json::from_str(findings_raw).expect("the register parses");
    assert_eq!(findings["schema"], "mitred.findings/v1");
    let observations = findings["observations"].as_array().expect("[observations]");
    let obs_ids: Vec<&str> = observations
        .iter()
        .map(|row| row["id"].as_str().expect("id"))
        .collect();

    let registry = contract["findings"].as_object().expect("[findings]");
    for claim in ["fixed", "residual"] {
        for id in registry[claim].as_array().expect(claim) {
            let id = id.as_str().expect("finding id");
            assert!(
                obs_ids.contains(&id),
                "the contract's {claim} list names an absent finding: {id}"
            );
        }
    }

    // every defect-family finding row carries a CWE typing + evidence
    for observation in observations {
        let cwe = observation["cwe_id"].as_str().expect("cwe");
        assert!(cwe.starts_with("CWE-"), "untyped finding row: {cwe}");
        assert!(
            !observation["request_excerpt"]
                .as_str()
                .expect("evidence")
                .is_empty()
        );
    }
}

/// Entitlement seam, unlicensed posture (2026-12-18): the recorded fork
/// triggers render the fork's RESOURCE_RESTRICTED bytes BEFORE
/// processPayload (admin and plain alike), nothing is stored, and the
/// unrestricted shape still creates. Oracle: apply-path-fork-replay rows
/// 12/48/49 + captures rows 39/87 (message/category/code pinned in CO-I).
#[tokio::test]
async fn entitlement_unlicensed_renders_fork_restricted_bytes() {
    let fix = fixture_entitled(false).await;
    let cases: Vec<(String, &str)> = vec![
        // admin + non-null permissions (replay row 48)
        (
            json!({"policy": SERVICE_POLICY, "collection": "directus_permissions", "action": "create", "fields": "*", "permissions": {"name": {"_eq": "x"}}, "validation": Value::Null}).to_string(),
            ADMIN_TOKEN,
        ),
        // admin + narrowed fields (captures row 39)
        (
            json!({"policy": SERVICE_POLICY, "collection": "grc2_authors", "action": "create", "fields": "name", "permissions": Value::Null, "validation": Value::Null}).to_string(),
            ADMIN_TOKEN,
        ),
        // admin + empty body (replay row 12 — entitlement before presence)
        (String::new(), ADMIN_TOKEN),
        // plain + custom rule (captures row 87 — entitlement before create gate)
        (
            json!({"policy": PLAIN_POLICY, "collection": "grc2_authors", "action": "read", "fields": "*", "permissions": {"status": {"_eq": "published"}}, "validation": Value::Null}).to_string(),
            PLAIN_TOKEN,
        ),
    ];
    for (body, token) in &cases {
        let (status, response) = post_bearer(&fix.app, "/permissions", body, Some(token)).await;
        assert_eq!(status, 403, "{response}");
        let (message, extensions) = first_error(&response);
        assert_eq!(
            message,
            "custom_permission_rules_enabled is a restricted resource."
        );
        assert_eq!(
            ext(&extensions, "category"),
            json!("custom_permission_rules_enabled")
        );
        assert_eq!(ext(&extensions, "code"), json!("RESOURCE_RESTRICTED"));
    }
    let stored = scalar(&fix.db, "SELECT count(*) FROM directus_permissions").await;
    assert_eq!(stored, json!(0), "no restricted row was stored");

    // Batch atomicity: a restricted member blocks the whole batch.
    let batch = json!([
        {"policy": SERVICE_POLICY, "collection": "grc2_authors", "action": "read", "fields": "*", "permissions": Value::Null, "validation": Value::Null},
        {"policy": SERVICE_POLICY, "collection": "grc2_authors", "action": "read", "fields": "name", "permissions": Value::Null, "validation": Value::Null}
    ]);
    let (status, response) = post_bearer(
        &fix.app,
        "/permissions",
        &batch.to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 403, "{response}");
    let stored = scalar(&fix.db, "SELECT count(*) FROM directus_permissions").await;
    assert_eq!(stored, json!(0), "batch pre-check stored nothing");

    // The unrestricted shape still creates under the unlicensed posture.
    let probe = json!({"policy": SERVICE_POLICY, "collection": "grc2_authors", "action": "read", "fields": "*", "permissions": Value::Null, "validation": Value::Null});
    let (status, response) = post_bearer(
        &fix.app,
        "/permissions",
        &probe.to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{response}");
}
