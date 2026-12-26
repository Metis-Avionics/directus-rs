//! The schema-apply battery — the apply rung's acceptance surface.
//!
//! Fork reference: `api/src/controllers/{collections,relations,permissions}.ts`
//! and the matching services — `services/collections.ts createOne`,
//! `services/relations.ts createOne`, the `PermissionsService` /
//! `PoliciesService` items creates. The battery:
//!
//! 1. **endpoint inventory** — POST /collections, /relations, /permissions
//!    (+ /policies) routed; each applied collection/relation/policy/
//!    permission materializes as a REAL table (knex-capture DDL), a real FK
//!    constraint (sqlite rebuild semantics), and real meta/permission rows;
//! 2. **fork validation batteries** — the byte-exact InvalidPayload reasons
//!    from collections.ts:70-91 and relations.ts:196-238, the admin gates,
//!    the transaction-scope rollback of the array-body createMany;
//! 3. **DDL dialect parity** — the same create/FK operations rendered per
//!    dialect, byte-compared against the captured knex 3.1.0 `toSQL()` output
//!    (sqlite additionally EXECUTED end-to-end here; the generated pg/mysql/
//!    mssql spellings are themselves the captured-knex bytes — see CONTRACT
//!    `[schema-apply].ddl_authority`);
//! 4. **the GRC pack round trip** (`goldens/grc/pack-snapshot.json`, the
//!    verbatim frozen input from the GRC wave) — apply the pack THROUGH the
//!    real API (collections → relations → policies → permissions), assert
//!    the applied schema (collections/relations/policies exist + the
//!    composite findings dedupe index), assert the permission matrix against
//!    the REAL applied pack through the live gate, then re-extract the pack
//!    from the applied database and compare it back to the snapshot.
//!
//! Hermetic sqlite by default; the pg variant applies the same pack through
//! the same routes on the runbook Postgres (`schema_apply_pg.rs`, env-gated).
//!
//! Roles/users/access ride the harness bootstrap (the identity rung's
//! tables — the pack's persona tokens seed directus_users/roles/access from
//! the snapshot itself, like the reference dev bootstrap), while POLICIES +
//! PERMISSIONS flow through the real API routes.

use axum::body::Body;
use axum::http::Request;
use directus_api::state::{ApiConfig, AppState};
use directus_db::ddl::{CreateTablePlan, DdlColumn, DdlType, ForeignKeyPlan};
use directus_db::{Db, Sql, SqlDialect};
use directus_schema::SchemaRegistry;
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

const SECRET: &str = "super-secret-test-key-0123456789abc";
const ADMIN_TOKEN: &str = "static-admin-token";
const PACK_SNAPSHOT: &str = include_str!("goldens/grc/pack-snapshot.json");

const RISK_OWNER: &str = "grc-token-risk-owner";
const AUDITOR: &str = "grc-token-auditor";
const GRC_ADMIN: &str = "grc-token-grc-admin";

/// The `directus_*` bootstrap — the reference dev DB's DDL shapes
/// (`/tmp/opencode/directus-dev.db`, the parity runbook sqlite install),
/// subset to the surfaces this rung serves.
const SEED_TABLES: &[&str] = &[
    "CREATE TABLE directus_collections (collection varchar(64) NOT NULL, icon varchar(64), note text, display_template varchar(255), hidden boolean NOT NULL DEFAULT '0', singleton boolean NOT NULL DEFAULT '0', translations json, archive_field varchar(64), archive_app_filter boolean NOT NULL DEFAULT '1', archive_value varchar(255), unarchive_value varchar(255), sort_field varchar(64), accountability varchar(255) DEFAULT 'all', color varchar(255) NULL, item_duplication_fields json NULL, sort integer, \"group\" varchar(64), collapse varchar(255) NOT NULL DEFAULT 'open', preview_url varchar(255) NULL, versioning boolean NOT NULL DEFAULT '0', status varchar(255) not null default 'active', autosave_revision_interval float null, PRIMARY KEY (\"collection\"), FOREIGN KEY (\"group\") REFERENCES directus_collections (\"collection\"))",
    "CREATE TABLE directus_fields (id integer PRIMARY KEY AUTOINCREMENT NOT NULL, collection varchar(64) NOT NULL, field varchar(64) NOT NULL, special varchar(64), interface varchar(64), options json, display varchar(64), display_options json, readonly boolean NOT NULL DEFAULT '0', hidden boolean NOT NULL DEFAULT '0', sort integer, width varchar(30) DEFAULT 'full', translations json, note text, conditions json, required boolean DEFAULT '0', \"group\" varchar(64), validation json, validation_message text, searchable boolean not null default '1')",
    "CREATE TABLE directus_relations (id integer PRIMARY KEY AUTOINCREMENT NOT NULL, many_collection varchar(64) NOT NULL, many_field varchar(64) NOT NULL, one_collection varchar(64), one_field varchar(64), one_collection_field varchar(64), one_allowed_collections text, junction_field varchar(64), sort_field varchar(64), one_deselect_action varchar(255) NOT NULL DEFAULT 'nullify')",
    "CREATE TABLE directus_roles (id varchar(36) PRIMARY KEY, name varchar(255), parent varchar(36))",
    "CREATE TABLE directus_users (id varchar(36) PRIMARY KEY, status varchar(255), role varchar(36), email varchar(128), password varchar(255), token varchar(255), last_access INTEGER)",
    "CREATE TABLE directus_policies (id char(36) PRIMARY KEY, name varchar(100), description text, ip_access text, enforce_tfa boolean not null default '0', admin_access boolean not null default '0', app_access boolean not null default '0')",
    "CREATE TABLE directus_access (id varchar(36) PRIMARY KEY, role varchar(36), user varchar(36), policy char(36))",
    "CREATE TABLE directus_settings (id integer PRIMARY KEY AUTOINCREMENT, project_name varchar(100) DEFAULT 'Directus', auth_login_attempts INTEGER DEFAULT 25)",
    "CREATE TABLE directus_permissions (id integer PRIMARY KEY AUTOINCREMENT, policy varchar(36), collection varchar(64) NOT NULL, action varchar(255) NOT NULL, fields text, permissions json, validation json, FOREIGN KEY (policy) REFERENCES directus_policies (id))",
];

/// The bootstrap identity (fork static-token branch: `SELECT id, role FROM
/// directus_users WHERE token = ? AND status = 'active'`).
const SEED_ROWS: &[&str] = &[
    "INSERT INTO directus_users (id, email, status, role, token) VALUES ('user-admin', 'admin@example.com', 'active', 'role-admin', 'static-admin-token')",
    "INSERT INTO directus_roles (id, name) VALUES ('role-admin', 'Administrator')",
    "INSERT INTO directus_policies (id, name, admin_access, app_access) VALUES ('policy-admin', 'Administrator', 1, 1)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin')",
];

struct Fixture {
    app: axum::Router,
    db: Db,
    registry: Arc<SchemaRegistry>,
}

async fn fixture() -> Fixture {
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
        schema: registry.clone(),
        config: ApiConfig::fork_login_defaults(SECRET),
        login_attempts_limiter: directus_auth::login::LoginAttemptsLimiter::default(),
    });

    Fixture { app, db, registry }
}

async fn post_json(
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

async fn get_bearer(app: &axum::Router, path: &str, token: &str) -> (u16, String) {
    let request = Request::builder()
        .method("GET")
        .uri(path)
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .expect("static request");

    let response = app.clone().oneshot(request).await.expect("dispatch");
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// Scalar reader: the first column of the first row (or null).
async fn scalar(db: &Db, sql: &str) -> Value {
    let rows = db.fetch_rows(&Sql::raw(sql)).await.expect("read");
    let Some(row) = rows.into_iter().next() else {
        return Value::Null;
    };
    row.values().next().cloned().unwrap_or(Value::Null)
}

/// The stored-DDL spelling: SQLite ≥3.45 normalizes the leading CREATE TABLE
/// keywords the engine records in `sqlite_schema` (uppercase) while the
/// emitted bytes beyond that prefix ride verbatim — fold the prefix back onto
/// the captured-knex lowering so the byte comparison pins the EMITTER, not the
/// runtime's storage spelling.
fn stored_create_text(stored: &str) -> String {
    // "CREATE TABLE" (or the SQLite-prefixed dual "CREATE TABLE main.") —
    // fold the leading keyword block only; the rest stays byte-exact.
    if let Some(rest) = stored.strip_prefix("CREATE TABLE ") {
        format!("create table {rest}")
    } else {
        stored.to_owned()
    }
}

async fn table_names(db: &Db) -> Vec<String> {
    let rows = db
        .fetch_rows(&Sql::raw(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name",
        ))
        .await
        .expect("tables");
    rows.into_iter()
        .filter_map(|row| row.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect()
}

/// `PRAGMA foreign_key_list` rows as (column, referenced-table) pairs.
async fn foreign_keys(db: &Db, table: &str) -> Vec<(String, String)> {
    let mut sql = Sql::empty();
    sql.text.push_str("PRAGMA foreign_key_list(");
    sql.text
        .push_str(&SqlDialect::quote_identifier(&db.dialect(), table));
    sql.text.push(')');

    let rows = db.fetch_rows(&sql).await.expect("fk list");
    rows.into_iter()
        .filter_map(|row| {
            let from = row.get("from").and_then(Value::as_str)?;
            let to_table = row.get("table").and_then(Value::as_str)?;
            Some((from.to_owned(), to_table.to_owned()))
        })
        .collect()
}

async fn create_collection(fixture: &Fixture, name: &str, fields: Value) {
    let payload =
        json!({"collection": name, "meta": {"note": "battery"}, "schema": {}, "fields": fields});
    let (status, body) = post_json(
        &fixture.app,
        "/collections",
        &payload.to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{name} → {body}");
}

// ── 1. endpoint inventory: POST /collections ─────────────────────────────────

/// POST /collections creates the REAL table (knex-capture sqlite DDL), the
/// directus_fields meta rows (with the date-helper specials + sorts) and the
/// directus_collections meta row, and the registry re-seals.
#[tokio::test]
async fn post_collections_creates_the_real_table_and_meta_rows() {
    let fixture = fixture().await;

    let payload = json!({
        "collection": "schema_apply_articles",
        "meta": {
            "collection": "schema_apply_articles",
            "note": "the apply battery collection",
            "hidden": false,
            "singleton": false,
            "accountability": "all",
            "status": "active"
        },
        "schema": {},
        "fields": [
            {"field": "id", "type": "integer", "meta": null,
             "schema": {"is_primary_key": true, "has_auto_increment": false}},
            {"field": "title", "type": "string", "meta": {"hidden": false}, "schema": null},
            {"field": "notes", "type": "text", "meta": null, "schema": null},
            {"field": "flags", "type": "json", "meta": {}, "schema": null},
            {"field": "published", "type": "boolean", "meta": null, "schema": null},
            {"field": "scheduled_at", "type": "timestamp", "meta": {}, "schema": null},
            {"field": "views", "type": "bigInteger", "meta": null, "schema": null}
        ]
    });

    let (status, body) = post_json(
        &fixture.app,
        "/collections",
        &payload.to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    let created: Value = serde_json::from_str(&body).expect("envelope");
    assert_eq!(created["data"]["collection"], "schema_apply_articles");
    assert_eq!(
        created["data"]["meta"]["note"],
        "the apply battery collection"
    );
    // The fork readback boolean shaping (cast-boolean system fields).
    assert_eq!(created["data"]["meta"]["hidden"], false);
    assert_eq!(created["data"]["meta"]["singleton"], false);

    // The physical table exists with the captured knex sqlite spelling
    // (plain-pk columns ride the table constraint — knex capture4).
    let names = table_names(&fixture.db).await;
    assert!(
        names.contains(&"schema_apply_articles".to_owned()),
        "{names:?}"
    );

    let sql = scalar(
        &fixture.db,
        "SELECT sql FROM sqlite_master WHERE name = 'schema_apply_articles'",
    )
    .await;
    assert_eq!(
        Value::String(stored_create_text(sql.as_str().unwrap_or_default())),
        json!(
            "create table `schema_apply_articles` (`id` integer not null, `title` varchar(255) null, \
               `notes` text null, `flags` json null, `published` boolean null, \
               `scheduled_at` datetime null, `views` bigint null, primary key (`id`))"
        )
    );

    // Meta rows: the fork inserts EVERY field that carries a meta object
    // (`fieldPayloads = fields.filter(field.meta)`) — title, plus the two
    // flag-materialized metas ({} is truthy, so the fill runs for them); the
    // bare `meta: null` fields insert nothing (`Value can't be null` would be
    // the fork's own outcome for the bare {special} row).
    let count = scalar(
        &fixture.db,
        "SELECT count(*) FROM directus_fields WHERE collection = 'schema_apply_articles'",
    )
    .await;
    assert_eq!(count, json!(3));

    let special_json = scalar(&fixture.db, "SELECT special FROM directus_fields WHERE collection='schema_apply_articles' AND field='flags'").await;
    assert_eq!(special_json, json!("cast-json"));

    let special_ts = scalar(&fixture.db, "SELECT special FROM directus_fields WHERE collection='schema_apply_articles' AND field='scheduled_at'").await;
    // sqlite's date helper renders cast-timestamp (pg/mysql render none).
    assert_eq!(special_ts, json!("cast-timestamp"));

    let title_meta = fixture
        .db
        .fetch_rows(&Sql::raw("SELECT hidden, sort FROM directus_fields WHERE collection='schema_apply_articles' AND field='title'"))
        .await
        .expect("title meta");
    assert_eq!(title_meta[0]["hidden"], json!(0));
    assert_eq!(title_meta[0]["sort"], json!(1));

    let sorts = fixture
        .db
        .fetch_rows(&Sql::raw(
            "SELECT field, sort FROM directus_fields WHERE collection='schema_apply_articles' ORDER BY sort",
        ))
        .await
        .expect("sorts");
    assert_eq!(
        sorts
            .first()
            .and_then(|row| row.get("field"))
            .and_then(Value::as_str),
        Some("title")
    );
    // 3 group-less metas: index+1 ascending (title / flags / scheduled_at).
    assert_eq!(
        sorts
            .last()
            .and_then(|row| row.get("sort"))
            .and_then(Value::as_i64),
        Some(3)
    );

    // The directus_collections row.
    let meta_row = fixture
        .db
        .fetch_rows(&Sql::raw(
            "SELECT collection, note, status, singleton FROM directus_collections WHERE collection='schema_apply_articles'",
        ))
        .await
        .expect("collections row");
    assert_eq!(meta_row[0]["note"], json!("the apply battery collection"));
    assert_eq!(meta_row[0]["status"], json!("active"));

    // The registry re-sealed: the collection resolves with per-dialect types.
    let (registry_schema, _) = fixture.registry.schema();
    let collection = registry_schema
        .collection("schema_apply_articles")
        .expect("collection registered");
    assert_eq!(collection.primary, "id");
    assert_eq!(collection.fields["title"].r#type, "string");
    assert_eq!(collection.fields["views"].r#type, "bigInteger");
    assert_eq!(collection.fields["flags"].r#type, "json");
    assert_eq!(collection.fields["scheduled_at"].r#type, "timestamp");
}

/// The fork's validation chain — byte-exact InvalidPayload reasons
/// (collections.ts:70-91), then the admin gate, then the existing-name
/// rejection that reads both the meta rows and the schema keys.
#[tokio::test]
async fn post_collections_forks_validation_battery() {
    let fixture = fixture().await;

    let cases: Vec<(Value, &str)> = vec![
        (json!({}), "\"collection\" is required"),
        (
            json!({"collection": 5}),
            "\"collection\" must be a non-empty string",
        ),
        (
            json!({"collection": ""}),
            "\"collection\" must be a non-empty string",
        ),
        (
            json!({"collection": "   "}),
            "\"collection\" must be a non-empty string",
        ),
        (
            json!({"collection": " padded ", "schema": {}}),
            "\"collection\" can't start or end with whitespace",
        ),
        (
            json!({"collection": "directus_things", "schema": {}}),
            "\"collection\" can't start with \"directus_\"",
        ),
        (
            json!({"collection": "one/two", "schema": {}}),
            "\"collection\" can't contain \"/\"",
        ),
        (
            json!({"collection": "plain"}),
            "\"schema\" or \"meta\" is required",
        ),
        (
            json!({"collection": "plain_two", "schema": {}, "fields": 5}),
            "\"fields\" must be an array",
        ),
    ];

    for (payload, expected) in cases {
        let (status, body) = post_json(
            &fixture.app,
            "/collections",
            &payload.to_string(),
            Some(ADMIN_TOKEN),
        )
        .await;
        assert_eq!(status, 400, "{payload} → {body}");
        let parsed: Value = serde_json::from_str(&body).expect("envelope");
        assert_eq!(parsed["errors"][0]["extensions"]["code"], "INVALID_PAYLOAD");
        // The fork's InvalidPayload message template appends the reason with a
        // trailing period (`packages/errors: Invalid payload. ${reason}.`).
        assert_eq!(
            parsed["errors"][0]["message"],
            format!("Invalid payload. {expected}."),
            "{body}"
        );
    }

    // The admin gate: anonymous → the plain ForbiddenError.
    let (status, body) = post_json(
        &fixture.app,
        "/collections",
        &json!({"collection": "anon_collection", "schema": {}}).to_string(),
        None,
    )
    .await;
    assert_eq!(status, 403, "{body}");
    let parsed: Value = serde_json::from_str(&body).expect("envelope");
    assert_eq!(parsed["errors"][0]["extensions"]["code"], "FORBIDDEN");

    // Existing-name rejection.
    create_collection(&fixture, "schema_apply_taken", json!([
        {"field": "id", "type": "integer", "meta": null, "schema": {"is_primary_key": true, "has_auto_increment": true}},
    ])).await;

    let (status, body) = post_json(
        &fixture.app,
        "/collections",
        &json!({"collection": "schema_apply_taken", "schema": {}}).to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    let parsed: Value = serde_json::from_str(&body).expect("envelope");
    assert_eq!(
        parsed["errors"][0]["message"],
        "Invalid payload. Collection \"schema_apply_taken\" already exists."
    );
}

/// Reinvestigation regressions (2026-12-25): a 500-char collection name
/// was accepted (identifier length unvalidated), and an empty-array
/// batch reached the schema invalidate (full rebuild side effect for
/// zero work; pre-fix it was reachable unauthenticated). Both refuse
/// typed, per privilege, with no registry generation bump (no rebuild).
#[tokio::test]
async fn post_collections_huge_name_and_empty_array_refuse_without_rebuild() {
    let fixture = fixture().await;
    // A non-admin authenticated actor (no admin policy).
    fixture
        .db
        .execute_in_transaction(&[
            Sql::raw("INSERT INTO directus_users (id, email, status, role, token) VALUES ('user-plain', 'plain@example.com', 'active', 'role-plain', 'static-plain-token')"),
            Sql::raw("INSERT INTO directus_roles (id, name) VALUES ('role-plain', 'Plain')"),
        ])
        .await
        .expect("seed non-admin");

    let generation_before = fixture.registry.schema().1;
    let huge = "a".repeat(500);
    let huge_payload = json!({"collection": huge, "schema": {}, "meta": {}}).to_string();

    // Privilege matrix × huge name: admin 400 typed, others 403.
    for (token, expected) in [
        (Some(ADMIN_TOKEN), 400),
        (Some("static-plain-token"), 403),
        (None, 403),
    ] {
        let (status, body) = post_json(&fixture.app, "/collections", &huge_payload, token).await;
        assert_eq!(status, expected, "huge name {token:?} → {body}");
        if expected == 400 {
            let parsed: Value = serde_json::from_str(&body).expect("envelope");
            assert_eq!(parsed["errors"][0]["extensions"]["code"], "INVALID_PAYLOAD");
            assert!(
                parsed["errors"][0]["message"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("63 bytes"),
                "{body}"
            );
        }
    }

    // Boundary: exactly 63 bytes is accepted, 64 refused (admin).
    let at_bound = "b".repeat(63);
    let (status, body) = post_json(
        &fixture.app,
        "/collections",
        &json!({"collection": at_bound, "schema": {}, "meta": {}}).to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "63-byte name → {body}");
    let generation_after_create = fixture.registry.schema().1;
    assert!(generation_after_create > generation_before);

    let over_bound = "c".repeat(64);
    let (status, body) = post_json(
        &fixture.app,
        "/collections",
        &json!({"collection": over_bound, "schema": {}, "meta": {}}).to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 400, "64-byte name → {body}");

    // Privilege matrix × empty array: admin 400 typed, others 403,
    // and NO schema rebuild (generation unchanged) on any refusal.
    for (token, expected) in [
        (Some(ADMIN_TOKEN), 400),
        (Some("static-plain-token"), 403),
        (None, 403),
    ] {
        let (status, body) = post_json(&fixture.app, "/collections", "[]", token).await;
        assert_eq!(status, expected, "empty array {token:?} → {body}");
    }
    assert_eq!(
        fixture.registry.schema().1,
        generation_after_create,
        "refused huge-name/empty-array creates must not rebuild the schema"
    );
}

/// The pk injection: a collection created whose fields carry no pk gets the
/// `id` integer auto-increment pk (hidden/numeric/readonly meta) alongside a
/// real column, and the items route serves auto-incremented rows on the new
/// table.
#[tokio::test]
async fn post_collections_injects_the_pk_and_serves_the_items_route() {
    let fixture = fixture().await;

    let (status, body) = post_json(
        &fixture.app,
        "/collections",
        &json!({
            "collection": "injected_pk_notes",
            "schema": {},
            "meta": {"note": "injected"},
            "fields": [
                {"field": "note_text", "type": "string", "meta": null, "schema": null}
            ]
        })
        .to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // The stored DDL is the injected-increments spelling + the real column
    // (capture).
    let sql = scalar(
        &fixture.db,
        "SELECT sql FROM sqlite_master WHERE name = 'injected_pk_notes'",
    )
    .await;
    assert_eq!(
        Value::String(stored_create_text(sql.as_str().unwrap_or_default())),
        json!(
            "create table `injected_pk_notes` (`id` integer not null primary key autoincrement, `note_text` varchar(255) null)"
        )
    );

    // Meta: the injected pk meta landed (hidden/interface/readonly).
    let meta = fixture
        .db
        .fetch_rows(&Sql::raw(
            "SELECT hidden, interface, readonly FROM directus_fields WHERE collection='injected_pk_notes' AND field='id'",
        ))
        .await
        .expect("pk meta");
    assert_eq!(meta[0]["hidden"], json!(1));
    assert_eq!(meta[0]["interface"], json!("numeric"));
    assert_eq!(meta[0]["readonly"], json!(1));

    // The items route rides the new table with an auto-incremented pk. The
    // port's committed write engine rejects BARE empty payloads with the
    // fork-shaped `No fields were provided` envelope (the fork's knex
    // `insert({})` would render a DEFAULT VALUES insert and succeed — that
    // empty-create divergence is recorded in the `schema-apply` CONTRACT
    // rows), so the auto-increment probe posts a real field and reads the
    // generated pk back.
    let (status, body) = post_json(
        &fixture.app,
        "/items/injected_pk_notes",
        &json!({"note_text": "auto"}).to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let created: Value = serde_json::from_str(&body).expect("envelope");
    assert_eq!(created["data"]["id"], json!(1));
}

/// Array-body createMany rides ONE transaction scope: the valid payloads of
/// a batch that fails midway roll back with the failure (fork
/// `transaction(this.knex, …)` over the whole loop).
#[tokio::test]
async fn post_collections_array_body_is_one_transaction_scope() {
    let fixture = fixture().await;

    let batch = json!([
        {"collection": "batch_ok_one", "schema": {}, "meta": {}},
        {"collection": "directus_illegal", "schema": {}, "meta": {}}
    ]);

    let (status, body) = post_json(
        &fixture.app,
        "/collections",
        &batch.to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 400, "{body}");

    let names = table_names(&fixture.db).await;
    assert!(
        !names.contains(&"batch_ok_one".to_owned()),
        "the batch must roll back atomically: {names:?}"
    );

    let count = scalar(
        &fixture.db,
        "SELECT count(*) FROM directus_collections WHERE collection='batch_ok_one'",
    )
    .await;
    assert_eq!(count, json!(0));
}

// ── 2. endpoint inventory: POST /relations ───────────────────────────────────

/// POST /relations creates a REAL FK (sqlite rebuild semantics: the
/// constraint lands in the rebuilt table), the directus_relations meta row,
/// and returns the stitched read-back.
#[tokio::test]
async fn post_relations_creates_a_real_fk_and_meta_row() {
    let fixture = fixture().await;
    create_collection(&fixture, "apply_assets", json!([
        {"field": "id", "type": "integer", "meta": null, "schema": {"is_primary_key": true, "has_auto_increment": true}},
        {"field": "name", "type": "string", "meta": null, "schema": null}
    ])).await;
    create_collection(&fixture, "apply_risks", json!([
        {"field": "id", "type": "integer", "meta": null, "schema": {"is_primary_key": true, "has_auto_increment": true}},
        {"field": "name", "type": "string", "meta": null, "schema": null},
        {"field": "asset", "type": "integer", "meta": null, "schema": null}
    ])).await;

    let relation = json!({
        "collection": "apply_risks",
        "field": "asset",
        "related_collection": "apply_assets",
        "schema": {"on_delete": "SET NULL"},
        "meta": {"one_field": null, "junction_field": null}
    });

    let (status, body) = post_json(
        &fixture.app,
        "/relations",
        &relation.to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    let created: Value = serde_json::from_str(&body).expect("envelope");
    assert_eq!(created["data"]["collection"], "apply_risks");
    assert_eq!(created["data"]["field"], "asset");
    assert_eq!(created["data"]["related_collection"], "apply_assets");
    // The sqlite inspector row: constraint_name null, actions ride back.
    assert_eq!(
        created["data"]["schema"]["foreign_key_table"],
        "apply_assets"
    );
    assert_eq!(created["data"]["schema"]["on_delete"], "SET NULL");
    assert_eq!(created["data"]["schema"]["constraint_name"], Value::Null);
    assert_eq!(created["data"]["meta"]["many_collection"], "apply_risks");
    assert_eq!(created["data"]["meta"]["one_collection"], "apply_assets");

    // The FK constraint physically exists.
    let fk = foreign_keys(&fixture.db, "apply_risks").await;
    assert_eq!(
        fk,
        vec![("asset".to_owned(), "apply_assets".to_owned())],
        "real FK constraint"
    );

    // The meta row landed.
    let count = scalar(&fixture.db, "SELECT count(*) FROM directus_relations WHERE many_collection='apply_risks' AND many_field='asset'").await;
    assert_eq!(count, json!(1));

    // The registry re-sealed: the relation resolves for the read gate.
    let (registry_schema, _) = fixture.registry.schema();
    assert_eq!(
        registry_schema.related_collection_of("apply_risks", "asset"),
        Some("apply_assets")
    );
}

/// The fork's relations validation chain — byte-exact reasons
/// (relations.ts:196-238) plus the admin gate (the fork has no createMany:
/// array bodies fail the required-collection check).
#[tokio::test]
async fn post_relations_forks_validation_battery() {
    let fixture = fixture().await;
    create_collection(&fixture, "apply_assets", json!([
        {"field": "id", "type": "integer", "meta": null, "schema": {"is_primary_key": true, "has_auto_increment": true}},
        {"field": "name", "type": "string", "meta": null, "schema": null}
    ])).await;

    let cases: Vec<(Value, &str)> = vec![
        (json!([]), "\"collection\" is required"),
        (
            json!({"collection": "apply_assets"}),
            "\"field\" is required",
        ),
        (
            json!({"collection": "nope", "field": "x"}),
            "Collection \"nope\" doesn't exist",
        ),
        (
            json!({"collection": "apply_assets", "field": "ghost"}),
            "Field \"ghost\" doesn't exist in collection \"apply_assets\"",
        ),
        (
            json!({"collection": "apply_assets", "field": "id", "related_collection": "apply_assets"}),
            "Field \"id\" in collection \"apply_assets\" is a primary key",
        ),
        (
            json!({"collection": "apply_assets", "field": "name", "related_collection": "ghost"}),
            "Collection \"ghost\" doesn't exist",
        ),
        (
            json!({"collection": "apply_assets", "field": "name", "schema": {"on_delete": "BOGUS"}}),
            "\"schema.on_delete\" must be one of [NO ACTION, SET NULL, SET DEFAULT, CASCADE, RESTRICT] (was \"BOGUS\")",
        ),
    ];

    for (payload, expected) in cases {
        let (status, body) = post_json(
            &fixture.app,
            "/relations",
            &payload.to_string(),
            Some(ADMIN_TOKEN),
        )
        .await;
        assert_eq!(status, 400, "{payload} → {body}");
        let parsed: Value = serde_json::from_str(&body).expect("envelope");
        assert_eq!(parsed["errors"][0]["extensions"]["code"], "INVALID_PAYLOAD");
        assert_eq!(
            parsed["errors"][0]["message"],
            format!("Invalid payload. {expected}."),
            "{body}"
        );
    }

    // Duplicate relation (after creating the pair).
    create_collection(&fixture, "apply_other", json!([
        {"field": "id", "type": "integer", "meta": null, "schema": {"is_primary_key": true, "has_auto_increment": true}},
        {"field": "asset", "type": "integer", "meta": null, "schema": null}
    ])).await;

    let relation = json!({"collection": "apply_other", "field": "asset", "related_collection": "apply_assets", "schema": {"on_delete": "SET NULL"}});
    let (status, body) = post_json(
        &fixture.app,
        "/relations",
        &relation.to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    let (status, body) = post_json(
        &fixture.app,
        "/relations",
        &relation.to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    let parsed: Value = serde_json::from_str(&body).expect("envelope");
    assert_eq!(
        parsed["errors"][0]["message"],
        "Invalid payload. Field \"asset\" in collection \"apply_other\" already has an associated relationship."
    );

    // The admin gate.
    let (status, body) = post_json(&fixture.app, "/relations", &relation.to_string(), None).await;
    assert_eq!(status, 403, "{body}");
}

/// The sqlite rebuild preserves rows, re-creates the stored indices, and the
/// rebuilt FK stays ENFORCED.
#[tokio::test]
async fn post_relations_sqlite_rebuild_preserves_rows_and_indices() {
    let fixture = fixture().await;
    create_collection(&fixture, "rebuild_assets", json!([
        {"field": "id", "type": "integer", "meta": null, "schema": {"is_primary_key": true, "has_auto_increment": true}},
        {"field": "name", "type": "string", "meta": null, "schema": null}
    ])).await;
    create_collection(&fixture, "rebuild_risks", json!([
        {"field": "id", "type": "integer", "meta": null, "schema": {"is_primary_key": true, "has_auto_increment": true}},
        {"field": "asset", "type": "integer", "meta": null, "schema": null},
        {"field": "code", "type": "string", "meta": null, "schema": {"is_unique": true, "is_nullable": true}}
    ])).await;

    // Rows + the unique index exist before the rebuild (direct seed — the
    // battery's items probes live in the pack matrix test).
    fixture
        .db
        .execute_in_transaction(&[Sql::raw(
            "INSERT INTO rebuild_risks (id, code) VALUES (1, 'R-1'), (2, 'R-2')",
        )])
        .await
        .expect("risk seed");

    let (status, body) = post_json(
        &fixture.app,
        "/relations",
        &json!({"collection": "rebuild_risks", "field": "asset", "related_collection": "rebuild_assets", "schema": {"on_delete": "SET NULL"}}).to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // Rows survived the copy/drop/rename.
    let rows = fixture
        .db
        .fetch_rows(&Sql::raw("SELECT id, code FROM rebuild_risks ORDER BY id"))
        .await
        .expect("rows after rebuild");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["code"], json!("R-1"));
    assert_eq!(rows[1]["code"], json!("R-2"));

    // The stored index re-created (knex re-runs the parsed createIndices).
    let unique_index = scalar(
        &fixture.db,
        "SELECT count(*) FROM sqlite_master WHERE type='index' AND tbl_name='rebuild_risks' AND sql LIKE '%UNIQUE%'",
    )
    .await;
    assert_eq!(
        unique_index,
        json!(1),
        "the unique index re-created after the rebuild"
    );

    // FK enforced: a missing parent aborts the insert.
    fixture
        .db
        .execute_in_transaction(&[Sql::raw("INSERT INTO rebuild_assets (name) VALUES ('a1')")])
        .await
        .expect("asset insert");

    let rejected = fixture
        .db
        .execute_in_transaction(&[{
            let mut sql = Sql::raw("INSERT INTO rebuild_risks (asset) VALUES (");
            sql.push_bind(json!(999_999));
            sql.text.push(')');
            sql
        }])
        .await;
    assert!(rejected.is_err(), "the FK must reject unknown parents");

    // A real parent passes.
    let asset_id = scalar(&fixture.db, "SELECT id FROM rebuild_assets LIMIT 1").await;
    fixture
        .db
        .execute_in_transaction(&[{
            let mut sql = Sql::raw("INSERT INTO rebuild_risks (asset) VALUES (");
            sql.push_bind(asset_id);
            sql.text.push(')');
            sql
        }])
        .await
        .expect("fk accepts a real parent");

    let fk = foreign_keys(&fixture.db, "rebuild_risks").await;
    assert_eq!(fk, vec![("asset".to_owned(), "rebuild_assets".to_owned())]);
}

// ── 3. endpoint inventory: POST /policies + /permissions ─────────────────────

/// POST /policies + /permissions write the GRC pack row shapes; the create
/// gate denies anonymous principals; the FK keeps unknown policies out.
#[tokio::test]
async fn post_permissions_and_policies_write_the_row_shapes() {
    let fixture = fixture().await;

    let (status, body) = post_json(
        &fixture.app,
        "/policies",
        &json!({"id": "policy-battery-1", "name": "policy-battery", "ip_access": null, "admin_access": false, "app_access": true}).to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let policy: Value = serde_json::from_str(&body).expect("envelope");
    assert_eq!(policy["data"]["name"], "policy-battery");
    assert_eq!(policy["data"]["app_access"], true);

    create_collection(&fixture, "perm_notes", json!([
        {"field": "id", "type": "integer", "meta": null, "schema": {"is_primary_key": true, "has_auto_increment": true}},
        {"field": "text", "type": "string", "meta": null, "schema": null}
    ])).await;

    let (status, body) = post_json(
        &fixture.app,
        "/permissions",
        &json!({"policy": "policy-battery-1", "collection": "perm_notes", "action": "read", "fields": "*", "permissions": null, "validation": null}).to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    let perm: Value = serde_json::from_str(&body).expect("envelope");
    assert_eq!(perm["data"]["collection"], "perm_notes");
    assert_eq!(perm["data"]["action"], "read");
    assert_eq!(perm["data"]["policy"], "policy-battery-1");
    // sqlite pk: the auto-increment integer (fork install shape).
    assert_eq!(perm["data"]["id"], json!(1));

    let count = scalar(&fixture.db, "SELECT count(*) FROM directus_permissions WHERE policy='policy-battery-1' AND collection='perm_notes'").await;
    assert_eq!(count, json!(1));

    // The FK: an unknown policy rejects with the fork's foreign-key shape.
    let (status, body) = post_json(
        &fixture.app,
        "/permissions",
        &json!({"policy": "policy-ghost", "collection": "perm_notes", "action": "read"})
            .to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    let parsed: Value = serde_json::from_str(&body).expect("envelope");
    assert_eq!(
        parsed["errors"][0]["extensions"]["code"],
        "INVALID_FOREIGN_KEY"
    );

    // Anti-escalation (fork-verbatim, live-pinned): the items createOne's
    // `processPayload` gate runs for EVERY non-admin — the fork's
    // PermissionsService.createOne → super.createOne carries the
    // fetchPermissions('create') + fields-allowlist gates
    // (process-payload.ts:47-64). Anonymous answers the capture row 46
    // bytes (the 200-answered precedent's own regression row — the
    // pre-fork-truth battery expected 200; corrected with the replay
    // evidence).
    let (status, body) = post_json(
        &fixture.app,
        "/permissions",
        &json!({"policy": "policy-battery-1", "collection": "perm_notes", "action": "update"})
            .to_string(),
        None,
    )
    .await;
    assert_eq!(status, 403, "{body}");
    let parsed: Value = serde_json::from_str(&body).expect("envelope");
    assert_eq!(
        parsed["errors"][0]["message"],
        "You don't have permission to access collection \"directus_permissions\" or it does not exist. Queried in root."
    );
    assert_eq!(parsed["errors"][0]["extensions"]["code"], "FORBIDDEN");

    // A granted principal posts rows through the same route — AFTER the
    // admin grants their policy a create row (the fork's gate requires a
    // `create` row on the table; a read row does NOT a creator make — the
    // 200-answered precedent).
    //
    // Bind a persona: role + access + user rows for the granted policy.
    fixture
        .db
        .execute_in_transaction(&[
            Sql::raw("INSERT INTO directus_roles (id, name) VALUES ('role-granted', 'Granted')"),
            Sql::raw("INSERT INTO directus_users (id, status, role, token) VALUES ('user-granted', 'active', 'role-granted', 'granted-token')"),
            Sql::raw("INSERT INTO directus_access (id, role, policy) VALUES ('acc-granted', 'role-granted', 'policy-battery-1')"),
        ])
        .await
        .expect("persona");

    // before the grant: the same principal answers the collection-forbidden
    // class (no create rows on directus_permissions)
    let (status, body) = post_json(
        &fixture.app,
        "/permissions",
        &json!({"policy": "policy-battery-1", "collection": "perm_notes", "action": "create", "fields": "*"}).to_string(),
        Some("granted-token"),
    )
    .await;
    assert_eq!(status, 403, "a read-only policy cannot write: {body}");

    // the admin grants the create row (through the same rung)
    let grant = json!({"policy": "policy-battery-1", "collection": "directus_permissions", "action": "create", "fields": "*", "permissions": null, "validation": null});
    let (status, _body) = post_json(
        &fixture.app,
        "/permissions",
        &grant.to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200);
    // + the read row so the create's read-back flows (200 not 204)
    let grant = json!({"policy": "policy-battery-1", "collection": "directus_permissions", "action": "read", "fields": "*", "permissions": null, "validation": null});
    let (status, _body) = post_json(
        &fixture.app,
        "/permissions",
        &grant.to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200);

    let (status, body) = post_json(
        &fixture.app,
        "/permissions",
        &json!({"policy": "policy-battery-1", "collection": "perm_notes", "action": "create", "fields": "*"}).to_string(),
        Some("granted-token"),
    )
    .await;
    assert_eq!(status, 200, "the granted principal flows a row: {body}");

    // Unknown-payload pick: keys outside the table drop silently (the fork's
    // pick(payload, fields)); the row still lands.
    let (status, body) = post_json(&fixture.app, "/permissions", &json!({"policy": "policy-battery-1", "collection": "perm_notes", "action": "delete", "unknown_key": true}).to_string(), Some(ADMIN_TOKEN)).await;
    assert_eq!(status, 200, "{body}");
}

// ── 4. DDL dialect parity ────────────────────────────────────────────────────

/// The SAME create/FK operations render per-dialect as the captured knex
/// 3.1.0 toSQL() output (CONTRACT `[schema-apply].ddl_authority`); sqlite is
/// additionally executed end-to-end by this battery.
#[test]
fn dialect_parity_of_the_ddl_same_operations() {
    let id = DdlColumn {
        name: "id".to_owned(),
        r#type: DdlType::Increments,
        max_length: None,
        precision: None,
        scale: None,
        nullable: false,
        default_value: None,
        is_primary_key: true,
        has_auto_increment: true,
    };
    let plain = |name: &str, r#type: DdlType| DdlColumn {
        name: name.to_owned(),
        r#type,
        max_length: None,
        precision: None,
        scale: None,
        nullable: true,
        default_value: None,
        is_primary_key: false,
        has_auto_increment: false,
    };

    let plan = CreateTablePlan {
        collection: "grc_assets".to_owned(),
        columns: vec![
            id,
            plain("name", DdlType::String),
            plain("annual_revenue_impact", DdlType::BigInteger),
            plain("scan_meta", DdlType::Json),
            plain("assessment_date", DdlType::Timestamp),
        ],
        unique_constraints: vec![(
            "grc_findings_tool_observation_unique".to_owned(),
            vec!["tool".to_owned(), "observation_id".to_owned()],
        )],
        indexes: Vec::new(),
    };

    let sqlite = plan
        .statements(directus_db::Dialect::Sqlite)
        .expect("sqlite");
    assert_eq!(
        sqlite[0].text,
        "create table `grc_assets` (`id` integer not null primary key autoincrement, \
         `name` varchar(255) null, `annual_revenue_impact` bigint null, \
         `scan_meta` json null, `assessment_date` datetime null)"
    );
    // The second-pass statements ride the created COLLECTION's table (knex:
    // the `table.unique(...)` builder's second pass emits against the same
    // table — the captured plan renders `on <the created table>`).
    assert_eq!(
        sqlite[1].text,
        "create unique index `grc_findings_tool_observation_unique` on `grc_assets` (`tool`, `observation_id`)"
    );

    let pg = plan.statements(directus_db::Dialect::Postgres).expect("pg");
    assert_eq!(
        pg[0].text,
        "create table \"grc_assets\" (\"id\" serial primary key, \
         \"name\" varchar(255) null, \"annual_revenue_impact\" bigint null, \
         \"scan_meta\" json null, \"assessment_date\" timestamptz null)"
    );
    assert_eq!(
        pg[1].text,
        "alter table \"grc_assets\" add constraint \"grc_findings_tool_observation_unique\" unique (\"tool\", \"observation_id\")"
    );

    let mysql = plan.statements(directus_db::Dialect::MySql).expect("mysql");
    assert_eq!(
        mysql[0].text,
        "create table `grc_assets` (`id` int unsigned not null auto_increment primary key, \
         `name` varchar(255) null, `annual_revenue_impact` bigint null, \
         `scan_meta` json null, `assessment_date` timestamp null)"
    );
    assert_eq!(
        mysql[1].text,
        "alter table `grc_assets` add unique `grc_findings_tool_observation_unique`(`tool`, `observation_id`)"
    );

    let mssql = plan.statements(directus_db::Dialect::MsSql).expect("mssql");
    assert_eq!(
        mssql[0].text,
        "CREATE TABLE [grc_assets] ([id] int identity(1,1) not null primary key, \
         [name] nvarchar(255) null, [annual_revenue_impact] bigint null, \
         [scan_meta] nvarchar(max) null, [assessment_date] datetimeoffset null)"
    );

    // THE FK: same builder arguments, per-dialect ALTER spellings (knex
    // render order: ON UPDATE before ON DELETE; actions verbatim).
    let fk = ForeignKeyPlan {
        collection: "grc_risks".to_owned(),
        field: "asset".to_owned(),
        constraint_name: "grc_risks_asset_foreign".to_owned(),
        related_collection: "grc_assets".to_owned(),
        related_primary: "id".to_owned(),
        on_delete: Some("SET NULL".to_owned()),
        on_update: Some("CASCADE".to_owned()),
    };

    let pg_fk = directus_db::ddl::add_foreign_key_statement(directus_db::Dialect::Postgres, &fk)
        .expect("pg fk");
    assert_eq!(
        pg_fk.text,
        "alter table \"grc_risks\" add constraint \"grc_risks_asset_foreign\" \
         foreign key (\"asset\") references \"grc_assets\" (\"id\") on update CASCADE on delete SET NULL"
    );

    let mysql_fk = directus_db::ddl::add_foreign_key_statement(directus_db::Dialect::MySql, &fk)
        .expect("mysql fk");
    assert_eq!(
        mysql_fk.text,
        "alter table `grc_risks` add constraint `grc_risks_asset_foreign` \
         foreign key (`asset`) references `grc_assets` (`id`) on update CASCADE on delete SET NULL"
    );

    let mssql_fk = directus_db::ddl::add_foreign_key_statement(directus_db::Dialect::MsSql, &fk)
        .expect("mssql fk");
    assert_eq!(
        mssql_fk.text,
        "ALTER TABLE [grc_risks] ADD CONSTRAINT [grc_risks_asset_foreign] \
         FOREIGN KEY ([asset]) REFERENCES [grc_assets] ([id]) ON UPDATE CASCADE ON DELETE SET NULL"
    );
}

// ── 5. the GRC pack round trip ───────────────────────────────────────────────

/// Apply the frozen pack THROUGH the real API routes and re-extract it from
/// the applied schema. The role/user/access rows seed the bootstrap tables
/// (the identity rung's surfaces); collections/relations/policies/
/// permissions flow through the routes verbatim.
#[tokio::test]
async fn grc_pack_round_trip_through_the_real_api() {
    let fixture = fixture().await;
    let pack: Value = serde_json::from_str(PACK_SNAPSHOT).expect("frozen pack");

    // The persona bootstrap: role/user/access rows from the pack snapshot
    // itself (the pack's uuid grammar pins the ids).
    for policy in pack["policies"].as_array().expect("policies") {
        let role = &policy["role"];
        let user = &policy["user"];
        let policy_row = &policy["policy"];

        let mut role_insert = Sql::raw("INSERT INTO directus_roles (id, name, parent) VALUES (");
        role_insert.push_bind(json!(role["id"].as_str().expect("role id")));
        role_insert.text.push_str(", ");
        role_insert.push_bind(json!(role["name"].as_str().expect("role name")));
        role_insert.text.push_str(", NULL)");

        let mut user_insert =
            Sql::raw("INSERT INTO directus_users (id, status, role, token) VALUES (");
        user_insert.push_bind(json!(user["id"].as_str().expect("user id")));
        user_insert.text.push_str(", 'active', ");
        user_insert.push_bind(json!(role["id"].as_str().expect("role id")));
        user_insert.text.push_str(", ");
        user_insert.push_bind(json!(user["token"].as_str().expect("user token")));
        user_insert.text.push(')');

        let mut access_insert =
            Sql::raw("INSERT INTO directus_access (id, role, user, policy) VALUES (");
        access_insert.push_bind(json!(format!(
            "acc-{}",
            role["id"].as_str().expect("role id")
        )));
        access_insert.text.push_str(", ");
        access_insert.push_bind(json!(role["id"].as_str().expect("role id")));
        access_insert.text.push_str(", NULL, ");
        access_insert.push_bind(json!(policy_row["id"].as_str().expect("policy id")));
        access_insert.text.push(')');

        fixture
            .db
            .execute_in_transaction(&[role_insert, user_insert, access_insert])
            .await
            .expect("persona bootstrap");
    }

    // POST /collections — the pack manifest's collection records
    // (`collection` + `meta` + `fields`) ride the POST body with the
    // `"schema": {}` DDL toggle the apply-snapshot diff adds (fork
    // `if (payload.schema)` gates the physical create; without it the fork
    // serves a meta-only collection — no table — and the pack's relations
    // would fail its collection lookup the same way the port's registry
    // (introspection-driven, fork `getDatabaseSchema` verbatim) does).
    for collection in pack["collections"].as_array().expect("pack collections") {
        let payload = json!({
            "collection": collection["collection"],
            "meta": collection["meta"],
            "schema": {},
            "fields": collection["fields"],
        });

        let (status, body) = post_json(
            &fixture.app,
            "/collections",
            &payload.to_string(),
            Some(ADMIN_TOKEN),
        )
        .await;
        assert_eq!(status, 200, "{} → {body}", collection["collection"]);
    }

    // POST /relations — every pack relation, verbatim.
    for relation in pack["relations"].as_array().expect("pack relations") {
        let (status, body) = post_json(
            &fixture.app,
            "/relations",
            &relation.to_string(),
            Some(ADMIN_TOKEN),
        )
        .await;
        assert_eq!(status, 200, "{body}");
    }

    // POST /policies + /permissions — every pack policy and permission row.
    for policy in pack["policies"].as_array().expect("pack policies") {
        let (status, body) = post_json(
            &fixture.app,
            "/policies",
            &policy["policy"].to_string(),
            Some(ADMIN_TOKEN),
        )
        .await;
        assert_eq!(status, 200, "{body}");

        for permission in policy["permissions"].as_array().expect("permission rows") {
            let (status, body) = post_json(
                &fixture.app,
                "/permissions",
                &permission.to_string(),
                Some(ADMIN_TOKEN),
            )
            .await;
            assert_eq!(status, 200, "{body}");
        }
    }

    // The composite dedupe index — the pack applies it as pack-level
    // metadata (the fork applies composite constraints through the snapshot
    // diff; the POST route carries field-level facts only). One statement,
    // the GRC apply's verbatim spell.
    fixture
        .db
        .execute_in_transaction(&[Sql::raw(
            "CREATE UNIQUE INDEX grc_findings_tool_observation_unique ON grc_findings (tool, observation_id)",
        )])
        .await
        .expect("findings index");

    // ── existence assertions on the REAL applied schema ─────────────────
    let names = table_names(&fixture.db).await;
    for collection in pack["collections"].as_array().expect("pack collections") {
        assert!(
            names.contains(&collection["collection"].as_str().expect("name").to_owned()),
            "applied pack collection must materialize: {names:?}"
        );
    }

    for relation in pack["relations"].as_array().expect("pack relations") {
        let collection = relation["collection"].as_str().expect("many");
        let field = relation["field"].as_str().expect("field");
        let related = relation["related_collection"].as_str().expect("one");

        let fk = foreign_keys(&fixture.db, collection).await;
        assert_eq!(
            fk,
            vec![(field.to_owned(), related.to_owned())],
            "pack FK {collection}.{field}"
        );
    }

    let index_count = scalar(
        &fixture.db,
        "SELECT count(*) FROM sqlite_master WHERE type='index' AND name='grc_findings_tool_observation_unique'",
    )
    .await;
    assert_eq!(index_count, json!(1));

    // The registry re-sealed with every collection + field type — the pack
    // types survive the apply + re-introspection round trip via the date
    // helper specials ('cast-json' everywhere, 'cast-timestamp' on sqlite).
    let (registry_schema, _) = fixture.registry.schema();
    for collection in pack["collections"].as_array().expect("pack collections") {
        let name = collection["collection"].as_str().expect("name");
        let applied = registry_schema
            .collection(name)
            .unwrap_or_else(|| panic!("registry {name}"));

        let pk_field = collection["fields"]
            .as_array()
            .expect("fields")
            .iter()
            .find(|field| field["schema"]["is_primary_key"].as_bool() == Some(true))
            .and_then(|field| field["field"].as_str())
            .expect("pk field");
        assert_eq!(applied.primary, pk_field, "{name} primary");

        for field in collection["fields"].as_array().expect("fields") {
            let field_name = field["field"].as_str().expect("field");
            let Some(applied_field) = applied.fields.get(field_name) else {
                panic!("field {name}.{field_name} missing from the registry");
            };

            let pack_type = field["type"].as_str().expect("type");
            assert_eq!(applied_field.r#type, pack_type, "{name}.{field_name}");
        }
    }

    // The pack's three policies (the harness bootstrap seeds its own
    // `policy-admin` row, so the count excludes the seed row).
    let policy_count = scalar(
        &fixture.db,
        "SELECT count(*) FROM directus_policies WHERE id != 'policy-admin'",
    )
    .await;
    assert_eq!(policy_count, json!(3), "pack policies applied");

    let pack_permission_count = pack["policies"]
        .as_array()
        .expect("policies")
        .iter()
        .map(|policy| {
            policy["permissions"]
                .as_array()
                .map(Vec::len)
                .unwrap_or_default()
        })
        .sum::<usize>();
    let permission_count = scalar(&fixture.db, "SELECT count(*) FROM directus_permissions").await;
    assert_eq!(
        permission_count,
        json!(pack_permission_count),
        "pack permissions applied"
    );

    // ── the permission matrix against the REAL applied pack ─────────────
    // Seed the tenant floor: one asset row.
    let (status, body) = post_json(
        &fixture.app,
        "/items/grc_assets",
        &json!({"annual_revenue_impact": 5_000_000, "compliance_budget": 250_000, "name": "dc-fra-1", "asset_type": "data-center", "criticality": "high", "environment": "production", "location": "FRA", "notes": "primary site"})
            .to_string(),
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // Risk-owner create: the pack grants findings create.
    let (status, _) = post_json(
        &fixture.app,
        "/items/grc_findings",
        &json!({"schema_version": "mitred.findings/v1", "tool": "nuclei", "scan_kind": "active", "observation_id": "obs-1", "title": "x", "asset": 1})
            .to_string(),
        Some(RISK_OWNER),
    )
    .await;
    assert_eq!(
        status, 200,
        "risk-owner findings create is allowed by the applied pack"
    );

    // Auditor masked-field read: the pack masks the financial columns.
    let (status, _body) = get_bearer(
        &fixture.app,
        "/items/grc_assets?fields=annual_revenue_impact",
        AUDITOR,
    )
    .await;
    assert_eq!(
        status, 403,
        "the auditor field mask applies through the applied rows"
    );

    // Auditor unmasked read: allowed.
    let (status, _body) =
        get_bearer(&fixture.app, "/items/grc_assets?fields=id,name", AUDITOR).await;
    assert_eq!(status, 200, "the auditor reads the pack-granted field set");

    // GRC admin (full pack admin matrix): reads + creates.
    let (status, _body) = get_bearer(&fixture.app, "/items/grc_assets", GRC_ADMIN).await;
    assert_eq!(status, 200);
    let (status, _body) = get_bearer(&fixture.app, "/items/grc_assets", ADMIN_TOKEN).await;
    assert_eq!(status, 200, "admin bypasses");

    // Anonymous: denied (no anonymous rows in the pack).
    let (status, _body) = get_bearer(&fixture.app, "/items/grc_assets", "").await;
    assert_eq!(status, 403, "anonymous denied");

    // ── re-extraction: the applied schema back into the pack shape ──────
    let mut extracted = json!({"collections": [], "relations": [], "policies": []});

    for collection in pack["collections"].as_array().expect("pack collections") {
        let name = collection["collection"].as_str().expect("name");
        let (registry_schema, _) = fixture.registry.schema();
        let applied_collection = registry_schema.collection(name).expect("collection");

        let fields: Vec<Value> = collection["fields"]
            .as_array()
            .expect("fields")
            .iter()
            .map(|field| {
                let field_name = field["field"].as_str().expect("field");
                let applied_field = applied_collection
                    .fields
                    .get(field_name)
                    .expect("field applied");
                json!({"field": field_name, "type": applied_field.r#type})
            })
            .collect();

        extracted["collections"]
            .as_array_mut()
            .expect("collections")
            .push(json!({"collection": name, "fields": fields}));
    }

    for relation in pack["relations"].as_array().expect("pack relations") {
        let collection = relation["collection"].as_str().expect("many");
        let field = relation["field"].as_str().expect("field");
        let related = relation["related_collection"].as_str().expect("one");

        let meta_row = fixture
            .db
            .fetch_rows(&Sql::raw(format!(
                "SELECT many_collection, many_field, one_collection FROM directus_relations WHERE many_collection='{collection}' AND many_field='{field}'"
            )))
            .await
            .expect("relation row");
        assert_eq!(meta_row[0]["many_collection"], json!(collection));
        assert_eq!(meta_row[0]["many_field"], json!(field));
        assert_eq!(meta_row[0]["one_collection"], json!(related));

        let fk = foreign_keys(&fixture.db, collection).await;
        assert_eq!(
            fk,
            vec![(field.to_owned(), related.to_owned())],
            "re-extracted FK"
        );

        extracted["relations"]
            .as_array_mut()
            .expect("relations")
            .push(json!({"collection": collection, "field": field, "related_collection": related}));
    }

    for policy in pack["policies"].as_array().expect("pack policies") {
        let policy_id = policy["policy"]["id"].as_str().expect("policy id");

        let mut applied_rows: Vec<(String, String, String)> = fixture
            .db
            .fetch_rows(&Sql::raw(format!(
                "SELECT collection, action, fields FROM directus_permissions WHERE policy='{policy_id}'"
            )))
            .await
            .expect("permission rows")
            .into_iter()
            .map(|row| {
                (
                    row.get("collection").and_then(Value::as_str).unwrap_or("").to_owned(),
                    row.get("action").and_then(Value::as_str).unwrap_or("").to_owned(),
                    row.get("fields").and_then(Value::as_str).unwrap_or("").to_owned(),
                )
            })
            .collect();
        applied_rows.sort();

        let mut pack_rows: Vec<(String, String, String)> = policy["permissions"]
            .as_array()
            .expect("permissions")
            .iter()
            .map(|permission| {
                (
                    permission["collection"].as_str().unwrap_or("").to_owned(),
                    permission["action"].as_str().unwrap_or("").to_owned(),
                    permission["fields"].as_str().unwrap_or("").to_owned(),
                )
            })
            .collect();
        pack_rows.sort();

        assert_eq!(
            applied_rows, pack_rows,
            "policy {policy_id} matrix re-extracts verbatim"
        );

        extracted["policies"]
            .as_array_mut()
            .expect("policies")
            .push(json!({"policy": policy_id, "rows": applied_rows.len()}));
    }

    // The re-extracted pack matches the frozen input's shape and size.
    assert_eq!(
        extracted["collections"]
            .as_array()
            .expect("collections")
            .len(),
        pack["collections"].as_array().expect("collections").len()
    );
    assert_eq!(
        extracted["relations"].as_array().expect("relations").len(),
        pack["relations"].as_array().expect("relations").len()
    );
    assert_eq!(
        extracted["policies"].as_array().expect("policies").len(),
        pack["policies"].as_array().expect("policies").len()
    );
}
