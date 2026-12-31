//! The GRC control-test acceptance battery — the claim under test is the
//! record's: a healthcare data-center operator can run its ENTIRE cyber risk
//! management platform on directus-rs, with mitred consuming it through the
//! same permission-gated API every other client uses
//! (`/home/mint/metis-program/evidence/grc-control-test-brief.md`).
//!
//! The battery:
//!
//! 1. applies the [`directus_api::grc`] pack — seven GRC collections, the
//!    asset→risk→control→control-task chain, the `mitred.findings/v1` mirror
//!    with its (tool, observation_id) dedupe key, and the GRC-role policy
//!    matrix — through the deterministic apply seam in ONE transaction scope
//!    (fork `CollectionsService.createOne` transaction semantics;
//!    services/collections.ts:157-267). The unrouted `POST /collections` +
//!    `/relations` + `/permissions` rung applies this exact byte-frozen
//!    snapshot verbatim when it lands (CONTRACT-grc.toml
//!    `[engine_coverage]` — escalated, never faked),
//! 2. asserts collections/relations/policies exist with fork-shaped
//!    readbacks (the registry SchemaOverview — the same type the fork's
//!    `SchemaOverview` rides — plus live-router envelope bytes),
//! 3. posts the `mitred.findings/v1` sample
//!    (`goldens/grc/findings-v1-sample.json` — the schema the enforced CI
//!    emits; validated by `scripts/security/validate_findings.py` against
//!    `.scanning/findings-schema.json`) through the create gate as the
//!    risk-owner persona,
//! 4. runs the permission matrix through the live router gate
//!    (`process_ast`: `directus_access` → `directus_policies` →
//!    `directus_permissions`): auditor cannot read the masked financial
//!    fields (403 with the fork byte reason via `validatePathPermissions`),
//!    auditor wildcard reads over a masked collection list the masked fields
//!    (plural join, ", "), risk-owner writes are allowed, the auditor
//!    persona is denied on create (`assertCollectionActive('create')`
//!    shape), anonymous is denied, admin bypasses,
//! 5. reads `grc_reports` items back byte-shaped (registry field order),
//! 6. checks the deadline-engine fields carry NIS2/CER semantics and the
//!    controls mirror ties to the repo's own living.toml [[frameworks]]
//!    registry (SA-11, AC-3),
//! 7. exercises a finding→asset join filter read.
//!
//! Hermetic sqlite by default. The pg variant (`DIRECTUS_GRC_PG_TEST=1`,
//! `pg_replay.rs` patterns: runbook `RS_PG_*` envs + explicit tidy
//! discipline) applies the pack on the runbook Postgres stack (:5100,
//! podman `directus_postgres_1`) into a DEDICATED `directus_grc_test`
//! database — one-time bootstrap
//! (`podman exec directus_postgres_1 psql -U postgres -c "CREATE DATABASE
//! directus_grc_test"`; RS_GRC_PG_DATABASE overrides). The shared
//! fork-parity `directus_dev_pg` database is never mutated (fixture
//! discipline). Byte assertions are dialect-shared.

use axum::body::Body;
use axum::http::{Request, header};
use directus_api::grc::{GrcPack, GrcRelationSpec};
use directus_api::state::{ApiConfig, AppState};
use directus_core::envelope::ErrorEnvelope;
use directus_core::error::DirectusError;
use directus_db::{Db, DbError, Dialect, Sql};
use serde_json::{Value, json};
use tower::ServiceExt;

const SECRET: &str = "super-secret-test-key-0123456789abc";
const TENANT_FIXTURE: &str = include_str!("../../../fixtures/econ/healthcare-dc.toml");
const FINDINGS_SAMPLE: &str = include_str!("goldens/grc/findings-v1-sample.json");
const SNAPSHOT_GOLDEN: &str = include_str!("goldens/grc/pack-snapshot.json");

const ADMIN_TOKEN: &str = "static-admin-token";

/// The directus_* bootstrap — pack-shaped: uuid-keyed policies/access (the
/// fork's column types, `api/src/database/migrations/20240806A-permissions-policies.ts`)
/// so the same pack apply runs hermetic AND pg. The only dialect difference
/// below is the auto-increment id of the two fixture bookkeeping tables
/// (`directus_fields`/`directus_relations`, sqlite AUTOINCREMENT vs pg
/// SERIAL) — the pack itself carries its dialect gate in
/// [`GrcPack::apply_stataments`].
const SEED_TABLES_SQLITE: &[&str] = &[
    "CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, singleton BOOLEAN DEFAULT 0, accountability VARCHAR(255), sort_field VARCHAR(64), status VARCHAR(100), note TEXT)",
    "CREATE TABLE directus_fields (id INTEGER PRIMARY KEY AUTOINCREMENT, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(64), searchable BOOLEAN DEFAULT 1)",
    "CREATE TABLE directus_relations (id INTEGER PRIMARY KEY AUTOINCREMENT, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64))",
    "CREATE TABLE directus_roles (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), parent VARCHAR(36))",
    "CREATE TABLE directus_users (id VARCHAR(36) PRIMARY KEY, status VARCHAR(255), role VARCHAR(36), token VARCHAR(255))",
    "CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, ip_access TEXT, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0)",
    "CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36))",
    "CREATE TABLE directus_permissions (id VARCHAR(36) PRIMARY KEY, policy VARCHAR(36), collection VARCHAR(64), action VARCHAR(10), fields TEXT, permissions TEXT, validation TEXT)",
    "CREATE TABLE directus_sessions (token VARCHAR(255) PRIMARY KEY, user VARCHAR(36), expires INTEGER, ip VARCHAR(64), user_agent VARCHAR(255), share VARCHAR(36), origin VARCHAR(255), next_token VARCHAR(255), oauth_client VARCHAR(64))",
];

const SEED_TABLES_PG: &[&str] = &[
    "CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, singleton BOOLEAN DEFAULT FALSE, accountability VARCHAR(255), sort_field VARCHAR(64), status VARCHAR(100), note TEXT)",
    "CREATE TABLE directus_fields (id SERIAL PRIMARY KEY, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(64), searchable BOOLEAN DEFAULT FALSE)",
    "CREATE TABLE directus_relations (id SERIAL PRIMARY KEY, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64))",
    "CREATE TABLE directus_roles (id uuid PRIMARY KEY, name VARCHAR(255), parent uuid)",
    "CREATE TABLE directus_users (id uuid PRIMARY KEY, status VARCHAR(255), role uuid, token VARCHAR(255))",
    "CREATE TABLE directus_policies (id uuid PRIMARY KEY, ip_access TEXT, admin_access BOOLEAN DEFAULT FALSE, app_access BOOLEAN DEFAULT FALSE)",
    "CREATE TABLE directus_access (id uuid PRIMARY KEY, role uuid, \"user\" uuid, policy uuid)",
    "CREATE TABLE directus_permissions (id uuid PRIMARY KEY, policy uuid, collection VARCHAR(64), action VARCHAR(10), fields TEXT, permissions TEXT, validation TEXT)",
    "CREATE TABLE directus_sessions (token VARCHAR(255) PRIMARY KEY, \"user\" uuid, expires INTEGER, ip VARCHAR(64), user_agent VARCHAR(255), share uuid, origin VARCHAR(255), next_token VARCHAR(255), oauth_client VARCHAR(64))",
];

/// The bootstrap admin rider (the `[quirk_ledger.quirks.bootstrap_env_only]`
/// posture: the admin is the fixture bootstrap's, not the pack's). TRUE/NULL
/// spellings are dialect-shared (sqlite accepts the boolean keywords too).
const SEED_ADMIN: &[&str] = &[
    "INSERT INTO directus_roles (id, name) VALUES ('role-admin', 'Administrator')",
    "INSERT INTO directus_policies (id, admin_access, app_access) VALUES ('policy-admin', TRUE, TRUE)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin')",
    "INSERT INTO directus_users (id, status, role, token) VALUES ('user-admin', 'active', 'role-admin', 'static-admin-token')",
];

/// The same rider for the pg bootstrap, whose directus_* tables carry the
/// fork's uuid column types (20240806A-permissions-policies.ts).
const SEED_ADMIN_PG: &[&str] = &[
    "INSERT INTO directus_roles (id, name) VALUES ('90000000-0000-4000-8000-000000000001', 'Administrator')",
    "INSERT INTO directus_policies (id, admin_access, app_access) VALUES ('90000000-0000-4000-8000-000000000002', TRUE, TRUE)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('90000000-0000-4000-8000-000000000003', '90000000-0000-4000-8000-000000000001', '90000000-0000-4000-8000-000000000002')",
    "INSERT INTO directus_users (id, status, role, token) VALUES ('90000000-0000-4000-8000-000000000004', 'active', '90000000-0000-4000-8000-000000000001', 'static-admin-token')",
];

#[tokio::test]
async fn pack_snapshot_is_byte_frozen() {
    let actual = GrcPack.snapshot();

    if std::env::var_os("RS_WRITE_GOLDENS").is_some() {
        let manifest = env!("CARGO_MANIFEST_DIR");
        let path = std::path::Path::new(manifest).join("tests/goldens/grc/pack-snapshot.json");
        std::fs::write(path, actual).expect("golden writable");
        return;
    }

    assert_eq!(
        actual, SNAPSHOT_GOLDEN,
        "the pack snapshot drifted from the byte-frozen golden (re-record with RS_WRITE_GOLDENS=1 and review the diff)"
    );
}

#[tokio::test]
async fn apply_rejects_unsupported_dialects_loudly() {
    for dialect in [
        Dialect::MySql,
        Dialect::CockroachDb,
        Dialect::MsSql,
        Dialect::Oracle,
    ] {
        let error = GrcPack::apply_statements(dialect).expect_err("loud, not silent fallback");
        assert!(
            matches!(error, DbError::UnsupportedDialect { .. }),
            "pack apply must refuse other dialects with DbError::UnsupportedDialect: {error:?}"
        );
    }
}

/// The full GRC control-test matrix — hermetic sqlite (default) and the
/// flag-gated pg variant share this function so their byte assertions cannot
/// drift.
async fn grc_control_matrix(db: Db) {
    let dialect = db.dialect();

    // ── apply the pack + registry + router ──────────────────────────────
    let registry = std::sync::Arc::new(
        directus_schema::SchemaRegistry::connect(&db)
            .await
            .expect("registry"),
    );

    let state = AppState {
        db: db.clone(),
        schema: registry.clone(),
        config: ApiConfig::fork_login_defaults(SECRET),
        login_attempts_limiter: directus_auth::login::LoginAttemptsLimiter::default(),
    };
    let app = directus_api::router(state);

    let (assets, risks, controls) = seed_tenant(&db).await;

    // ── existence: collections/relations/policies (fork-shaped readback) ──
    let (registry_schema, _) = registry.schema();

    for spec in GrcPack::COLLECTIONS {
        let collection = registry_schema
            .collection(spec.collection)
            .unwrap_or_else(|| panic!("collection {} exists in the registry", spec.collection));

        assert_eq!(collection.status, "active");
        assert_eq!(collection.accountability, "all");
        assert_eq!(
            collection.field_order,
            spec.fields
                .iter()
                .map(|field| field.field)
                .collect::<Vec<_>>(),
            "{} field order rides the DDL declaration order",
            spec.collection
        );
        let primary = spec
            .fields
            .iter()
            .find(|field| field.primary)
            .expect("exactly one primary");
        assert_eq!(collection.primary, primary.field);
        assert!(
            !collection.singleton,
            "{} is not a singleton",
            spec.collection
        );
    }

    for relation in GrcPack::RELATIONS {
        let resolved = registry_schema
            .relations_for(relation.collection)
            .into_iter()
            .find(|candidate| candidate.field == relation.field)
            .unwrap_or_else(|| panic!("relation {relation:?} exists in the registry"));
        assert_eq!(resolved.related_collection, relation.related_collection);
    }

    // Policies/permissions landed in the declared matrix shape.
    let mut declared_rows = 0usize;
    for (index, policy) in GrcPack::POLICIES.iter().enumerate() {
        declared_rows += policy.permissions.len();

        assert_eq!(
            fetch_scalar(
                &db,
                "SELECT COUNT(*) AS n FROM directus_policies WHERE id = ",
                &GrcPack::policy_uuid(index),
                true
            )
            .await,
            1,
            "policy {} landed",
            policy.policy
        );
        assert_eq!(
            fetch_scalar(
                &db,
                "SELECT COUNT(*) AS n FROM directus_access WHERE policy = ",
                &GrcPack::policy_uuid(index),
                true
            )
            .await,
            1,
            "access row for {} landed",
            policy.policy
        );
        // Static tokens are hashed at rest (defensive rung in
        // `GrcPack::apply_statements`): the stored row matches the
        // hashed form of the persona token, and no plaintext token
        // row exists. The persona still presents the plaintext token
        // to the router below.
        assert_eq!(
            fetch_scalar(
                &db,
                "SELECT COUNT(*) AS n FROM directus_users WHERE token = ",
                &directus_auth::hash_static_token(persona(index)),
                false
            )
            .await,
            1,
            "persona user for {} landed (hashed-at-rest token)",
            policy.policy
        );
        assert_eq!(
            fetch_scalar(
                &db,
                "SELECT COUNT(*) AS n FROM directus_users WHERE token = ",
                persona(index),
                false
            )
            .await,
            0,
            "no plaintext token at rest for {}",
            policy.policy
        );
        assert_eq!(
            fetch_scalar(
                &db,
                "SELECT COUNT(*) AS n FROM directus_permissions WHERE policy = ",
                &GrcPack::policy_uuid(index),
                true
            )
            .await,
            i64::try_from(policy.permissions.len()).expect("row count fits"),
            "{} permission rows landed",
            policy.policy
        );
    }

    // The pack's permission rows are exactly the declared set: the last
    // declared uuid matches the row count seeded (uuid ids are ordered
    // zero-padded hex — the ≤ bound isolates the pack's rows).
    let last_declared = declared_rows;
    let total_permissions = fetch_scalar(
        &db,
        "SELECT COUNT(*) AS n FROM directus_permissions WHERE id <= ",
        &GrcPack::permission_uuid(last_declared),
        true,
    )
    .await;
    assert_eq!(
        total_permissions,
        i64::try_from(last_declared).expect("row count fits"),
        "no undeclared permission rows drifted in"
    );

    // ── the permission matrix through the live router gate ──────────────
    let risk_owner = persona(0);
    let auditor = persona(1);
    let grc_admin = persona(2);
    let denied_collection_assets = forbidden_bytes_collection("grc_assets");

    // [anonymous] read: no policy → collection Forbidden, fork bytes.
    expect(
        &app,
        "GET",
        "/items/grc_assets",
        None,
        None,
        &denied_collection_assets,
        403,
    )
    .await;

    // [anonymous] create: denied the same way.
    expect(
        &app,
        "POST",
        "/items/grc_assets",
        None,
        Some("{}"),
        &denied_collection_assets,
        403,
    )
    .await;

    // [admin] the bootstrap admin rides admin_access (the gate's existence-
    // validation-only branch) and sees the financial columns.
    let (status, body) = serve(
        &app,
        "GET",
        "/items/grc_assets?fields=*",
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "admin reads everything: {body}");
    assert!(
        body.contains("annual_revenue_impact"),
        "admin sees the financial column: {body}"
    );

    // [auditor] explicit read of ONE financial column → fields Forbidden
    // (fork validatePathPermissions byte reason, singular).
    let forbidden_field = forbidden_bytes_field("annual_revenue_impact", "grc_assets");
    expect(
        &app,
        "GET",
        "/items/grc_assets?fields=annual_revenue_impact",
        Some(auditor),
        None,
        &forbidden_field,
        403,
    )
    .await;

    // [auditor] wildcard read over the masked collection → fields Forbidden
    // listing BOTH masked columns (plural + ", " join).
    let forbidden_fields_multi = forbidden_bytes_fields(
        &["annual_revenue_impact", "compliance_budget"],
        "grc_assets",
    );
    expect(
        &app,
        "GET",
        "/items/grc_assets?fields=*",
        Some(auditor),
        None,
        &forbidden_fields_multi,
        403,
    )
    .await;

    // [auditor] allowed fields read → 200 with exactly the allowed keys, in
    // the requested order — the masked financial columns absent entirely.
    let permitted = ["id", "name", "asset_type", "criticality", "environment"];
    let fields = format!("fields={}", permitted.join(","));
    let (status, body) = serve(
        &app,
        "GET",
        &format!("/items/grc_assets?{fields}"),
        Some(auditor),
        None,
    )
    .await;
    assert_eq!(status, 200, "auditor reads allowed fields: {body}");
    let rows = body_data_array(&body, "auditor allowed-fields read");
    let first = rows.first().expect("seeded assets visible");
    let keys: Vec<String> = first.as_object().expect("object").keys().cloned().collect();
    assert_eq!(
        keys,
        permitted
            .iter()
            .map(|field| (*field).to_owned())
            .collect::<Vec<_>>(),
        "the mask hides the financial columns wholesale"
    );
    assert_eq!(rows.len(), assets.len(), "all seeded assets visible");

    // [auditor] grc_findings unmasked → 200 (read-only, full field set).
    let (status, _) = serve(
        &app,
        "GET",
        "/items/grc_findings?fields=*",
        Some(auditor),
        None,
    )
    .await;
    assert_eq!(status, 200, "auditor reads findings");

    // [auditor] create → 403 collection Forbidden (assertCollectionActive('create')
    // shape: the create gate fetches action=create rows; the auditor has
    // none). The finding payload itself is well-formed — the deny is the
    // permission matrix, not the payload.
    let finding_payload = finding_payload_from_sample(1, &assets);
    expect(
        &app,
        "POST",
        "/items/grc_findings",
        Some(auditor),
        Some(finding_payload.to_string().as_str()),
        &forbidden_bytes_collection("grc_findings"),
        403,
    )
    .await;

    // [risk-owner] full field read incl. the financial columns → 200.
    let (status, body) = serve(
        &app,
        "GET",
        "/items/grc_assets?fields=*",
        Some(risk_owner),
        None,
    )
    .await;
    assert_eq!(status, 200, "risk-owner reads everything: {body}");
    let rows = body_data_array(&body, "risk-owner full read");
    let first = rows.first().expect("seeded assets visible");
    assert_eq!(
        first.get("annual_revenue_impact").expect("financial field"),
        &money_value(dialect, 12_500_000),
        "risk-owner sees the financial column, in the dialect's money wire shape: {first}"
    );

    // [risk-owner] create findings → 200 data read-back (mitred.findings/v1
    // mirror rows ride the same gate as every other client). Both sample
    // observations land as data.
    for observation in 1..=2 {
        let payload = finding_payload_from_sample(observation, &assets);
        let (status, body) = serve(
            &app,
            "POST",
            "/items/grc_findings",
            Some(risk_owner),
            Some(payload.to_string().as_str()),
        )
        .await;
        assert_eq!(
            status, 200,
            "risk-owner creates findings v1 {observation}: {body}"
        );

        let readback: Value = serde_json::from_str(&body).expect("envelope");
        let data = readback
            .get("data")
            .and_then(Value::as_object)
            .expect("data object");
        let expected_order: Vec<String> = GrcPack::collection("grc_findings")
            .expect("findings spec")
            .fields
            .iter()
            .map(|field| field.field)
            .map(str::to_owned)
            .collect();
        let keys: Vec<String> = data.keys().cloned().collect();
        assert_eq!(
            keys, expected_order,
            "create read-back rides the registry field order (engine create_one SELECT)"
        );
        assert_eq!(
            data.get("schema_version").and_then(Value::as_str),
            Some(directus_api::grc::FINDINGS_SCHEMA_VERSION),
            "the mirror row carries the pinned findings schema version"
        );
    }

    // [grc-admin] creates an assessment (a collection the risk-owner cannot
    // create): the full-CRUD row matrix is live.
    let emr = assets["EMR database cluster"];
    let ransomware = risks["Ransomware reaches the EMR database cluster"];
    let assessment = json!({
        "risk": ransomware,
        "assessed_by": "grc-admin",
        "assessment_date": "2026-12-15T19:30:00Z",
        "method": "test",
        "controls_tested": 1,
        "score": 74,
    });
    let (status, body) = serve(
        &app,
        "POST",
        "/items/grc_assessments",
        Some(grc_admin),
        Some(assessment.to_string().as_str()),
    )
    .await;
    assert_eq!(status, 200, "grc-admin creates assessments: {body}");

    // [risk-owner] create a risk → denied (risks are the grc-admin registry:
    // the risk-owner persona carries NO create row on grc_risks — the
    // create-gate action fix makes the row absence decisive; see CONTRACT-grc
    // `create-gate-action-is-create`).
    expect(
        &app,
        "POST",
        "/items/grc_risks",
        Some(risk_owner),
        Some("{\"title\":\"unauthorized-risk\"}"),
        &forbidden_bytes_collection("grc_risks"),
        403,
    )
    .await;

    // ── findings mirror semantics ───────────────────────────────────────
    let seeded_findings = fetch_scalar(
        &db,
        "SELECT COUNT(*) AS n FROM grc_findings WHERE schema_version = ",
        directus_api::grc::FINDINGS_SCHEMA_VERSION,
        false,
    )
    .await;
    assert_eq!(
        seeded_findings, 2,
        "both sample observations landed as data"
    );

    let unique_index = fetch_unique_index_definition(&db).await;
    assert!(
        unique_index.contains("tool") && unique_index.contains("observation_id"),
        "the (tool, observation_id) dedupe unique index is applied: {unique_index}"
    );

    let (status, body) = serve(
        &app,
        "GET",
        "/items/grc_findings?sort=severity",
        Some(auditor),
        None,
    )
    .await;
    assert_eq!(status, 200, "auditor reads findings sorted: {body}");
    let rows = body_data_array(&body, "findings sorted read");
    assert_eq!(rows.len(), 2, "both observations ride the mirror: {body}");

    // ── deadline engine (NIS2/CER semantics) ────────────────────────────
    for source in ["NIS2", "CER"] {
        let path = format!(
            "/items/grc_control_tasks?filter[deadline_source][_eq]={source}&fields=deadline_source,deadline_article,deadline_due,deadline_status"
        );
        let (status, body) = serve(&app, "GET", &path, Some(risk_owner), None).await;
        assert_eq!(status, 200, "{source} deadline tasks readable: {body}");
        let rows = body_data_array(&body, &format!("{source} deadline read"));
        assert!(!rows.is_empty(), "{source} deadline tasks seeded");
        for row in rows {
            assert_eq!(
                row.get("deadline_source").and_then(Value::as_str),
                Some(source),
                "deadline_source pins the framework"
            );
            let article = row
                .get("deadline_article")
                .and_then(Value::as_str)
                .expect("deadline_article pins the article");
            assert!(
                article.starts_with(source),
                "article pin names its framework: {article}"
            );
            let due = row
                .get("deadline_due")
                .and_then(Value::as_str)
                .expect("deadline_due pinned");
            assert!(
                due.len() == 20 && due.ends_with('Z') && due.as_bytes()[10] == b'T',
                "deadline_due is the ISO-8601 instant posture: {due}"
            );
            assert!(matches!(
                row.get("deadline_status").and_then(Value::as_str),
                Some("open" | "done" | "overdue")
            ));
        }
    }

    // ── controls mirror ties to the repo's own frameworks registry ──────
    for (control_id, framework) in [
        ("AC-3", "NIST-800-53"),
        ("SA-11", "NIST-800-53"),
        ("AC-3-NIS2-ART21", "NIS2"),
        ("IR-4-CER-ART16", "CER"),
    ] {
        let path = format!(
            "/items/grc_controls?filter[control_id][_eq]={control_id}&fields=control_id,framework,d3fend_technique"
        );
        let (status, body) = serve(&app, "GET", &path, Some(risk_owner), None).await;
        assert_eq!(status, 200, "{control_id} readable: {body}");
        let rows = body_data_array(&body, &format!("{control_id} read"));
        assert_eq!(rows.len(), 1, "{control_id} seeded exactly once: {body}");
        assert_eq!(
            rows[0].get("framework").and_then(Value::as_str),
            Some(framework),
            "{control_id} framework tie-in"
        );
        assert!(
            rows[0]
                .get("d3fend_technique")
                .and_then(Value::as_str)
                .is_some(),
            "the mirror maps to D3FEND defenses"
        );
    }
    assert_eq!(
        fetch_scalar(
            &db,
            "SELECT COUNT(*) AS n FROM grc_controls WHERE control_id = ",
            "AC-3",
            false
        )
        .await,
        1
    );

    // ── grc_reports read-back byte-shaped ───────────────────────────────
    let (status, body) = serve(&app, "GET", "/items/grc_reports/1", Some(risk_owner), None).await;
    assert_eq!(status, 200, "risk-owner reads the mitred report: {body}");
    assert_eq!(
        body,
        expected_report_envelope(dialect),
        "grc_reports read-back is byte-shaped (envelope + registry field order + seeded values)"
    );

    // [auditor] grc_reports wildcard → masked (financial columns absent from
    // the CSV → the wildcard read lists both).
    expect(
        &app,
        "GET",
        "/items/grc_reports?fields=*",
        Some(auditor),
        None,
        &forbidden_bytes_fields(&["financial_exposure", "premium_delta"], "grc_reports"),
        403,
    )
    .await;

    // [auditor] grc_reports summary read (non-financial) → 200.
    let (status, body) = serve(
        &app,
        "GET",
        "/items/grc_reports?fields=id,title,report_type,generated_by,summary,generated_at",
        Some(auditor),
        None,
    )
    .await;
    assert_eq!(
        status, 200,
        "auditor reads non-financial report fields: {body}"
    );
    assert!(
        !body.contains("financial_exposure"),
        "the auditor read carries no financial key: {body}"
    );

    // ── finding→asset join filter (the chain the matrix asserts) ─────────
    let path =
        format!("/items/grc_findings?filter[asset][_eq]={emr}&fields=observation_id,tool,severity");
    let (status, body) = serve(&app, "GET", &path, Some(risk_owner), None).await;
    assert_eq!(status, 200, "findings join filter: {body}");
    let rows = body_data_array(&body, "finding-asset join");
    assert_eq!(
        rows.len(),
        2,
        "both sample findings ride the EMR asset join: {body}"
    );

    let _ = controls;
}

/// Hermetic sqlite boot: bootstrap → pack apply → matrix.
#[tokio::test]
async fn grc_control_test_sqlite() {
    let db = Db::connect(Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite pool");

    let mut seed: Vec<Sql> = SEED_TABLES_SQLITE
        .iter()
        .chain(SEED_ADMIN.iter())
        .map(|statement| Sql::raw((*statement).to_owned()))
        .collect();
    seed.extend(GrcPack::apply_statements(Dialect::Sqlite).expect("pack statements"));
    db.execute_in_transaction(&seed).await.expect("bootstrap");

    grc_control_matrix(db).await;
}

/// The pg variant (`pg_replay.rs` patterns, flag-gated): runbook `RS_PG_*`
/// envs, the DEDICATED `directus_grc_test` database (pack-owned bootstrap —
/// the shared fork-parity database is never mutated), and the SAME matrix
/// function driving the byte assertions.
#[tokio::test]
async fn grc_control_test_pg() {
    if std::env::var("DIRECTUS_GRC_PG_TEST").is_err() {
        eprintln!("pg GRC control test skipped: DIRECTUS_GRC_PG_TEST unset");
        return;
    }

    let database =
        std::env::var("RS_GRC_PG_DATABASE").unwrap_or_else(|_| "directus_grc_test".to_owned());
    let location = runbook_pg_location(&database);

    let db = Db::connect(Dialect::Postgres, &location)
        .await
        .unwrap_or_else(|error| {
            panic!(
                "DIRECTUS_GRC_PG_TEST set but the runbook pg stack is unreachable / \
             database {database} absent: {error}\n\
             bootstrap once: podman exec directus_postgres_1 psql -U postgres -c \
             \"CREATE DATABASE {database}\" (dialect-stack-runbook)"
            )
        });

    // Tidy: remove any prior run's pack artifacts (rerun-stable). A fresh
    // database has no bootstrap tables yet — the row cleanup only applies
    // when they exist.
    tidy_pg(&db).await;

    let mut seed: Vec<Sql> = SEED_TABLES_PG
        .iter()
        .chain(SEED_ADMIN_PG.iter())
        .map(|statement| Sql::raw((*statement).to_owned()))
        .collect();
    seed.extend(GrcPack::apply_statements(Dialect::Postgres).expect("pack statements"));
    db.execute_in_transaction(&seed)
        .await
        .expect("pg bootstrap");

    grc_control_matrix(db.clone()).await;

    tidy_pg(&db).await;
}

// ── tenant fixture seeding (fixtures/econ/healthcare-dc.toml) ───────────────

#[allow(clippy::type_complexity)]
async fn seed_tenant(
    db: &Db,
) -> (
    std::collections::HashMap<String, i64>,
    std::collections::HashMap<String, i64>,
    std::collections::HashMap<String, i64>,
) {
    let tenant: toml::Value = toml::from_str(TENANT_FIXTURE).expect("healthcare-dc.toml parses");

    let mut assets = std::collections::HashMap::new();
    let mut risks = std::collections::HashMap::new();
    let mut controls = std::collections::HashMap::new();
    let mut statements: Vec<Sql> = Vec::new();

    for (index, asset) in tenant["assets"]
        .as_array()
        .expect("assets array")
        .iter()
        .enumerate()
    {
        let id = i64::try_from(index + 1).expect("asset id fits");
        let name = asset["name"].as_str().expect("asset name").to_owned();
        assets.insert(name.clone(), id);

        let mut statement = Sql::raw(
            "INSERT INTO grc_assets (id, name, asset_type, criticality, environment, location, annual_revenue_impact, compliance_budget, notes) VALUES (",
        );
        push_binds(
            &mut statement,
            [
                json!(id),
                json!(name),
                json!(asset["asset_type"].as_str().expect("type")),
                json!(asset["criticality"].as_str().expect("criticality")),
                json!(asset["environment"].as_str().expect("environment")),
                json!(asset["location"].as_str().expect("location")),
                json!(
                    asset["annual_revenue_impact"]
                        .as_integer()
                        .expect("integer dollars")
                ),
                json!(
                    asset["compliance_budget"]
                        .as_integer()
                        .expect("integer dollars")
                ),
                json!(asset["notes"].as_str().expect("notes")),
            ],
        );
        statement.text.push(')');
        statements.push(statement);
    }

    for (index, risk) in tenant["risks"]
        .as_array()
        .expect("risks array")
        .iter()
        .enumerate()
    {
        let id = i64::try_from(index + 1).expect("risk id fits");
        let title = risk["title"].as_str().expect("risk title").to_owned();
        risks.insert(title.clone(), id);
        let asset_id = assets[risk["asset_ref"].as_str().expect("asset ref")];

        let mut statement = Sql::raw(
            "INSERT INTO grc_risks (id, title, description, asset, likelihood, impact, risk_score, risk_treatment, status) VALUES (",
        );
        push_binds(
            &mut statement,
            [
                json!(id),
                json!(title),
                json!(risk["description"].as_str().expect("description")),
                json!(asset_id),
                json!(risk["likelihood"].as_integer().expect("likelihood")),
                json!(risk["impact"].as_integer().expect("impact")),
                json!(risk["risk_score"].as_integer().expect("risk_score")),
                json!(risk["risk_treatment"].as_str().expect("treatment")),
                json!(risk["status"].as_str().expect("status")),
            ],
        );
        statement.text.push(')');
        statements.push(statement);
    }

    for (index, control) in tenant["controls"]
        .as_array()
        .expect("controls array")
        .iter()
        .enumerate()
    {
        let id = i64::try_from(index + 1).expect("control id fits");
        let control_id = control["control_id"]
            .as_str()
            .expect("control id")
            .to_owned();
        controls.insert(control_id.clone(), id);
        let risk_id = risks[control["risk_ref"].as_str().expect("risk ref")];

        let mut statement = Sql::raw(
            "INSERT INTO grc_controls (id, control_id, name, description, framework, d3fend_technique, risk, implementation_status) VALUES (",
        );
        push_binds(
            &mut statement,
            [
                json!(id),
                json!(control_id),
                json!(control["name"].as_str().expect("name")),
                json!(control["description"].as_str().expect("description")),
                json!(control["framework"].as_str().expect("framework")),
                json!(control["d3fend_technique"].as_str().expect("d3fend")),
                json!(risk_id),
                json!(control["implementation_status"].as_str().expect("status")),
            ],
        );
        statement.text.push(')');
        statements.push(statement);
    }

    for (index, assessment) in tenant["assessments"]
        .as_array()
        .expect("assessments array")
        .iter()
        .enumerate()
    {
        let id = i64::try_from(index + 1).expect("assessment id fits");
        let risk_id = risks[assessment["risk_ref"].as_str().expect("risk ref")];

        let mut statement = Sql::raw(
            "INSERT INTO grc_assessments (id, risk, assessed_by, assessment_date, method, controls_tested, score) VALUES (",
        );
        push_binds(
            &mut statement,
            [
                json!(id),
                json!(risk_id),
                json!(assessment["assessed_by"].as_str().expect("assessed_by")),
                json!(assessment["assessment_date"].as_str().expect("date")),
                json!(assessment["method"].as_str().expect("method")),
                json!(assessment["controls_tested"].as_integer().expect("count")),
                json!(assessment["score"].as_integer().expect("score")),
            ],
        );
        statement.text.push(')');
        statements.push(statement);
    }

    for (index, task) in tenant["control_tasks"]
        .as_array()
        .expect("control_tasks array")
        .iter()
        .enumerate()
    {
        let id = i64::try_from(index + 1).expect("task id fits");
        let control_id_value = controls[task["control_ref"].as_str().expect("control ref")];

        let mut statement = Sql::raw(
            "INSERT INTO grc_control_tasks (id, control, title, description, deadline_source, deadline_article, deadline_due, deadline_status, assigned_to, priority) VALUES (",
        );
        push_binds(
            &mut statement,
            [
                json!(id),
                json!(control_id_value),
                json!(task["title"].as_str().expect("title")),
                json!(task["description"].as_str().expect("description")),
                json!(task["deadline_source"].as_str().expect("source")),
                json!(task["deadline_article"].as_str().expect("article")),
                json!(task["deadline_due"].as_str().expect("due")),
                json!(task["deadline_status"].as_str().expect("status")),
                json!(task["assigned_to"].as_str().expect("assignee")),
                json!(task["priority"].as_integer().expect("priority")),
            ],
        );
        statement.text.push(')');
        statements.push(statement);
    }

    for (index, report) in tenant["reports"]
        .as_array()
        .expect("reports array")
        .iter()
        .enumerate()
    {
        let id = i64::try_from(index + 1).expect("report id fits");

        let mut statement = Sql::raw(
            "INSERT INTO grc_reports (id, title, report_type, generated_by, financial_exposure, premium_delta, summary, report_payload, generated_at) VALUES (",
        );
        push_binds(
            &mut statement,
            [
                json!(id),
                json!(report["title"].as_str().expect("title")),
                json!(report["report_type"].as_str().expect("type")),
                json!(report["generated_by"].as_str().expect("by")),
                json!(report["financial_exposure"].as_integer().expect("dollars")),
                json!(report["premium_delta"].as_integer().expect("dollars")),
                json!(report["summary"].as_str().expect("summary")),
                json!(report["report_payload"].as_str().expect("payload")),
                json!(report["generated_at"].as_str().expect("at")),
            ],
        );
        statement.text.push(')');
        statements.push(statement);
    }

    db.execute_in_transaction(&statements)
        .await
        .expect("tenant seed");

    // pg: explicit-id inserts do NOT advance SERIAL sequences — bump each to
    // max(id)+1 (is_called=false) so gate-driven creates allocate fresh keys
    // (sqlite's rowid autoincrements past them natively).
    if db.dialect() == Dialect::Postgres {
        for table in [
            "grc_assets",
            "grc_risks",
            "grc_controls",
            "grc_assessments",
            "grc_findings",
            "grc_control_tasks",
            "grc_reports",
        ] {
            let statement = Sql::raw(format!(
                "SELECT setval(pg_get_serial_sequence('{table}', 'id'), \
                 COALESCE((SELECT MAX(id) FROM {table}), 0) + 1, false)"
            ));
            db.fetch_rows(&statement).await.expect("sequence bump");
        }
    }

    (assets, risks, controls)
}

/// The findings sample → observation row payloads (mitred.findings/v1 →
/// grc_findings projection). `observation` is 1-based (sample order). JSON
/// document columns ride the pack's TEXT posture (serialized strings).
fn finding_payload_from_sample(
    observation: usize,
    assets: &std::collections::HashMap<String, i64>,
) -> Value {
    let sample: Value = serde_json::from_str(FINDINGS_SAMPLE).expect("findings sample JSON");
    let envelope = sample.as_object().expect("envelope object");
    let observations = sample["observations"]
        .as_array()
        .expect("observations array");
    let item = observations
        .get(observation - 1)
        .expect("sample observation present")
        .as_object()
        .expect("observation object");

    let mut payload = serde_json::Map::new();
    payload.insert(
        "schema_version".into(),
        json!(directus_api::grc::FINDINGS_SCHEMA_VERSION),
    );
    payload.insert(
        "generated_at".into(),
        json!(envelope["generated_at"].clone()),
    );
    payload.insert("tool".into(), json!(envelope["tool"].clone()));
    payload.insert("scan_kind".into(), json!(envelope["scan_kind"].clone()));
    payload.insert("target_ref".into(), json!(envelope["target_ref"].clone()));
    payload.insert("scan_meta".into(), json!(envelope["scan_meta"].to_string()));

    for key in ["id", "title", "tool_id", "severity", "confidence"] {
        let column = if key == "id" { "observation_id" } else { key };
        payload.insert(column.into(), json!(item[key].clone()));
    }
    for key in ["cwe_id", "capec_id", "request_excerpt", "remediation_ref"] {
        if let Some(value) = item.get(key) {
            payload.insert(key.into(), json!(value.clone()));
        }
    }
    if let Some(value) = item.get("attack_ids") {
        payload.insert("attack_ids".into(), json!(value.to_string()));
    }

    // finding→asset join: the scan target rides the EMR asset.
    payload.insert("asset".into(), json!(assets["EMR database cluster"]));

    Value::Object(payload)
}

// ── wire shapes ──────────────────────────────────────────────────────────────

/// The role token of policy `index` (declared on the pack).
fn persona(index: usize) -> &'static str {
    GrcPack::POLICIES[index].token
}

/// `{"errors":[{"message":"…","extensions":{"code":"FORBIDDEN","reason":…}}]}
/// — byte-exact through the same envelope type the router renders.
fn forbidden_bytes(reason: Option<String>) -> String {
    serde_json::to_string(&ErrorEnvelope::single(&DirectusError::Forbidden { reason }))
        .expect("envelope serializes")
}

fn forbidden_bytes_collection(collection: &str) -> String {
    forbidden_bytes(Some(format!(
        "You don't have permission to access collection \"{collection}\" or it does not exist. Queried in root."
    )))
}

fn forbidden_bytes_field(field: &str, collection: &str) -> String {
    forbidden_bytes(Some(format!(
        "You don't have permission to access field \"{field}\" in collection \"{collection}\" or it does not exist. Queried in root."
    )))
}

fn forbidden_bytes_fields(fields: &[&str], collection: &str) -> String {
    let field_str = fields
        .iter()
        .map(|field| format!("\"{field}\""))
        .collect::<Vec<_>>()
        .join(", ");
    forbidden_bytes(Some(format!(
        "You don't have permission to access fields {field_str} in collection \"{collection}\" or they do not exist. Queried in root."
    )))
}

/// The money wire shape per dialect: sqlite rides JSON numbers; the pg rung
/// decodes BIGINT as STRING (node-pg byte semantics — int8 → text for
/// precision safety; CONTRACT.toml pg-rung decode posture).
fn money_value(dialect: Dialect, dollars: i64) -> Value {
    match dialect {
        Dialect::Sqlite => json!(dollars),
        _ => json!(dollars.to_string()),
    }
}

fn expected_report_envelope(dialect: Dialect) -> String {
    // Key order rides the registry field order — DDL declaration order.
    let report = json!({
        "id": 1,
        "title": "Risk financial — healthcare DC Q4 posture",
        "report_type": "risk-financial",
        "generated_by": "mitred",
        "financial_exposure": money_value(dialect, 15_300_000),
        "premium_delta": money_value(dialect, 740_000),
        "summary": "mitred risk-financial over the hosted GRC platform: EMR cluster dominates exposure; OT segmentation is the efficient control backlog item.",
        "report_payload": "{\"report\":\"risk-financial\",\"exposure_total_dollars\":15300000,\"premium_delta_dollars\":740000,\"heatmap\":[{\"surface\":\"EMR database cluster\",\"likelihood\":3,\"impact\":5}]}",
        "generated_at": "2026-12-15T18:30:00Z",
    });

    let envelope = json!({ "data": report });
    envelope.to_string()
}

// ── serving ──────────────────────────────────────────────────────────────────

async fn serve(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut builder = Request::builder().method(method).uri(path);

    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }

    let request = match body {
        Some(body) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .expect("static request"),
        None => builder.body(Body::empty()).expect("static request"),
    };

    let response = app
        .clone()
        .oneshot(request)
        .await
        .expect("in-memory dispatch");

    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let text = String::from_utf8_lossy(&bytes).into_owned();

    (status, text)
}

async fn expect(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
    expected_body: &str,
    expected_status: u16,
) {
    let (status, actual_body) = serve(app, method, path, token, body).await;
    assert_eq!(
        status, expected_status,
        "unexpected status for {method} {path}\n  actual:   {actual_body}\n  expected: {expected_body}"
    );
    assert_eq!(
        actual_body, expected_body,
        "byte divergence for {method} {path}"
    );
}

fn body_data_array(body: &str, context: &str) -> Vec<Value> {
    let parsed: Value = serde_json::from_str(body).expect(context);
    match parsed.get("data").and_then(Value::as_array) {
        Some(array) => array.clone(),
        None => panic!("{context}: data is an array, got: {body}"),
    }
}

async fn fetch_scalar(db: &Db, head: &str, bind: &str, uuid_column: bool) -> i64 {
    let mut sql = Sql::raw(head.to_owned());
    sql.push_bind(json!(bind.to_owned()));

    if uuid_column && db.dialect() == Dialect::Postgres {
        // pg uuid-column comparison: the fork cast suffix (policy.rs
        // convention — knex untyped params coerce via the column context; a
        // text-typed param needs the explicit cast).
        sql.text
            .push_str(directus_db::cast_suffix(Dialect::Postgres, "uuid").as_str());
    }

    let rows = db.fetch_rows(&sql).await.expect("scalar query");
    scalar_i64(&rows[0]["n"])
}

/// pg rung byte semantics: node-pg surfaces `int8` as a string (precision
/// safety); sqlite surfaces it as a number. Both parse here.
fn scalar_i64(value: &Value) -> i64 {
    match value {
        Value::Number(number) => number
            .as_i64()
            .unwrap_or_else(|| panic!("integer scalar: {value}")),
        Value::String(text) => text
            .parse()
            .unwrap_or_else(|_| panic!("integer scalar: {value}")),
        other => panic!("integer scalar: {other}"),
    }
}

/// The dedupe unique index definition, per dialect.
async fn fetch_unique_index_definition(db: &Db) -> String {
    match db.dialect() {
        Dialect::Sqlite => {
            let rows = db
                .fetch_rows(&Sql::raw(
                    "SELECT sql FROM sqlite_master WHERE name = 'grc_findings_tool_observation_unique'",
                ))
                .await
                .expect("sqlite_master read");
            rows.iter()
                .filter_map(|row| row.get("sql").and_then(Value::as_str))
                .map(str::to_owned)
                .next()
                .unwrap_or_default()
        }
        Dialect::Postgres => {
            let rows = db
                .fetch_rows(&Sql::raw(
                    "SELECT indexdef FROM pg_indexes WHERE indexname = 'grc_findings_tool_observation_unique'",
                ))
                .await
                .expect("pg_indexes read");
            rows.iter()
                .filter_map(|row| row.get("indexdef").and_then(Value::as_str))
                .map(str::to_owned)
                .next()
                .unwrap_or_default()
        }
        other => panic!("unique-index assertion runs on sqlite/pg, got {other:?}"),
    }
}

// ── pg plumbing (pg_replay.rs runbook patterns) ──────────────────────────────

fn runbook_pg_location(database: &str) -> String {
    let host = std::env::var("RS_PG_HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
    let port = std::env::var("RS_PG_PORT").unwrap_or_else(|_| "5100".to_owned());
    let password = std::env::var("RS_PG_PASSWORD").unwrap_or_else(|_| "secret".to_owned());
    format!("postgres://postgres:{password}@{host}:{port}/{database}")
}

/// Remove any prior run's pack artifacts: the GRC tables, the unique index
/// (dropped with its table) and the pack's policy/role/user/access/permission
/// rows. The bootstrap admin rider stays.
async fn tidy_pg(db: &Db) {
    let mut statements: Vec<Sql> = Vec::new();

    for spec in GrcPack::COLLECTIONS {
        statements.push(Sql::raw(
            "DROP INDEX IF EXISTS grc_findings_tool_observation_unique".to_owned(),
        ));
        statements.push(Sql::raw(format!(
            "DROP TABLE IF EXISTS {}",
            spec.collection
        )));
    }

    // The directus_* row cleanup only applies when the bootstrap tables
    // exist (a fresh database skips it — first run has nothing to clean).
    // The dedicated test database gets a FULL teardown: the bootstrap
    // tables drop too, so every run bootstraps from a blank slate.
    let bootstrap_present = fetch_bool(
        db,
        "SELECT to_regclass('directus_policies') IS NOT NULL AS n",
    )
    .await;

    if bootstrap_present {
        for index in 0..GrcPack::POLICIES.len() {
            let role = GrcPack::role_uuid(index);
            let policy = GrcPack::policy_uuid(index);
            let user = GrcPack::user_uuid(index);

            let mut permissions =
                Sql::raw("DELETE FROM directus_permissions WHERE policy = ".to_owned());
            bind_pg_uuid(&mut permissions, json!(policy.clone()));
            statements.push(permissions);

            let mut policies = Sql::raw("DELETE FROM directus_policies WHERE id = ".to_owned());
            bind_pg_uuid(&mut policies, json!(policy.clone()));
            statements.push(policies);

            let mut access = Sql::raw("DELETE FROM directus_access WHERE policy = ".to_owned());
            bind_pg_uuid(&mut access, json!(policy.clone()));
            statements.push(access);

            let mut roles = Sql::raw("DELETE FROM directus_roles WHERE id = ".to_owned());
            bind_pg_uuid(&mut roles, json!(role));
            statements.push(roles);

            let mut users = Sql::raw("DELETE FROM directus_users WHERE id = ".to_owned());
            bind_pg_uuid(&mut users, json!(user));
            statements.push(users);
        }

        for table in [
            "directus_permissions",
            "directus_access",
            "directus_sessions",
            "directus_users",
            "directus_policies",
            "directus_roles",
            "directus_relations",
            "directus_fields",
            "directus_collections",
        ] {
            statements.push(Sql::raw(format!("DROP TABLE IF EXISTS {table}")));
        }
    }

    db.execute_in_transaction(&statements)
        .await
        .expect("pg tidy");
}

async fn fetch_bool(db: &Db, sql: &str) -> bool {
    let rows = db
        .fetch_rows(&Sql::raw(sql.to_owned()))
        .await
        .expect("boolean probe");
    rows[0]["n"].as_bool().unwrap_or(false)
}

/// pg uuid-column bind with the fork cast suffix (policy.rs convention).
fn bind_pg_uuid(statement: &mut Sql, value: Value) {
    statement.push_bind(value);
    statement
        .text
        .push_str(directus_db::cast_suffix(Dialect::Postgres, "uuid").as_str());
}

fn push_binds(statement: &mut Sql, values: impl IntoIterator<Item = Value>) {
    for value in values {
        statement.push_bind(value);
        statement.text.push_str(", ");
    }

    if statement.text.ends_with(", ") {
        let new_len = statement.text.len() - 2;
        statement.text.truncate(new_len);
    }
}

/// The declared GRC relations ride the type (compile-checked shape).
const RELATION_CHAIN_PROOF: [GrcRelationSpec; 5] = [
    GrcRelationSpec {
        collection: "grc_risks",
        field: "asset",
        related_collection: "grc_assets",
    },
    GrcRelationSpec {
        collection: "grc_controls",
        field: "risk",
        related_collection: "grc_risks",
    },
    GrcRelationSpec {
        collection: "grc_assessments",
        field: "risk",
        related_collection: "grc_risks",
    },
    GrcRelationSpec {
        collection: "grc_findings",
        field: "asset",
        related_collection: "grc_assets",
    },
    GrcRelationSpec {
        collection: "grc_control_tasks",
        field: "control",
        related_collection: "grc_controls",
    },
];

/// The declaration and the type mirror cannot drift apart.
#[test]
fn relation_chain_proof_matches_the_pack() {
    for (declared, proof) in GrcPack::RELATIONS.iter().zip(RELATION_CHAIN_PROOF.iter()) {
        assert_eq!(
            declared, proof,
            "relation chain drift between pack and test proof"
        );
    }
}
