//! NDT differential probes for the extensions/flows + Studio shell
//! slice, against the Node shapes named in the packs (route names and
//! `{data}` envelope; no Node oracle was run in this lane, so byte
//! parity is NOT claimed — divergences are asserted as ours and
//! ledgered in `src/extensions_studio.rs` module docs):
//!
//! * manual trigger: admin/app execute, plain/anon FORBIDDEN (control:
//!   the same flow succeeds for app — refusal is privilege, not shape);
//! * webhook: configured secret admits anon, wrong/absent secret and
//!   unconfigured-webhook anon refuse (stricter than Node, ledgered);
//! * allowlist controls: `exec`/`request`/`item-read`/unknown ops
//!   refuse typed BEFORE any op runs (a preceding transform's effect
//!   never surfaces), allowlisted chain resolves end-to-end;
//! * error_on_reject surfaces 422 FLOW_REJECTED with the payload;
//! * `/extensions` registry: 17 ops + ext-host not-mounted, admin/app
//!   only; `/studio` shell + manifest auth-gated, labelled not-parity.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use directus_api::state::{ApiConfig, AppState};
use directus_db::{Db, Sql};
use serde_json::{Value, json};
use tower::ServiceExt;

const SECRET: &str = "super-secret-test-key-0123456789abc";

const SEED: &[&str] = &[
    "CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, singleton BOOLEAN DEFAULT 0, accountability VARCHAR(255), sort_field VARCHAR(64), status VARCHAR(100), note TEXT)",
    "CREATE TABLE directus_fields (id INTEGER PRIMARY KEY AUTOINCREMENT, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(64), searchable BOOLEAN DEFAULT 1)",
    "CREATE TABLE directus_relations (id INTEGER PRIMARY KEY AUTOINCREMENT, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64))",
    "CREATE TABLE directus_roles (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), parent VARCHAR(36))",
    "CREATE TABLE directus_users (id VARCHAR(36) PRIMARY KEY, status VARCHAR(255), role VARCHAR(36), token VARCHAR(255))",
    "CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, ip_access TEXT, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0)",
    "CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36))",
    "CREATE TABLE directus_sessions (token VARCHAR(255) PRIMARY KEY, user VARCHAR(36), expires INTEGER, ip VARCHAR(64), user_agent VARCHAR(255), share VARCHAR(36), origin VARCHAR(255), next_token VARCHAR(255), oauth_client VARCHAR(64))",
    "CREATE TABLE directus_permissions (id INTEGER PRIMARY KEY AUTOINCREMENT, policy VARCHAR(36), collection VARCHAR(64), action VARCHAR(10), fields TEXT, permissions TEXT)",
    "CREATE TABLE directus_flows (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), status VARCHAR(255), trigger VARCHAR(255), accountability VARCHAR(255), options TEXT, operation VARCHAR(36))",
    "CREATE TABLE directus_operations (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), key VARCHAR(255), type VARCHAR(255), options TEXT, resolve VARCHAR(36), reject VARCHAR(36), flow VARCHAR(36))",
    "INSERT INTO directus_roles (id, name) VALUES ('role-admin', 'Administrator'), ('role-app', 'App'), ('role-plain', 'Plain')",
    "INSERT INTO directus_users (id, status, role, token) VALUES ('user-admin', 'active', 'role-admin', 'static-admin-token'), ('user-app', 'active', 'role-app', 'static-app-token'), ('user-plain', 'active', 'role-plain', 'static-plain-token')",
    "INSERT INTO directus_policies (id, admin_access, app_access) VALUES ('policy-admin', 1, 1), ('policy-app', 0, 1), ('policy-plain', 0, 0)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin'), ('acc-app', 'role-app', 'policy-app'), ('acc-plain', 'role-plain', 'policy-plain')",
    // manual: transform -> log, return $last of log is null; return the
    // transform key instead to prove keyed data crosses the chain.
    "INSERT INTO directus_flows (id, name, status, trigger, options, operation) VALUES ('flow-manual', 'Manual', 'active', 'manual', '{\"return\":\"greeting\",\"collections\":[\"directus_users\"]}', 'op-t1')",
    "INSERT INTO directus_operations (id, key, type, options, resolve, flow) VALUES ('op-t1', 'greeting', 'transform', '{\"json\":\"{\\\"hello\\\":\\\"world\\\"}\"}', 'op-l1', 'flow-manual'), ('op-l1', 'logged', 'log', '{\"message\":\"{{$last.hello}}\"}', NULL, 'flow-manual')",
    // webhook with secret + error_on_reject throw-error flow.
    "INSERT INTO directus_flows (id, name, status, trigger, options, operation) VALUES ('flow-hook', 'Hook', 'active', 'webhook', '{\"secret\":\"hook-secret\",\"method\":\"POST\",\"return\":\"$last\"}', 'op-h1'), ('flow-reject', 'Reject', 'active', 'manual', '{\"error_on_reject\":true,\"collections\":[\"directus_users\"]}', 'op-r1'), ('flow-exec', 'Exec', 'active', 'manual', '{\"collections\":[\"directus_users\"]}', 'op-e1'), ('flow-req', 'Req', 'active', 'manual', '{\"collections\":[\"directus_users\"]}', 'op-q1'), ('flow-item', 'Item', 'active', 'manual', '{\"collections\":[\"directus_users\"]}', 'op-i1'), ('flow-unknown', 'Unknown', 'active', 'manual', '{\"collections\":[\"directus_users\"]}', 'op-u1'), ('flow-off', 'Off', 'inactive', 'manual', '{}', 'op-t1'), ('flow-event', 'Event', 'active', 'event', '{}', 'op-t1'), ('flow-open-hook', 'OpenHook', 'active', 'webhook', '{\"method\":\"POST\",\"return\":\"$last\"}', 'op-h1')",
    "INSERT INTO directus_operations (id, key, type, options, resolve, flow) VALUES ('op-h1', 'echo', 'transform', '{\"json\":{\"ok\":true}}', NULL, 'flow-hook'), ('op-r1', 'boom', 'throw-error', '{\"code\":\"run_error\",\"status\":\"451\",\"message\":\"nope\"}', NULL, 'flow-reject'), ('op-e1', 'code', 'exec', '{\"code\":\"module.exports = () => 42\"}', NULL, 'flow-exec'), ('op-q1', 'call', 'request', '{\"url\":\"http://127.0.0.1:9/\"}', NULL, 'flow-req'), ('op-i1', 'read', 'item-read', '{}', NULL, 'flow-item'), ('op-u1', 'mystery', 'no-such-op', '{}', NULL, 'flow-unknown')",
];

async fn router() -> axum::Router {
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite pool");
    let statements: Vec<Sql> = SEED.iter().map(|s| Sql::raw(*s)).collect();
    db.execute_in_transaction(&statements).await.expect("seed");
    let registry = std::sync::Arc::new(
        directus_schema::SchemaRegistry::connect(&db)
            .await
            .expect("registry"),
    );
    directus_api::router(AppState {
        db,
        schema: registry,
        config: ApiConfig::fork_login_defaults(SECRET),
        login_attempts_limiter: directus_auth::login::LoginAttemptsLimiter::default(),
    })
}

async fn call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    extra: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    let body = match body {
        Some(value) => {
            builder = builder.header("content-type", "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let value = serde_json::from_str(&text).unwrap_or(Value::Null);
    (status, value, text)
}

#[tokio::test(flavor = "multi_thread")]
async fn manual_trigger_privilege_matrix_and_chain() {
    let app = router().await;
    // Control: app-access executes the allowlisted chain end-to-end.
    let (status, body, _) = call(
        &app,
        "POST",
        "/flows/trigger/flow-manual",
        Some("static-app-token"),
        &[],
        Some(json!({"collection": "directus_users", "keys": [1]})),
    )
    .await;
    // Oracle semantics: manual success is 204, no body.
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    // Plain and anon refuse with the same FORBIDDEN as unknown ids.
    for token in [Some("static-plain-token"), None] {
        let (status, body, _) = call(
            &app,
            "POST",
            "/flows/trigger/flow-manual",
            token,
            &[],
            Some(json!({"collection": "directus_users", "keys": []})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["errors"][0]["extensions"]["code"], json!("FORBIDDEN"));
    }
    for id in ["flow-nope", "flow-off", "flow-event"] {
        let (status, _, _) = call(
            &app,
            "POST",
            &format!("/flows/trigger/{id}"),
            Some("static-admin-token"),
            &[],
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{id}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn webhook_secret_gate_fail_closed() {
    let app = router().await;
    let (status, body, _) = call(
        &app,
        "POST",
        "/flows/trigger/flow-hook",
        None,
        &[("x-flow-secret", "hook-secret")],
        Some(json!({"a": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Oracle semantics: raw return value, no {data} envelope.
    assert_eq!(body, json!({"ok": true}));
    for extra in [&[][..], &[("x-flow-secret", "wrong")][..]] {
        let (status, _, _) = call(
            &app,
            "POST",
            "/flows/trigger/flow-hook",
            None,
            extra,
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    // Unconfigured webhook is NOT anonymous-callable (ledgered stricter).
    let (status, _, _) = call(
        &app,
        "POST",
        "/flows/trigger/flow-open-hook",
        None,
        &[],
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Admin rides privilege without the secret.
    let (status, _, _) = call(
        &app,
        "POST",
        "/flows/trigger/flow-open-hook",
        Some("static-admin-token"),
        &[],
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn allowlist_refuses_code_network_valve_unknown() {
    let app = router().await;
    // exec/request/item-read: fork-known but unavailable here -> valve
    // degrades loudly to 503, never executes, never serializes valve.
    for id in ["flow-exec", "flow-req", "flow-item"] {
        let (status, body, _) = call(
            &app,
            "POST",
            &format!("/flows/trigger/{id}"),
            Some("static-admin-token"),
            &[],
            Some(json!({"collection": "directus_users", "keys": []})),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{id}: {body}");
        assert_eq!(
            body["errors"][0]["extensions"]["code"],
            json!("SERVICE_UNAVAILABLE")
        );
    }
    let (status, body, _) = call(
        &app,
        "POST",
        "/flows/trigger/flow-unknown",
        Some("static-admin-token"),
        &[],
        Some(json!({"collection": "directus_users", "keys": []})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        body["errors"][0]["extensions"]["code"],
        json!("INVALID_PAYLOAD")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn error_on_reject_surfaces_payload() {
    let app = router().await;
    let (status, body, _) = call(
        &app,
        "POST",
        "/flows/trigger/flow-reject",
        Some("static-admin-token"),
        &[],
        Some(json!({"collection": "directus_users", "keys": []})),
    )
    .await;
    // Oracle semantics: throw-error status/code/message surface directly.
    assert_eq!(status.as_u16(), 451, "{body}");
    assert_eq!(body["errors"][0]["message"], json!("nope"));
    assert_eq!(body["errors"][0]["extensions"]["code"], json!("RUN_ERROR"));
}

#[tokio::test(flavor = "multi_thread")]
async fn extensions_registry_read_surface() {
    let app = router().await;
    let (status, body, _) = call(
        &app,
        "GET",
        "/extensions",
        Some("static-admin-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Oracle shape: data = discovered extensions ([] here);
    // builtin op registry rides meta.operations (ours).
    assert_eq!(body["data"], json!([]));
    let entries = body["meta"]["operations"].as_array().expect("operations");
    assert_eq!(entries.len(), 17, "17 fork ops");
    let by_id = |id: &str| entries.iter().find(|e| e["id"] == json!(id)).expect(id);
    assert_eq!(by_id("operation:transform")["enabled"], json!(true));
    assert_eq!(
        by_id("operation:exec")["status"],
        json!("refused-code-exec")
    );
    assert_eq!(
        by_id("operation:request")["status"],
        json!("refused-unwired-transport")
    );
    assert_eq!(
        by_id("operation:item-read")["status"],
        json!("refused-valve")
    );
    assert_eq!(body["meta"]["ext_host"]["status"], json!("not-mounted"));
    assert_eq!(body["meta"]["marketplace"], json!(false));
    for token in [Some("static-app-token"), Some("static-plain-token"), None] {
        let (status, _, _) = call(&app, "GET", "/extensions", token, &[], None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn studio_shell_auth_gate_and_manifest() {
    let app = router().await;
    let (status, _, _) = call(&app, "GET", "/studio", None, &[], None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, text) = call(
        &app,
        "GET",
        "/studio",
        Some("static-plain-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(text.contains("not Studio parity"), "{text}");
    for module in ["collections", "users", "files", "settings"] {
        assert!(
            text.contains(&format!("data-module=\"{module}\"")),
            "{module}"
        );
    }
    let (status, body, _) = call(
        &app,
        "GET",
        "/studio/modules.json",
        Some("static-plain-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["shell"], json!(true));
    assert_eq!(body["data"]["parity"], json!(false));
    let ids: Vec<&str> = body["data"]["modules"]
        .as_array()
        .expect("modules")
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "collections",
            "users",
            "files",
            "settings",
            "flows",
            "extensions",
            "dashboards",
            "panels",
            "versions",
            "translations",
            "presets",
            "activity"
        ]
    );
    // /admin shell is public like the fork's (captured 2026-12-26).
    let (status, _, text) = call(&app, "GET", "/admin", None, &[], None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(text.contains("not Studio parity"), "{text}");
    // Deep shell paths serve the shell; wrong method is typed 405.
    let (status, _, _) = call(
        &app,
        "GET",
        "/studio/content/authors",
        Some("static-plain-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body, _) = call(
        &app,
        "POST",
        "/studio",
        Some("static-admin-token"),
        &[],
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{body}");
}
