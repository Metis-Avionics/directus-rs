//! Extensions/flows execution + Studio shell slice (2026-12-25).
//!
//! Smallest real wired slice over the library-only `directus-flows`
//! engine and the existing `/console` Dioxus scaffold. Deliberately
//! narrower than Node Directus, fail-closed, divergences ledgered here
//! (NDT probes vs Node shapes are in `tests/extensions_studio.rs`;
//! no Node oracle was run for this lane — shapes named from the packs):
//!
//! * `POST /flows/trigger/{id}` — manual + webhook-shaped execution of
//!   an `active` flow row + its `directus_operations` chain through the
//!   real flows engine. Operation allowlist, enforced BOTH pre-flight
//!   over the whole chain (no partial run) and again at dispatch:
//!   `log`, `transform`, `condition`, `throw-error`, `sleep` (raw
//!   delay capped, whole run time-boxed). Everything else refuses
//!   typed before any op runs — `exec` (arbitrary code execution is
//!   NOT enabled in this slice, despite the rquickjs library op),
//!   `request`/`mail`/`notification`/`trigger` (transports unwired),
//!   the 7 valved ops (`item-*`, `ai-*`, `json-web-token`), and
//!   unknown types. Event/schedule/operation triggers refuse: only
//!   manual/webhook execute here.
//! * Privilege/semantics (black-box differential vs Node 11.17.4,
//!   2026-12-25): manual = admin/app AND payload `collection` listed
//!   in `options.collections`, success is 204 with no body; webhook
//!   HTTP method must match `options.method` (mismatch FORBIDDEN),
//!   success is the raw return value (no `{data}` envelope), and
//!   `async: true` answers 204. Webhook privilege = admin/app, or a
//!   configured `options.secret` matched by the `x-flow-secret`
//!   header. DIVERGENCE (stricter than Node, which serves webhooks
//!   anonymously): an unconfigured webhook is not anonymous-callable.
//!   Unknown/inactive/non-triggerable flow ids all render the same
//!   generic FORBIDDEN (no existence leak). `error_on_reject` with a
//!   throw-error payload surfaces its status/code/message directly.
//! * `async: true` still executes synchronously before the 204 (no
//!   queue in this slice) — ledgered divergence. `$env` is empty (no env leak into
//!   keyed data). Audit/activity rows are not written (NullFlowAudit).
//! * `GET /extensions` — read-only registry surface: the 17 fork
//!   operation types with this slice's enablement status, plus the
//!   ext-host state (`not-mounted`: the capability loader library is
//!   not bound into this binary, no extension code loads or runs).
//!   Admin only. Not marketplace parity; no install/enable writes.
//! * `GET /studio`, `/studio/{*path}`, `/studio/modules.json` — an
//!   original static shell (no Node Studio code or assets) behind an
//!   auth gate (authenticated user required; DIVERGENCE: Node serves
//!   its Studio shell unauthenticated and logs in in-app). The module
//!   manifest names collections/users/files/settings (+flows/
//!   extensions) pointing at the real API routes and `/console`.
//!   Labelled shell-not-parity in the page and the manifest.

use crate::items::{Accountable, error_response};
use crate::management::{fetch_one, forbidden_collection};
use crate::state::AppState;
use crate::translate::translate_db_error;
use async_trait::async_trait;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use directus_core::error::DirectusError;
use directus_db::{Dialect, Sql, SqlDialect};
use directus_flows::engine::{
    BuiltinFlowEngine, FlowDefinition, FlowEngine, FlowRunResult, FlowWalkError, KeyedData,
    NullFlowAudit, OperationContext, OperationNode, flow_return, run_flow,
};
use directus_flows::ops::{FORK_OPERATION_TYPES, VALVED_OPERATION_TYPES};
use serde_json::{Map, Value};

/// Ops this slice will execute: pure shaping/branching/logging only.
/// No code exec, no network, no mail, no item writes.
pub const ALLOWLISTED_OPS: [&str; 5] = ["condition", "log", "sleep", "throw-error", "transform"];

/// Fork ops with library implementations whose transports are unwired
/// in this binary — refused, never silently no-oped.
const UNWIRED_OPS: [&str; 4] = ["mail", "notification", "request", "trigger"];

const MAX_OPERATIONS: usize = 64;
const MAX_SLEEP_MS: f64 = 5_000.0;
const RUN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

fn op_status(op_type: &str) -> &'static str {
    if ALLOWLISTED_OPS.contains(&op_type) {
        "allowlisted"
    } else if op_type == "exec" {
        "refused-code-exec"
    } else if UNWIRED_OPS.contains(&op_type) {
        "refused-unwired-transport"
    } else if VALVED_OPERATION_TYPES.contains(&op_type) {
        "refused-valve"
    } else {
        "refused-unknown"
    }
}

fn refuse_op(op_type: &str) -> DirectusError {
    // Valve class (501 NOT_IMPLEMENTED) for fork-known-but-unavailable
    // ops; unknown types are a payload problem. Either way: typed,
    // loud, and raised before any op in the chain runs.
    if FORK_OPERATION_TYPES.contains(&op_type) {
        DirectusError::NotImplemented
    } else {
        DirectusError::InvalidPayload {
            reason: format!("Unknown flow operation type \"{op_type}\""),
        }
    }
}

/// Dispatch-boundary re-assertion of the allowlist (defence in depth:
/// pre-flight alone would trust the graph walk; this trusts nothing).
struct AllowlistedEngine(BuiltinFlowEngine);

#[async_trait]
impl FlowEngine for AllowlistedEngine {
    async fn execute_operation(
        &self,
        op_type: &str,
        payload: &KeyedData,
        context: &OperationContext,
    ) -> Result<directus_flows::engine::OperationOutcome, DirectusError> {
        if !ALLOWLISTED_OPS.contains(&op_type) {
            return Err(refuse_op(op_type));
        }
        self.0.execute_operation(op_type, payload, context).await
    }

    async fn execute_operation_with_options(
        &self,
        op_type: &str,
        options: &Value,
        payload: &KeyedData,
        context: &OperationContext,
    ) -> Result<directus_flows::engine::OperationOutcome, DirectusError> {
        if !ALLOWLISTED_OPS.contains(&op_type) {
            return Err(refuse_op(op_type));
        }
        self.0
            .execute_operation_with_options(op_type, options, payload, context)
            .await
    }
}

fn field_str<'a>(row: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    row.get(key).and_then(Value::as_str)
}

fn field_json(row: &Map<String, Value>, key: &str) -> Value {
    match row.get(key) {
        Some(Value::String(text)) => {
            serde_json::from_str(text).unwrap_or(Value::Object(Map::new()))
        }
        Some(Value::Object(_)) => row[key].clone(),
        _ => Value::Object(Map::new()),
    }
}

async fn fetch_operations(
    state: &AppState,
    flow_id: &str,
) -> Result<Vec<Map<String, Value>>, DirectusError> {
    let d = state.db.dialect();
    let cast = match d {
        Dialect::Postgres | Dialect::CockroachDb => "::text",
        _ => "",
    };
    let mut sql = Sql::raw(format!(
        "SELECT * FROM {} WHERE {}{cast} = ?",
        d.quote_identifier("directus_operations"),
        d.quote_identifier("flow"),
    ));
    sql.binds.push(Value::String(flow_id.to_owned()));
    state.db.fetch_rows(&sql).await.map_err(translate_db_error)
}

/// Length-folded comparison; the secret never rides an early-exit eq.
fn secret_matches(configured: &str, presented: &str) -> bool {
    let (a, b) = (configured.as_bytes(), presented.as_bytes());
    let mut diff = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().max(b.len()) {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    diff == 0 && !configured.is_empty()
}

/// `POST /flows/trigger/{id}` — manual/webhook-shaped flow execution.
pub async fn flows_trigger(
    State(state): State<AppState>,
    Accountable(acc): Accountable,
    Path(id): Path<String>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match trigger_inner(&state, &acc, &id, &method, &headers, &body).await {
        Ok(response) => response,
        Err(error) => error_response(&crate::ladder::resolve_valve("POST /flows/trigger", error)),
    }
}

async fn trigger_inner(
    state: &AppState,
    acc: &directus_permissions::Accountability,
    id: &str,
    method: &Method,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<Response, DirectusError> {
    // Generic FORBIDDEN, matching the oracle's trigger refusal body.
    let forbidden = || DirectusError::Forbidden { reason: None };
    // Missing table / unknown id / inactive / wrong trigger class are
    // indistinguishable to the caller: one FORBIDDEN, no existence leak.
    let flow_row = fetch_one(state, "directus_flows", id)
        .await
        .ok()
        .flatten()
        .ok_or_else(forbidden)?;
    let trigger = field_str(&flow_row, "trigger").unwrap_or_default();
    let status = field_str(&flow_row, "status").unwrap_or("active");
    if status != "active" || !matches!(trigger, "manual" | "webhook") {
        return Err(forbidden());
    }
    let options = field_json(&flow_row, "options");

    let privileged = acc.admin || acc.app;
    let secret_ok = trigger == "webhook"
        && options
            .get("secret")
            .and_then(Value::as_str)
            .zip(headers.get("x-flow-secret").and_then(|v| v.to_str().ok()))
            .is_some_and(|(configured, presented)| secret_matches(configured, presented));
    if !privileged && !secret_ok {
        return Err(forbidden());
    }
    // Webhook method must match the configured method (oracle:
    // mismatch is FORBIDDEN, not 405). Manual is POST-only here.
    let configured_method = options
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET");
    let method_ok = match trigger {
        "webhook" => method.as_str().eq_ignore_ascii_case(configured_method),
        _ => *method == Method::POST,
    };
    if !method_ok {
        return Err(forbidden());
    }

    let payload: Value = if body.is_empty() {
        Value::Object(Map::new())
    } else {
        serde_json::from_slice(body).map_err(|_| DirectusError::InvalidPayload {
            reason: "Flow trigger payload must be valid JSON".to_owned(),
        })?
    };
    // Manual trigger is collection-scoped (oracle: admin/app without a
    // configured collection in the payload is FORBIDDEN).
    if trigger == "manual" {
        let wanted = payload.get("collection").and_then(Value::as_str);
        let allowed = options
            .get("collections")
            .and_then(Value::as_array)
            .is_some_and(|cols| wanted.is_some_and(|w| cols.iter().any(|c| c.as_str() == Some(w))));
        if !allowed {
            return Err(forbidden());
        }
    }

    let op_rows = fetch_operations(state, id).await?;
    if op_rows.len() > MAX_OPERATIONS {
        return Err(DirectusError::InvalidPayload {
            reason: format!("Flow exceeds {MAX_OPERATIONS} operations in this slice"),
        });
    }
    // Pre-flight the WHOLE chain before anything runs.
    for row in &op_rows {
        let op_type = field_str(row, "type").unwrap_or_default();
        if !ALLOWLISTED_OPS.contains(&op_type) {
            tracing::warn!(
                flow = id,
                op = op_type,
                status = op_status(op_type),
                "flow trigger refused: operation outside allowlist"
            );
            return Err(refuse_op(op_type));
        }
        if op_type == "sleep" {
            let ms = field_json(row, "options")
                .get("milliseconds")
                .and_then(|v| {
                    v.as_f64()
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
                })
                .unwrap_or(0.0);
            if ms > MAX_SLEEP_MS {
                return Err(DirectusError::InvalidPayload {
                    reason: format!("sleep operation exceeds {MAX_SLEEP_MS}ms in this slice"),
                });
            }
        }
    }

    let index_of = |op_id: Option<&str>| {
        op_id.and_then(|wanted| {
            op_rows
                .iter()
                .position(|row| field_str(row, "id") == Some(wanted))
        })
    };
    let nodes: Vec<OperationNode> = op_rows
        .iter()
        .map(|row| OperationNode {
            id: field_str(row, "id").unwrap_or_default().to_owned(),
            op_type: field_str(row, "type").unwrap_or_default().to_owned(),
            key: field_str(row, "key").unwrap_or_default().to_owned(),
            options: field_json(row, "options"),
            resolve: index_of(field_str(row, "resolve")),
            reject: index_of(field_str(row, "reject")),
        })
        .collect();
    let flow = FlowDefinition {
        id: id.to_owned(),
        trigger: trigger.to_owned(),
        options: options.clone(),
        // Audit rows are not written in this slice (NullFlowAudit);
        // accountability stays None so the engine does not expect them.
        accountability: None,
        operation: index_of(field_str(&flow_row, "operation")),
        nodes,
    };
    let context = OperationContext {
        env: Value::Object(Map::new()),
        accountability: Some(serde_json::json!({
            "user": acc.user, "role": acc.role,
            "admin": acc.admin, "app": acc.app,
        })),
        flow_id: Some(id.to_owned()),
    };
    let engine = AllowlistedEngine(BuiltinFlowEngine::fork_default());
    let run = tokio::time::timeout(
        RUN_TIMEOUT,
        run_flow(&engine, Some(&NullFlowAudit), &flow, payload, &context),
    )
    .await
    .map_err(|_| DirectusError::InvalidPayload {
        reason: "Flow execution exceeded the time box for this slice".to_owned(),
    })?;
    match run {
        Ok(FlowRunResult::Run(run)) => {
            // Oracle semantics: manual and async webhook answer 204;
            // sync webhook returns the raw projected value, unenveloped.
            let is_async = options
                .get("async")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if trigger == "manual" || is_async {
                return Ok(StatusCode::NO_CONTENT.into_response());
            }
            let projected = flow_return(&flow, &run)
                .unwrap_or_else(|| run.keyed_data.get("$last").cloned().unwrap_or(Value::Null));
            Ok(Json(projected).into_response())
        }
        Ok(FlowRunResult::Rejected(rejection)) => {
            // throw-error payloads surface status/code/message directly
            // (oracle); anything else keeps the typed 422 fallback.
            let payload = &rejection.payload;
            let status = payload
                .get("status")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
                .and_then(|n| StatusCode::from_u16(n).ok());
            match (
                status,
                payload.get("code").and_then(Value::as_str),
                payload.get("message").and_then(Value::as_str),
            ) {
                (Some(status), Some(code), Some(message)) => Ok((
                    status,
                    Json(serde_json::json!({
                        "errors": [{
                            "message": message,
                            "extensions": { "code": code },
                        }],
                    })),
                )
                    .into_response()),
                _ => Ok((
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(serde_json::json!({
                        "errors": [{
                            "message": "Flow rejected (error_on_reject)",
                            "extensions": { "code": "FLOW_REJECTED", "payload": rejection.payload },
                        }],
                    })),
                )
                    .into_response()),
            }
        }
        Err(FlowWalkError::Valve(error)) => Err(error),
        Err(FlowWalkError::MalformedFlow { reason, .. }) => {
            Err(DirectusError::InvalidPayload { reason })
        }
        Err(FlowWalkError::Audit(error)) => Err(error),
    }
}

/// Discover extension manifests under `EXTENSIONS_PATH`
/// (read-only): each immediate subdirectory carrying a
/// `package.json` is reported with its declared name/type and
/// the manifest SHA-256. Extension CODE IS NEVER LOADED OR
/// EXECUTED — entries are `discovered-not-loaded`, invalid
/// manifests are `invalid-manifest` (fail-closed reporting, no
/// silent skip of a present-but-broken extension). Symlinked
/// directories are not followed.
fn discover_extensions(root: &str) -> Vec<Value> {
    use sha2::{Digest, Sha256};
    let mut entries = Vec::new();
    let Ok(read_dir) = std::fs::read_dir(root) else {
        return entries;
    };
    let mut dirs: Vec<_> = read_dir.filter_map(Result::ok).collect();
    dirs.sort_by_key(|entry| entry.file_name());
    for entry in dirs {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() {
            continue;
        }
        let dir_name = entry.file_name().to_string_lossy().into_owned();
        if dir_name.starts_with('.') {
            continue;
        }
        let manifest_path = entry.path().join("package.json");
        let Ok(bytes) = std::fs::read(&manifest_path) else {
            continue;
        };
        if bytes.len() > 256 * 1024 {
            entries.push(serde_json::json!({
                "id": dir_name, "name": dir_name, "type": Value::Null,
                "enabled": false, "status": "invalid-manifest",
            }));
            continue;
        }
        let digest = Sha256::digest(&bytes);
        let sha256: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let parsed = serde_json::from_slice::<Value>(&bytes).ok();
        let name = parsed
            .as_ref()
            .and_then(|v| v.get("name"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let ext_type = parsed
            .as_ref()
            .and_then(|v| v.get("directus:extension"))
            .and_then(|v| v.get("type"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        match (name, ext_type) {
            (Some(name), Some(ext_type)) => entries.push(serde_json::json!({
                "id": dir_name,
                "name": name,
                "type": ext_type,
                "enabled": false,
                "status": "discovered-not-loaded",
                "manifest_sha256": sha256,
            })),
            _ => entries.push(serde_json::json!({
                "id": dir_name, "name": dir_name, "type": Value::Null,
                "enabled": false, "status": "invalid-manifest",
                "manifest_sha256": sha256,
            })),
        }
    }
    entries
}

/// `GET /extensions` — admin only (oracle refuses app/plain/anon
/// with the collection FORBIDDEN body, captured 2026-12-26).
/// `data` lists discovered extensions (`[]` when none — oracle
/// shape); builtin operation enablement rides `meta.operations`
/// (ours, labelled), ext-host state `meta.ext_host`.
pub async fn extensions_many(
    State(state): State<AppState>,
    Accountable(acc): Accountable,
) -> Response {
    if !acc.admin {
        return error_response(&forbidden_collection("directus_extensions"));
    }
    let operations: Vec<Value> = FORK_OPERATION_TYPES
        .iter()
        .map(|op_type| {
            serde_json::json!({
                "id": format!("operation:{op_type}"),
                "type": "operation",
                "name": op_type,
                "enabled": ALLOWLISTED_OPS.contains(op_type),
                "status": op_status(op_type),
            })
        })
        .collect();
    Json(serde_json::json!({
        "data": discover_extensions(&state.config.extensions_path),
        "meta": {
            "registry": "builtin",
            "marketplace": false,
            "operations": operations,
            "ext_host": {
                "enabled": false,
                "status": "not-mounted",
                "note": "capability loader library present; no extension code loads or runs in this binary",
            },
        },
    }))
    .into_response()
}

const STUDIO_MODULES: [(&str, &str, &str); 12] = [
    ("collections", "Collections", "/collections"),
    ("users", "Users", "/users"),
    ("files", "Files", "/files"),
    ("settings", "Settings", "/settings"),
    ("flows", "Flows", "/flows"),
    ("extensions", "Extensions", "/extensions"),
    ("dashboards", "Dashboards", "/dashboards"),
    ("panels", "Panels", "/panels"),
    ("versions", "Versions", "/versions"),
    ("translations", "Translations", "/translations"),
    ("presets", "Presets", "/presets"),
    ("activity", "Activity", "/activity"),
];

fn studio_gate(acc: &directus_permissions::Accountability) -> Result<(), DirectusError> {
    if acc.user.is_some() {
        Ok(())
    } else {
        Err(DirectusError::InvalidCredentials)
    }
}

/// `GET /studio/modules.json` — the shell's module manifest.
pub async fn studio_manifest(Accountable(acc): Accountable) -> Response {
    if let Err(error) = studio_gate(&acc) {
        return error_response(&error);
    }
    let modules: Vec<Value> = STUDIO_MODULES
        .iter()
        .map(|(id, label, api)| {
            serde_json::json!({ "id": id, "label": label, "api": api, "console": "/console" })
        })
        .collect();
    Json(serde_json::json!({
        "data": {
            "shell": true,
            "parity": false,
            "label": "Studio shell — not Studio parity",
            "modules": modules,
        },
    }))
    .into_response()
}

/// `GET /admin` + `/admin/{*path}` — original static shell,
/// served unauthenticated like the fork's Studio shell (captured
/// 2026-12-26: anon 200 HTML; the app itself auth-gates in-app).
/// No Node Studio code/assets; shell-not-parity labelled.
pub async fn admin_shell() -> Response {
    shell_html()
}

/// `GET /studio` + `/studio/{*path}` — original static shell, auth-gated.
pub async fn studio_shell(Accountable(acc): Accountable) -> Response {
    if let Err(error) = studio_gate(&acc) {
        return error_response(&error);
    }
    shell_html()
}

fn shell_html() -> Response {
    let mut items = String::new();
    for (id, label, api) in STUDIO_MODULES {
        items.push_str(&format!(
            "<li data-module=\"{id}\"><a href=\"{api}\">{label}</a> \
             (<a href=\"/console\">console</a>)</li>"
        ));
    }
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>directus-rs studio shell</title></head><body>\
         <header><h1>directus-rs studio shell</h1></header><main>\
         <p>Shell, not Studio parity. Modules below point at the real \
         API routes and the existing console scaffold.</p>\
         <nav aria-label=\"Modules\"><ul>{items}</ul></nav>\
         <p><a href=\"/studio/modules.json\">Module manifest (JSON)</a></p>\
         </main></body></html>"
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
        .into_response()
}
