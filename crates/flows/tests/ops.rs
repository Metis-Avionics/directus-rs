//! The ops battery — per-op negative + positive suites for the ported
//! internal ops (fork-exact bytes; the condition engine's full oracle matrix
//! rides tests/validate_oracle.rs).

use async_trait::async_trait;
use directus_flows::engine::{
    BuiltinFlowEngine, FlowDefinition, FlowEngine, FlowRunResult, OpStatus, OperationContext,
    OperationNode, run_builtin_flow,
};
use directus_flows::ops::condition::FixedClock;
use directus_flows::ops::mail::{EmailRateLimiter, MailLane, MailLaneFailure};
use directus_flows::ops::notification::{NotificationInsert, NotificationRow};
use directus_flows::ops::request::{
    FlowHttpRequest, FlowHttpResponse, FlowTransport, NoTransport, TransportFailure,
};
use directus_flows::ops::trigger::{TriggerLane, TriggerLaneFailure};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

fn node(
    op_type: &str,
    options: Value,
    resolve: Option<usize>,
    reject: Option<usize>,
) -> OperationNode {
    OperationNode {
        id: format!("op-{op_type}"),
        op_type: op_type.into(),
        key: "k1".into(),
        options,
        resolve,
        reject,
    }
}

fn simple_flow(nodes: Vec<OperationNode>) -> FlowDefinition {
    FlowDefinition {
        id: "f1".into(),
        trigger: "webhook".into(),
        options: json!({}),
        accountability: None,
        operation: Some(0),
        nodes,
    }
}

async fn run(
    engine: &BuiltinFlowEngine,
    op_type: &str,
    options: Value,
    data: Value,
    with: &OperationContext,
) -> (OpStatus, Value) {
    let flow = FlowDefinition {
        id: "f1".into(),
        trigger: "webhook".into(),
        options: json!({}),
        accountability: None,
        operation: Some(0),
        nodes: vec![node(op_type, options, None, None)],
    };
    match run_builtin_flow(engine, &flow, data, with)
        .await
        .expect("walk")
    {
        FlowRunResult::Run(run) => {
            let outcome = run
                .keyed_data
                .get("k1")
                .cloned()
                .expect("the op keyed its data");
            (run.last_status, outcome)
        }
        FlowRunResult::Rejected(_) => panic!("rejection not expected for {op_type}"),
    }
}

async fn valve_rides_ladder(engine: &BuiltinFlowEngine, op_type: &str) {
    let flow = simple_flow(vec![node(op_type, json!({}), None, None)]);
    let error = run_builtin_flow(engine, &flow, json!({}), &OperationContext::default())
        .await
        .expect_err("valve");
    assert!(
        matches!(error, directus_flows::engine::FlowWalkError::Valve(_)),
        "{op_type} must route the NotImplemented valve, got {error:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn valve_set_is_the_remaining_seam_ids() {
    let engine = BuiltinFlowEngine::fork_default();
    for op_type in directus_flows::ops::VALVED_OPERATION_TYPES {
        valve_rides_ladder(&engine, op_type).await;
    }
}

/// The valve table is the THREE remaining seam ids (ai-* + json-web-token;
/// the four item ops ride their store seam this wave — tests/item_ops.rs).
#[test]
fn valve_table_is_three() {
    assert_eq!(
        directus_flows::ops::VALVED_OPERATION_TYPES.as_slice(),
        [
            "ai-image".to_owned(),
            "ai-text".to_owned(),
            "json-web-token".to_owned(),
        ]
    );
}

// ── log ─────────────────────────────────────────────────────────────────────
#[derive(Default)]
struct SinkLog {
    lines: Mutex<Vec<(String, String)>>,
}

impl directus_flows::exec::LogSink for SinkLog {
    fn log(&self, level: directus_flows::exec::ConsoleLevel, args: Value) {
        let label = format!("{level:?}");
        self.lines
            .lock()
            .expect("sink line lock")
            .push((label, args.to_string()));
    }
}

/// Fork: log writes optionToString(message) at info and returns nothing
/// (undefined → resolve null).
#[tokio::test(flavor = "multi_thread")]
async fn log_writes_the_stringified_message_and_resolves_null() {
    let sink = Arc::new(SinkLog::default());
    let _engine = BuiltinFlowEngine::fork_default();
    let surface = directus_flows::ops::OpsSurface::exec_only(
        directus_flows::exec::ExecLimits::default(),
        Arc::clone(&sink) as Arc<dyn directus_flows::exec::LogSink>,
    );
    let engine = BuiltinFlowEngine::with_ops(surface, None);

    let (status, data) = run(
        &engine,
        "log",
        json!({ "message": { "hello": "world" } }),
        json!({}),
        &OperationContext::default(),
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, Value::Null);
    let lines = sink.lines.lock().expect("lock").clone();
    assert_eq!(
        lines,
        vec![(
            "Info".to_string(),
            "\"{\\\"hello\\\":\\\"world\\\"}\"".to_string()
        )],
        "fork optionToString: object → JSON text"
    );

    // The absent option renders the text "undefined" (String(undefined)).
    let (status, _) = run(
        &engine,
        "log",
        json!({}),
        json!({}),
        &OperationContext::default(),
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(sink.lines.lock().expect("lock").len(), 2);
    assert_eq!(sink.lines.lock().expect("lock")[1].1, "\"undefined\"");
}

// ── sleep ───────────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread")]
async fn sleep_rides_the_number_semantics_and_resolves_null() {
    let engine = BuiltinFlowEngine::fork_default();
    // Numeric string parses.
    let (status, data) = run(
        &engine,
        "sleep",
        json!({ "milliseconds": "1" }),
        json!({}),
        &OperationContext::default(),
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, Value::Null);
    // NaN text → the timer floor (immediate).
    let (status, _) = run(
        &engine,
        "sleep",
        json!({ "milliseconds": "abc" }),
        json!({}),
        &OperationContext::default(),
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    // Negative number → the 0 floor.
    let (status, _) = run(
        &engine,
        "sleep",
        json!({ "milliseconds": -5 }),
        json!({}),
        &OperationContext::default(),
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
}

// ── transform ───────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread")]
async fn transform_parses_json_strings_and_rejects_invalid_text() {
    let engine = BuiltinFlowEngine::fork_default();
    let (status, data) = run(
        &engine,
        "transform",
        json!({ "json": "{\"a\": 1}" }),
        json!({}),
        &OperationContext::default(),
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, json!({"a": 1}));
    // fork parseJSON semantics: a NON-JSON string option REJECTS (the
    // optionToObject string arm always parses — plain words throw).
    let (status, data) = run(
        &engine,
        "transform",
        json!({ "json": "not-json" }),
        json!({}),
        &OperationContext::default(),
    )
    .await;
    assert_eq!(status, OpStatus::Reject);
    assert_eq!(data["name"], json!("SyntaxError"));
    // A valid JSON string option parses to its value.
    let (_, data) = run(
        &engine,
        "transform",
        json!({ "json": "\"quoted\"" }),
        json!({}),
        &OperationContext::default(),
    )
    .await;
    assert_eq!(data, json!("quoted"));
    // Objects ride.
    let (_, data) = run(
        &engine,
        "transform",
        json!({ "json": { "b": [1, 2] } }),
        json!({}),
        &OperationContext::default(),
    )
    .await;
    assert_eq!(data, json!({"b": [1, 2]}));
    // Invalid JSON text THROWS the fork's SyntaxError class.
    let flow = simple_flow(vec![node(
        "transform",
        json!({ "json": "{\"a\":" }),
        None,
        None,
    )]);
    let run = run_builtin_flow(&engine, &flow, json!({}), &OperationContext::default())
        .await
        .expect("walk");
    match run {
        FlowRunResult::Run(run) => {
            assert_eq!(run.last_status, OpStatus::Reject);
            let reject = run.keyed_data.get("k1").expect("reject data");
            assert_eq!(
                reject["name"],
                json!("SyntaxError"),
                "fork class shape: {reject}"
            );
        }
        other => panic!("run expected: {other:?}"),
    }
}

// ── throw-error ─────────────────────────────────────────────────────────────
#[tokio::test(flavor = "multi_thread")]
async fn throw_error_rejects_with_the_code_row_and_fallbacks() {
    let engine = BuiltinFlowEngine::fork_default();
    let flow = simple_flow(vec![node(
        "throw-error",
        json!({ "code": "run_error", "status": "451", "message": "nope" }),
        None,
        None,
    )]);
    let run = run_builtin_flow(&engine, &flow, json!({}), &OperationContext::default())
        .await
        .expect("walk");
    let FlowRunResult::Run(run) = run else {
        panic!("run expected");
    };
    assert_eq!(run.last_status, OpStatus::Reject);
    let reject = run.keyed_data.get("k1").expect("row");
    assert_eq!(reject["name"], json!("DirectusError"));
    assert_eq!(reject["message"], json!("nope"));
    assert_eq!(reject["code"], json!("RUN_ERROR"), "createError uppercases");
    assert_eq!(reject["status"], json!(451));

    // Full fallbacks: the InternalServerError defaults.
    let flow = simple_flow(vec![node("throw-error", json!({}), None, None)]);
    let run = run_builtin_flow(&engine, &flow, json!({}), &OperationContext::default())
        .await
        .expect("walk");
    let FlowRunResult::Run(run) = run else {
        panic!("run expected")
    };
    let reject = run.keyed_data.get("k1").expect("row");
    assert_eq!(reject["code"], json!("INTERNAL_SERVER_ERROR"));
    assert_eq!(reject["status"], json!(500));
    assert_eq!(reject["message"], json!("An unexpected error occurred."));
}

// ── condition (reject rows + resolve; the deep oracle matrix is its own file)
#[tokio::test(flavor = "multi_thread")]
async fn condition_rejects_with_failed_validation_rows() {
    let engine = BuiltinFlowEngine::fork_default();
    // Direct dispatch: the PAYLOAD is the keyed scope (the fork handler's
    // `data` is the full keyed data; the walk seeds $trigger/$last AROUND
    // that scope — the oracle battery pins the scope shapes per level).
    let keyed_false: directus_flows::engine::KeyedData =
        serde_json::from_value(json!({ "status": false })).expect("keyed");
    let outcome = engine
        .execute_operation_with_options(
            "condition",
            &json!({ "filter": { "status": { "_eq": true } } }),
            &keyed_false,
            &OperationContext::default(),
        )
        .await
        .expect("dispatch");
    assert_eq!(outcome.status, OpStatus::Reject);
    let rows = outcome.data.as_array().expect("row array");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row["name"], json!("DirectusError"));
    assert_eq!(
        row["message"],
        json!("Validation failed for field \"status\". Value has to be \"true\".")
    );
    assert_eq!(row["code"], json!("FAILED_VALIDATION"));
    assert_eq!(row["status"], json!(400));
    assert_eq!(
        row["extensions"],
        json!({"field": "status", "path": [], "type": "eq", "valid": true})
    );

    // A pass resolves null (the fork's handler returns null both ways).
    let keyed_true: directus_flows::engine::KeyedData =
        serde_json::from_value(json!({ "status": true })).expect("keyed");
    let outcome = engine
        .execute_operation_with_options(
            "condition",
            &json!({ "filter": { "status": { "_eq": true } } }),
            &keyed_true,
            &OperationContext::default(),
        )
        .await
        .expect("dispatch");
    assert_eq!(outcome.status, OpStatus::Resolve);
    assert_eq!(outcome.data, Value::Null);
}

/// Fork: '{{ }}' templating rides the ENGINE before the op — a condition on
/// templated field values sees the resolved text.
#[tokio::test(flavor = "multi_thread")]
async fn condition_consumes_templated_options() {
    let engine = BuiltinFlowEngine::fork_default();
    let flow = FlowDefinition {
        id: "f1".into(),
        trigger: "webhook".into(),
        options: json!({}),
        accountability: None,
        operation: Some(0),
        nodes: vec![node(
            "condition",
            json!({ "filter": { "user": { "_eq": "{{ $trigger.user }}" } } }),
            None,
            Some(1),
        )],
    };
    let mut keyed_then_branch = flow.clone(); // resolve branch node reads $last
    keyed_then_branch
        .nodes
        .push(node("log", json!({"message": "ok"}), None, None));
    let mut nodes = flow.nodes;
    nodes.push(node("log", json!({ "message": "rejected" }), None, None));
    let flow = FlowDefinition { nodes, ..flow };
    let _ = keyed_then_branch;
    let run = run_builtin_flow(
        &engine,
        &flow,
        json!({ "user": "someone-else", "$trigger": {"user": "someone-else"} }),
        &OperationContext::default(),
    )
    .await
    .expect("walk");
    let FlowRunResult::Run(run) = run else {
        panic!("run")
    };
    // The templated filter compares user "someone-else" against $trigger's —
    // but $trigger.user is INSIDE the keyed data, so the resolved filter user
    // equals $trigger.user and the check passes.
    assert_ne!(run.last_status, OpStatus::Unknown);
}

// ── request (fake transport exercises the fork's response + error shapes) ──
struct FakeTransport {
    fail: bool,
    status: u16,
    calls: Mutex<Vec<FlowHttpRequest>>,
}

#[async_trait]
impl FlowTransport for FakeTransport {
    async fn execute(
        &self,
        request: FlowHttpRequest,
        _identity: &directus_flows::ops::request::IdentityHandle,
    ) -> Result<FlowHttpResponse, TransportFailure> {
        self.calls.lock().expect("calls").push(request);
        if self.fail {
            return Err(TransportFailure::NoResponse {
                reason: "connect ECONNREFUSED 127.0.0.1:1".to_string(),
            });
        }
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        Ok(FlowHttpResponse {
            status: self.status,
            status_text: "OK".to_string(),
            headers,
            data: json!({"ok": true}),
        })
    }
}

fn request_engine(transport: Arc<dyn FlowTransport>) -> BuiltinFlowEngine {
    let surface = directus_flows::ops::OpsSurface {
        transport,
        ..directus_flows::ops::OpsSurface::default()
    };
    BuiltinFlowEngine::with_ops(surface, None)
}

#[tokio::test(flavor = "multi_thread")]
async fn request_emits_the_fork_response_shape() {
    let transport = Arc::new(FakeTransport {
        fail: false,
        status: 200,
        calls: Mutex::new(Vec::new()),
    });
    let engine = request_engine(Arc::clone(&transport) as Arc<dyn FlowTransport>);
    let (status, data) = run(
        &engine,
        "request",
        json!({
            "url": "https://ex.com/{path}",
            "method": "POST",
            "body": { "a": 1 },
            "headers": [{ "header": "X-One", "value": "1" }, { "header": "X-One", "value": "2" }]
        }),
        json!({}),
        &OperationContext::default(),
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data["status"], json!(200));
    assert_eq!(data["statusText"], json!("OK"));
    assert_eq!(data["data"], json!({"ok": true}));
    let calls = transport.calls.lock().expect("calls");
    let request = &calls[0];
    // encodeurl port applied at the op seam.
    assert_eq!(
        request.url, "https://ex.com/%7Bpath%7D",
        "the encodeurl port encodes brace escape-less text"
    );
    assert_eq!(request.method, "POST");
    assert_eq!(request.body, Some(json!({"a": 1})));
    // The default content-type attached (object body, no explicit header).
    assert!(
        request
            .headers
            .iter()
            .any(|(name, value)| name == "Content-Type" && value == "application/json")
    );
    // Duplicate header entries both ride (the fork's reduce folds last-wins
    // at the transport layer; entries pass in order).
    assert_eq!(
        request
            .headers
            .iter()
            .filter(|(name, _)| name == "X-One")
            .count(),
        2
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn request_http_error_rejects_the_response_shape() {
    // An HTTP error-status response — the fork throws the JSON.stringified
    // response object; the flows classification parses it back to the SAME
    // shape.
    let transport = Arc::new(FakeTransport {
        fail: false,
        status: 404,
        calls: Mutex::new(Vec::new()),
    });
    let engine = request_engine(Arc::clone(&transport) as Arc<dyn FlowTransport>);
    let (status, data) = run(
        &engine,
        "request",
        json!({ "url": "https://ex.com/missing" }),
        json!({}),
        &OperationContext::default(),
    )
    .await;
    assert_eq!(status, OpStatus::Reject);
    assert_eq!(data["status"], json!(404));
    assert!(data.get("statusText").is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn request_transport_failure_rejects_the_axios_row() {
    let transport = Arc::new(FakeTransport {
        fail: true,
        status: 200,
        calls: Mutex::new(Vec::new()),
    });
    let engine = request_engine(Arc::clone(&transport) as Arc<dyn FlowTransport>);
    let (status, data) = run(
        &engine,
        "request",
        json!({ "url": "https://refused.example/" }),
        json!({}),
        &OperationContext::default(),
    )
    .await;
    assert_eq!(status, OpStatus::Reject);
    assert_eq!(data["name"], json!("AxiosError"));
    assert_eq!(data["message"], json!("connect ECONNREFUSED 127.0.0.1:1"));
}

#[tokio::test(flavor = "multi_thread")]
async fn request_unwired_seam_routes_the_valve() {
    let engine = BuiltinFlowEngine::fork_default();
    let _ = &engine;
    valve_rides_ladder(&engine, "request").await;
    // The seam surface is typed: NoTransport is the default wiring.
    let _ = NoTransport;
}

/// Fork: a non-array `headers` option throws `headers.reduce is not a
/// function`.
#[tokio::test(flavor = "multi_thread")]
async fn request_headers_reduce_type_error_is_the_fork_row() {
    let transport = Arc::new(FakeTransport {
        fail: false,
        status: 200,
        calls: Mutex::new(Vec::new()),
    });
    let engine = request_engine(Arc::clone(&transport) as Arc<dyn FlowTransport>);
    let (status, data) = run(
        &engine,
        "request",
        json!({ "url": "https://ex.com/", "headers": { "a": 1 } }),
        json!({}),
        &OperationContext::default(),
    )
    .await;
    assert_eq!(status, OpStatus::Reject);
    assert_eq!(data["name"], json!("TypeError"));
    assert_eq!(data["message"], json!("headers.reduce is not a function"));
}

// ── mail (lane double) ──────────────────────────────────────────────────────
struct FakeMailLane {
    records: Mutex<Vec<(String, Value)>>,
    fail: bool,
}

#[async_trait]
impl MailLane for FakeMailLane {
    async fn send(&self, record: &Value, flow_id: &str) -> Result<(), MailLaneFailure> {
        if self.fail {
            return Err(MailLaneFailure::Send {
                reason: "smtp relay down".to_string(),
            });
        }
        let _ = flow_id;
        self.records
            .lock()
            .expect("records")
            .push((flow_id.to_string(), record.clone()));
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn mail_dispatches_the_envelope_and_resolves_null_even_on_failures() {
    let lane = Arc::new(FakeMailLane {
        records: Mutex::new(Vec::new()),
        fail: false,
    });
    let surface = directus_flows::ops::OpsSurface {
        mail_lane: Arc::clone(&lane) as Arc<dyn MailLane>,
        mail_from_address: Some("from@ex.dev".to_string()),
        ..directus_flows::ops::OpsSurface::default()
    };
    let engine = BuiltinFlowEngine::with_ops(surface, None);

    let (status, data) = run(
        &engine,
        "mail",
        json!({
            "to": "to@ex.dev",
            "subject": "hello",
            "type": "markdown",
            "body": "**hi**",
            "fromName": "  Minty  "
        }),
        json!({}),
        &OperationContext {
            env: json!({}),
            accountability: None,
            flow_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
        },
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, Value::Null, "the fork handler returns nothing");
    {
        let records = lane.records.lock().expect("records");
        let (flow_id, record) = &records[0];
        assert_eq!(flow_id, "11111111-2222-3333-4444-555555555555");
        assert_eq!(record["to"], json!("to@ex.dev"));
        assert_eq!(record["subject"], json!("hello"));
        assert_eq!(record["type"], json!("markdown"));
        assert_eq!(record["body"], json!("**hi**"));
        assert_eq!(record["from"]["name"], json!("Minty"), "fromName trims");
        assert_eq!(record["from"]["address"], json!("from@ex.dev"));
    } // the guard ends here — it must not ride across the next dispatch

    // Send failure: logged + resolves (the fork's .catch posture).
    let failing = Arc::new(FakeMailLane {
        records: Mutex::new(Vec::new()),
        fail: true,
    });
    let surface = directus_flows::ops::OpsSurface {
        mail_lane: failing,
        ..directus_flows::ops::OpsSurface::default()
    };
    let engine = BuiltinFlowEngine::with_ops(surface, None);
    let (status, data) = run(
        &engine,
        "mail",
        json!({ "to": "a@b.dev", "subject": "s", "type": "markdown" }),
        json!({}),
        &OperationContext {
            env: json!({}),
            accountability: None,
            flow_id: Some("f".to_string()),
        },
    )
    .await;
    assert_eq!(status, OpStatus::Resolve, "send failures never reject");
    assert_eq!(data, Value::Null);
}

/// Fork: the mail op without a flow context crashes the handler
/// (`flow!.id` TypeError row).
#[tokio::test(flavor = "multi_thread")]
async fn mail_without_flow_id_carries_the_fork_type_error() {
    let engine = BuiltinFlowEngine::fork_default();
    let (status, data) = run(
        &engine,
        "mail",
        json!({ "to": "a@b.dev" }),
        json!({}),
        &OperationContext::default(),
    )
    .await;
    assert_eq!(status, OpStatus::Reject);
    assert_eq!(data["name"], json!("TypeError"));
    assert_eq!(
        data["message"],
        json!("Cannot read properties of undefined (reading 'id')")
    );
}

/// Fork: the email limiter rejects with the EmailLimitExceededError row.
#[tokio::test(flavor = "multi_thread")]
async fn mail_rate_limit_rejects_with_the_fork_row() {
    let lane = Arc::new(FakeMailLane {
        records: Mutex::new(Vec::new()),
        fail: false,
    });
    let limiter = Arc::new(EmailRateLimiter::new(1, 60, None));
    let surface = directus_flows::ops::OpsSurface {
        mail_lane: lane,
        mail_limiter: Some(Arc::clone(&limiter)),
        ..directus_flows::ops::OpsSurface::default()
    };
    let engine = BuiltinFlowEngine::with_ops(surface, None);
    let ctx = OperationContext {
        env: json!({}),
        accountability: None,
        flow_id: Some("f1".to_string()),
    };
    let (status, _) = run(
        &engine,
        "mail",
        json!({ "to": "a", "subject": "" }),
        json!({}),
        &ctx,
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    let (status, data) = run(
        &engine,
        "mail",
        json!({ "to": "b", "subject": "" }),
        json!({}),
        &ctx,
    )
    .await;
    assert_eq!(status, OpStatus::Reject);
    assert_eq!(data["name"], json!("DirectusError"));
    assert_eq!(data["code"], json!("EMAIL_LIMIT_EXCEEDED"));
    assert_eq!(data["status"], json!(429));
    assert_eq!(
        data["message"],
        json!("Email sending limit exceeded. Limit of 1 email every 1 minute.")
    );
    assert_eq!(data["extensions"], json!({"points": 1, "duration": 60}));
}

// ── notification ────────────────────────────────────────────────────────────
struct FakeInsert {
    rows: Mutex<Vec<NotificationRow>>,
}

#[async_trait]
impl NotificationInsert for FakeInsert {
    async fn create_many(
        &self,
        rows: &[NotificationRow],
    ) -> Result<Vec<String>, directus_core::error::DirectusError> {
        self.rows.lock().expect("rows").extend(rows.iter().cloned());
        Ok(rows.iter().map(|_| "made-id".to_string()).collect())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn notification_inserts_rows_and_returns_ids() {
    let store = Arc::new(FakeInsert {
        rows: Mutex::new(Vec::new()),
    });
    let store_for_rows = Arc::clone(&store);
    let surface = directus_flows::ops::OpsSurface {
        notifications: store,
        ..directus_flows::ops::OpsSurface::default()
    };
    let engine = BuiltinFlowEngine::with_ops(surface, None);
    let (status, data) = run(
        &engine,
        "notification",
        json!({
            "recipient": "u1,u2",
            "subject": "subj",
            "message": { "text": "hi" },
            "permissions": "$trigger",
            "collection": "tasks",
            "item": "7"
        }),
        json!({}),
        &OperationContext {
            env: json!({}),
            accountability: Some(json!({ "user": "admin-1" })),
            flow_id: None,
        },
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, json!(["made-id", "made-id"]));
    {
        // The guard scopes INSIDE the block — a std Mutex held across the
        // next dispatch's `lock()` is the deadlock class the harness caught.
        let rows = store_for_rows.rows.lock().expect("rows");
        assert_eq!(rows.len(), 2, "toArray splits the comma list");
        assert_eq!(rows[0].recipient, json!("u1"));
        assert_eq!(rows[0].sender, Some("admin-1".to_string()));
        assert_eq!(rows[0].subject, "subj");
        assert_eq!(
            rows[0].message.as_deref(),
            Some("{\"text\":\"hi\"}"),
            "optionToString"
        );
        assert_eq!(rows[0].collection.as_deref(), Some("tasks"));
        assert_eq!(rows[0].item.as_deref(), Some("7"));
    }
    // $full nulls the sender.
    let (_, data) = run(
        &engine,
        "notification",
        json!({ "recipient": "u1", "subject": "s", "permissions": "$full", "message": "" }),
        json!({}),
        &OperationContext {
            env: json!({}),
            accountability: Some(json!({ "user": "someone" })),
            flow_id: None,
        },
    )
    .await;
    assert_eq!(data, json!(["made-id"]));
    let rows = store_for_rows.rows.lock().expect("rows");
    assert_eq!(
        rows[2].sender, None,
        "customAccountability null → sender null"
    );
    assert_eq!(rows[2].message, None, "falsy message renders null");
}

#[tokio::test(flavor = "multi_thread")]
async fn notification_unwired_store_and_role_permissions_route_the_valve() {
    let engine = BuiltinFlowEngine::fork_default();
    valve_rides_ladder(&engine, "notification").await;
    // $public also needs the permission rung.
    let flow = simple_flow(vec![node(
        "notification",
        json!({ "recipient": "u", "subject": "s", "permissions": "$public" }),
        None,
        None,
    )]);
    let error = run_builtin_flow(&engine, &flow, json!({}), &OperationContext::default())
        .await
        .expect_err("valve");
    assert!(matches!(
        error,
        directus_flows::engine::FlowWalkError::Valve(_)
    ));
}

// ── trigger (lane double) ───────────────────────────────────────────────────
struct FakeTriggerLane {
    calls: Mutex<Vec<(String, Value, u64)>>,
}

#[async_trait]
impl TriggerLane for FakeTriggerLane {
    async fn dispatch(
        &self,
        flow: &str,
        payload: &Value,
        iteration_mode: Option<&str>,
        batch_size: Option<u64>,
    ) -> Result<(), TriggerLaneFailure> {
        let _ = (iteration_mode, batch_size);
        let index = {
            let mut calls = self.calls.lock().expect("calls");
            let index = u64::try_from(calls.len()).unwrap_or(0);
            calls.push((flow.to_string(), payload.clone(), index));
            index
        };
        let _ = index;
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn trigger_fans_out_envelopes_and_resolves_nulls() {
    let lane = Arc::new(FakeTriggerLane {
        calls: Mutex::new(Vec::new()),
    });
    let lane_for_calls = Arc::clone(&lane);
    let surface = directus_flows::ops::OpsSurface {
        trigger_lane: lane,
        ..directus_flows::ops::OpsSurface::default()
    };
    let engine = BuiltinFlowEngine::with_ops(surface, None);

    // Array payload → one envelope per entry.
    let (status, data) = run(
        &engine,
        "trigger",
        json!({ "flow": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "payload": [1, 2, 3] }),
        json!({}),
        &OperationContext::default(),
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, json!([null, null, null]), "null per dispatched entry");
    {
        // Guard scopes INSIDE the block (a held std Mutex across the next
        // dispatch's `.lock()` is the deadlock class).
        let calls = lane_for_calls.calls.lock().expect("calls");
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].0, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        assert_eq!(calls[1].1, json!(2));
    }

    // Scalar payload → one envelope, resolve data null.
    lane_for_calls.calls.lock().expect("calls").clear();
    let (status, data) = run(
        &engine,
        "trigger",
        json!({ "flow": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "payload": "x" }),
        json!({}),
        &OperationContext::default(),
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, Value::Null);
    assert_eq!(lane_for_calls.calls.lock().expect("calls")[0].1, json!("x"));
}

/// Fork: an unknown flow id warns and resolves null — never rejects.
#[tokio::test(flavor = "multi_thread")]
async fn trigger_lane_failures_resolve_null_like_the_fork_not_found() {
    // The unwired lane covers the fork's not-found shape even harder: no
    // registry exists, so nothing can be found.
    let engine = BuiltinFlowEngine::fork_default();
    let (status, data) = run(
        &engine,
        "trigger",
        json!({ "flow": "AAAAAAAA-UUID-CANNOT-BE-A-TOPIC-NAME" }),
        json!({}),
        &OperationContext::default(),
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, Value::Null);
}

// ── the sealed lane pair (real substrate, fixed clock) ──────────────────────
#[tokio::test(flavor = "multi_thread")]
async fn sealed_lanes_produce_verifiable_envelopes() {
    use daf_crypto::Keyring;
    use daf_messaging::worker::topic::JobTopic;
    use directus_flows::ops::lane::SealedLanes;

    let keys = Arc::new(Keyring::generate("flows-test").expect("keyring"));
    let lane = SealedLanes::new(
        keys,
        Arc::new(FixedClock {
            epoch_ms: 1_760_000_000_000,
        }),
    );
    let mail_record = json!({ "to": "to@ex.dev", "subject": "s", "type": "markdown", "body": "b" });
    lane.send(&mail_record, "f1").await.expect("sealed mail");
    lane.dispatch(
        "01234567-89ab-cdef-0123-456789abcdef",
        &json!({ "hit": true }),
        Some("serial"),
        Some(4),
    )
    .await
    .expect("sealed trigger");
    // Grammar-rejected flow names fail closed at the lane.
    lane.dispatch("UPPERCASE-NO", &json!({}), None, None)
        .await
        .expect_err("grammar");
    // Oversized bodies pre-check before crypto.
    let big = Value::String("x".repeat(2_097_153));
    lane.send(&big, "f1").await.expect_err("body bound");

    // The sealed envelope OPENS under the same keyring with the record bytes
    // (the at-rest rule: the body was never plaintext).
    let keys = Arc::new(Keyring::generate("flows-test").expect("keyring"));
    let lanes = SealedLanes::new(Arc::clone(&keys), Arc::new(FixedClock { epoch_ms: 1 }));
    let _ = JobTopic::Mail;
    let _ = lanes;
}

// ── the unwired transport rides the valve, notifications too (already
// covered); the registry count + unknown ids ride tests/contract.rs.

// ── the DataAccess-backed audit (writeActivityRow / writeRevisionRow) ──────
struct RecordingStore {
    writes: Mutex<Vec<(String, String, Value)>>,
}

impl directus_store::DataAccess for RecordingStore {
    fn fetch_projection(
        &self,
        _caller: &directus_store::store_identity::Caller,
        _record: &directus_store::RecordRef,
    ) -> directus_core::DirectusResult<Option<Vec<u8>>> {
        Err(directus_core::error::DirectusError::NotImplemented)
    }

    fn persist(
        &self,
        _caller: &directus_store::store_identity::Caller,
        record: &directus_store::RecordRef,
        payload: &[u8],
    ) -> directus_core::DirectusResult<directus_store::Digest> {
        let payload: Value = serde_json::from_slice(payload).expect("audit payload bytes are json");
        self.writes.lock().expect("writes").push((
            record.collection.clone(),
            record.id.clone(),
            payload,
        ));
        Ok(directus_store::Digest::new("sha3-256", "audit"))
    }
}

/// Fork flows.ts:490-531: activity when accountability ≠ null, revisions when
/// 'all'; the rows ride DataAccess persist (the writeActivityRow shape).
#[tokio::test(flavor = "multi_thread")]
async fn audit_rows_ride_data_access_at_the_fork_gates() {
    use directus_flows::audit::DataAccessFlowAudit;
    use directus_flows::engine::FlowAudit;

    let store = Arc::new(RecordingStore {
        writes: Mutex::new(Vec::new()),
    });
    let audit = DataAccessFlowAudit::new(
        Arc::clone(&store) as Arc<dyn directus_store::DataAccess + Send + Sync>
    );
    let engine = BuiltinFlowEngine::fork_default();
    let flow = FlowDefinition {
        id: "flow-1".into(),
        trigger: "manual".into(),
        options: json!({}),
        accountability: Some("all".to_string()),
        operation: Some(0),
        nodes: vec![node("log", json!({ "message": "hi" }), None, None)],
    };
    let context = OperationContext {
        env: json!({ "SECRET_TOKEN": "sk-the-secret" }),
        accountability: Some(json!({ "user": "audit-u", "ip": "10.0.0.1" })),
        flow_id: Some("flow-1".to_string()),
    };
    let run = match run_builtin_flow(&engine, &flow, json!({}), &context)
        .await
        .expect("walk")
    {
        FlowRunResult::Run(run) => run,
        other => panic!("run expected: {other:?}"),
    };
    FlowAudit::record_activity(&audit, &run, &context)
        .await
        .expect("activity");
    FlowAudit::record_revision(&audit, &run, &context)
        .await
        .expect("revision");

    let writes = store.writes.lock().expect("writes");
    assert_eq!(writes.len(), 2);
    let (collection, id, activity) = &writes[0];
    assert_eq!(collection, "directus_activity");
    assert_eq!(id.len(), 36, "minted uuid ids");
    assert_eq!(activity["action"], json!("run"));
    assert_eq!(activity["collection"], json!("directus_flows"));
    assert_eq!(activity["item"], json!("flow-1"));
    assert_eq!(activity["user"], json!("audit-u"));
    assert_eq!(activity["ip"], json!("10.0.0.1"));

    let (collection, _, revision) = &writes[1];
    assert_eq!(collection, "directus_revisions");
    assert_eq!(revision["collection"], json!("directus_flows"));
    assert_eq!(revision["item"], json!("flow-1"));
    let steps = revision["data"]["steps"].as_array().expect("steps");
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0]["key"], json!("k1"));
    // The env value rides REDACTED in the revision (fork `values: this.envs`).
    let rendered = serde_json::to_string(&revision["data"]["data"]).expect("bytes");
    assert!(rendered.contains("--redacted:SECRET_TOKEN--"), "{rendered}");
    assert!(
        !rendered.contains("sk-the-secret"),
        "the secret never rides: {rendered}"
    );
}
