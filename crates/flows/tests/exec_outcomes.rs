//! The exec outcome battery — the fork's `operations/exec/index.test.ts`
//! semantics mirrored on the rquickjs engine. Byte expectations marked
//! NATIVE carry the engine's own surfaces (ledgered divergences); everything
//! else mirrors fork behavior 1:1.

use directus_flows::error::ExecFault;
use directus_flows::exec::{ExecLimits, TracingLogSink, execute};
use serde_json::{Value, json};
use std::sync::Arc;

fn limits() -> ExecLimits {
    // The fork's happy-path test env (8 MB / 10000 ms).
    ExecLimits {
        memory_mb: 8,
        timeout_ms: 10_000,
        ..ExecLimits::default()
    }
}

async fn run(code: &str, data: Value) -> Result<Value, ExecFault> {
    match execute(
        code,
        data,
        limits(),
        Arc::new(TracingLogSink) as Arc<dyn directus_flows::exec::LogSink>,
    )
    .await
    {
        directus_flows::exec::ExecOutcome::Resolve(value) => Ok(value),
        directus_flows::exec::ExecOutcome::Reject(fault) => Err(fault),
    }
}

/// Fork: 'Resolves when synchronous function is valid'.
#[tokio::test(flavor = "multi_thread")]
async fn sync_function_resolves() {
    let result = run(
        "\n\t\tmodule.exports = function (data) {\n\t\t\treturn { result: data.$trigger.greeting + ', I ran synchronously' };\n\t\t};\n\t",
        json!({ "$trigger": { "greeting": "Hello" } }),
    )
    .await
    .expect("resolve");
    assert_eq!(result, json!({ "result": "Hello, I ran synchronously" }));
}

/// Fork: 'Resolves when asynchronous function is valid' (ivm promise:true).
#[tokio::test(flavor = "multi_thread")]
async fn async_function_resolves() {
    let result = run(
        "\n\t\tmodule.exports = async function (data) {\n\t\t\treturn { result: data.$trigger.greeting + ', I ran asynchronously' };\n\t\t};\n\t",
        json!({ "$trigger": { "greeting": "Hello" } }),
    )
    .await
    .expect("resolve");
    assert_eq!(result, json!({ "result": "Hello, I ran asynchronously" }));
}

/// Fork: 'Resolves when data contains errors from a previous operation' —
/// serialized errors already ride the chain as JSON rows ({name, message,
/// code, extensions}); the fork's serializeErrors output is our wire shape
/// by construction.
#[tokio::test(flavor = "multi_thread")]
async fn keyed_error_rows_cross_the_boundary() {
    let data = json!({
        // The reject classification of a prior validation failure
        // (FAILED_VALIDATION row shape from crates/core + the fork's
        // serialize-errors.ts).
        "$last": [{ "name": "DirectusError", "message": "Value is null", "code": "FAILED_VALIDATION", "extensions": { "field": "missing_field" } }],
        "$previous": { "name": "Error", "message": "Plain error" }
    });

    let result = run(
        "\n\t\tmodule.exports = function (data) {\n\t\t\treturn data.$last.map((error) => ({ name: error.name, code: error.code, field: error.extensions.field }));\n\t\t};\n\t",
        data,
    )
    .await
    .expect("resolve");
    assert_eq!(
        result,
        json!([{ "name": "DirectusError", "code": "FAILED_VALIDATION", "field": "missing_field" }])
    );
}

/// Fork: "Rejects when code doesn't return valid function" — the fork byte
/// is reproduced at this Rust-owned surface (BYTE-PARITY row).
#[tokio::test(flavor = "multi_thread")]
async fn non_callable_export_rejects_with_fork_byte() {
    let fault = run("\n\t\tmodule.exports = false;\n\t", json!({}))
        .await
        .expect_err("reject");
    assert_eq!(fault.kind(), "export_not_callable");
    assert_eq!(
        fault.to_reject_value(),
        json!({ "name": "TypeError", "message": "module.exports is not a function" })
    );

    // A script that deleted/replaced the module global lands on the same
    // surface.
    let fault = run("module = 5; undefined;", json!({}))
        .await
        .expect_err("reject");
    assert_eq!(fault.kind(), "export_not_callable");
}

/// Fork: 'Rejects when returned function throws' — the native throw
/// passthrough ({name, message} minus stack).
#[tokio::test(flavor = "multi_thread")]
async fn thrown_error_passes_through_fork_shaped() {
    let fault = run(
        "\n\t\tmodule.exports = function () {\n\t\t\tthrow new Error('yup, this failed');\n\t\t};\n\t",
        json!({}),
    )
    .await
    .expect_err("reject");
    assert_eq!(fault.kind(), "script_thrown");
    assert_eq!(
        fault.to_reject_value(),
        json!({ "name": "Error", "message": "yup, this failed" })
    );
}

/// Fork catch classification: string throws stay strings; JSON strings
/// parse (the `isValidJSON → parseJSON` path); thrown objects ride as-is.
#[tokio::test(flavor = "multi_thread")]
async fn string_and_object_throws_classify_like_the_fork() {
    let fault = run(
        "module.exports = function() { throw 'plain string'; };",
        json!({}),
    )
    .await
    .expect_err("reject");
    assert_eq!(fault.to_reject_value(), json!("plain string"));

    // Not valid JSON → raw string. Valid JSON scalar ("5") → parses per the
    // fork's JSON.parse behavior.
    let fault = run(
        "module.exports = function() { throw 'n{ot json'; };",
        json!({}),
    )
    .await
    .expect_err("reject");
    assert_eq!(fault.to_reject_value(), json!("n{ot json"));

    let fault = run(
        "module.exports = function() { throw '{\\\"a\\\":1}'; };",
        json!({}),
    )
    .await
    .expect_err("reject");
    assert_eq!(fault.to_reject_value(), json!({ "a": 1}));

    let fault = run(
        "module.exports = function() { throw { code: 'CUSTOM', detail: [1,2] }; };",
        json!({}),
    )
    .await
    .expect_err("reject");
    assert_eq!(
        fault.to_reject_value(),
        json!({ "code": "CUSTOM", "detail": [1, 2] })
    );
}

/// The stringify validation rejects BigInt with NATIVE bytes (ledger row
/// `stringify_native_errors`: fork 'Do not know how to serialize a BigInt' vs
/// quickjs 'BigInt are forbidden in JSON.stringify').
#[tokio::test(flavor = "multi_thread")]
async fn bigint_results_reject_with_native_bytes() {
    let fault = run("module.exports = function() { return 1n; };", json!({}))
        .await
        .expect_err("reject");
    match &fault {
        ExecFault::ThrownValue { .. } | ExecFault::ScriptThrown { .. } => {}
        other => panic!("bigint should ride the stringify-classified surfaces: {other:?}"),
    }
    let reject = fault.to_reject_value();
    let Value::String(message) = &reject["message"] else {
        panic!("message row expected");
    };
    assert!(
        message.contains("BigInt"),
        "the native quickjs byte surface names BigInt: {message}"
    );
}

/// Circular results reject via the in-context stringify validation with
/// native bytes (fork placement, flows.ts:604).
#[tokio::test(flavor = "multi_thread")]
async fn circular_results_reject_with_native_bytes() {
    let fault = run(
        "module.exports = function() { const a = {}; a.self = a; return a; };",
        json!({}),
    )
    .await
    .expect_err("reject");
    let reject = fault.to_reject_value();
    let Value::String(message) = &reject["message"] else {
        panic!("message row expected");
    };
    assert!(
        message.to_lowercase().contains("circular"),
        "native circularity surface: {message}"
    );
}

/// Fork wire parity for stringify quirks: NaN serializes as null on the
/// wire (fork stringify renders 'null'; ours nulls at the marshal boundary
/// — `stringify_guards` ledger row).
#[tokio::test(flavor = "multi_thread")]
async fn non_finite_floats_cross_as_null() {
    let result = run(
        "module.exports = function() { return { a: NaN, b: Infinity, c: -Infinity, d: 1 }; };",
        json!({}),
    )
    .await
    .expect("resolve");
    assert_eq!(result, json!({ "a": null, "b": null, "c": null, "d": 1 }));
}

/// Function-valued properties fold to null at the boundary (the fork's
/// stringify DROPS them from the wire; ours nulls them — wire parity).
#[tokio::test(flavor = "multi_thread")]
async fn function_properties_fold_to_null() {
    let result = run(
        "module.exports = function() { return { fn: function() {}, keep: 1 }; };",
        json!({}),
    )
    .await
    .expect("resolve");
    assert_eq!(result, json!({ "fn": null, "keep": 1 }));
}

/// The keyed data object IS the single argument (fork `$0.data`): every
/// seeded scope rides ($trigger/$last/$accountability/$env) when invoked
/// through the chain.
#[tokio::test(flavor = "multi_thread")]
async fn keyed_object_rides_whole_as_the_argument() {
    use directus_flows::engine::{
        BuiltinFlowEngine, FlowDefinition, OperationContext, OperationNode, run_builtin_flow,
    };
    let engine = BuiltinFlowEngine::fork_default();
    let flow = FlowDefinition {
        id: "f".into(),
        trigger: "webhook".into(),
        options: json!({}),
        accountability: None,
        operation: Some(0),
        nodes: vec![OperationNode {
            id: "op".into(),
            op_type: "exec".into(),
            key: "exec1".into(),
            options: json!({ "code": "module.exports = function(data) { return [typeof data.$trigger, typeof data.$last, data.$accountability, data.$env]; };" }),
            resolve: None,
            reject: None,
        }],
    };
    let ctx = OperationContext {
        env: json!({ "MY_KEY": "my value" }),
        accountability: None,
        flow_id: None,
    };
    let run = match run_builtin_flow(&engine, &flow, json!({ "greeting": "hi" }), &ctx)
        .await
        .expect("walk")
    {
        directus_flows::engine::FlowRunResult::Run(run) => run,
        other => panic!("run expected: {other:?}"),
    };
    assert_eq!(
        run.keyed_data.get("exec1"),
        Some(&json!(["object", "object", null, { "MY_KEY": "my value" }]))
    );
    // And the result write-back is keyed + $last (fork flows.ts:482-484).
    assert_eq!(run.keyed_data.get("$last"), run.keyed_data.get("exec1"));
}

/// The `process.env` global comes from keyed `$env ?? {}` (fork exec.ts:26).
#[tokio::test(flavor = "multi_thread")]
async fn process_env_rides_the_keyed_env_scope() {
    let result = run(
        "module.exports = function() { return process.env.MY_KEY; };",
        json!({ "$env": { "MY_KEY": "allowlisted" } }),
    )
    .await
    .expect("resolve");
    assert_eq!(result, json!("allowlisted"));

    // $env unset → {} (fork `data['$env'] ?? {}`).
    let result = run(
        "module.exports = function() { return JSON.stringify(process.env); };",
        json!({}),
    )
    .await
    .expect("resolve");
    assert_eq!(result, json!("{}"));
}

/// The `global` and `module`/`module.exports` globals exist (fork
/// exec.ts:33-35); the script itself replaces module.exports, so its read
/// type is "function".
#[tokio::test(flavor = "multi_thread")]
async fn fork_shaped_globals_exist() {
    let result = run(
        "module.exports = function() { return [typeof global, typeof module, typeof module.exports, typeof process]; };",
        json!({}),
    )
    .await
    .expect("resolve");
    assert_eq!(result, json!(["object", "object", "function", "object"]));
}

/// Console calls ride the sink and never break the run (fork exec.ts:37-48).
#[tokio::test(flavor = "multi_thread")]
async fn console_calls_ride_the_sink() {
    use directus_flows::exec::{ConsoleLevel, LogSink};
    use std::sync::Mutex;

    #[derive(Default)]
    struct Capture {
        rows: Mutex<Vec<(ConsoleLevel, Value)>>,
    }
    impl LogSink for Capture {
        fn log(&self, level: ConsoleLevel, args: Value) {
            self.rows.lock().expect("mutex").push((level, args));
        }
    }
    let sink = Arc::new(Capture::default());

    let outcome = directus_flows::exec::execute(
        "module.exports = function() { console.log('only'); console.info('a', 'b', 2); console.warn({ k: [true, null] }); console.error(1, 2); console.trace('t'); console.debug('d'); return 'done'; };",
        json!({}),
        limits(),
        Arc::clone(&sink) as Arc<dyn LogSink>,
    )
    .await;
    assert_eq!(
        outcome,
        directus_flows::exec::ExecOutcome::Resolve(json!("done"))
    );

    let rows = sink.rows.lock().expect("mutex");
    assert_eq!(rows.len(), 6);
    // unpackArgs: one argument logs bare, several log as an array.
    assert_eq!(rows[0], (ConsoleLevel::Log, json!("only")));
    assert_eq!(rows[1], (ConsoleLevel::Info, json!(["a", "b", 2])));
    assert_eq!(rows[2], (ConsoleLevel::Warn, json!({ "k": [true, null] })));
    assert_eq!(rows[3], (ConsoleLevel::Error, json!([1, 2])));
    assert_eq!(rows[4], (ConsoleLevel::Trace, json!("t")));
    assert_eq!(rows[5], (ConsoleLevel::Debug, json!("d")));
}

/// A non-string templated `code` option rejects with the ivm param-binding
/// byte (BYTE-PARITY row `code_not_string`).
#[tokio::test(flavor = "multi_thread")]
async fn non_string_code_rejects_with_fork_byte() {
    use directus_flows::engine::{
        BuiltinFlowEngine, FlowDefinition, OperationContext, OperationNode, run_builtin_flow,
    };
    use serde_json::json;

    let engine = BuiltinFlowEngine::fork_default();
    let flow = FlowDefinition {
        id: "f".into(),
        trigger: "webhook".into(),
        options: json!({ "error_on_reject": true }),
        accountability: None,
        operation: Some(0),
        nodes: vec![OperationNode {
            id: "op1".into(),
            op_type: "exec".into(),
            key: "exec1".into(),
            // Templating turned the code option into an object (fork-parity:
            // full-tag substitution rides non-strings too).
            options: json!({ "code": { "$trigger": "body" } }),
            resolve: None,
            reject: None,
        }],
    };
    let result = run_builtin_flow(&engine, &flow, json!({}), &OperationContext::default())
        .await
        .expect("run");
    match result {
        directus_flows::engine::FlowRunResult::Rejected(rejected) => {
            assert_eq!(
                rejected.payload["message"],
                json!("`code` must be a string")
            );
            assert_eq!(rejected.payload["name"], json!("TypeError"));
        }
        other => panic!("expected the error_on_reject gate carrying the byte: {other:?}"),
    }
}
