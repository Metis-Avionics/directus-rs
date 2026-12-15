//! The exec negative suites — limits, sandbox surface, and the ENGINE-SURFACE
//! CAPTURE of the recorded divergence bytes (CONTRACT [exec.divergences]).
//! These assert the engine's REAL surfaces so any quickjs bump that shifts
//! bytes fails here, flipping the ledger rows loud instead of silently.

use directus_flows::error::ExecFault;
use directus_flows::exec::{ExecLimits, TracingLogSink, execute};
use serde_json::json;
use std::sync::Arc;

fn sink() -> Arc<dyn directus_flows::exec::LogSink> {
    Arc::new(TracingLogSink)
}

async fn run_limited(code: &str, limits: ExecLimits) -> directus_flows::exec::ExecOutcome {
    execute(code, json!({}), limits, sink()).await
}

/// Fork test: 'Rejects when Isolate uses more than allowed memory' — same
/// script (2 MB Uint8Array flush loop), ours at the 8 MB default. NATIVE
/// surface: quickjs 'InternalError: out of memory' (ledger: memory_limit;
/// fork byte 'Array buffer allocation failed').
#[tokio::test(flavor = "multi_thread")]
async fn memory_limit_rejects_with_native_bytes() {
    let code = "\n\t\tconst storage = [];\n\t\tconst twoMegabytes = 1024 * 1024 * 2;\n\t\twhile (true) {\n\t\t\tconst array = new Uint8Array(twoMegabytes);\n\t\t\tfor (let ii = 0; ii < twoMegabytes; ii += 4096) {\n\t\t\t\tarray[ii] = 1; // we have to put something in the array to flush to real memory\n\t\t\t}\n\t\t\tstorage.push(array);\n\t\t}\n\t";

    let outcome = run_limited(
        code,
        ExecLimits {
            memory_mb: 8,
            timeout_ms: 10_000,
            ..ExecLimits::default()
        },
    )
    .await;
    let directus_flows::exec::ExecOutcome::Reject(ExecFault::MemoryLimit { surface }) = outcome
    else {
        panic!("memory-limit reject expected, got {outcome:?}");
    };
    assert_eq!(surface.name, "InternalError");
    assert_eq!(surface.message, "out of memory");
}

/// Fork test: 'Rejects when operation runs for longer than allowed' — both
/// the setup loop and the async export loop. NATIVE surface: quickjs
/// 'InternalError: interrupted' (ledger: script_timeout; fork byte
/// 'Script execution timed out.').
#[tokio::test(flavor = "multi_thread")]
async fn timeout_rejects_in_both_phases() {
    let short = ExecLimits {
        memory_mb: 8,
        timeout_ms: 250,
        ..ExecLimits::default()
    };

    let outcome = run_limited("\n\t\twhile (true) {}\n\t", short).await;
    let directus_flows::exec::ExecOutcome::Reject(ExecFault::ScriptTimeout { surface }) = outcome
    else {
        panic!("setup timeout reject expected, got {outcome:?}");
    };
    assert_eq!(
        (surface.name.as_str(), surface.message.as_str()),
        ("InternalError", "interrupted")
    );

    let outcome = run_limited(
        "\n\t\tmodule.exports = async function (data) {\n\t\t\twhile (true) {}\n\t\t}\n\t",
        short,
    )
    .await;
    let directus_flows::exec::ExecOutcome::Reject(ExecFault::ScriptTimeout { surface }) = outcome
    else {
        panic!("call timeout reject expected, got {outcome:?}");
    };
    assert_eq!(
        (surface.name.as_str(), surface.message.as_str()),
        ("InternalError", "interrupted")
    );
}

/// A never-settling promise rides the wall-clock backstop to the SAME
/// timeout row (promise_hang ledger note; ivm `promise: true` timeout
/// parity as an outcome).
#[tokio::test(flavor = "multi_thread")]
async fn parked_promise_times_out() {
    let short = ExecLimits {
        memory_mb: 8,
        timeout_ms: 250,
        ..ExecLimits::default()
    };
    let outcome = run_limited(
        "module.exports = async function(data) { await new Promise(() => {}); };",
        short,
    )
    .await;
    let directus_flows::exec::ExecOutcome::Reject(ExecFault::ScriptTimeout { surface }) = outcome
    else {
        panic!("parked-promise timeout expected, got {outcome:?}");
    };
    assert_eq!(surface.message, "interrupted");
}

/// Fork test: 'Rejects when cjs modules are used' — the fork's no-require
/// surface holds with BYTE-IDENTICAL wording (ledger: reference_parity).
#[tokio::test(flavor = "multi_thread")]
async fn require_is_not_defined_with_fork_identical_bytes() {
    let outcome = run_limited(
        "\n\t\tconst test = require('node:fs');\n\t",
        ExecLimits::default(),
    )
    .await;
    let directus_flows::exec::ExecOutcome::Reject(ExecFault::ScriptThrown { surface }) = outcome
    else {
        panic!("require reject expected, got {outcome:?}");
    };
    assert_eq!(surface.name, "ReferenceError");
    assert_eq!(surface.message, "require is not defined");
}

/// Fork test: 'Rejects when esm modules are used' — the import surface is
/// CLOSED by construction (classic-script eval, no loader). NATIVE bytes:
/// quickjs SyntaxError 'Unexpected token ''' (ledger: import_bytes; fork
/// byte 'Cannot use import statement outside a module [<isolated-vm>:2:3]').
#[tokio::test(flavor = "multi_thread")]
async fn import_statements_are_closed_with_native_bytes() {
    let outcome = run_limited(
        "\n\t\timport { readFileSync } from 'node:fs';\n\t",
        ExecLimits::default(),
    )
    .await;
    let directus_flows::exec::ExecOutcome::Reject(ExecFault::ScriptThrown { surface }) = outcome
    else {
        panic!("import reject expected, got {outcome:?}");
    };
    assert_eq!(surface.name, "SyntaxError");
    assert!(
        surface.message.contains("Unexpected token"),
        "native import-closure surface: {:?}",
        surface.message
    );
    assert!(
        !surface.message.contains("import statement outside"),
        "our surface is the engine's own, never a V8 replica: {:?}",
        surface.message
    );
}

/// Fork test: 'Rejects when code contains syntax errors' — NATIVE bytes
/// (ledger: syntax_bytes; fork byte 'Unexpected end of input
/// [<isolated-vm>:3:2]').
#[tokio::test(flavor = "multi_thread")]
async fn syntax_errors_reject_with_native_bytes() {
    let outcome = run_limited("\n\t\t~~\n\t", ExecLimits::default()).await;
    let directus_flows::exec::ExecOutcome::Reject(ExecFault::ScriptThrown { surface }) = outcome
    else {
        panic!("syntax reject expected, got {outcome:?}");
    };
    assert_eq!(surface.name, "SyntaxError");
    assert!(
        surface.message.contains("unexpected token"),
        "native parse surface: {:?}",
        surface.message
    );
}

/// Fork test: 'Rejects when code does something illegal' — BYTE-IDENTICAL
/// wording with the fork (ledger: reference_parity).
#[tokio::test(flavor = "multi_thread")]
async fn illegal_references_match_fork_bytes() {
    let outcome = run_limited(
        "\n\t\tmodule.exports = function() {\n\t\t\treturn a + b;\n\t\t};\n\t",
        ExecLimits::default(),
    )
    .await;
    let directus_flows::exec::ExecOutcome::Reject(ExecFault::ScriptThrown { surface }) = outcome
    else {
        panic!("reference reject expected, got {outcome:?}");
    };
    assert_eq!(surface.name, "ReferenceError");
    assert_eq!(surface.message, "a is not defined");
}

/// OURS-ONLY guard: the script-size cap (the fork has no such knob —
/// ledger [exec.limits] script_size).
#[tokio::test(flavor = "multi_thread")]
async fn oversized_scripts_reject_pre_engine() {
    let cap = 1024;
    let limits = ExecLimits::default().with_script_size(cap);
    let code = "x".repeat(cap + 1);
    let outcome = run_limited(&code, limits).await;
    let directus_flows::exec::ExecOutcome::Reject(ExecFault::ScriptTooLarge { size, cap: hit }) =
        outcome
    else {
        panic!("size reject expected, got {outcome:?}");
    };
    assert_eq!(size, cap + 1);
    assert_eq!(hit, cap);

    // Under the cap proceeds to the (broken) script stage as usual.
    let outcome = run_limited(&"x".repeat(cap), limits).await;
    assert!(matches!(
        outcome,
        directus_flows::exec::ExecOutcome::Reject(ExecFault::ScriptThrown { .. })
    ));
}

/// Env-knob validation: the ivm byte surfaces mirrored at the fork's own
/// check rows (wrong units — fork test rows index.test.ts:218-252).
#[test]
fn env_knor_values_reject_with_fork_bytes() {
    let fault = ExecLimits::from_env(
        directus_flows::exec::EnvValue::Other(json!("thisShouldFail")),
        directus_flows::exec::EnvValue::Number(10_000.0),
    )
    .expect_err("memory reject");
    assert_eq!(
        fault.to_reject_value(),
        json!({ "name": "TypeError", "message": "`memoryLimit` must be a number" })
    );

    let fault = ExecLimits::from_env(
        directus_flows::exec::EnvValue::Number(32.0),
        directus_flows::exec::EnvValue::Other(json!("thisShouldFail")),
    )
    .expect_err("timeout reject");
    assert_eq!(
        fault.to_reject_value(),
        json!({ "name": "TypeError", "message": "`timeout` must be a 32-bit number" })
    );

    // ivm isolate_handle.cc:86: memoryLimit < 8 → must be at least 8.
    let fault = ExecLimits::from_env(
        directus_flows::exec::EnvValue::Number(4.0),
        directus_flows::exec::EnvValue::Number(10_000.0),
    )
    .expect_err("too-small reject");
    assert_eq!(
        fault.to_reject_value(),
        json!({ "name": "TypeError", "message": "`memoryLimit` must be at least 8" })
    );

    // Non-integral timeout fails the ivm Int32 binding.
    let fault = ExecLimits::from_env(
        directus_flows::exec::EnvValue::Number(32.0),
        directus_flows::exec::EnvValue::Number(10_000.5),
    )
    .expect_err("fractional timeout");
    assert!(matches!(fault, ExecFault::EnvTimeoutNotInt32 { .. }));

    // Happy path: defaults parse; fractional memory floors.
    let limits = ExecLimits::from_env(
        directus_flows::exec::EnvValue::Number(32.5),
        directus_flows::exec::EnvValue::Number(10_000.0),
    )
    .expect("defaults");
    assert_eq!(limits, ExecLimits::default());
}

/// The engine's native stack guard keeps V8-compatible bytes (ledger:
/// stack_parity).
#[tokio::test(flavor = "multi_thread")]
async fn stack_overflow_carries_fork_identical_bytes() {
    let outcome = run_limited(
        "module.exports = function f() { return f(); };",
        ExecLimits::default(),
    )
    .await;
    let directus_flows::exec::ExecOutcome::Reject(ExecFault::ScriptThrown { surface }) = outcome
    else {
        panic!("stack reject expected, got {outcome:?}");
    };
    assert_eq!(surface.name, "RangeError");
    assert_eq!(surface.message, "Maximum call stack size exceeded");
}

/// The sandbox surface holds by construction: our armed fork globals exist,
/// `require` does not, and none of the libc/dangerous surfaces leak
/// (CONTRACT [exec.surface]).
#[tokio::test(flavor = "multi_thread")]
async fn sandbox_surface_matches_the_fork_shape() {
    let outcome = run_limited(
        "module.exports = function() { const names = new Set(Object.getOwnPropertyNames(globalThis)); return { armed: ['global','process','module','console'].every((n) => names.has(n)), require: names.has('require'), std: names.has('std'), timers: names.has('setTimeout') || names.has('setInterval'), fetch: names.has('fetch') || names.has('Request') }; };",
        ExecLimits::default(),
    )
    .await;
    let directus_flows::exec::ExecOutcome::Resolve(surface) = outcome else {
        panic!("resolve expected, got {outcome:?}");
    };
    assert_eq!(
        surface,
        json!({ "armed": true, "require": false, "std": false, "timers": false, "fetch": false })
    );
}
