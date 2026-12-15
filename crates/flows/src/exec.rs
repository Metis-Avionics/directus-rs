//! The `exec` operation — the fork's only JS operation, embedded on rquickjs
//! (doctrine Q7=B).
//!
//! Fork oracle: `/home/mint/directus/api/src/operations/exec/index.ts`.
//! The fork builds one fresh `ivm.Isolate` per handler call and arms, in order:
//!
//! 1. globals: `global` (self-ref), `process.env = keyed data $env ?? {}`,
//!    `module = { exports: null }`, `console.*` → logger callbacks —
//!    `index.ts:30-48`;
//! 2. a **setup** eval of the raw code with `timeout` (`index.ts:51`);
//! 3. a **call** eval — `module.exports($0.data)` with the keyed data as the
//!    single argument, awaited as a promise (`index.ts:56-59`).
//!
//! A returned value resolves the op; anything thrown rejects it. This module
//! mirrors that shape on rquickjs: one fresh `Runtime` + `Context` per call on
//! the tokio blocking pool, the fork's limits as an interrupt-handler deadline
//! plus a wall-clock backstop for parked promises, and the fork's exact
//! outcome/classification contract. **Divergence is quirk-ledgered, never
//! faked** — see `CONTRACT.toml [exec.divergences]` and [`crate::error`].

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

use rquickjs::function::Rest;
use rquickjs::{Ctx, Error as JsError, Promise, Type, Value};
use serde_json::{Value as Json, json};
use tokio::task::spawn_blocking;

use crate::error::{ExecFault, ScriptError};
use crate::marshal::{self, MARSHAL_MAX_DEPTH};

/// `FLOWS_RUN_SCRIPT_MAX_MEMORY` default — MB (fork defaults.ts:226).
pub const FORK_MAX_MEMORY_MB: i64 = 32;
/// `FLOWS_RUN_SCRIPT_TIMEOUT` default — ms (fork defaults.ts:227).
pub const FORK_TIMEOUT_MS: i64 = 10_000;
/// Our script-size cap default — bytes. FLOW-RS-ONLY: the fork has NO
/// script-size cap (CONTRACT [exec.limits] `script_size`).
pub const DEFAULT_SCRIPT_SIZE_BYTES: usize = 1024 * 1024;

/// Poll interval while a script promise is parked (the wall-clock backstop of
/// the ivm `promise: true` timeout — CONTRACT [exec.divergences]
/// `promise_hang`).
const PARKED_POLL: Duration = Duration::from_millis(5);

/// The exec limits (fork env knobs + our size cap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecLimits {
    /// Isolate memory bar in MB (fork `FLOWS_RUN_SCRIPT_MAX_MEMORY`).
    pub memory_mb: i64,
    /// Per-phase wall budget in ms (fork `FLOWS_RUN_SCRIPT_TIMEOUT` — armed
    /// once for the setup eval, once for the export call, like the fork).
    pub timeout_ms: i64,
    /// Script byte cap (ours; fork has no such knob).
    pub script_size_bytes: usize,
}

impl Default for ExecLimits {
    fn default() -> Self {
        Self {
            memory_mb: FORK_MAX_MEMORY_MB,
            timeout_ms: FORK_TIMEOUT_MS,
            script_size_bytes: DEFAULT_SCRIPT_SIZE_BYTES,
        }
    }
}

/// Fork env-value input: the fork's env loader yields numbers for both knobs;
/// junk arrives as its raw value so the byte-parity rejects reproduce it
/// (the EnvNumber mirror of ivm's ReadOption checks).
#[derive(Debug, Clone, PartialEq)]
pub enum EnvValue {
    /// A numeric literal thrown by the script.
    Number(f64),
    /// Any other thrown value (array/object/scalar).
    Other(Json),
}

impl ExecLimits {
    /// Fork parity of ivm's `ReadOption<double>(memoryLimit)` +
    /// `ReadOption<int32_t>(timeout)` validation (CONTRACT [exec.limits]).
    pub fn from_env(memory: EnvValue, timeout: EnvValue) -> Result<Self, ExecFault> {
        let memory_mb = match memory {
            EnvValue::Number(n) if n < 8.0 => {
                return Err(ExecFault::EnvMemoryTooSmall {
                    value: Json::from(n),
                });
            }
            EnvValue::Number(n) => n.floor() as i64, // ivm double→size_t semantics
            EnvValue::Other(v) => return Err(ExecFault::EnvMemoryNotANumber { value: v }),
        };
        let timeout_ms = match timeout {
            EnvValue::Number(n) if is_int32(n) => n as i64,
            EnvValue::Number(n) => {
                return Err(ExecFault::EnvTimeoutNotInt32 {
                    value: Json::from(n),
                });
            }
            EnvValue::Other(v) => return Err(ExecFault::EnvTimeoutNotInt32 { value: v }),
        };
        Ok(Self {
            memory_mb,
            timeout_ms,
            script_size_bytes: DEFAULT_SCRIPT_SIZE_BYTES,
        })
    }

    /// Named-cap constructor (our script-size knob).
    pub fn with_script_size(mut self, bytes: usize) -> Self {
        self.script_size_bytes = bytes;
        self
    }
}

fn is_int32(n: f64) -> bool {
    // ivm Int32 cast: integral value within the i32 range.
    n.fract() == 0.0 && n >= f64::from(i32::MIN) && n <= f64::from(i32::MAX)
}

/// Log sink for the script's `console.*` — the fork maps them onto the
/// request logger (`index.ts:37-48`); the api rung wires its own sink.
pub trait LogSink: Send + Sync {
    /// Forwards a `console.<level>` call to the configured sink.
    fn log(&self, level: ConsoleLevel, args: Json);
}

/// console levels the fork arms (log/info/warn/error/trace/debug).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleLevel {
    /// `console.log`
    Log,
    /// `console.info`
    Info,
    /// `console.warn`
    Warn,
    /// `console.error`
    Error,
    /// `console.trace`
    Trace,
    /// `console.debug`
    Debug,
}

/// Default sink: `tracing` at the mapped level, args rendered as JSON.
pub struct TracingLogSink;

impl LogSink for TracingLogSink {
    fn log(&self, level: ConsoleLevel, args: Json) {
        let rendered = args.to_string();
        match level {
            ConsoleLevel::Log | ConsoleLevel::Info => tracing::info!("{rendered}"),
            ConsoleLevel::Warn => tracing::warn!("{rendered}"),
            ConsoleLevel::Error => tracing::error!("{rendered}"),
            ConsoleLevel::Trace => tracing::trace!("{rendered}"),
            ConsoleLevel::Debug => tracing::debug!("{rendered}"),
        }
    }
}

/// The outcome of one exec run (the fork's handler contract): a returned
/// value on resolve, the classified throw on reject.
#[derive(Debug, Clone, PartialEq)]
pub enum ExecOutcome {
    /// Success — value becomes keyed data.
    Resolve(Json),
    /// Rejection — fault carries type and message.
    Reject(ExecFault),
}

/// Executes the fork's `exec` op on an embedded rquickjs engine.
///
/// * `code` — the script (setup + `module.exports = ...`);
/// * `data` — the FULL keyed data object handed to the export as its single
///   argument (fork `$0.data`);
/// * `limits` — the armed caps;
/// * `sink` — the console log sink.
pub async fn execute(
    code: impl Into<Arc<str>>,
    data: Json,
    limits: ExecLimits,
    sink: Arc<dyn LogSink>,
) -> ExecOutcome {
    // Pre-engine guard: ours only (the fork has no script-size cap).
    let code = code.into();
    if code.len() > limits.script_size_bytes {
        return ExecOutcome::Reject(ExecFault::ScriptTooLarge {
            size: code.len(),
            cap: limits.script_size_bytes,
        });
    }

    let handle = spawn_blocking(move || run_blocking(code, data, limits, sink));
    match handle.await {
        Ok(outcome) => outcome,
        Err(join) => ExecOutcome::Reject(ExecFault::ScriptThrown {
            surface: ScriptError::new("Error", format!("exec engine task panicked: {join}")),
        }),
    }
}

fn run_blocking(
    code: Arc<str>,
    data: Json,
    limits: ExecLimits,
    sink: Arc<dyn LogSink>,
) -> ExecOutcome {
    let t0 = Instant::now();
    // Phase deadline (ms since t0) read by the interrupt handler. The fork
    // arms `timeout` per eval call (setup AND export each get the full
    // budget); the atomic flips between phases.
    let phase_deadline_ms = Arc::new(AtomicU64::new(limits.timeout_ms.max(0) as u64));
    let timed_out = Arc::new(AtomicBool::new(false));

    let Ok(rt) = rquickjs::Runtime::new() else {
        return no_engine("could not create the quickjs runtime");
    };
    // Fork parity: the isolate memory bar (ivm `memoryLimit`, MB).
    rt.set_memory_limit(limits.memory_mb.clamp(0, i64::from(i32::MAX)) as usize * 1024 * 1024);
    rt.set_interrupt_handler(Some(Box::new({
        let deadline = Arc::clone(&phase_deadline_ms);
        let flag = Arc::clone(&timed_out);
        move || {
            // Returning true raises the uncatchable `InternalError:
            // interrupted`.
            let hit = t0.elapsed().as_millis() as u64 >= deadline.load(Ordering::Relaxed);
            if hit {
                flag.store(true, Ordering::Relaxed);
            }
            hit
        }
    })));

    let Ok(ctx) = rquickjs::Context::full(&rt) else {
        return no_engine("could not create the quickjs context");
    };

    match ctx.with(|ctx| run_in_context(&ctx, &code, &data, limits, &sink)) {
        Ok(outcome) => outcome,
        Err(fault) => ExecOutcome::Reject(fault),
    }
}

fn no_engine(message: &'static str) -> ExecOutcome {
    ExecOutcome::Reject(ExecFault::ScriptThrown {
        surface: ScriptError::new("Error", message),
    })
}

/// Deadline bookkeeping shared by the interrupt handler and the drain loop.
struct Deadline {
    t0: Instant,
    /// Milliseconds since `t0` when the current phase expires.
    phase_deadline_ms: Arc<AtomicU64>,
    timed_out: Arc<AtomicBool>,
    timeout_ms: i64,
}

impl Deadline {
    fn flip_phase(&self) {
        self.phase_deadline_ms.store(
            self.t0.elapsed().as_millis() as u64 + self.timeout_ms.max(0) as u64,
            Ordering::Relaxed,
        );
        self.timed_out.store(false, Ordering::Relaxed);
    }

    fn hit(&self) -> bool {
        self.t0.elapsed().as_millis() as u64 >= self.phase_deadline_ms.load(Ordering::Relaxed)
    }

    fn arm(&self) {
        self.timed_out.store(true, Ordering::Relaxed);
    }

    fn surfaced(&self) -> bool {
        self.timed_out.load(Ordering::Relaxed) || self.hit()
    }
}

fn run_in_context<'js>(
    ctx: &Ctx<'js>,
    code: &str,
    data: &Json,
    limits: ExecLimits,
    sink: &Arc<dyn LogSink>,
) -> Result<ExecOutcome, ExecFault> {
    let deadline = Deadline {
        t0: Instant::now(),
        phase_deadline_ms: Arc::new(AtomicU64::new(0)),
        timed_out: Arc::new(AtomicBool::new(false)),
        timeout_ms: limits.timeout_ms,
    };
    deadline.flip_phase();

    arm_fork_globals(ctx, data, sink)?;

    // ── phase 1: the setup eval (fork index.ts:51) ────────────────────────
    if let Err(err) = ctx.eval::<Value, String>(code.to_string()) {
        return Err(classify_phase_error(ctx, err, &deadline));
    }

    // ── phase 2: the export call (fork index.ts:56-59) ────────────────────
    deadline.flip_phase();

    let exports = read_module_exports(ctx)?;
    let Some(function) = marshal::as_function(&exports) else {
        return Err(ExecFault::ExportNotCallable {
            surface: ScriptError::new("TypeError", "module.exports is not a function"),
        });
    };

    let data_value = marshal::json_to_js(ctx, data).map_err(engine_fail)?;

    let result = match function.call((data_value,)) {
        Ok(value) => value,
        Err(err) => return Err(classify_phase_error(ctx, err, &deadline)),
    };

    // Fork parity: async exports are awaited (ivm `promise: true`); parked
    // promises ride the wall-clock backstop (promise_hang row).
    let value = drive_result(ctx, result, &deadline)?;

    // Fork parity: JSON.stringify validation FIRST (flows.ts:604), so
    // circular/BigInt rejects carry native in-context bytes.
    if let Err(err) = validate_serializable(ctx, &value) {
        return Err(classify_phase_error(ctx, err, &deadline));
    }

    let json = match marshal::js_to_json(ctx, &value) {
        Ok(json) => json,
        Err(marshal::WalkErr::Depth) => return Err(ExecFault::MarshalDepth),
        Err(marshal::WalkErr::NotJson) => {
            return Err(ExecFault::ResultNotSerializable {
                surface: ScriptError::new("TypeError", "script result is not serializable to JSON"),
            });
        }
    };
    Ok(ExecOutcome::Resolve(json))
}

/// The fork's global set (index.ts:33-48): `global` self-ref,
/// `process.env = keyed data $env ?? {}`, `module.exports = null`,
/// `console.*` → logger callbacks. Nothing else — the sandbox surface.
fn arm_fork_globals<'js>(
    ctx: &Ctx<'js>,
    data: &Json,
    sink: &Arc<dyn LogSink>,
) -> Result<(), ExecFault> {
    let globals = ctx.globals();
    let arm = |globals: &rquickjs::Object<'js>| -> rquickjs::Result<()> {
        globals.set("global", globals.as_value().clone())?;

        // process.env = data.$env ?? {} (fork exec.ts:26,34).
        let process = rquickjs::Object::new(ctx.clone())?;
        let env = data.get("$env").cloned().unwrap_or_else(|| json!({}));
        process.set("env", marshal::json_to_js(ctx, &env)?)?;
        globals.set("process", process)?;

        // module.exports = null (fork exec.ts:35).
        let module = rquickjs::Object::new(ctx.clone())?;
        module.set("exports", Value::new_null(ctx.clone()))?;
        globals.set("module", module)?;

        // console.* = logger callbacks (fork exec.ts:37-48, unpackArgs shape).
        let console = rquickjs::Object::new(ctx.clone())?;
        for (name, level) in [
            ("log", ConsoleLevel::Log),
            ("info", ConsoleLevel::Info),
            ("warn", ConsoleLevel::Warn),
            ("error", ConsoleLevel::Error),
            ("trace", ConsoleLevel::Trace),
            ("debug", ConsoleLevel::Debug),
        ] {
            console.set(
                name,
                rquickjs::Function::new(ctx.clone(), {
                    let sink = Arc::clone(sink);
                    move |cb_ctx: Ctx<'js>, args: Rest<Value<'js>>| {
                        let rendered = marshal::unpack_log_args(marshal::console_args_to_json(
                            &cb_ctx, &args.0,
                        ));
                        sink.log(level, rendered);
                        rquickjs::Result::Ok(())
                    }
                })?,
            )?;
        }
        globals.set("console", console)?;
        Ok(())
    };
    arm(&globals).map_err(engine_fail)
}

fn engine_fail(err: rquickjs::Error) -> ExecFault {
    ExecFault::ScriptThrown {
        surface: ScriptError::new("Error", format!("exec environment setup failed: {err}")),
    }
}

/// Reads `module.exports` off the (possibly mangled) globals. A missing
/// module or export is the fork's non-callable-export outcome.
fn read_module_exports<'js>(ctx: &Ctx<'js>) -> Result<Value<'js>, ExecFault> {
    let not_callable = || ExecFault::ExportNotCallable {
        surface: ScriptError::new("TypeError", "module.exports is not a function"),
    };
    let globals = ctx.globals();
    let module: Value<'js> = globals.get("module").map_err(|_| not_callable())?;
    let module = module.as_object().ok_or_else(not_callable)?;
    module
        .get::<_, Value<'js>>("exports")
        .map_err(|_| not_callable())
}

/// Await semantics of the fork's eval (`promise: true`): a promise value is
/// driven to settlement, anything else passes through. [`Promise::finish`]
/// drains the quickjs job queue; a parked promise (queue empty, never
/// settling) rides the wall-clock backstop (promise_hang row).
fn drive_result<'js>(
    ctx: &Ctx<'js>,
    result: Value<'js>,
    deadline: &Deadline,
) -> Result<Value<'js>, ExecFault> {
    if result.type_of() != Type::Promise {
        return Ok(result);
    }
    let promise = Promise::from_value(result).map_err(engine_fail)?;

    loop {
        if deadline.surfaced() {
            deadline.arm();
            return Err(timeout_fault());
        }
        match promise.finish::<Value>() {
            Ok(value) => return Ok(value),
            // Rejected promise / failed job: the thrown value sits on the
            // context — classify it against the fork's catch shapes.
            Err(JsError::Exception) => {
                let thrown = ctx.catch();
                return Err(classify_thrown(ctx, &thrown, deadline));
            }
            // Parked: nothing left to run. The fork's ivm timeout still
            // applies to never-settling promises — the wall clock here is
            // the same OUTCOME by a different mechanism (promise_hang row).
            Err(JsError::WouldBlock) => {
                std::thread::sleep(PARKED_POLL);
            }
            Err(other) => {
                return Err(ExecFault::ScriptThrown {
                    surface: ScriptError::new("Error", format!("quickjs engine error: {other}")),
                });
            }
        }
    }
}

/// The fork's `JSON.stringify(result)` validation step (flows.ts:604) —
/// native in-context bytes on failure (circular refs, BigInt, ...).
fn validate_serializable<'js>(ctx: &Ctx<'js>, value: &Value<'js>) -> Result<(), JsError> {
    let json_global: rquickjs::Object = ctx.globals().get("JSON")?;
    let stringify: rquickjs::Function = json_global.get("stringify")?;
    stringify.call::<(_,), Value>((value.clone(),)).map(|_| ())
}

/// Maps an engine-phase error to the typed fault rows.
fn classify_phase_error(ctx: &Ctx<'_>, err: JsError, deadline: &Deadline) -> ExecFault {
    match err {
        JsError::Allocation => ExecFault::MemoryLimit {
            surface: ScriptError::new("InternalError", "out of memory"),
        },
        JsError::Exception => {
            let thrown = ctx.catch();
            classify_thrown(ctx, &thrown, deadline)
        }
        other => ExecFault::ScriptThrown {
            surface: ScriptError::new("Error", format!("quickjs engine error: {other}")),
        },
    }
}

/// Classifies a thrown JS value against the fork's catch classification
/// (flows.ts:613-633) plus the ledgered limit rows.
fn classify_thrown(ctx: &Ctx<'_>, thrown: &Value<'_>, deadline: &Deadline) -> ExecFault {
    // Engine-native limit surfaces first (uncatchable interrupt / OOM).
    if let Some((name, message)) = error_bytes(ctx, thrown) {
        if name == "InternalError" && message == "interrupted" {
            deadline.arm();
            return timeout_fault();
        }
        if name == "InternalError" && message == "out of memory" {
            return ExecFault::MemoryLimit {
                surface: ScriptError::new(name, message),
            };
        }
        return ExecFault::ScriptThrown {
            surface: ScriptError::new(name, message),
        };
    }

    // Fork classification (flows.ts:620-633): Error → {name, message} (stack
    // deleted), strings JSON-parse-else-raw, objects as-is, everything else
    // falls back to null.
    match thrown.type_of() {
        Type::String => {
            let raw = thrown
                .as_string()
                .expect("type checked")
                .to_string()
                .unwrap_or_default();
            ExecFault::ThrownValue {
                data: classify_string_throw(&raw),
            }
        }
        Type::Object | Type::Array => {
            let data = marshal::js_to_json(ctx, thrown).unwrap_or(Json::Null);
            ExecFault::ThrownValue { data }
        }
        Type::Int | Type::Float | Type::Bool => match marshal::js_to_json(ctx, thrown) {
            Ok(data) => ExecFault::ThrownValue { data },
            Err(_) => ExecFault::ThrownValue { data: Json::Null },
        },
        // Fork: `data = error ?? null`.
        _ => ExecFault::ThrownValue { data: Json::Null },
    }
}

fn timeout_fault() -> ExecFault {
    // Engine-native bytes (ledger: script_timeout row — the fork surfaces
    // 'Script execution timed out.').
    ExecFault::ScriptTimeout {
        surface: ScriptError::new("InternalError", "interrupted"),
    }
}

/// (name, message) when the thrown value is an `Error` instance.
fn error_bytes(ctx: &Ctx<'_>, thrown: &Value<'_>) -> Option<(String, String)> {
    let _ = ctx;
    if !thrown.is_error() {
        return None;
    }
    let obj = thrown.as_object()?;
    let name: String = obj.get("name").unwrap_or_else(|_| "Error".to_string());
    let message = match obj.get::<_, rquickjs::String>("message") {
        Ok(m) => m.to_string().unwrap_or_default(),
        Err(_) => String::new(),
    };
    Some((name, message))
}

/// Fork `isValidJSON` + `parseJSON` mirror for string throws (flows.ts:620-622
/// + packages/utils/shared/parse-json.ts): any parseable JSON document wins
///   (including scalar JSON), with the `__proto__` pollution guard.
fn classify_string_throw(raw: &str) -> Json {
    let parsed = if raw.contains("__proto__") {
        serde_json::from_str::<Json>(raw).map(strip_proto)
    } else {
        serde_json::from_str::<Json>(raw)
    };
    match parsed {
        Ok(json) => json,
        // Not JSON: the raw string rides as-is (fork `data = error`).
        Err(_) => Json::String(raw.to_string()),
    }
}

/// The `noproto` reviver mirror: `__proto__` keys are dropped.
fn strip_proto(value: Json) -> Json {
    match value {
        Json::Object(map) => Json::Object(
            map.into_iter()
                .filter(|(k, _)| k != "__proto__")
                .map(|(k, v)| (k, strip_proto(v)))
                .collect(),
        ),
        Json::Array(items) => Json::Array(items.into_iter().map(strip_proto).collect()),
        other => other,
    }
}

/// The marshal depth cap re-exported for the contract tests.
pub const MARSHAL_DEPTH: usize = MARSHAL_MAX_DEPTH;
