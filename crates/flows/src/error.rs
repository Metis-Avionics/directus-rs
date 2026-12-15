//! Typed fault rows for the flows engine.
//!
//! Two families:
//!
//! * [`OperationError`] — chain-level failures (the reject data classification,
//!   exec faults). These become flow-chain `reject` outcomes with JSON data
//!   shaped exactly like the fork's error classification
//!   (`api/src/flows.ts:613-633`).
//! * The rung-ladder valve (`DirectusError::NotImplemented`) is NOT here by
//!   design: it is returned as the real `crates/core` error so callers route
//!   loud instead of folding it into a reject.
//!
//! ## The divergence rule (doctrine, binding)
//!
//! Engine-native surfaces (syntax errors, out-of-memory, interrupts, stack
//! formats) carry the REAL engine bytes — never rewritten to look like
//! isolated-vm/V8. Surfaces the Rust side owns outright (env-knob validation,
//! non-callable export, script-size cap) emit fork bytes where the fork has
//! the row, marked BYTE-PARITY in `CONTRACT.toml [exec.divergences]`, and fork
//! bytes that do not exist (script size) are marked as our additions.

use directus_core::error::DirectusError;
use serde_json::{Value, json};

/// The {name, message} reject row (fork Error-shape) helper used by ops.
pub fn error_row(name: &str, message: &str) -> Value {
    ScriptError::new(name, message).to_value()
}

/// The JSON shape of a rejected script fault crossing the chain ({name, message}).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptError {
    pub name: String,
    pub message: String,
}

impl ScriptError {
    pub fn new(name: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            message: message.into(),
        }
    }

    /// The reject-data value crossing the chain ({name, message}).
    pub fn to_value(&self) -> Value {
        json!({ "name": self.name, "message": self.message })
    }
}

/// Typed exec faults. `to_reject_value` is the JSON surface handed to the op
/// chain (fork-parity where the fork owns the row; ledgered divergence
/// otherwise — see `CONTRACT.toml [exec.divergences]`).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum ExecFault {
    /// Script exceeded its deadline. Fork byte: `Script execution timed out.`
    /// (isolated-vm `run_with_timeout.h:166`). Our engine-native surface is
    /// quickjs's uncatchable `InternalError: interrupted` — carried in
    /// `surface` so the reject keeps the REAL bytes, per the ledger row.
    ScriptTimeout { surface: ScriptError },
    /// Script hit the memory bar. Fork byte: `Array buffer allocation failed`
    /// (V8 allocator). Ours: quickjs `InternalError: out of memory`.
    MemoryLimit { surface: ScriptError },
    /// QuickJS parse/eval failure (`import statement`, syntax errors, ...).
    /// Native-passthrough bytes — the fork's V8/ivm frames diverge per
    /// [exec.divergences] `syntax_bytes`.
    Syntax { surface: ScriptError },
    /// The export was not callable. Fork byte (`module.exports is not a
    /// function`) reproduced BYTE-PARITY at this Rust-owned surface (ledger
    /// row `export_not_callable`).
    ExportNotCallable { surface: ScriptError },
    /// The setup or call phase threw a native script error (reference errors,
    /// explicit `throw`...). Passthrough bytes.
    ScriptThrown { surface: ScriptError },
    /// The call phase threw a non-Error value. The fork classifies string
    /// throws as JSON when parseable else the raw string; objects pass as-is
    /// (flows.ts:613-633). Mirrored 1:1.
    ThrownValue { data: Value },
    /// JSON.stringify validation of the result failed in-context (circular
    /// refs, BigInt...). Native-passthrough bytes — the fork runs the exact
    /// same validation (flows.ts:604).
    ResultNotSerializable { surface: ScriptError },
    /// The result marshal exceeded [`crate::exec::MARSHAL_MAX_DEPTH`]. Fork
    /// has no guard (it would overflow the engine stack instead) — recorded
    /// in [exec.divergences] `depth_guard`.
    MarshalDepth,
    /// The script exceeds the size cap. FORK-ABSENT guard (ours only):
    /// message carries our knob name and the measured sizes. Ledger row
    /// `script_size`.
    ScriptTooLarge { size: usize, cap: usize },
    /// `FLOWS_RUN_SCRIPT_MAX_MEMORY` was not a number. FORK BYTE-PARITY:
    /// "`memoryLimit` must be a number" (ivm ReadOption<double> →
    /// ParamIncorrect("a number")).
    EnvMemoryNotANumber { value: Value },
    /// `FLOWS_RUN_SCRIPT_MAX_MEMORY` < 8. FORK BYTE-PARITY: "`memoryLimit`
    /// must be at least 8" (isolate_handle.cc:86).
    EnvMemoryTooSmall { value: Value },
    /// `FLOWS_RUN_SCRIPT_TIMEOUT` was not an int32. FORK BYTE-PARITY:
    /// "`timeout` must be a 32-bit number" (ivm ReadOption<int32_t>).
    EnvTimeoutNotInt32 { value: Value },
}

impl std::fmt::Display for ExecFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "exec fault ({}): {}",
            self.kind(),
            self.surface_message()
        )
    }
}

impl std::error::Error for ExecFault {}

impl ExecFault {
    /// The human surface (our bytes; contract rows carry the fork refs).
    fn surface_message(&self) -> String {
        match self {
            Self::ScriptTimeout { surface }
            | Self::MemoryLimit { surface }
            | Self::Syntax { surface }
            | Self::ExportNotCallable { surface }
            | Self::ScriptThrown { surface }
            | Self::ResultNotSerializable { surface } => surface.message.clone(),
            Self::ThrownValue { data } => data.to_string(),
            Self::MarshalDepth => "marshal depth".into(),
            Self::ScriptTooLarge { size, cap } => {
                format!("script size {size} bytes exceeds the flows script size cap of {cap} bytes")
            }
            Self::EnvMemoryNotANumber { .. } => "`memoryLimit` must be a number".into(),
            Self::EnvMemoryTooSmall { .. } => "`memoryLimit` must be at least 8".into(),
            Self::EnvTimeoutNotInt32 { .. } => "`timeout` must be a 32-bit number".into(),
        }
    }

    /// The JSON reject data crossing the chain.
    pub fn to_reject_value(&self) -> Value {
        match self {
            Self::ScriptTimeout { surface }
            | Self::MemoryLimit { surface }
            | Self::Syntax { surface }
            | Self::ExportNotCallable { surface }
            | Self::ScriptThrown { surface }
            | Self::ResultNotSerializable { surface } => surface.to_value(),
            Self::ThrownValue { data } => data.clone(),
            Self::MarshalDepth => ScriptError::new(
                "Error",
                "script result nesting exceeds the flows marshal depth guard",
            )
            .to_value(),
            Self::ScriptTooLarge { size, cap } => ScriptError::new(
                "Error",
                format!(
                    "script size {size} bytes exceeds the flows script size cap of {cap} bytes"
                ),
            )
            .to_value(),
            Self::EnvMemoryNotANumber { .. } => {
                // FORK BYTE-PARITY (ivm ParamIncorrect surface).
                ScriptError::new("TypeError", "`memoryLimit` must be a number").to_value()
            }
            Self::EnvMemoryTooSmall { .. } => {
                // FORK BYTE-PARITY (ivm isolate_handle.cc:86).
                ScriptError::new("TypeError", "`memoryLimit` must be at least 8").to_value()
            }
            Self::EnvTimeoutNotInt32 { .. } => {
                // FORK BYTE-PARITY (ivm ReadOption<int32_t>).
                ScriptError::new("TypeError", "`timeout` must be a 32-bit number").to_value()
            }
        }
    }

    /// Machine-facing classification for tests/logs (short snake_case).
    pub fn kind(&self) -> &'static str {
        match self {
            Self::ScriptTimeout { .. } => "script_timeout",
            Self::MemoryLimit { .. } => "memory_limit",
            Self::Syntax { .. } => "syntax",
            Self::ExportNotCallable { .. } => "export_not_callable",
            Self::ScriptThrown { .. } => "script_thrown",
            Self::ThrownValue { .. } => "thrown_value",
            Self::ResultNotSerializable { .. } => "result_not_serializable",
            Self::MarshalDepth => "marshal_depth",
            Self::ScriptTooLarge { .. } => "script_too_large",
            Self::EnvMemoryNotANumber { .. } => "env_memory_not_a_number",
            Self::EnvMemoryTooSmall { .. } => "env_memory_too_small",
            Self::EnvTimeoutNotInt32 { .. } => "env_timeout_not_int32",
        }
    }
}

/// The typed error raised by operation executions at the dispatch boundary.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum OperationError {
    /// A fault raised inside an operation execution (exec faults today);
    /// the engine folds this into a chain `reject` outcome.
    #[error("flow operation fault ({kind}): {message}")]
    Fault {
        kind: String,
        message: String,
        /// The JSON reject data crossing the chain.
        data: Value,
    },
    /// A plain string thrown/raised by an operation: JSON-parsed when valid
    /// JSON, raw otherwise (fork flows.ts:620-622 mirror).
    #[error("flow operation raised a string")]
    FaultString { data: Value },
    /// The rung-ladder valve carried out of op execution
    /// (`DirectusError::NotImplemented`) — never folds into a chain reject;
    /// the engine routes it OUT so the caller climbs the ladder.
    #[error(transparent)]
    Valve(#[from] DirectusError),
}

impl OperationError {
    /// True when this error is the migration valve (routes the ladder).
    pub fn is_valve(&self) -> bool {
        matches!(self, Self::Valve(_))
    }
}

impl OperationError {
    pub fn from_fault(fault: ExecFault) -> Self {
        Self::Fault {
            kind: fault.kind().into(),
            message: fault.surface_message(),
            data: fault.to_reject_value(),
        }
    }

    /// The reject data crossing the chain.
    pub fn to_reject_value(&self) -> Value {
        match self {
            Self::Fault { data, .. } => data.clone(),
            Self::FaultString { data } => data.clone(),
            // The valve never converts into reject data — the routes-loud
            // caller handles it before any chain outcome exists.
            Self::Valve(_) => Value::Null,
        }
    }
}
