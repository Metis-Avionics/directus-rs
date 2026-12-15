//! The operation registry — the fork's flows op surface.
//!
//! Fork oracle: `/home/mint/directus/api/src/operations/*` — the 17 built-in
//! operation ids (mirrored verbatim below, `manager.ts:860-873` registers
//! them by directory). `exec` is the first natively-ported op
//! ([`ExecOperation`], doctrine Q7=B). Every other fork id is a
//! [`ValveOperation`]: calling it raises `DirectusError::NotImplemented` —
//! the rung-ladder valve
//! (`crates/core/src/error.rs:226-233`, AGENTS §5) — so unported ops route
//! loud instead of faking chain outcomes.
//!
//! Operation ids absent from the fork's registry do NOT get a valve: the
//! engine reports the fork's `unknown` outcome for them (flows.ts:567-571).

use async_trait::async_trait;
use directus_core::error::DirectusError;
use serde_json::Value as Json;
use std::sync::Arc;

use crate::engine::{FlowOperation, KeyedData, OperationContext};
use crate::error::OperationError;
use crate::exec::{self, ExecLimits, LogSink};

/// The fork's built-in operation ids (api/src/operations/*).
pub const FORK_OPERATION_TYPES: [&str; 17] = [
    "ai-image",
    "ai-text",
    "condition",
    "exec",
    "item-create",
    "item-delete",
    "item-read",
    "item-update",
    "json-web-token",
    "log",
    "mail",
    "notification",
    "request",
    "sleep",
    "throw-error",
    "transform",
    "trigger",
];

/// The exec op — the fork's ONLY JS operation, embedded natively on rquickjs
/// (doctrine Q7=B). Fork oracle: `api/src/operations/exec/index.ts`.
pub struct ExecOperation {
    limits: ExecLimits,
    sink: Arc<dyn LogSink>,
}

impl ExecOperation {
    /// Builds the exec operation with its limit set and log sink.
    pub fn new(limits: ExecLimits, sink: Arc<dyn LogSink>) -> Self {
        Self { limits, sink }
    }
}

#[async_trait]
impl FlowOperation for ExecOperation {
    fn op_type(&self) -> &'static str {
        "exec"
    }

    /// Fork handler shape: `options.code` is the script; `data` is the full
    /// keyed data handed to `module.exports(...)`; outcome maps returned
    /// value → resolve data, classified throw → reject.
    async fn execute(
        &self,
        options: Json,
        data: &KeyedData,
        context: &OperationContext,
    ) -> Result<Json, OperationError> {
        let code = options.get("code").cloned().unwrap_or(Json::Null);
        let Json::String(code) = code else {
            // FORK BYTE-PARITY (ivm Local<String> binding): the fork's
            // templated code option can only be a string here because a
            // non-string fails the same way (`context.eval` param binding).
            // A templated FULL-TAG replacement CAN produce a non-string
            // (objects ride as objects) — the fork surfaces the binding
            // error then too.
            return Err(OperationError::Fault {
                kind: "script_not_string".into(),
                message: "`code` must be a string".into(),
                data: crate::error::error_row("TypeError", "`code` must be a string"),
            });
        };
        // Fork: the handler's `env` rides the keyed `$env` (exec.ts:26) —
        // context.env is the same pick, kept for the non-chain seam.
        let _ = context;
        let keyed = Json::Object(data.clone());
        match exec::execute(code, keyed, self.limits, Arc::clone(&self.sink)).await {
            exec::ExecOutcome::Resolve(value) => Ok(value),
            exec::ExecOutcome::Reject(fault) => Err(OperationError::from_fault(fault)),
        }
    }
}

/// A fork-known but not-yet-ported op: the loud valve.
pub struct ValveOperation {
    op_type: &'static str,
}

impl ValveOperation {
    /// Declares a valve operation — routes loud to `NotImplemented` (the
    /// rung-ladder fallback for ops not yet ported natively).
    pub fn new(op_type: &'static str) -> Self {
        Self { op_type }
    }
}

#[async_trait]
impl FlowOperation for ValveOperation {
    fn op_type(&self) -> &'static str {
        self.op_type
    }

    /// NEVER a chain reject: the valve rides OUT of the engine so the caller
    /// routes to the next rung (ladder semantics, crates/core).
    async fn execute(
        &self,
        _options: Json,
        _data: &KeyedData,
        _context: &OperationContext,
    ) -> Result<Json, OperationError> {
        Err(OperationError::Valve(DirectusError::NotImplemented))
    }
}

/// The fork's 17-op registry: exec real, the other 16 loud valves.
pub fn builtin_operations(
    limits: ExecLimits,
    sink: Arc<dyn LogSink>,
) -> Vec<Arc<dyn FlowOperation>> {
    let exec_op: Arc<dyn FlowOperation> = Arc::new(ExecOperation::new(limits, sink));
    let mut ops: Vec<Arc<dyn FlowOperation>> = vec![exec_op];
    for op_type in FORK_OPERATION_TYPES {
        if op_type == "exec" {
            continue;
        }
        ops.push(Arc::new(ValveOperation::new(op_type)));
    }
    debug_assert_eq!(ops.len(), FORK_OPERATION_TYPES.len());
    ops
}
