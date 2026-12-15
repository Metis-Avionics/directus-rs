//! The `trigger` op (fork `api/src/operations/trigger/index.ts`) riding the
//! SUBSTRATE SEAM: a new-flow trigger dispatches as SEALED envelope(s) on the
//! daf-messaging `flow.<name>` lane (the worker-topic taxonomy's pinned
//! mapping for the fork's `operationFlowHandlers`).
//!
//! Fork behavior, byte-faithful where the surface allows:
//! * the payload rides `optionToObject(payload) ?? null` (strings parse,
//!   other values pass, null/absent → null);
//! * an ARRAY payload with `iterationMode: 'serial' | 'batch' | 'parallel'`
//!   (default parallel) fans out one envelope per payload entry — batch
//!   slices sizes of `batchSize ?? 10`;
//! * the fork AWaits `flowManager.runOperationFlow` and returns the inner
//!   runs' results; the substrate dispatch is fire-and-LANE — the resolve
//!   data carries `null` per dispatched payload (the fork's own
//!   no-`return:`-projection shape, and its exact unknown-flow-id shape: fork
//!   `runOperationFlow` warns "Couldn't find operation triggered flow with id
//!   ..." and returns null). The results divergence is the ledger row
//!   `trigger_results`;
//! * a target flow name that fails the lane grammar covers the fork's
//!   not-found surface the same way: warn + resolve null (a flow id the
//!   grammar rejects cannot exist — the fork's not-found outcome never
//!   rejects).

use async_trait::async_trait;
use serde_json::{Map, Value as Json};
use std::sync::Arc;

use crate::engine::{FlowOperation, KeyedData, OperationContext};
use crate::error::OperationError;

use crate::ops::utils;

/// The failure classes a trigger lane reports. EVERY class resolves with the
/// fork's warn+null outcome (the fork's trigger never rejects on a missing
/// flow); the lane failure drives the warn reason.
#[derive(Debug, Clone, PartialEq)]
pub enum TriggerLaneFailure {
    /// The lane is unwired (warn + resolve null — the fork's not-found shape).
    Unwired,
    /// The flow name failed the lane grammar (covers the fork not-found).
    Grammar {
        /// The rejected name, quoted for the operator (daf-messaging's
        /// TopicError wording).
        reason: String,
    },
    /// A substrate dispatch failure (sealed / serialized) — warn + resolve
    /// null is the fork's observable shape for a run that never started.
    Dispatch {
        /// The reason (message bytes are the lane's own).
        reason: String,
    },
}

impl TriggerLaneFailure {
    /// The warn log line (fork's wording shape).
    pub fn warn_reason(&self) -> String {
        match self {
            Self::Unwired => "trigger lane is not wired".to_string(),
            Self::Grammar { reason } => reason.clone(),
            Self::Dispatch { reason } => reason.clone(),
        }
    }
}

/// The async trigger lane seam (the `flow.<name>` producer).
#[async_trait]
pub trait TriggerLane: Send + Sync {
    /// Dispatch ONE payload to a target flow. The batch/parallel fan-out is
    /// the OP's walk (each entry = one envelope, one dedupe key).
    ///
    /// # Errors
    /// [`TriggerLaneFailure`] on grammar/dispatch failures.
    async fn dispatch(
        &self,
        flow: &str,
        payload: &Json,
        iteration_mode: Option<&str>,
        batch_size: Option<u64>,
    ) -> Result<(), TriggerLaneFailure>;
}

/// The `trigger` op over a lane seam.
pub struct TriggerOperation {
    lane: Arc<dyn TriggerLane>,
}

impl TriggerOperation {
    /// Builds the trigger op over the lane seam.
    pub fn new(lane: Arc<dyn TriggerLane>) -> Self {
        Self { lane }
    }
}

#[async_trait]
impl FlowOperation for TriggerOperation {
    fn op_type(&self) -> &'static str {
        "trigger"
    }

    async fn execute(
        &self,
        options: Json,
        _data: &KeyedData,
        _context: &OperationContext,
    ) -> Result<Json, OperationError> {
        let flow_name = options
            .get("flow")
            .map(utils::js_string)
            .unwrap_or_else(|| "undefined".to_string());
        // fork: `const payloadObject = optionToObject(payload) ?? null`.
        let payload_object = options
            .get("payload")
            .map(utils::option_to_object)
            .unwrap_or(Json::Null);
        let payload_object = if payload_object.is_null() {
            Json::Null
        } else {
            payload_object
        };
        let iteration_mode = options.get("iterationMode").and_then(Json::as_str);
        let batch_size = options.get("batchSize").and_then(Json::as_u64);
        // One ENVELOPE per payload entry (the fork's per-run calls; the
        // substrate seals each entry under its own Inbox dedupe key). The
        // iterationMode shapes the fork's WAITING only (serial awaits each
        // run, batch groups batchSize ?? 10, parallel/absent runs all at
        // once) — envelope-wise every mode dispatches every entry.
        let payloads: Vec<Json> = match &payload_object {
            Json::Array(payloads) => payloads.clone(),
            scalar => vec![scalar.clone()],
        };
        let mut results: Vec<Json> = Vec::with_capacity(payloads.len());
        for payload in &payloads {
            match self
                .lane
                .dispatch(&flow_name, payload, iteration_mode, batch_size)
                .await
            {
                Ok(()) => results.push(Json::Null),
                Err(failure) => {
                    tracing::warn!(
                        "Couldn't find operation triggered flow with id \"{}\" ({})",
                        flow_name,
                        failure.warn_reason()
                    );
                    results.push(Json::Null);
                }
            }
        }
        // fork: a NON-array payload returns the single run's result — the
        // resolve data stays null per dispatched payload (`optionToObject(payload)
        // ?? null` non-array → the scalar run).
        if !payload_object.is_array() {
            return Ok(results.into_iter().next().unwrap_or(Json::Null));
        }
        Ok(Json::Array(results))
    }
}

/// The envelope body record the lane seals (a `flow.<name>` consumer
/// reconstructs the fork's run call from it: flow id + payload + the fork's
/// run options, minus the fork's synchronous result).
pub fn trigger_body(
    flow: &str,
    payload: &Json,
    iteration_mode: Option<&str>,
    batch_size: Option<u64>,
) -> Json {
    let mut body = Map::new();
    body.insert("flow".into(), Json::String(flow.to_string()));
    body.insert("payload".into(), payload.clone());
    if let Some(mode) = iteration_mode {
        body.insert("iterationMode".into(), Json::String(mode.to_string()));
    }
    if let Some(size) = batch_size {
        body.insert("batchSize".into(), Json::from(size));
    }
    Json::Object(body)
}
