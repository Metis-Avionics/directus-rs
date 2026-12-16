//! The flows chain engine — the fork's `FlowManager` execution seam.
//!
//! Fork oracle: `/home/mint/directus/api/src/flows.ts` (`executeFlow` /
//! `executeOperation`). Contract:
//!
//! * keyed data: `$trigger`/`$last` seeded with the trigger payload,
//!   `$accountability` from the context, `$env` from the allow-list pick
//!   (flows.ts:59-62, 460-465);
//! * per-op: options template through [`options::apply_options_data`],
//!   the handler runs, and the outcome is `resolve` (successor =
//!   `operation.resolve`), `reject` (successor = `operation.reject`, data =
//!   the classified throw), or `unknown` (op type absent from the registry —
//!   flows.ts:567-571);
//! * each op writes `keyedData[op.key]` + `keyedData.$last` (flows.ts:482-484);
//! * activity rows when `flow.accountability !== null`, revisions when
//!   `'all'` (flows.ts:490-531) — typed [`FlowAudit`] hooks, DB wiring lands
//!   with the api rung;
//! * `error_on_reject` (manual/webhook async-unset + event/filter triggers)
//!   surfaces `keyedData.$last` (flows.ts:533-544);
//! * `return: '$all'` → the full keyed data, `return: <path>` → that path,
//!   else `None` (flows.ts:546-552).
//!
//! The rung-ladder valve: fork-known-but-unported ops raise
//! `DirectusError::NotImplemented` OUT of the engine — never folded into a
//! chain `reject`, which would fake a handled outcome (AGENTS §5).

use async_trait::async_trait;
use directus_core::error::DirectusError;
use serde_json::Value as Json;
use std::collections::HashMap;
use std::sync::Arc;

use crate::audit;
use crate::error::{self, OperationError};
use crate::ops;
use crate::options;

/// The fork's keyed-data keys (api/src/flows.ts:59-62).
/// The fork's `$trigger` key — the flow's originating event payload.
pub const TRIGGER_KEY: &str = "$trigger";
/// The fork's accountability key in `KeyedData` (set per op execution).
pub const ACCOUNTABILITY_KEY: &str = "$accountability";
/// The fork's `$last` key — output of the previous op in the chain.
pub const LAST_KEY: &str = "$last";
/// The fork's `$env` key — allow-listed operation environment.
pub const ENV_KEY: &str = "$env";

/// Fork REDACTED_OPERATIONS (api/src/flows.ts:65): option data is redacted
/// before these ops dispatch. Recorded seam — the redactObject port lands
/// with the audit/DB wiring (CONTRACT.toml `[flow_chain]` `audit`); nothing is
/// redacted silently in the meantime.
/// Operations whose keyed data is redacted from activity log output
/// (the fork's `log`/`ai-text`/`ai-image` ops carry unredactable payloads).
pub const REDACTED_OPERATION_TYPES: [&str; 3] = ["log", "ai-text", "ai-image"];

/// The keyed data object crossing the op chain (insertion-ordered).
/// The fork's keyed-data shape flowing between operations.
pub type KeyedData = serde_json::Map<String, Json>;

/// Operation descriptor inside a chain (fork `Operation` / constructFlowTree
/// shape — arena indices instead of nested references to keep cycles legal).
#[derive(Debug, Clone)]
/// A single node in a flow operation chain.
pub struct OperationNode {
    /// The fork Operation id (revisions `steps[].operation`).
    /// The fork-registered operation/node id.
    pub id: String,
    /// The operation type (`exec`, `log`, ...) — the registry key.
    /// The fork-registered op type string.
    pub op_type: String,
    /// The stable write-back key of the op's result data.
    /// The op's keyed key in the chain.
    pub key: String,
    /// Raw options (templated against keyed data at dispatch).
    /// Resolved execution options.
    /// Trigger options.
    pub options: Json,
    /// resolve branch successor (arena index).
    /// Index of the resolve-successor node.
    pub resolve: Option<usize>,
    /// reject branch successor (arena index).
    /// Index of the reject-successor node.
    pub reject: Option<usize>,
}

/// A loaded flow: fork `Flow` + `constructFlowTree` (operations arena).
#[derive(Debug, Clone)]
/// A flow definition: trigger, accountability, and the operation chain.
pub struct FlowDefinition {
    /// The fork-registered flow id.
    pub id: String,
    /// `event` (filter/action) | `schedule` | `operation` | `webhook` | `manual`.
    /// The trigger event name.
    pub trigger: String,
    /// Trigger options (`async`, `error_on_reject`, `return`, ...).
    pub options: Json,
    /// `null` | `"all"` — the fork's accountability gate for activity rows.
    /// Accountability class when set.
    pub accountability: Option<String>,
    /// The entry chain node.
    /// Index of the first operation node.
    pub operation: Option<usize>,
    /// All nodes of the flow (successor indices point in here).
    /// The operation chain.
    pub nodes: Vec<OperationNode>,
}

/// Caller-side context for a flow run / op dispatch (fork handler context:
/// `env`, `data`, `accountability`, `flow` — services/database/getSchema are
/// api-rung seams, not engine state).
#[derive(Debug, Clone, Default)]
/// The fork's per-execution context (env allow-list, accountability, flow id).
pub struct OperationContext {
    /// The `FLOWS_ENV_ALLOW_LIST` pick (flows.ts:93) — the `$env` scope.
    /// Allow-listed environment for the execution.
    pub env: Json,
    /// The caller accountability (surfaced as keyed `$accountability`).
    /// Accountability payload (fork sets per-execution).
    pub accountability: Option<Json>,
    /// The running flow's id (the fork sets `context['flow'] ??= flow` —
    /// ops read `flow.id`, e.g. the mail limiter's per-flow bucket).
    pub flow_id: Option<String>,
}

/// Chain outcome statuses (fork `executeOperation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpStatus {
    /// Success — flow continues to the resolved successor.
    Resolve,
    /// Rejection — flow routes to `reject` (throws keyedData[$last]).
    Reject,
    /// Unknown — successor lookup yields null.
    Unknown,
}

/// One dispatch result (fork executeOperation return shape; successor
/// routing stays in the walker).
#[derive(Debug, Clone, PartialEq)]
pub struct OperationOutcome {
    /// The dispatch outcome status.
    pub status: OpStatus,
    /// Keyed data after the op.
    pub data: Json,
    /// Options the op ran with.
    pub options: Json,
}

/// One recorded step (fork `steps[]` — revisions payload shape).
#[derive(Debug, Clone)]
pub struct FlowStep {
    /// The op id executed in this step.
    pub operation: String,
    /// The op's keyed key in the chain.
    pub key: String,
    /// The op's terminal status.
    pub status: OpStatus,
    /// Options the step was executed with.
    pub options: Json,
}

/// A finished flow run.
#[derive(Debug, Clone)]
pub struct FlowRun {
    /// The flow this run belongs to.
    pub flow_id: String,
    /// The fork's `lastOperationStatus`.
    pub last_status: OpStatus,
    /// Accumulated keyed data across the chain.
    pub keyed_data: KeyedData,
    /// Steps in execution order.
    pub steps: Vec<FlowStep>,
}

/// The walk's terminal: a run, or the `throw keyedData[$last]` gate.
#[derive(Debug)]
pub enum FlowRunResult {
    /// The walk completed (any op statuses).
    Run(FlowRun),
    /// The `error_on_reject` / event-filter gate (fork flows.ts:539,543):
    /// `keyedData[$last]` rides unmodified, like the fork's throw.
    Rejected(FlowRejection),
}

/// The `throw keyedData[$last]` payload carrier.
#[derive(Debug, Clone)]
pub struct FlowRejection {
    /// The rejection payload (keyedData[$last] verbatim).
    pub payload: Json,
}

/// How the walk failed loud — the valve routes the ladder.
#[derive(Debug, Clone)]
pub enum FlowWalkError {
    /// A fork-known-but-unported op (or unwired store seam):
    /// `DirectusError::NotImplemented` rides to the caller (rung ladder).
    Valve(DirectusError),
    /// A malformed flow tree (op index out of range).
    MalformedFlow {
        /// The offending flow.
        flow_id: String,
        /// Why the structure was rejected.
        reason: String,
    },
    /// An audit write failed — the fork's `createOne` throw class rides OUT
    /// of executeFlow.
    Audit(DirectusError),
}

/// Audit hooks — the fork's ActivityService/RevisionsService rows
/// (flows.ts:490-531), typed so the api rung wires the DB side. The engine
/// calls them exactly at the fork's gate conditions.
#[async_trait]
pub trait FlowAudit: Send + Sync {
    /// `ActivityService.createOne` — Action RUN on directus_flows. The fork
    /// propagates failures OUT of executeFlow — hooks report loud.
    ///
    /// # Errors
    /// The audit store's own failure class.
    async fn record_activity(
        &self,
        _event: &FlowRun,
        _context: &OperationContext,
    ) -> Result<(), DirectusError> {
        Ok(())
    }
    /// `RevisionsService.createOne` — only when accountability === 'all'.
    ///
    /// # Errors
    /// The audit store's own failure class.
    async fn record_revision(
        &self,
        _event: &FlowRun,
        _context: &OperationContext,
    ) -> Result<(), DirectusError> {
        Ok(())
    }
}

/// Default no-op audit (engine-only runs: tests, dry paths).
pub struct NullFlowAudit;

#[async_trait]
impl FlowAudit for NullFlowAudit {}

/// One flow operation. Exec is the first real impl; the remaining fork ops
/// are [`ops::ValveOperation`]s.
#[async_trait]
pub trait FlowOperation: Send + Sync {
    /// The registry id (fork operation type).
    fn op_type(&self) -> &'static str;

    /// Execute one operation with its (fork-templated) options.
    /// `Err(OperationError)` folds into a chain `reject` with
    /// [`error::OperationError::to_reject_value`] data — exactly the fork's
    /// catch classification.
    async fn execute(
        &self,
        options: Json,
        data: &KeyedData,
        context: &OperationContext,
    ) -> Result<Json, error::OperationError>;
}

/// The dispatch engine. `execute_operation` is the mandated seam
/// (`op_type`, keyed-data payload, context); the options-carrying variant is
/// the fork's actual dispatch shape (options live on the flow's Operation
/// node and template inside `executeOperation`, flows.ts:587-601).
#[async_trait]
pub trait FlowEngine: Send + Sync {
    /// Dispatch by registry id with EMPTY options (direct registry calls).
    async fn execute_operation(
        &self,
        op_type: &str,
        payload: &KeyedData,
        context: &OperationContext,
    ) -> Result<OperationOutcome, DirectusError>;

    /// Dispatch with the operation's raw options — templated against the
    /// payload first, mirroring fork option placement (flows.ts:587-593).
    async fn execute_operation_with_options(
        &self,
        op_type: &str,
        options: &Json,
        payload: &KeyedData,
        context: &OperationContext,
    ) -> Result<OperationOutcome, DirectusError>;
}

/// Initial keyed data (fork flows.ts:460-465).
pub fn seed_keyed_data(data: Json, context: &OperationContext) -> KeyedData {
    let mut keyed = KeyedData::new();
    keyed.insert(TRIGGER_KEY.to_string(), data.clone());
    keyed.insert(LAST_KEY.to_string(), data);
    keyed.insert(
        ACCOUNTABILITY_KEY.to_string(),
        context.accountability.clone().unwrap_or(Json::Null),
    );
    keyed.insert(ENV_KEY.to_string(), context.env.clone());
    keyed
}

/// Runs one flow chain — the fork's `executeFlow` (flows.ts:456-553) with
/// the arena walk and audit gates.
///
/// * `FlowRunResult::Run` — the walk completed (any op statuses);
/// * `FlowRunResult::Rejected` — the `error_on_reject`/event-filter gate
///   fired: `keyedData[$last]` rides verbatim;
/// * `Err(FlowWalkError::Valve)` — a fork-known-but-unported op routes loud
///   (ladder); never folded into a rejection.
pub async fn run_flow(
    engine: &dyn FlowEngine,
    audit: Option<&dyn FlowAudit>,
    flow: &FlowDefinition,
    data: Json,
    context: &OperationContext,
) -> Result<FlowRunResult, FlowWalkError> {
    let mut keyed = seed_keyed_data(data, context);
    let mut next = flow.operation;
    let mut last_status = OpStatus::Unknown; // fork: 'unknown'
    let mut steps: Vec<FlowStep> = Vec::new();

    while let Some(index) = next {
        let node = flow
            .nodes
            .get(index)
            .ok_or_else(|| FlowWalkError::MalformedFlow {
                flow_id: flow.id.clone(),
                reason: format!("op index {index} out of range — malformed flow tree"),
            })?;

        // Fork executeOperation body (flows.ts:555-635); successor routing
        // branches on the outcome status (op.resolve / op.reject / null).
        let outcome = match engine
            .execute_operation_with_options(&node.op_type, &node.options, &keyed, context)
            .await
        {
            Ok(outcome) => outcome,
            // The valve: route loud to the ladder (AGENTS §5).
            Err(err) => return Err(FlowWalkError::Valve(err)),
        };

        let successor = match outcome.status {
            OpStatus::Resolve => node.resolve,
            OpStatus::Reject => node.reject,
            // Fork flows.ts:570: successor null.
            OpStatus::Unknown => None,
        };

        keyed.insert(node.key.clone(), outcome.data);
        keyed.insert(
            LAST_KEY.to_string(),
            keyed.get(&node.key).cloned().unwrap_or(Json::Null),
        );
        last_status = outcome.status;
        steps.push(FlowStep {
            operation: node.id.clone(),
            key: node.key.clone(),
            status: outcome.status,
            options: outcome.options,
        });

        next = successor;
    }

    let run = FlowRun {
        flow_id: flow.id.clone(),
        last_status,
        keyed_data: keyed,
        steps,
    };

    // Fork gate (flows.ts:490): accountability !== null → activity (+ revisions
    // when 'all'); createOne failures THROW out of the fork's executeFlow.
    if let (Some(audit), true) = (audit, flow.accountability.is_some()) {
        audit
            .record_activity(&run, context)
            .await
            .map_err(FlowWalkError::Audit)?;
        if flow.accountability.as_deref() == Some("all") {
            audit
                .record_revision(&run, context)
                .await
                .map_err(FlowWalkError::Audit)?;
        }
    }

    // Fork gate (flows.ts:533-544): error_on_reject for manual/webhook with
    // async unset + event-filter triggers surface keyedData[$last].
    if last_status == OpStatus::Reject {
        let manual_or_webhook = matches!(flow.trigger.as_str(), "manual" | "webhook")
            && flow.options.get("async").and_then(Json::as_bool) != Some(true)
            && flow.options.get("error_on_reject").and_then(Json::as_bool) == Some(true);
        let event_filter = flow.trigger == "event"
            && flow.options.get("type").and_then(Json::as_str) == Some("filter");
        if manual_or_webhook || event_filter {
            let payload = run.keyed_data.get(LAST_KEY).cloned().unwrap_or(Json::Null);
            return Ok(FlowRunResult::Rejected(FlowRejection { payload }));
        }
    }

    Ok(FlowRunResult::Run(run))
}

/// The `return:` projection (fork flows.ts:546-552): `$all` → the full keyed
/// data; a path → `get(keyedData, path)`; absent → `None`.
pub fn flow_return(flow: &FlowDefinition, run: &FlowRun) -> Option<Json> {
    let ret = flow.options.get("return").and_then(Json::as_str)?;
    if ret == "$all" {
        return Some(Json::Object(run.keyed_data.clone()));
    }
    let scoped = Json::Object(run.keyed_data.clone());
    options::get(&scoped, ret)
}

/// The `keyedData[$last]` reading used when surfacing rejections.
pub fn rejection_payload(run: &FlowRun) -> Json {
    run.keyed_data.get(LAST_KEY).cloned().unwrap_or(Json::Null)
}

/// The built-in engine: the fork's 17 op types — the ported ops real over
/// the surface seams, the remaining seam ids the valve entries ([`ops`]).
pub struct BuiltinFlowEngine {
    operations: HashMap<String, Arc<dyn FlowOperation>>,
    audit: Arc<dyn FlowAudit>,
}

impl BuiltinFlowEngine {
    /// The fork registry under the fork-default surface (exec defaults,
    /// unwired lane seams, the no-op audit).
    pub fn fork_default() -> Self {
        Self::with_ops(ops::OpsSurface::default(), None)
    }

    /// Registry with the caller's exec surface (limits/sink/audit) — the
    /// fork's env knobs arrive parsed from the api rung.
    pub fn with_surface(
        limits: crate::exec::ExecLimits,
        sink: Arc<dyn crate::exec::LogSink>,
        audit: Option<Arc<dyn FlowAudit>>,
    ) -> Self {
        Self::with_ops(ops::OpsSurface::exec_only(limits, sink), audit)
    }

    /// Registry over the full op surface (the ported ops' seams) + audit.
    pub fn with_ops(surface: ops::OpsSurface, audit: Option<Arc<dyn FlowAudit>>) -> Self {
        let mut operations: HashMap<String, Arc<dyn FlowOperation>> = HashMap::new();
        for op in ops::builtin_operations(&surface) {
            operations.insert(op.op_type().to_string(), op);
        }
        Self {
            operations,
            audit: audit.unwrap_or_else(|| Arc::new(NullFlowAudit)),
        }
    }

    /// The registry lookup (fork `this.operations.has/get`).
    pub fn operation(&self, op_type: &str) -> Option<&Arc<dyn FlowOperation>> {
        self.operations.get(op_type)
    }

    /// Registry ids present (the fork's 17 + anything custom-registered).
    pub fn registered(&self) -> impl Iterator<Item = &str> {
        self.operations.keys().map(String::as_str)
    }

    async fn dispatch(
        &self,
        op_type: &str,
        options: Json,
        payload: &KeyedData,
        context: &OperationContext,
    ) -> Result<OperationOutcome, DirectusError> {
        let Some(handler) = self.operations.get(op_type) else {
            // Fork flows.ts:567-571: warn + unknown outcome.
            tracing::warn!("Couldn't find operation {op_type}");
            return Ok(OperationOutcome {
                status: OpStatus::Unknown,
                data: Json::Null,
                options: Json::Null,
            });
        };

        // Fork: options templated BEFORE dispatch (flows.ts:590), through
        // the REDACTED_OPERATIONS optionData pass for log/ai-text/ai-image
        // (flow-secret redaction — the audit module's redact port; for the
        // log op the pass redacts keyed-data VALUES the options interpolate).
        match handler.execute(options.clone(), payload, context).await {
            // Fork flows.ts:612: `data: result ?? null`.
            Ok(data) => Ok(OperationOutcome {
                status: OpStatus::Resolve,
                data,
                options,
            }),
            Err(err) => match err {
                // The valve rides OUT — the caller routes the ladder.
                OperationError::Valve(valve) => Err(valve),
                other => Ok(OperationOutcome {
                    status: OpStatus::Reject,
                    data: other.to_reject_value(),
                    options,
                }),
            },
        }
    }
}

impl Default for BuiltinFlowEngine {
    fn default() -> Self {
        Self::fork_default()
    }
}

#[async_trait]
impl FlowEngine for BuiltinFlowEngine {
    async fn execute_operation(
        &self,
        op_type: &str,
        payload: &KeyedData,
        context: &OperationContext,
    ) -> Result<OperationOutcome, DirectusError> {
        self.dispatch(
            op_type,
            Json::Object(serde_json::Map::new()),
            payload,
            context,
        )
        .await
    }

    async fn execute_operation_with_options(
        &self,
        op_type: &str,
        options: &Json,
        payload: &KeyedData,
        context: &OperationContext,
    ) -> Result<OperationOutcome, DirectusError> {
        // Fork flows.ts:568-571: REDACTED_OPERATIONS template against the
        // flow-secret-redacted keyed data (log/ai-text/ai-image carry
        // unredactable payloads — the option values render the redacted
        // text, never the secrets).
        let option_data = if REDACTED_OPERATION_TYPES.contains(&op_type) {
            // Fork flows.ts:568-571: keys FLOW_SECRET_KEYS only.
            audit::redact_object(&Json::Object(payload.clone()), audit::FLOW_SECRET_KEYS, &[])
        } else {
            Json::Object(payload.clone())
        };
        let templated = options::apply_options_data(options, &option_data, &[]);
        self.dispatch(op_type, templated, payload, context).await
    }
}

/// Convenience: runs a flow on this engine's registry + audit.
pub async fn run_builtin_flow(
    engine: &BuiltinFlowEngine,
    flow: &FlowDefinition,
    data: Json,
    context: &OperationContext,
) -> Result<FlowRunResult, FlowWalkError> {
    run_flow(engine, Some(&*engine.audit), flow, data, context).await
}
