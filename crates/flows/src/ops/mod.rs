//! The operation registry — the fork's flows op surface.
//!
//! Fork oracle: `/home/mint/directus/api/src/operations/*` — the 17 built-in
//! operation ids (mirrored verbatim below, `manager.ts:860-873` registers
//! them by directory). FOURTEEN natively-ported ops (doctrine Q7=B for the
//! embedded one):
//!
//! * [`exec`] — the fork's ONLY JS op, embedded on rquickjs (Q7=B);
//! * [`super::ops::basic`] — `log`, `sleep`, `transform`, `throw-error`
//!   (pure shaping/throwing/timer ops);
//! * [`super::ops::condition`] — the branching op: `parseFilter` + the
//!   validatePayload port (`{{ path }}` templating rides the engine);
//! * [`super::ops::request`] — HTTP through the transport seam
//!   (transport-agnostic; the api rung mounts the real client, optionally
//!   with the node's daf-crypto mTLS identity);
//! * [`super::ops::mail`] / [`super::ops::trigger`] — sealed-envelope lanes
//!   (`mail.send` / `flow.<name>`, daf-messaging worker taxonomy);
//! * [`super::ops::notification`] — the directus_notifications insert via
//!   DataAccess;
//! * [`super::ops::items`] — `item-create`/`item-read`/`item-update`/
//!   `item-delete` over the typed [`items::ItemStore`] seam (the fork's
//!   ItemsService surface; the production [`items::DbItemStore`] rides the
//!   rung's items write path, unwired runs route the valve).
//!
//! The remaining fork ids (`ai-image`, `ai-text`, `json-web-token`) stay
//! [`ValveOperation`]s: calling them raises `DirectusError::NotImplemented` —
//! the rung-ladder valve (`crates/core/src/error.rs:226-233`, AGENTS §5) —
//! they need the AI-provider and JWT registry rows from their own waves
//! (their typed seams already land registry-neutral under [`ops::ai`] /
//! [`ops::json_web_token`]). Unported ops route loud instead of faking
//! chain outcomes.
//!
//! Operation ids absent from the fork's registry do NOT get a valve: the
//! engine reports the fork's `unknown` outcome for them (flows.ts:567-571).

use async_trait::async_trait;
use serde_json::Value as Json;
use std::sync::Arc;

use directus_core::error::DirectusError;

use crate::engine::{FlowOperation, KeyedData, OperationContext};
use crate::error::OperationError;
use crate::exec::{self, ExecLimits, LogSink};

pub mod ai;
pub mod basic;
pub mod condition;
pub mod fault_rows;
pub mod items;
pub mod json_web_token;
pub mod lane;
pub mod mail;
pub mod notification;
pub mod parse_filter;
pub mod request;
pub mod trigger;
pub mod utils;
pub mod utils_lite;
pub mod validate;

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

/// The fork op ids REMAINING on the valve (the AI-provider registry rows +
/// the JWT registry row; their typed seams land registry-neutral under
/// [`ai`] / [`json_web_token`] this wave).
pub const VALVED_OPERATION_TYPES: [&str; 3] = ["ai-image", "ai-text", "json-web-token"];

/// The op surface: every seam the ported ops need. The defaults keep the
/// fork's observable chain outcomes for engine-only/test runs (mail logs +
/// resolves on send failures; trigger warns + resolves null; transport and
/// notifications route the NotImplemented valve — unported capabilities).
#[derive(Clone)]
pub struct OpsSurface {
    /// The exec op's engine limits.
    pub exec_limits: ExecLimits,
    /// The exec console + log sink.
    pub exec_sink: Arc<dyn LogSink>,
    /// The `mail` lane (sealed envelopes on `mail.send`).
    pub mail_lane: Arc<dyn mail::MailLane>,
    /// The `EMAIL_FROM` address the `from` object carries (fork useEnv()).
    pub mail_from_address: Option<String>,
    /// The fork's email-flow limiter when the env knobs enabled it.
    pub mail_limiter: Option<Arc<mail::EmailRateLimiter>>,
    /// The outbound transport behind `request`.
    pub transport: Arc<dyn request::FlowTransport>,
    /// The notification insert (DataAccess-backed in production).
    pub notifications: Arc<dyn notification::NotificationInsert>,
    /// The `flow.<name>` trigger lane (sealed envelopes).
    pub trigger_lane: Arc<dyn trigger::TriggerLane>,
    /// The item store the four `item-*` ops ride (the fork's ItemsService
    /// face; unwired runs keep the valve posture).
    pub items: Arc<dyn items::ItemStore>,
    /// The clock: `$NOW` stamps, lane created-stamps.
    pub clock: Arc<dyn condition::FlowClock>,
}

impl std::fmt::Debug for OpsSurface {
    /// Debug never names key material or sink internals.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpsSurface")
            .field("exec_limits", &self.exec_limits)
            .field("exec_sink", &"<sink>")
            .field("mail_lane", &"<lane>")
            .field("mail_from_address", &self.mail_from_address)
            .field("mail_limiter", &self.mail_limiter.is_some())
            .field("transport", &"<transport>")
            .field("notifications", &"<insert>")
            .field("trigger_lane", &"<lane>")
            .field("items", &"<items>")
            .field("clock", &"<clock>")
            .finish()
    }
}

impl Default for OpsSurface {
    /// The fork-default surface: exec on the default limits + tracing sink;
    /// mail/trigger on the unwired lanes (fork's logged-failure shapes);
    /// transport + notifications + the item store unwired (valve posture);
    /// the system clock.
    fn default() -> Self {
        Self {
            exec_limits: ExecLimits::default(),
            exec_sink: Arc::new(exec::TracingLogSink),
            mail_lane: Arc::new(lane::UnwiredMailLane),
            mail_from_address: None,
            mail_limiter: None,
            transport: Arc::new(request::NoTransport),
            notifications: Arc::new(notification::UnwiredNotifications),
            trigger_lane: Arc::new(lane::UnwiredTriggerLane),
            items: Arc::new(items::UnwiredItemStore),
            clock: Arc::new(condition::SystemClock),
        }
    }
}

impl OpsSurface {
    /// The fork-default surface with the caller's exec limits + sink.
    pub fn exec_only(limits: ExecLimits, sink: Arc<dyn LogSink>) -> Self {
        Self {
            exec_limits: limits,
            exec_sink: sink,
            ..Self::default()
        }
    }

    /// Wires a REAL sealed-lane pair (mail.send + the flow-name lane) on the node
    /// keyring (the daf-messaging worker substrate, fork queue mappings).
    pub fn with_sealed_lanes(self, keys: Arc<daf_crypto::Keyring>) -> Self {
        let lanes = Arc::new(lane::SealedLanes::new(keys, Arc::clone(&self.clock)));
        Self {
            mail_lane: lanes.clone(),
            trigger_lane: lanes,
            ..self
        }
    }

    /// Wires the mail rate limiter (fork `RATE_LIMITER_EMAIL_FLOWS_*`).
    pub fn with_mail_rate_limit(self, points: u32, duration: u32, message: Option<String>) -> Self {
        Self {
            mail_limiter: Some(Arc::new(mail::EmailRateLimiter::new(
                points, duration, message,
            ))),
            ..self
        }
    }

    /// Wires the item store the four `item-*` ops ride (the rung's
    /// ItemsService face — the api AppState pair in production).
    pub fn with_items(self, store: Arc<dyn items::ItemStore>) -> Self {
        Self {
            items: store,
            ..self
        }
    }
}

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

/// The registry: the 14 ported ops over the surface + the 3 remaining
/// valves (the fork's 17-op set, machine-checked by tests/contract.rs).
pub fn builtin_operations(surface: &OpsSurface) -> Vec<Arc<dyn FlowOperation>> {
    let exec_op: Arc<dyn FlowOperation> = Arc::new(ExecOperation::new(
        surface.exec_limits,
        Arc::clone(&surface.exec_sink),
    ));
    let ported: Vec<Arc<dyn FlowOperation>> = vec![
        exec_op,
        Arc::new(basic::LogOperation::new(Arc::clone(&surface.exec_sink))),
        Arc::new(basic::SleepOperation::new()),
        Arc::new(basic::TransformOperation::new()),
        Arc::new(basic::ThrowErrorOperation::new()),
        Arc::new(condition::ConditionOperation::new()),
        Arc::new(request::RequestOperation::new(Arc::clone(
            &surface.transport,
        ))),
        Arc::new(
            mail::MailOperation::new(Arc::clone(&surface.mail_lane), surface.mail_limiter.clone())
                .with_from_address(surface.mail_from_address.clone()),
        ),
        Arc::new(notification::NotificationOperation::new(Arc::clone(
            &surface.notifications,
        ))),
        Arc::new(trigger::TriggerOperation::new(Arc::clone(
            &surface.trigger_lane,
        ))),
        Arc::new(items::ItemCreateOperation::new(Arc::clone(&surface.items))),
        Arc::new(items::ItemReadOperation::new(Arc::clone(&surface.items))),
        Arc::new(items::ItemUpdateOperation::new(Arc::clone(&surface.items))),
        Arc::new(items::ItemDeleteOperation::new(Arc::clone(&surface.items))),
    ];
    let mut ops = ported;
    for op_type in VALVED_OPERATION_TYPES {
        ops.push(Arc::new(ValveOperation::new(op_type)));
    }
    debug_assert_eq!(
        ops.len(),
        FORK_OPERATION_TYPES.len(),
        "the registry IS the fork op set"
    );
    ops
}
