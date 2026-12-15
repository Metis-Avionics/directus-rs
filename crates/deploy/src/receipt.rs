//! Loud idempotency receipts: what `execute` would do / did, action by
//! action, with the rollback context embedded.
//!
//! Dry-run is the default (mission: `ExecuteMode::default() == DryRun`); the
//! fork has no dry-run. Receipts never carry secrets: the webhook secret goes
//! to the caller through `register_webhook`'s typed return only (a redacted
//! length note rides the receipt).

use serde::Serialize;

use crate::plan::PlanAction;
use crate::types::ProviderType;

/// Execution mode. Default is [`ExecuteMode::DryRun`] — nothing leaves the
/// process; the caller opts into [`ExecuteMode::Apply`] explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExecuteMode {
    /// No provider calls at all; every action reports `would_apply`.
    #[default]
    DryRun,
    /// Fire the provider calls in plan order.
    Apply,
}

/// Per-action receipt outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeStatus {
    /// Dry-run: this action would fire if applied.
    WouldApply,
    /// Provider call(s) succeeded.
    Applied,
    /// Nothing to do, with the reason (idempotency receipts).
    Skipped,
    /// Best-effort step failed; execution continued (fork
    /// `syncWebhook`'s warn-and-continue on the unregister arm).
    Failed,
}

/// One action's loud receipt line.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ActionOutcome {
    /// The action line from the plan.
    pub action: PlanAction,
    /// What happened.
    pub status: OutcomeStatus,
    /// Why (skip reasons, applied counts, redacted secret notes).
    pub detail: String,
}

/// The execution receipt: JSON-serializable, printed loudly at `info` by the
/// api lane, structurally returned to callers. Rollback context (the plan and
/// the webhook ids the apply replaced/created) rides inside.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ExecutionReceipt {
    /// The plan that produced this receipt.
    pub plan_id: String,
    /// Provider the actions ran against.
    pub provider: ProviderType,
    /// The mode that produced this receipt.
    pub mode: ExecuteMode,
    /// Per-action outcomes, in plan order.
    pub outcomes: Vec<ActionOutcome>,
    /// Webhook ids this receipt created (rollback targets).
    pub created_webhook_ids: Vec<String>,
    /// Webhook ids the apply replaced (the fork deletes before re-registering;
    /// rollback re-registers these when the caller wants the old hooks back).
    pub prior_webhook_ids: Vec<String>,
    /// The webhook URL the (potential) registration used.
    pub webhook_url: Option<String>,
    /// Project ids the (potential) registration covered.
    pub project_ids: Vec<String>,
    /// Loud notes (e.g. secret-rotation warnings, provider-API limits).
    pub notes: Vec<String>,
}
