//! The abstract driver surface — the fork's `DeploymentDriver`
//! (`api/src/deployment/deployment.ts:21-180`) plus the mission seams
//! (plan/execute/rollback).
//!
//! The 12 async members mirror the fork's abstract methods 1:1; their default
//! seams (`plan`/`execute`/`rollback`) build on those primitives only, so the
//! adapters stay behavior-parity and the seams stay reviewable.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::DeployError;
use crate::plan::{DeployPlan, DeploySpec, PlanAction};
use crate::receipt::{ActionOutcome, ExecuteMode, ExecutionReceipt, OutcomeStatus};
use crate::runtime::DeployRuntime;
use crate::types::{
    Deployment, DeploymentDetails, Log, Ms, Project, ProviderType, Status, TriggerResult,
    WebhookEvent, WebhookRegistration,
};
use crate::webhooks::WebhookHeaders;

/// Bounded-input constants (deviation D2 — the fork imposes none:
/// `listProjects` pages forever, webhook arrays are unchecked). Violations
/// are named errors, never truncation.
pub mod bounds {
    /// Pagination loop cap (every page in the fork's `listProjects` returns
    /// up to `per_page`; the loop is unbounded there by construction).
    pub const MAX_PAGES: u32 = 200;
    /// `list_deployments` limit cap (fork default 20).
    pub const MAX_LIST_LIMIT: u32 = 100;
    /// Webhook target count cap (fork `registerWebhook(url, projectIds)`).
    pub const MAX_WEBHOOK_TARGETS: usize = 64;
    /// Webhook id count cap (fork `unregisterWebhook(ids)`).
    pub const MAX_HOOK_IDS: usize = 64;
    /// Netlify log-frame byte cap (fork `JSON.parse` is unbounded).
    pub const MAX_LOG_FRAME_BYTES: usize = 1024 * 1024;
}

/// Guard: webhook target count.
pub(crate) fn guard_webhook_targets(given: usize) -> Result<(), DeployError> {
    if given > bounds::MAX_WEBHOOK_TARGETS {
        return Err(DeployError::BoundsExceeded {
            what: "webhook targets".into(),
            max: u32::try_from(bounds::MAX_WEBHOOK_TARGETS).unwrap_or(u32::MAX),
            given: u32::try_from(given).unwrap_or(u32::MAX),
        });
    }
    Ok(())
}

/// Guard: webhook id count.
pub(crate) fn guard_hook_ids(given: usize) -> Result<(), DeployError> {
    if given > bounds::MAX_HOOK_IDS {
        return Err(DeployError::BoundsExceeded {
            what: "webhook ids".into(),
            max: u32::try_from(bounds::MAX_HOOK_IDS).unwrap_or(u32::MAX),
            given: u32::try_from(given).unwrap_or(u32::MAX),
        });
    }
    Ok(())
}

/// `triggerDeployment(id, options)`'s flags (fork
/// `deployment.ts:126` — both default false, camelCase on the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TriggerOptions {
    /// Preview vs production target (Vercel: omit `target` when true).
    #[serde(default)]
    pub preview: bool,
    /// Skip the build cache (Vercel `forceNew=1`; Netlify `clear_cache`).
    #[serde(default)]
    pub clear_cache: bool,
}

/// Shared runtime counters for receipt plan ids (deterministic suffix so two
/// plans built in the same millisecond remain distinguishable).
#[derive(Debug, Default)]
pub(crate) struct PlanCounter(u64);

/// The abstract driver. Fork anchor:
/// `api/src/deployment/deployment.ts` (abstract class + 13 abstract methods;
/// the fork's protected `axiosRequest` became the [`crate::transport::HttpTransport`]
/// seam, so this trait is provider-callable and mockable).
#[async_trait]
pub trait DeployDriver: Send + Sync {
    /// Which provider this driver talks to.
    fn provider(&self) -> ProviderType;

    /// Test connection with the configured credentials (fork
    /// `testConnection`).
    async fn test_connection(&self) -> Result<(), DeployError>;

    /// List all provider projects (fork `listProjects`; bounded, deviation D2).
    async fn list_projects(&self) -> Result<Vec<Project>, DeployError>;

    /// Get project details by external id (fork `getProject`).
    async fn get_project(&self, project_id: &str) -> Result<Project, DeployError>;

    /// List deployments for a project (fork `listDeployments`; `None` rides
    /// the fork's default 20; bounded, deviation D2).
    async fn list_deployments(
        &self,
        project_id: &str,
        limit: Option<u32>,
    ) -> Result<Vec<Deployment>, DeployError>;

    /// Get deployment details (fork `getDeployment`; the `logs` field stays
    /// `None` in both fork drivers — logs ride `get_deployment_logs`).
    async fn get_deployment(&self, deployment_id: &str) -> Result<DeploymentDetails, DeployError>;

    /// Trigger a new deployment (fork `triggerDeployment`).
    async fn trigger_deployment(
        &self,
        project_id: &str,
        options: TriggerOptions,
    ) -> Result<TriggerResult, DeployError>;

    /// Cancel a running deployment (fork `cancelDeployment`, including the
    /// fallback-to-`getDeployment` arm).
    async fn cancel_deployment(&self, deployment_id: &str) -> Result<Status, DeployError>;

    /// Deployment logs (fork `getDeploymentLogs`). Vercel: the events
    /// endpoint. Netlify: the socketeer stream — the pure state machine in
    /// [`crate::netlify::logs`] pins the protocol, and this call refuses
    /// loudly until a live socket runtime is wired (deviation D3).
    async fn get_deployment_logs(
        &self,
        deployment_id: &str,
        since: Option<Ms>,
    ) -> Result<Vec<Log>, DeployError>;

    /// Register a webhook (fork `registerWebhook`).
    async fn register_webhook(
        &self,
        webhook_url: &str,
        project_ids: &[String],
    ) -> Result<WebhookRegistration, DeployError>;

    /// Unregister webhooks (fork `unregisterWebhook`).
    async fn unregister_webhook(&self, webhook_ids: &[String]) -> Result<(), DeployError>;

    /// Verify + parse a provider webhook (fork `verifyAndParseWebhook`;
    /// sync — same rejection contract: invalid signature → `None`).
    fn verify_and_parse_webhook(
        &self,
        raw_body: &[u8],
        headers: &WebhookHeaders,
        webhook_secret: &str,
    ) -> Option<WebhookEvent>;

    /// Decompose a spec into an ordered plan. Pure — zero transport calls
    /// (dry-run first, by construction).
    ///
    /// # Errors
    /// Bounded-input violations and empty required identifiers.
    fn plan(&self, spec: &DeploySpec) -> Result<DeployPlan, DeployError> {
        let plan_id = self.new_plan_id(DeployPlan::kind_of(spec));
        DeployPlan::for_spec(self.provider(), spec, plan_id)
    }

    /// Execute a plan under a mode. Dry-run (the default) performs NO
    /// provider calls and reports `would_apply` per action; apply runs in
    /// plan order. Fork anchors for the failure semantics:
    /// `syncWebhook`'s unregister arm is warn-and-continue (an outcome
    /// `Failed`), while register/trigger/cancel failures propagate like the
    /// fork's throw (an `Err`, with the outcomes known so far dropped — the
    /// fork loses them too, as the throw escapes the service call).
    ///
    /// # Errors
    /// Any provider error from the apply path.
    async fn execute(
        &self,
        plan: DeployPlan,
        mode: ExecuteMode,
    ) -> Result<ExecutionReceipt, DeployError> {
        let mut outcomes: Vec<ActionOutcome> = Vec::with_capacity(plan.actions.len());
        let mut created_webhook_ids: Vec<String> = Vec::new();
        let mut prior_webhook_ids: Vec<String> = Vec::new();
        let mut webhook_url: Option<String> = None;
        let mut project_ids: Vec<String> = Vec::new();
        let mut notes: Vec<String> = Vec::new();

        if mode == ExecuteMode::DryRun {
            for action in &plan.actions {
                match action {
                    PlanAction::UnregisterWebhooks { webhook_ids } if webhook_ids.is_empty() => {
                        outcomes.push(ActionOutcome {
                            action: action.clone(),
                            status: OutcomeStatus::Skipped,
                            detail: "no webhooks registered (fork: services/deployment.ts:262 early-continue)".to_string(),
                        });
                    }
                    other => outcomes.push(ActionOutcome {
                        action: other.clone(),
                        status: OutcomeStatus::WouldApply,
                        detail: "dry-run: no provider call made".to_string(),
                    }),
                }
            }

            return Ok(ExecutionReceipt {
                plan_id: plan.plan_id.clone(),
                provider: plan.provider,
                mode,
                outcomes,
                created_webhook_ids,
                prior_webhook_ids,
                webhook_url,
                project_ids,
                notes,
            });
        }

        for action in &plan.actions {
            match action {
                PlanAction::UnregisterWebhooks { webhook_ids } => {
                    if webhook_ids.is_empty() {
                        outcomes.push(ActionOutcome {
                            action: action.clone(),
                            status: OutcomeStatus::Skipped,
                            detail: "no webhooks registered (fork: services/deployment.ts:262 early-continue)".to_string(),
                        });

                        continue;
                    }

                    // Fork: the unregister arm is best-effort — failure is
                    // warned and execution continues (services/deployment.ts:279-287).
                    match self.unregister_webhook(webhook_ids).await {
                        Ok(()) => {
                            prior_webhook_ids = webhook_ids.clone();
                            outcomes.push(ActionOutcome {
                                action: action.clone(),
                                status: OutcomeStatus::Applied,
                                detail: format!("unregistered {} webhook(s)", webhook_ids.len()),
                            });
                        }
                        Err(err) => {
                            prior_webhook_ids = webhook_ids.clone();
                            notes.push(format!("unregister failed, continuing: {err}"));
                            outcomes.push(ActionOutcome {
                                action: action.clone(),
                                status: OutcomeStatus::Failed,
                                detail: err.to_string(),
                            });
                        }
                    }
                }
                PlanAction::RegisterWebhooks {
                    webhook_url: url,
                    project_ids: ids,
                } => {
                    webhook_url = Some(url.clone());
                    project_ids = ids.clone();

                    let registration = self.register_webhook(url, ids).await?;
                    created_webhook_ids = registration.webhook_ids.clone();
                    outcomes.push(ActionOutcome {
                        action: action.clone(),
                        status: OutcomeStatus::Applied,
                        detail: format!(
                            "registered {} webhook(s); secret issued (redacted, len={})",
                            registration.webhook_ids.len(),
                            registration.webhook_secret.len()
                        ),
                    });
                }
                PlanAction::TriggerDeployment {
                    project_id,
                    options,
                } => {
                    self.trigger_deployment(project_id, *options).await?;
                    outcomes.push(ActionOutcome {
                        action: action.clone(),
                        status: OutcomeStatus::Applied,
                        detail: format!("triggered deployment for {project_id}"),
                    });
                }
                PlanAction::CancelDeployment { deployment_id } => {
                    self.cancel_deployment(deployment_id).await?;
                    outcomes.push(ActionOutcome {
                        action: action.clone(),
                        status: OutcomeStatus::Applied,
                        detail: format!("cancel accepted for {deployment_id}"),
                    });
                }
            }
        }

        Ok(ExecutionReceipt {
            plan_id: plan.plan_id.clone(),
            provider: plan.provider,
            mode,
            outcomes,
            created_webhook_ids,
            prior_webhook_ids,
            webhook_url,
            project_ids,
            notes,
        })
    }

    /// Roll back what a receipt applied. Only webhook registrations are
    /// reversible: the created hooks are unregistered, and when the apply had
    /// replaced prior hooks the prior registration is re-created (a fresh
    /// secret — the provider cannot resurrect the old one; the note is loud).
    /// Trigger/cancel receipts refuse (`NotReversible`); dry-run receipts are
    /// no-ops (`Skipped`).
    ///
    /// # Errors
    /// [`DeployError::NotReversible`] for trigger/cancel receipts; provider
    /// errors from the revert path.
    async fn rollback(&self, receipt: &ExecutionReceipt) -> Result<ExecutionReceipt, DeployError> {
        let mut outcomes: Vec<ActionOutcome> = Vec::new();
        let mut notes: Vec<String> = Vec::new();

        match receipt.mode {
            ExecuteMode::DryRun => {
                outcomes.push(ActionOutcome {
                    action: PlanAction::UnregisterWebhooks {
                        webhook_ids: receipt.created_webhook_ids.clone(),
                    },
                    status: OutcomeStatus::Skipped,
                    detail: "dry-run receipt applied nothing".to_string(),
                });

                return Ok(ExecutionReceipt {
                    plan_id: receipt.plan_id.clone(),
                    provider: receipt.provider,
                    mode: receipt.mode,
                    outcomes,
                    created_webhook_ids: receipt.created_webhook_ids.clone(),
                    prior_webhook_ids: receipt.prior_webhook_ids.clone(),
                    webhook_url: receipt.webhook_url.clone(),
                    project_ids: receipt.project_ids.clone(),
                    notes,
                });
            }
            ExecuteMode::Apply => {}
        }

        let trigger = receipt
            .outcomes
            .iter()
            .any(|o| o.action.name() == "trigger_deployment");
        let cancel = receipt
            .outcomes
            .iter()
            .any(|o| o.action.name() == "cancel_deployment");

        if trigger {
            return Err(DeployError::NotReversible {
                action: "trigger_deployment".into(),
            });
        }

        if cancel {
            return Err(DeployError::NotReversible {
                action: "cancel_deployment".into(),
            });
        }

        if !receipt.created_webhook_ids.is_empty() {
            self.unregister_webhook(&receipt.created_webhook_ids)
                .await?;
            outcomes.push(ActionOutcome {
                action: PlanAction::UnregisterWebhooks {
                    webhook_ids: receipt.created_webhook_ids.clone(),
                },
                status: OutcomeStatus::Applied,
                detail: format!(
                    "unregistered {} applied webhook(s)",
                    receipt.created_webhook_ids.len()
                ),
            });
        }

        if !receipt.prior_webhook_ids.is_empty() {
            let url = receipt
                .webhook_url
                .clone()
                .ok_or_else(|| DeployError::InvalidConfig {
                    reason: "receipt replaced prior webhooks but carries no webhook_url"
                        .to_string(),
                })?;

            let restored = self.register_webhook(&url, &receipt.project_ids).await?;
            notes.push(
                "rollback re-registered the prior webhook targets; the provider issued a fresh \
                 secret (prior secret cannot be resurrected) — update the stored secret"
                    .to_string(),
            );
            outcomes.push(ActionOutcome {
                action: PlanAction::RegisterWebhooks {
                    webhook_url: url,
                    project_ids: receipt.project_ids.clone(),
                },
                status: OutcomeStatus::Applied,
                detail: format!(
                    "re-registered {} webhook(s); secret issued (redacted, len={})",
                    restored.webhook_ids.len(),
                    restored.webhook_secret.len()
                ),
            });
        }

        Ok(ExecutionReceipt {
            plan_id: receipt.plan_id.clone(),
            provider: receipt.provider,
            mode: receipt.mode,
            outcomes,
            created_webhook_ids: receipt.created_webhook_ids.clone(),
            prior_webhook_ids: receipt.prior_webhook_ids.clone(),
            webhook_url: receipt.webhook_url.clone(),
            project_ids: receipt.project_ids.clone(),
            notes,
        })
    }

    /// Private seam for the default `plan` body: the adapter's plan-id
    /// counter (`{provider}-{kind}-{n}` — audit token, receipt-tracked).
    #[doc(hidden)]
    fn new_plan_id(&self, kind: &str) -> String {
        format!("{}-{kind}-0", self.provider().as_str())
    }
}

/// The runtime a driver needs, by reference (shared construction surface for
/// the two adapters).
pub(crate) struct DriverCore {
    /// The injected runtime.
    pub runtime: Arc<DeployRuntime>,
    /// Plan-id counter.
    pub plans: Arc<Mutex<PlanCounter>>,
}

impl DriverCore {
    /// Build the shared core.
    #[must_use]
    pub fn new(runtime: Arc<DeployRuntime>) -> Self {
        Self {
            runtime,
            plans: Arc::new(Mutex::new(PlanCounter::default())),
        }
    }

    /// Next plan id: `{provider}-{kind}-{unix_ms}`.
    pub fn next_plan_id(&self, provider: ProviderType, kind: &str) -> String {
        let mut counter = match self.plans.lock() {
            Ok(c) => c,
            Err(_) => return format!("{}-{kind}-0", provider.as_str()),
        };
        counter.0 += 1;
        format!("{}-{kind}-{}", provider.as_str(), counter.0)
    }
}
