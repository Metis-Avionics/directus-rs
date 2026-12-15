//! Deployment plans: the pure (zero-transport) decomposition of a deploy
//! request into ordered, auditable actions.
//!
//! Fork anchor for the webhook-sync decomposition: `DeploymentService::syncWebhook`
//! (`api/src/services/deployment.ts:240-305`) — unregister existing webhooks
//! (failure → warn, continue), then register fresh ones; zero tracked projects
//! short-circuits to the unregister branch. Ours mirrors that as
//! [`PlanAction::UnregisterWebhooks`] + [`PlanAction::RegisterWebhooks`], with
//! the zero-projects early-continue preserved (empty register is omitted — the
//! fork never fires the register call with an empty project list).

use serde::Serialize;

use crate::driver::TriggerOptions;
use crate::error::DeployError;
use crate::types::ProviderType;

/// The caller's deploy request. Built by the api layer from its DB rows
/// (tracked project external ids, stored webhook ids) or env sources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum DeploySpec {
    /// Mirror the fork's `syncWebhook(provider)`: converge the provider's
    /// webhook registration with the tracked project set.
    SyncWebhooks(SyncWebhooksSpec),
    /// Mirror `triggerDeployment(projectId, options)` (`deployment.ts:124`).
    Trigger(TriggerSpec),
    /// Mirror `cancelDeployment(deploymentId)` (`deployment.ts:137`).
    Cancel(CancelSpec),
}

/// `syncWebhook` inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SyncWebhooksSpec {
    /// The public webhook URL (`${PUBLIC_URL}/deployments/webhooks/${provider}`
    /// in the fork; the caller passes it).
    pub webhook_url: String,
    /// Tracked external project ids (fork `directus_deployment_projects`).
    pub project_ids: Vec<String>,
    /// Webhook ids the provider currently holds (fork `config.webhook_ids`).
    pub existing_webhook_ids: Vec<String>,
}

/// `triggerDeployment` inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TriggerSpec {
    /// External project id.
    pub project_id: String,
    /// Preview / clear-cache flags.
    pub options: TriggerOptions,
}

/// `cancelDeployment` inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CancelSpec {
    /// External deployment id.
    pub deployment_id: String,
}

/// One planned, idempotent-by-structure step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum PlanAction {
    /// Remove the provider's current webhooks for this config (fork
    /// `syncWebhook`'s unregister-before-register).
    UnregisterWebhooks {
        /// The ids to remove.
        webhook_ids: Vec<String>,
    },
    /// Register fresh webhooks (fork `registerWebhook`).
    RegisterWebhooks {
        /// The public webhook URL.
        webhook_url: String,
        /// External project ids to scope it to.
        project_ids: Vec<String>,
    },
    /// Fire a build (fork `triggerDeployment`).
    TriggerDeployment {
        /// External project id.
        project_id: String,
        /// Preview / clear-cache flags.
        options: TriggerOptions,
    },
    /// Cancel an in-flight build (fork `cancelDeployment`).
    CancelDeployment {
        /// External deployment id.
        deployment_id: String,
    },
}

impl PlanAction {
    /// Human name for loud errors/receipts.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::UnregisterWebhooks { .. } => "unregister_webhooks",
            Self::RegisterWebhooks { .. } => "register_webhooks",
            Self::TriggerDeployment { .. } => "trigger_deployment",
            Self::CancelDeployment { .. } => "cancel_deployment",
        }
    }

    /// Whether a provider API can undo this action after it applied.
    /// Only webhook registration is reversible (its apply can be unregistered);
    /// build triggers expose only the explicit `cancelDeployment`, and a
    /// cancel is terminal.
    #[must_use]
    pub const fn reversible() -> bool {
        true
    }
}

/// An ordered, pure, auditable plan. Produced by [`crate::driver::DeployDriver::plan`]
/// with no transport calls; executed by
/// [`crate::driver::DeployDriver::execute`] under an
/// [`crate::receipt::ExecuteMode`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DeployPlan {
    /// Audit token (`{provider}-{kind}-{unix_ms}`; receipt-tracked).
    pub plan_id: String,
    /// Which provider the actions will run against.
    pub provider: ProviderType,
    /// The ordered actions.
    pub actions: Vec<PlanAction>,
    /// The request this plan decomposes (rollback re-derives context from it).
    pub spec: DeploySpec,
}

impl DeployPlan {
    /// Build the plan for a validated spec. Pure — the only failure is a
    /// bounded-input violation (deviation D2: the fork bounds nothing).
    /// `plan_id` is caller-supplied (the driver's counter seam).
    ///
    /// # Errors
    /// [`DeployError::BoundsExceeded`] when webhook arrays exceed the bounds
    /// constants, [`DeployError::InvalidConfig`] when required strings are
    /// empty.
    pub fn for_spec(
        provider: ProviderType,
        spec: &DeploySpec,
        plan_id: String,
    ) -> Result<Self, DeployError> {
        let actions = match spec {
            DeploySpec::SyncWebhooks(s) => {
                if s.webhook_url.trim().is_empty() {
                    return Err(DeployError::InvalidConfig {
                        reason: "webhook_url is required (fork: PUBLIC_URL-derived)".to_string(),
                    });
                }

                crate::driver::guard_webhook_targets(s.project_ids.len())?;
                crate::driver::guard_hook_ids(s.existing_webhook_ids.len())?;

                let unregister = PlanAction::UnregisterWebhooks {
                    webhook_ids: s.existing_webhook_ids.clone(),
                };

                // Zero-projects early-continue (fork
                // services/deployment.ts:262-276): never fire the register
                // call with an empty project list.
                if s.project_ids.is_empty() {
                    vec![unregister]
                } else {
                    vec![
                        unregister,
                        PlanAction::RegisterWebhooks {
                            webhook_url: s.webhook_url.clone(),
                            project_ids: s.project_ids.clone(),
                        },
                    ]
                }
            }
            DeploySpec::Trigger(s) => {
                if s.project_id.trim().is_empty() {
                    return Err(DeployError::InvalidConfig {
                        reason: "project_id is required".to_string(),
                    });
                }
                vec![PlanAction::TriggerDeployment {
                    project_id: s.project_id.clone(),
                    options: s.options,
                }]
            }
            DeploySpec::Cancel(s) => {
                if s.deployment_id.trim().is_empty() {
                    return Err(DeployError::InvalidConfig {
                        reason: "deployment_id is required".to_string(),
                    });
                }
                vec![PlanAction::CancelDeployment {
                    deployment_id: s.deployment_id.clone(),
                }]
            }
        };

        Ok(Self {
            plan_id,
            provider,
            actions,
            spec: spec.clone(),
        })
    }

    /// The plan-id kind label for a spec (`webhook-sync` / `trigger` /
    /// `cancel`).
    #[must_use]
    pub fn kind_of(spec: &DeploySpec) -> &'static str {
        match spec {
            DeploySpec::SyncWebhooks(_) => "webhook-sync",
            DeploySpec::Trigger(_) => "trigger",
            DeploySpec::Cancel(_) => "cancel",
        }
    }
}
