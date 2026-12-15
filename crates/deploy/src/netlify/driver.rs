//! The `NetlifyDriver` — the fork's
//! `api/src/deployment/drivers/netlify.ts:64-503` mapped onto the trait.
//!
//! Mapping anchors, each pinned by `tests/netlify_parity.rs`:
//! `handleApiError` (401/403 → `InvalidCredentials`, ≥400 →
//! `ServiceUnavailable{'Netlify API error: ' + statusText}`, non-HTTP →
//! transport), the status table, the URL precedence families
//! (`custom_domain > ssl_url > url` for sites; `ssl_url > deploy_ssl_url >
//! deploy_url > url` for deploys), the always-present `clear_cache` build
//! query, the cancel-fallback battery, the webhook lifecycle
//! (stale-cleanup-before-create, 4 events × N sites, `?token=`, no-throw
//! deletes), and the URL-token webhook verification (incl. the
//! `canceled → null` case the fork's test pins).

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Value, json};

use crate::driver::{DeployDriver, DriverCore, TriggerOptions, bounds, guard_hook_ids};
use crate::env::{NetlifyCredentials, NetlifyOptions};
use crate::error::DeployError;
use crate::netlify::client::NetlifyClient;
use crate::netlify::logs::NETLIFY_BUILD_LOGS_WSS_URL;
use crate::runtime::DeployRuntime;
use crate::types::{
    Deployment, DeploymentDetails, LatestDeployment, Log, Ms, Project, ProviderType, Status,
    TriggerResult, WebhookEvent, WebhookEventType, WebhookRegistration, parse_body,
};
use crate::webhooks::{WebhookHeaders, safe_eq};

/// The four hook events the fork registrations create for every site
/// (`NETLIFY_WEBHOOK_EVENTS`, `netlify.ts:55`).
const NETLIFY_WEBHOOK_EVENTS: [&str; 4] = [
    "deploy_created",
    "deploy_building",
    "deploy_failed",
    "deploy_succeeded",
];

/// Netlify deploy state → normalized status (fork `mapStatus`,
/// `netlify.ts:88-101`): `ready/error/canceled` verbatim, everything else
/// (incl. `building/enqueued/processing/preparing/new/uploaded`) is
/// `building`.
#[must_use]
pub fn map_status(netlify_state: Option<&str>) -> Status {
    let normalized = netlify_state.unwrap_or("").to_lowercase();
    if normalized == "ready" {
        Status::Ready
    } else if normalized == "error" {
        Status::Error
    } else if normalized == "canceled" {
        Status::Canceled
    } else {
        Status::Building
    }
}

/// The `STATE_TO_EVENT` map (`netlify.ts:57-62`): the fork keys it by MAPPED
/// STATUS → so Netlify's `canceled` state (mapping to the `canceled` status
/// that has no row) yields `null` in `verifyAndParseWebhook` — pinned by
/// `netlify.test.ts:765-773`.
fn state_to_event(status: Status) -> Option<WebhookEventType> {
    match status {
        Status::Building => Some(WebhookEventType::Created),
        Status::Ready => Some(WebhookEventType::Succeeded),
        Status::Error => Some(WebhookEventType::Error),
        Status::Canceled => None,
    }
}

/// Fork `mapDeployUrl` (`netlify.ts:178-180`):
/// `ssl_url ?? deploy_ssl_url ?? deploy_url ?? url`.
#[must_use]
fn map_deploy_url(deploy: &Value) -> Option<String> {
    ["ssl_url", "deploy_ssl_url", "deploy_url", "url"]
        .iter()
        .find_map(|key| deploy.get(*key).and_then(Value::as_str).map(str::to_string))
}

/// Optional string field from a body.
fn opt_str(body: &Value, key: &str) -> Option<String> {
    body.get(key).and_then(Value::as_str).map(str::to_string)
}

/// The Netlify driver (fork `NetlifyDriver`).
pub struct NetlifyDriver {
    options: NetlifyOptions,
    client: NetlifyClient,
    core: DriverCore,
}

/// Pull `Ms` from an ISO-timestamp body field (fork `new Date(created_at)`),
/// loudly on absence/unrepresentability.
fn ms_field(body: &Value, field: &str) -> Result<Ms, DeployError> {
    match body
        .get(field)
        .and_then(Value::as_str)
        .and_then(Ms::from_rfc3339)
    {
        Some(ts) => Ok(ts),
        None => Err(DeployError::UnrepresentableTimestamp {
            field: field.to_string().into(),
        }),
    }
}

/// Optional `Ms` from an ISO field (absent/unrepresentable → `None`).
fn opt_ms(body: &Value, field: &str) -> Option<Ms> {
    body.get(field)
        .and_then(Value::as_str)
        .and_then(Ms::from_rfc3339)
}

impl NetlifyDriver {
    /// Construct (fork constructor: `new NetlifyAPI(access_token)`).
    #[must_use]
    pub fn new(
        credentials: NetlifyCredentials,
        options: NetlifyOptions,
        runtime: Arc<DeployRuntime>,
    ) -> Self {
        let client = NetlifyClient::new(credentials.access_token.clone(), runtime.clone());
        Self {
            options,
            client,
            core: DriverCore::new(runtime),
        }
    }

    /// Fork `mapSiteBase` (`netlify.ts:107-124`): deployability requires BOTH
    /// `build_settings.provider` AND `build_settings.repo_url`; url
    /// precedence `custom_domain > ssl_url > url`.
    fn map_site_base(site: &Value) -> Project {
        let build_settings = site.get("build_settings").cloned().unwrap_or(Value::Null);
        let deployable =
            build_settings.get("provider").is_some() && build_settings.get("repo_url").is_some();

        let url = if let Some(domain) = site.get("custom_domain").and_then(Value::as_str) {
            Some(format!("https://{domain}"))
        } else {
            opt_str(site, "ssl_url").or_else(|| opt_str(site, "url"))
        };

        Project {
            id: opt_str(site, "id").unwrap_or_default(),
            name: opt_str(site, "name").unwrap_or_default(),
            url,
            framework: None,
            deployable,
            created_at: opt_ms(site, "created_at"),
            updated_at: opt_ms(site, "updated_at"),
            latest_deployment: None,
        }
    }

    /// Fork `listProjects` (`netlify.ts:126-148`): per_page 100, page
    /// counter, `listSitesForAccount` under the account scope, else
    /// `listSites`.
    async fn list_sites(&self) -> Result<Vec<Project>, DeployError> {
        /// The fork's hard-coded page size (`perPage = 100`).
        const PER_PAGE: &str = "100";

        let mut all: Vec<Project> = Vec::new();
        let mut page: u32 = 1;
        let mut has_more = true;
        let mut pages: u32 = 0;

        while has_more {
            pages += 1;
            if pages > bounds::MAX_PAGES {
                return Err(DeployError::BoundsExceeded {
                    what: "pages".into(),
                    max: bounds::MAX_PAGES,
                    given: pages,
                });
            }

            let response = if let Some(slug) = &self.options.account_slug {
                self.client
                    .list_sites_for_account(slug, &page.to_string(), PER_PAGE)
                    .await
            } else {
                self.client
                    .list_sites(Some(&page.to_string()), PER_PAGE)
                    .await
            }?;

            let sites = response
                .as_array()
                .ok_or_else(|| DeployError::MalformedResponse {
                    provider: "netlify".into(),
                    endpoint: "sites".to_string(),
                    reason: "expected a sites array".to_string(),
                })?;

            all.extend(sites.iter().map(Self::map_site_base));

            // Fork: `hasMore = response.length >= perPage` — a page of exactly
            // PER_PAGE items triggers one extra (empty-terminated) page.
            has_more = (sites.len() as u128) >= 100;
            page += 1;
        }

        Ok(all)
    }
}

#[async_trait]
impl DeployDriver for NetlifyDriver {
    fn provider(&self) -> ProviderType {
        ProviderType::Netlify
    }

    async fn test_connection(&self) -> Result<(), DeployError> {
        // Fork (`netlify.ts:103-105`): `listSites({per_page: 1})` — no page.
        self.client.list_sites(None, "1").await?;
        Ok(())
    }

    async fn list_projects(&self) -> Result<Vec<Project>, DeployError> {
        self.list_sites().await
    }

    async fn get_project(&self, project_id: &str) -> Result<Project, DeployError> {
        // Fork (`netlify.ts:150-176`): `getSite` + `published_deploy` →
        // latest; created/updated when truthy.
        let site = self.client.get_site(project_id).await?;
        let mut project = Self::map_site_base(&site);

        if let Some(published) = site.get("published_deploy").filter(|d| !d.is_null())
            && let (Some(state), Some(created)) = (
                published.get("state").and_then(Value::as_str),
                published.get("created_at").and_then(Value::as_str),
            )
        {
            project.latest_deployment = Some(LatestDeployment {
                status: map_status(Some(state)),
                created_at: Ms::from_rfc3339(created).ok_or(
                    DeployError::UnrepresentableTimestamp {
                        field: "created_at".into(),
                    },
                )?,
                finished_at: opt_ms(published, "published_at"),
            });
        }

        Ok(project)
    }

    async fn list_deployments(
        &self,
        project_id: &str,
        limit: Option<u32>,
    ) -> Result<Vec<Deployment>, DeployError> {
        // Fork (`netlify.ts:182-206`): `listSiteDeploys({site_id,
        // per_page: limit})`, default 20; url precedence family; error text
        // carried.
        let limit = limit.unwrap_or(20);
        if limit > bounds::MAX_LIST_LIMIT {
            return Err(DeployError::BoundsExceeded {
                what: "list limit".into(),
                max: bounds::MAX_LIST_LIMIT,
                given: limit,
            });
        }

        let response = self
            .client
            .list_site_deploys(project_id, &limit.to_string())
            .await?;

        let deploys = response
            .as_array()
            .ok_or_else(|| DeployError::MalformedResponse {
                provider: "netlify".into(),
                endpoint: "sites/{id}/deploys".to_string(),
                reason: "expected a deploys array".to_string(),
            })?;

        let mut out = Vec::with_capacity(deploys.len());
        for deploy in deploys {
            out.push(Deployment {
                id: opt_str(deploy, "id").unwrap_or_default(),
                project_id: opt_str(deploy, "site_id").unwrap_or_default(),
                status: map_status(opt_str(deploy, "state").as_deref()),
                url: map_deploy_url(deploy),
                created_at: ms_field(deploy, "created_at")?,
                finished_at: opt_ms(deploy, "published_at"),
                error_message: opt_str(deploy, "error_message"),
                meta: None,
            });
        }

        Ok(out)
    }

    async fn get_deployment(&self, deployment_id: &str) -> Result<DeploymentDetails, DeployError> {
        // Fork (`netlify.ts:208-230`): `getDeploy`; same precedence family.
        let deploy = self.client.get_deploy(deployment_id).await?;

        Ok(DeploymentDetails {
            id: opt_str(&deploy, "id").unwrap_or_default(),
            project_id: opt_str(&deploy, "site_id").unwrap_or_default(),
            status: map_status(opt_str(&deploy, "state").as_deref()),
            url: map_deploy_url(&deploy),
            created_at: ms_field(&deploy, "created_at")?,
            finished_at: opt_ms(&deploy, "published_at"),
            error_message: opt_str(&deploy, "error_message"),
            logs: None,
        })
    }

    async fn trigger_deployment(
        &self,
        project_id: &str,
        options: TriggerOptions,
    ) -> Result<TriggerResult, DeployError> {
        // Fork (`netlify.ts:232-253`): `createSiteBuild` (Build object with
        // deploy_id + deploy_state) then `getDeploy(deploy_id)` for the state
        // + created_at.
        let build = self
            .client
            .create_site_build(project_id, options.clear_cache)
            .await?;

        let deploy_id = build
            .get("deploy_id")
            .and_then(Value::as_str)
            .ok_or_else(|| DeployError::MalformedResponse {
                provider: "netlify".into(),
                endpoint: "sites/{id}/builds".to_string(),
                reason: "missing deploy_id".to_string(),
            })?
            .to_string();

        let deploy_state = self.client.get_deploy(&deploy_id).await?;

        let status = map_status(opt_str(&deploy_state, "state").as_deref());
        let created_at = ms_field(&deploy_state, "created_at")?;

        Ok(TriggerResult {
            deployment_id: deploy_id,
            status,
            url: None,
            created_at,
        })
    }

    async fn cancel_deployment(&self, deployment_id: &str) -> Result<Status, DeployError> {
        // Fork (`netlify.ts:255-274`): `cancelSiteDeploy`; on any error
        // interrogate `getDeploy`: non-building status wins, building-status
        // failure is ServiceUnavailable with the fork's verbatim reason.
        let cancel = self.client.cancel_site_deploy(deployment_id).await;

        if cancel.is_ok() {
            return Ok(Status::Canceled);
        }

        let details = self.get_deployment(deployment_id).await?;

        if details.status != Status::Building {
            return Ok(details.status);
        }

        Err(DeployError::ServiceUnavailable {
            service: "netlify".into(),
            reason: format!("Could not cancel the deployment: {deployment_id}"),
        })
    }

    async fn get_deployment_logs(
        &self,
        deployment_id: &str,
        _since: Option<Ms>,
    ) -> Result<Vec<Log>, DeployError> {
        // Deviation D3 (loud, never silently faked): the fork's
        // `getDeploymentLogs` requires the live socketeer dial; the protocol
        // is fully pinned in [`crate::netlify::logs`], the socket runtime is
        // the integration rung's piece.
        Err(DeployError::LogsRequireLiveSocket {
            deployment_id: deployment_id.to_string(),
            wss_url: NETLIFY_BUILD_LOGS_WSS_URL.into(),
        })
    }

    async fn register_webhook(
        &self,
        webhook_url: &str,
        project_ids: &[String],
    ) -> Result<WebhookRegistration, DeployError> {
        // Fork (`netlify.ts:389-417`): generate a 32-byte hex secret, inject
        // it as `?token=` (the Netlify API has no JWS signing for API-created
        // hooks — fork comment at `netlify.ts:393-395`), delete each site's
        // stale hooks first, then create 4 event hooks per site.
        guard_hook_ids(project_ids.len())?;

        if webhook_url.trim().is_empty() {
            return Err(DeployError::InvalidConfig {
                reason: "webhook_url is required".to_string(),
            });
        }

        let secret = hex::encode(self.core.runtime.secret32.fill()?);
        let hook_ids: Vec<String> = Vec::new();
        let signed_url = format!("{webhook_url}?token={secret}");

        for site_id in project_ids {
            self.cleanup_stale_hooks(site_id, webhook_url).await?;
        }

        let mut hook_ids = hook_ids;
        for site_id in project_ids {
            for event in NETLIFY_WEBHOOK_EVENTS {
                let body = json!({
                    "type": "url",
                    "event": event,
                    "data": { "url": signed_url },
                });

                let hook = self.client.create_hook_by_site_id(site_id, &body).await?;
                let Some(id) = hook.get("id").and_then(Value::as_str) else {
                    return Err(DeployError::MalformedResponse {
                        provider: "netlify".into(),
                        endpoint: "hooks".to_string(),
                        reason: format!("created hook for {event} carries no id"),
                    });
                };

                tracing::debug!(
                    site_id,
                    hook_id = id,
                    event,
                    "[webhook:netlify] Created hook"
                );
                hook_ids.push(id.to_string());
            }
        }

        Ok(WebhookRegistration {
            webhook_ids: hook_ids,
            webhook_secret: secret,
        })
    }

    async fn unregister_webhook(&self, webhook_ids: &[String]) -> Result<(), DeployError> {
        // Fork (`netlify.ts:433-435`): `Promise.allSettled` — individual
        // failures are swallowed (unlike the Vercel driver's sequential
        // throws).
        guard_hook_ids(webhook_ids.len())?;

        for id in webhook_ids {
            let _ = self.client.delete_hook(id).await;
        }

        Ok(())
    }

    fn verify_and_parse_webhook(
        &self,
        raw_body: &[u8],
        headers: &WebhookHeaders,
        webhook_secret: &str,
    ) -> Option<WebhookEvent> {
        // Fork (`netlify.ts:437-486`): URL-token verification on the
        // `x-webhook-token` header (the fork logs missing/mismatched tokens
        // and returns null); body state → mapped status → `STATE_TO_EVENT`
        // (Netlify's `canceled` state → null); fields per the precedence
        // families; timestamp = `published_at || updated_at || created_at`.
        let Some(token) = headers.unique("x-webhook-token") else {
            // Fork: `logger.warn('[webhook:netlify] Missing webhook token')`.
            tracing::warn!("[webhook:netlify] Missing webhook token");
            return None;
        };

        if !safe_eq(token.as_bytes(), webhook_secret.as_bytes()) {
            tracing::warn!("[webhook:netlify] Token mismatch");
            return None;
        }

        let body = parse_body(raw_body, "netlify", "webhook").ok()?;

        let status = map_status(opt_str(&body, "state").as_deref());
        let event_type = state_to_event(status)?;

        let url = opt_str(&body, "ssl_url")
            .or_else(|| opt_str(&body, "deploy_ssl_url"))
            .or_else(|| opt_str(&body, "url"));

        let timestamp = opt_ms(&body, "published_at")
            .or_else(|| opt_ms(&body, "updated_at"))
            .or_else(|| opt_ms(&body, "created_at"))?;

        Some(WebhookEvent {
            event_type,
            provider: ProviderType::Netlify,
            project_external_id: body
                .get("site_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            deployment_external_id: body
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            status,
            url,
            target: opt_str(&body, "context"),
            timestamp,
            raw: body,
        })
    }

    fn new_plan_id(&self, kind: &str) -> String {
        self.core.next_plan_id(self.provider(), kind)
    }
}

impl NetlifyDriver {
    /// Fork `cleanupStaleHooks` (`netlify.ts:419-431`): list the site's
    /// hooks, delete the ones whose `data.url` starts with our webhook URL —
    /// individual deletion failures are swallowed (`Promise.allSettled`).
    async fn cleanup_stale_hooks(
        &self,
        site_id: &str,
        webhook_url: &str,
    ) -> Result<(), DeployError> {
        let hooks = self.client.list_hooks_by_site_id(site_id).await?;

        let Some(hooks) = hooks.as_array() else {
            return Err(DeployError::MalformedResponse {
                provider: "netlify".into(),
                endpoint: "hooks".to_string(),
                reason: "expected a hooks array".to_string(),
            });
        };

        let stale: Vec<String> = hooks
            .iter()
            .filter_map(|hook| {
                let url = hook
                    .get("data")
                    .and_then(|data| data.get("url"))
                    .and_then(Value::as_str)?;
                url.starts_with(webhook_url).then(|| {
                    hook.get("id")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string()
                })
            })
            .filter(|id| !id.is_empty())
            .collect();

        if stale.is_empty() {
            return Ok(());
        }

        tracing::debug!(
            site_id,
            count = stale.len(),
            "[webhook:netlify] Cleaning up stale hook(s)"
        );

        for id in &stale {
            let _ = self.client.delete_hook(id).await;
        }

        Ok(())
    }
}
