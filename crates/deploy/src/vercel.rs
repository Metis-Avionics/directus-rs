//! The Vercel adapter — the fork's `api/src/deployment/drivers/vercel.ts`
//! (450 LOC) mirrored 1:1, transport-injected instead of axios-injected.
//!
//! Parity anchors (each pinned by `tests/vercel_parity.rs` against the fork's
//! vitest battery): Bearer auth + `teamId` scope, `pLimit(5)` → `Semaphore(5)`,
//! 429-retry (≤3, wait `max(reset*1000 − now, 1000)` or `1000*(n+1)`),
//! `body.error.message` error mapping, the status table, the pagination
//! cursor, the exact trigger body (undefined keys dropped like
//! `JSON.stringify`), and HMAC-SHA1 webhook verification.
//!
//! Wire notes that live here by fork citation, not preference:
//! * Node normalizes header names to lowercase on the wire — our requests
//!   carry lowercase names (the fork's axios config spellings
//!   `Authorization`/`Content-Type` never reach the network capitalized).
//! * Path interpolation is raw where the fork is raw
//!   (`/v9/projects/${projectId}` in `getProject`/`triggerDeployment`) and
//!   `encodeURIComponent`'d where the fork encodes
//!   (`listDeployments`, `getDeployment`, events, webhook delete).

use std::sync::Arc;

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use serde_json::{Map, Value, json};
use sha1::Sha1;
use tokio::sync::Semaphore;

use crate::driver::{DeployDriver, DriverCore, TriggerOptions, bounds, guard_hook_ids};
use crate::env::{VercelCredentials, VercelOptions};
use crate::error::DeployError;
use crate::runtime::DeployRuntime;
use crate::transport::query::{append_param, encode_uri_component};
use crate::transport::{HttpMethod, HttpRequest};
use crate::types::{
    Deployment, DeploymentDetails, LatestDeployment, Log, LogLevel, Ms, Project, ProviderType,
    Status, TriggerResult, WebhookEvent, WebhookRegistration, parse_body,
};
use crate::webhooks::{WEBHOOK_EVENT_TYPES, WebhookHeaders, safe_eq};

/// The fork's API base (`vercel.ts:101`).
const API_URL: &str = "https://api.vercel.com";

/// The fork's `pLimit(5)` (`vercel.ts:102`).
const MAX_INFLIGHT: usize = 5;

/// The fork's retry budget (`vercel.ts:131` — `retryCount < 3`).
const MAX_RETRIES: u32 = 3;

/// The four registered webhook events (fork `VERCEL_WEBHOOK_EVENTS`,
/// `vercel.ts:93-98`), in list order.
const VERCEL_WEBHOOK_EVENTS: [&str; 4] = [
    "deployment.created",
    "deployment.succeeded",
    "deployment.error",
    "deployment.canceled",
];

/// Map a Vercel state string to the normalized status (fork `mapStatus`,
/// `vercel.ts:163-179`): the four known states pass through lowercased,
/// everything else (incl. `queued/initializing/analyzing/deploying`) is
/// `building`.
#[must_use]
pub fn map_status(vercel_status: Option<&str>) -> Status {
    let normalized = vercel_status.unwrap_or("").to_lowercase();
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

/// The `x-vercel-signature` expected for a body+secret (fork
/// `createHmac('sha1', webhookSecret).update(rawBody).digest('hex')`,
/// `vercel.ts:419`).
///
/// # Errors
/// [`DeployError::InvalidConfig`] when HMAC key initialization fails
/// (RustCrypto accepts any key length, so this is a defensive named error).
pub fn expected_signature(secret: &str, raw_body: &[u8]) -> Result<String, DeployError> {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret.as_bytes()).map_err(|e| {
        DeployError::InvalidConfig {
            reason: format!("hmac key init failed: {e}"),
        }
    })?;
    mac.update(raw_body);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Pull `Ms` from a Vercel epoch-millis body field, loudly on absence (fork:
/// a missing `createdAt` would throw on the consumers; ours name the field).
fn ms_field(body: &Value, field: &str) -> Result<Ms, DeployError> {
    body.get(field)
        .and_then(Value::as_i64)
        .map(Ms::from_unix_millis)
        .ok_or(DeployError::UnrepresentableTimestamp {
            field: field.to_string().into(),
        })
}

/// JSON object insert mirroring `JSON.stringify` undefined-drop: only add a
/// key when the option exists (`vercel.ts:299-315` builds `{type,
/// productionBranch, repoId}` where absent keys are dropped by stringify).
fn insert_opt_str(map: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(value) = value {
        map.insert(key.to_string(), json!(value));
    }
}

/// The Vercel driver (fork `VercelDriver`).
pub struct VercelDriver {
    credentials: VercelCredentials,
    options: VercelOptions,
    core: DriverCore,
    inflight: Arc<Semaphore>,
}

/// Internal `mapProjectBase` target with the extra `getProject` fields,
/// finalized into [`Project`] once.
#[derive(Debug, Default)]
struct MappedProject {
    id: String,
    name: String,
    deployable: bool,
    framework: Option<String>,
    url: Option<String>,
    latest: Option<LatestDeployment>,
    created_at: Option<Ms>,
    updated_at: Option<Ms>,
}

impl From<MappedProject> for Project {
    fn from(p: MappedProject) -> Self {
        Self {
            id: p.id,
            name: p.name,
            url: p.url,
            framework: p.framework,
            deployable: p.deployable,
            created_at: p.created_at,
            updated_at: p.updated_at,
            latest_deployment: p.latest,
        }
    }
}

impl VercelDriver {
    /// Construct with typed credentials/options (fork constructor;
    /// `pLimit(5)` → `Semaphore(5)`).
    #[must_use]
    pub fn new(
        credentials: VercelCredentials,
        options: VercelOptions,
        runtime: Arc<DeployRuntime>,
    ) -> Self {
        Self {
            credentials,
            options,
            core: DriverCore::new(runtime),
            inflight: Arc::new(Semaphore::new(MAX_INFLIGHT)),
        }
    }

    /// Fork `mapProjectBase` (`vercel.ts:185-197`):
    /// `deployable = Boolean(link?.type)`, framework carried when present.
    fn map_project_base(project: &Value) -> MappedProject {
        MappedProject {
            id: project
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            name: project
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            deployable: project
                .get("link")
                .and_then(|link| link.get("type"))
                .and_then(Value::as_str)
                .is_some(),
            framework: project
                .get("framework")
                .and_then(Value::as_str)
                .map(str::to_string),
            ..MappedProject::default()
        }
    }

    /// The fork's `request<T>` (`vercel.ts:111-161`): auth headers, `teamId`
    /// scope, the 429 wait-and-retry math, and the error mapping.
    ///
    /// The recursion note: the fork re-enters `pLimit(5)` per retry (the
    /// retry occupies one limiter slot per attempt, so a storm of retries can
    /// saturate the limiter exactly as the fork's own structure would). The
    /// semaphore mirror preserves that behavior faithfully.
    #[allow(clippy::too_many_arguments)]
    async fn request(
        &self,
        endpoint: &str,
        method: HttpMethod,
        body: Option<Vec<u8>>,
        params: Vec<(&'static str, String)>,
        retry_count: u32,
    ) -> Result<Value, DeployError> {
        let _guard = self
            .inflight
            .acquire()
            .await
            .map_err(|_| DeployError::Transport {
                provider: "vercel".into(),
                provider_message: "concurrency limiter closed".to_string(),
                code: None,
            })?;

        // Fork: params spread `{...teamId?, ...options.params}` — scope first,
        // per-call second.
        let mut query: Vec<(&'static str, String)> = Vec::with_capacity(params.len());
        if let Some(team) = &self.options.team_id {
            query.push(("teamId", encode_uri_component(team)));
        }
        // Cloned (never moved) so the retry re-entry below can rebuild the
        // request exactly like the fork's recursion (`vercel.ts:132-149`
        // re-invokes the same closure with the same args).
        query.extend(params.clone());

        let mut url = format!("{API_URL}{endpoint}");
        for (key, value) in &query {
            url = append_param(&url, key, value);
        }

        let headers = vec![
            (
                "authorization".to_string(),
                format!("Bearer {}", self.credentials.access_token),
            ),
            ("content-type".to_string(), "application/json".to_string()),
        ];

        let response = self
            .core
            .runtime
            .transport
            .send(HttpRequest {
                method,
                url: url.clone(),
                headers,
                // Cloned so the retry re-entry re-sends the exact body (the
                // fork's recursion re-invokes the same closure); caller bodies
                // are the small trigger payloads only.
                body: body.clone(),
            })
            .await
            .map_err(|err| match err {
                DeployError::Transport {
                    provider_message: message,
                    code,
                    ..
                } => DeployError::Transport {
                    provider: "vercel".into(),
                    provider_message: message,
                    code,
                },
                other => other,
            })?;

        // Rate limiting with retry (fork verbatim, `vercel.ts:127-143`).
        if response.status == 429 {
            let reset_at = response
                .header("x-ratelimit-reset")
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            let limit = response
                .header("x-ratelimit-limit")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);

            if retry_count < MAX_RETRIES {
                // `waitTime = resetAt > 0 ? Math.max(resetAt*1000 - Date.now(),
                // 1000) : 1000*(retryCount+1)` — a past reset is bounded at the
                // 1000 ms floor by the max() itself.
                let wait_ms = if reset_at > 0 {
                    // The header value is trusted as far as parsing carries a
                    // well-formed i64; the multiplication cannot panic
                    // (`saturating_mul` — an absurd reset rides the fork's max()
                    // floor at worst, never a debug overflow).
                    (reset_at.saturating_mul(1000) - self.core.runtime.clock.now_ms()).max(1000)
                } else {
                    1000 * i64::from(retry_count + 1)
                };

                self.core
                    .runtime
                    .sleeper
                    .sleep_ms(u64::try_from(wait_ms).unwrap_or(0))
                    .await;

                return Box::pin(self.request(endpoint, method, body, params, retry_count + 1))
                    .await;
            }

            // Max retries exceeded (fork verbatim: `new Date(resetAt*1000)`
            // when `resetAt > 0`, else `Date.now()`).
            let reset_ms = if reset_at > 0 {
                reset_at * 1000
            } else {
                self.core.runtime.clock.now_ms()
            };

            return Err(DeployError::RateLimited {
                limit,
                reset_at_ms: Ms::from_unix_millis(reset_ms),
            });
        }

        if response.status >= 400 {
            // Fork: `body?.error?.message || 'Vercel API error: {status}'`;
            // 401/403 → InvalidCredentials, otherwise ServiceUnavailable.
            let body = parse_body(&response.body, "vercel", endpoint)?;

            let message = body
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .map_or_else(
                    || format!("Vercel API error: {}", response.status),
                    str::to_string,
                );

            if response.status == 401 || response.status == 403 {
                return Err(DeployError::InvalidCredentials);
            }

            return Err(DeployError::ServiceUnavailable {
                service: "vercel".into(),
                reason: message,
            });
        }

        parse_body(&response.body, "vercel", endpoint)
    }
}

#[async_trait]
impl DeployDriver for VercelDriver {
    fn provider(&self) -> ProviderType {
        ProviderType::Vercel
    }

    async fn test_connection(&self) -> Result<(), DeployError> {
        // Fork (`vercel.ts:181-183`): GET /v9/projects?limit=1.
        self.request(
            "/v9/projects",
            HttpMethod::Get,
            None,
            vec![("limit", "1".to_string())],
            0,
        )
        .await?;
        Ok(())
    }

    async fn list_projects(&self) -> Result<Vec<Project>, DeployError> {
        // Fork (`vercel.ts:199-215`): do/while over `pagination.next` →
        // `until` cursor.
        let mut all: Vec<Project> = Vec::new();
        let mut until: Option<String> = None;
        let mut pages: u32 = 0;

        loop {
            pages += 1;
            if pages > bounds::MAX_PAGES {
                return Err(DeployError::BoundsExceeded {
                    what: "pages".into(),
                    max: bounds::MAX_PAGES,
                    given: pages,
                });
            }

            let mut params = vec![("limit", "100".to_string())];
            if let Some(cursor) = &until {
                params.push(("until", encode_uri_component(cursor)));
            }

            let response = self
                .request("/v9/projects", HttpMethod::Get, None, params, 0)
                .await?;

            let projects = response
                .get("projects")
                .and_then(Value::as_array)
                .ok_or_else(|| DeployError::MalformedResponse {
                    provider: "vercel".into(),
                    endpoint: "/v9/projects".to_string(),
                    reason: "missing projects array".to_string(),
                })?;

            all.extend(
                projects
                    .iter()
                    .map(Self::map_project_base)
                    .map(MappedProject::into),
            );

            match response
                .get("pagination")
                .and_then(|p| p.get("next"))
                .and_then(Value::as_i64)
                .map(|next| next.to_string())
            {
                Some(cursor) => until = Some(cursor),
                None => return Ok(all),
            }
        }
    }

    async fn get_project(&self, project_id: &str) -> Result<Project, DeployError> {
        // Fork (`vercel.ts:217-245`): RAW path interpolation; url =
        // `https://{production.alias[0]}`; latest from
        // `readyState`+`createdAt` (+`readyAt` when present); created/updated
        // when truthy.
        let endpoint = format!("/v9/projects/{project_id}");
        let project = self
            .request(&endpoint, HttpMethod::Get, None, Vec::new(), 0)
            .await?;
        let mut mapped = Self::map_project_base(&project);

        if let Some(production) = project
            .get("targets")
            .and_then(|targets| targets.get("production"))
        {
            if let Some(alias) = production
                .get("alias")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
            {
                mapped.url = Some(format!("https://{alias}"));
            }

            if let (Some(ready_state), Some(created)) = (
                production.get("readyState").and_then(Value::as_str),
                production.get("createdAt").and_then(Value::as_i64),
            ) {
                mapped.latest = Some(LatestDeployment {
                    status: map_status(Some(ready_state)),
                    created_at: Ms::from_unix_millis(created),
                    finished_at: production
                        .get("readyAt")
                        .and_then(Value::as_i64)
                        .map(Ms::from_unix_millis),
                });
            }
        }

        if let Ok(created) = ms_field(&project, "createdAt") {
            mapped.created_at = Some(created);
        }
        if let Ok(updated) = ms_field(&project, "updatedAt") {
            mapped.updated_at = Some(updated);
        }

        Ok(mapped.into())
    }

    async fn list_deployments(
        &self,
        project_id: &str,
        limit: Option<u32>,
    ) -> Result<Vec<Deployment>, DeployError> {
        // Fork (`vercel.ts:247-269`): `projectId={encodeURIComponent}&limit={limit}`;
        // id from `uid`; url `https://{url}`; finished from `ready`;
        // `projectId ?? projectId` fallback.
        let limit = limit.unwrap_or(20);
        if limit > bounds::MAX_LIST_LIMIT {
            return Err(DeployError::BoundsExceeded {
                what: "list limit".into(),
                max: bounds::MAX_LIST_LIMIT,
                given: limit,
            });
        }

        let endpoint = format!(
            "/v6/deployments?projectId={}&limit={limit}",
            encode_uri_component(project_id)
        );
        let response = self
            .request(&endpoint, HttpMethod::Get, None, Vec::new(), 0)
            .await?;

        let deployments = response
            .get("deployments")
            .and_then(Value::as_array)
            .ok_or_else(|| DeployError::MalformedResponse {
                provider: "vercel".into(),
                endpoint: endpoint.clone(),
                reason: "missing deployments array".to_string(),
            })?;

        let mut out = Vec::with_capacity(deployments.len());
        for deployment in deployments {
            let created_at = ms_field(deployment, "createdAt")?;
            let project = deployment
                .get("projectId")
                .and_then(Value::as_str)
                .unwrap_or(project_id);

            out.push(Deployment {
                id: deployment
                    .get("uid")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                project_id: project.to_string(),
                status: map_status(deployment.get("state").and_then(Value::as_str)),
                url: deployment
                    .get("url")
                    .and_then(Value::as_str)
                    .map(|u| format!("https://{u}")),
                created_at,
                finished_at: deployment
                    .get("ready")
                    .and_then(Value::as_i64)
                    .map(Ms::from_unix_millis),
                error_message: None,
                meta: None,
            });
        }

        Ok(out)
    }

    async fn get_deployment(&self, deployment_id: &str) -> Result<DeploymentDetails, DeployError> {
        // Fork (`vercel.ts:271-290`): encodeURIComponent'd path; `status ||
        // state` fallback; project_id falls back to '' when absent.
        let endpoint = format!("/v13/deployments/{}", encode_uri_component(deployment_id));
        let deployment = self
            .request(&endpoint, HttpMethod::Get, None, Vec::new(), 0)
            .await?;

        Ok(DeploymentDetails {
            id: deployment
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            project_id: deployment
                .get("projectId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            status: map_status(
                deployment
                    .get("status")
                    .and_then(Value::as_str)
                    .or_else(|| deployment.get("state").and_then(Value::as_str)),
            ),
            url: deployment
                .get("url")
                .and_then(Value::as_str)
                .map(|u| format!("https://{u}")),
            created_at: ms_field(&deployment, "createdAt")?,
            finished_at: deployment
                .get("ready")
                .and_then(Value::as_i64)
                .map(Ms::from_unix_millis),
            error_message: None,
            logs: None,
        })
    }

    async fn trigger_deployment(
        &self,
        project_id: &str,
        options: TriggerOptions,
    ) -> Result<TriggerResult, DeployError> {
        // Fork (`vercel.ts:292-335`): fetch the project for the name +
        // gitSource, then POST /v13/deployments with
        // `{name, project, target? (production unless preview), gitSource?}`;
        // `forceNew=1` when clearCache; url `https://{url}`.
        let project_endpoint = format!("/v9/projects/{project_id}");
        let project = self
            .request(&project_endpoint, HttpMethod::Get, None, Vec::new(), 0)
            .await?;

        let name = project
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();

        // Key insertion order mirrors the fork's spread order; JSON.stringify
        // drops undefined keys → insert_opt_str for the optional gitSource
        // fields.
        let mut body = Map::new();
        body.insert("name".to_string(), json!(name));
        body.insert("project".to_string(), json!(project_id));

        if !options.preview {
            body.insert("target".to_string(), json!("production"));
        }

        let link = project.get("link");
        let link_type = link.and_then(|l| l.get("type")).and_then(Value::as_str);

        if let Some(link_type) = link_type {
            let link = link.unwrap_or(&Value::Null);
            let mut git_source = Map::new();
            git_source.insert("type".to_string(), json!(link_type));
            insert_opt_str(
                &mut git_source,
                "ref",
                link.get("productionBranch").and_then(Value::as_str),
            );
            insert_opt_str(
                &mut git_source,
                "repoId",
                link.get("repoId").and_then(Value::as_str),
            );
            body.insert("gitSource".to_string(), Value::Object(git_source));
        }

        // `forceNew=1 skips build cache when clearCache is true`
        // (vercel.ts:317-321).
        let mut params: Vec<(&'static str, String)> = Vec::new();
        if options.clear_cache {
            params.push(("forceNew", "1".to_string()));
        }

        let payload = Value::Object(body).to_string();
        let response = self
            .request(
                "/v13/deployments",
                HttpMethod::Post,
                Some(payload.into_bytes()),
                params,
                0,
            )
            .await?;

        Ok(TriggerResult {
            deployment_id: response
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            status: map_status(response.get("status").and_then(Value::as_str)),
            url: response
                .get("url")
                .and_then(Value::as_str)
                .map(|u| format!("https://{u}")),
            created_at: ms_field(&response, "createdAt")?,
        })
    }

    async fn cancel_deployment(&self, deployment_id: &str) -> Result<Status, DeployError> {
        // Fork (`vercel.ts:337-356`): PATCH cancel; on any error interrogate
        // the deployment — a non-building status wins; a still-building
        // deployment with a failed cancel is ServiceUnavailable with the
        // fork's verbatim reason.
        let endpoint = format!(
            "/v12/deployments/{}/cancel",
            encode_uri_component(deployment_id)
        );

        if self
            .request(&endpoint, HttpMethod::Patch, None, Vec::new(), 0)
            .await
            .is_ok()
        {
            return Ok(Status::Canceled);
        }

        let details = self.get_deployment(deployment_id).await?;

        if details.status != Status::Building {
            return Ok(details.status);
        }

        Err(DeployError::ServiceUnavailable {
            service: "vercel".into(),
            reason: format!("Could not cancel the deployment: {deployment_id}"),
        })
    }

    async fn get_deployment_logs(
        &self,
        deployment_id: &str,
        since: Option<Ms>,
    ) -> Result<Vec<Log>, DeployError> {
        // Fork (`vercel.ts:358-382`): /v3/deployments/{id}/events
        // (+ `?since={ms}`); keep stdout/stderr/command; command → info;
        // text = `event.text || event.payload?.text || ''`; `delimiter`
        // events are filtered out.
        let mut endpoint = format!(
            "/v3/deployments/{}/events",
            encode_uri_component(deployment_id)
        );
        if let Some(since) = since {
            endpoint = append_param(&endpoint, "since", &since.unix_ms().to_string());
        }

        let response = self
            .request(&endpoint, HttpMethod::Get, None, Vec::new(), 0)
            .await?;

        let events = response
            .as_array()
            .ok_or_else(|| DeployError::MalformedResponse {
                provider: "vercel".into(),
                endpoint: endpoint.clone(),
                reason: "expected an events array".to_string(),
            })?;

        let mut out = Vec::with_capacity(events.len());
        for event in events {
            let log_type = match event.get("type").and_then(Value::as_str).unwrap_or("") {
                "stderr" => Some(LogLevel::Stderr),
                "command" => Some(LogLevel::Info),
                "stdout" => Some(LogLevel::Stdout),
                _ => None,
            };
            // Delimiter and other non-log events are filtered (fork's
            // keep-list is exactly stdout/stderr/command).
            let Some(log_type) = log_type else {
                continue;
            };

            let created = event.get("created").and_then(Value::as_i64).ok_or(
                DeployError::UnrepresentableTimestamp {
                    field: "created".into(),
                },
            )?;

            let message = event
                .get("text")
                .and_then(Value::as_str)
                .or_else(|| {
                    event
                        .get("payload")
                        .and_then(|payload| payload.get("text"))
                        .and_then(Value::as_str)
                })
                .unwrap_or("")
                .to_string();

            out.push(Log {
                timestamp: Ms::from_unix_millis(created),
                log_type,
                message,
            });
        }

        Ok(out)
    }

    async fn register_webhook(
        &self,
        webhook_url: &str,
        project_ids: &[String],
    ) -> Result<WebhookRegistration, DeployError> {
        // Fork (`vercel.ts:384-398`): single POST /v1/webhooks with
        // `{url, events:[deployment.created,succeeded,error,canceled],
        // projectIds}` — the provider issues `{id, secret}`.
        guard_hook_ids(project_ids.len())?;

        if webhook_url.trim().is_empty() {
            return Err(DeployError::InvalidConfig {
                reason: "webhook_url is required".to_string(),
            });
        }

        let body = json!({
            "url": webhook_url,
            "events": VERCEL_WEBHOOK_EVENTS,
            "projectIds": project_ids,
        });

        let response = self
            .request(
                "/v1/webhooks",
                HttpMethod::Post,
                Some(body.to_string().into_bytes()),
                Vec::new(),
                0,
            )
            .await?;

        Ok(WebhookRegistration {
            webhook_ids: vec![
                response
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
            ],
            webhook_secret: response
                .get("secret")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        })
    }

    async fn unregister_webhook(&self, webhook_ids: &[String]) -> Result<(), DeployError> {
        // Fork (`vercel.ts:400-406`): sequential deletes; a failure THROWS
        // (the pinned difference from the fork's Netlify allSettled arm).
        guard_hook_ids(webhook_ids.len())?;

        for id in webhook_ids {
            let endpoint = format!("/v1/webhooks/{}", encode_uri_component(id));
            self.request(&endpoint, HttpMethod::Delete, None, Vec::new(), 0)
                .await?;
        }

        Ok(())
    }

    fn verify_and_parse_webhook(
        &self,
        raw_body: &[u8],
        headers: &WebhookHeaders,
        webhook_secret: &str,
    ) -> Option<WebhookEvent> {
        // Fork (`vercel.ts:408-449`): x-vercel-signature = HMAC-SHA1 hex;
        // length + timing-safe compare; the body type must be one of the four
        // events; required `payload.project.id` / `payload.deployment.id` —
        // absent ids reject (`None`) where the fork's undefined would
        // propagate (documented deviation).
        let signature = headers.unique("x-vercel-signature")?;
        let expected = expected_signature(webhook_secret, raw_body).ok()?;

        if !safe_eq(signature.as_bytes(), expected.as_bytes()) {
            return None;
        }

        let body = parse_body(raw_body, "vercel", "webhook").ok()?;

        let event_type = body.get("type").and_then(Value::as_str)?;
        let Some(seat) = VERCEL_WEBHOOK_EVENTS.iter().position(|t| *t == event_type) else {
            tracing::trace!("vercel webhook: unsupported event type {event_type}");
            return None;
        };
        let event_type = WEBHOOK_EVENT_TYPES[seat];

        let payload = body.get("payload")?;
        let deployment = payload.get("deployment")?;
        let project = payload.get("project")?;

        let deployment_external_id = deployment.get("id").and_then(Value::as_str)?.to_string();
        let project_external_id = project.get("id").and_then(Value::as_str)?.to_string();

        let timestamp = body.get("createdAt").and_then(Value::as_i64)?;

        Some(WebhookEvent {
            event_type,
            provider: ProviderType::Vercel,
            project_external_id,
            deployment_external_id,
            status: event_type.to_status(),
            url: deployment
                .get("url")
                .and_then(Value::as_str)
                .map(|u| format!("https://{u}")),
            target: payload
                .get("target")
                .and_then(Value::as_str)
                .map(str::to_string),
            timestamp: Ms::from_unix_millis(timestamp),
            raw: body,
        })
    }

    fn new_plan_id(&self, kind: &str) -> String {
        self.core.next_plan_id(self.provider(), kind)
    }
}
