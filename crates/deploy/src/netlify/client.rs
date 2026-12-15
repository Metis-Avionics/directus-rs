//! The `@netlify/api` SDK subset the fork's driver exercises, rebuilt on the
//! transport seam.
//!
//! Wire-shape authorities (fork `api/src/deployment/drivers/netlify.ts` +
//! the pinned SDK `@netlify/api@14.0.14`):
//!
//! * base `https://api.netlify.com/api/v1` (`openApiSpec.basePath`),
//! * `Authorization: Bearer {access_token}` (SDK `index.js:51`),
//! * path params substituted RAW (`url.js addPathParam` = `url.replace`),
//!   which is why these builders interpolate raw too,
//! * query params serialized `key=value` joined with `&`/`?` (picoquery
//!   `stringify` for the scalar values the fork passes),
//! * the SDK's internal 429 retry (`retry.js`: `MAX_RETRY = 5`,
//!   `wait = max(X-RateLimit-Reset*1000 − Date.now(), 1000)`, default delay
//!   `5e3`), and its `ETIMEDOUT`/`ECONNRESET` transport retries — carried
//!   here via the [`crate::runtime`] seams,
//! * errors: non-2xx → `HTTPError` (`message = statusText`), mapped through
//!   the driver's `handleApiError` exactly.

use std::sync::Arc;

use serde_json::Value;

use crate::error::DeployError;
use crate::netlify::client::sdk::MAX_RETRY;
use crate::runtime::DeployRuntime;
use crate::transport::query::append_param;
use crate::transport::{HttpMethod, HttpRequest, HttpResponse};
use crate::types::parse_body;

/// The SDK URL helpers (module kept separate so its constants cite the SDK).
pub(crate) mod sdk {
    /// SDK `MAX_RETRY` (`retry.js`).
    pub const MAX_RETRY: u32 = 5;
    /// SDK minimum retry delay (`MIN_RETRY_DELAY = 1e3`).
    pub const MIN_RETRY_DELAY_MS: i64 = 1_000;
    /// SDK default retry delay (`DEFAULT_RETRY_DELAY = 5e3`).
    pub const DEFAULT_RETRY_DELAY_MS: i64 = 5_000;
    /// SDK rate-limit reset header, in seconds (`X-RateLimit-Reset`).
    pub const RATE_LIMIT_RESET_HEADER: &str = "X-RateLimit-Reset";
    /// The SDK base (`openApiSpec.basePath` — `@netlify/api@14.0.14`; the
    /// driver doc comment above cites it per call).
    pub const API_BASE: &str = "https://api.netlify.com/api/v1";
}

/// The Netlify REST client (fork `new NetlifyAPI(access_token)`).
pub struct NetlifyClient {
    token: String,
    runtime: Arc<DeployRuntime>,
}

/// One REST operation's response.
type RestResult = Result<Value, DeployError>;

impl NetlifyClient {
    /// Construct (fork constructor).
    #[must_use]
    pub fn new(token: String, runtime: Arc<DeployRuntime>) -> Self {
        Self { token, runtime }
    }

    /// Every SDK method call the driver makes funnels through here: request
    /// shape + the SDK's internal retry, then `handleApiError` mapping.
    pub(super) async fn call(
        &self,
        method: HttpMethod,
        path: &str,
        query: Vec<(&'static str, String)>,
        body: Option<Vec<u8>>,
    ) -> RestResult {
        let mut url = format!("{}{path}", sdk::API_BASE);
        for (key, value) in &query {
            url = append_param(&url, key, value);
        }

        let mut attempt: u32 = 0;

        loop {
            let headers = vec![
                (
                    "authorization".to_string(),
                    format!("Bearer {}", self.token),
                ),
                ("content-type".to_string(), "application/json".to_string()),
            ];

            let request = HttpRequest {
                method,
                url: url.clone(),
                headers,
                body: body.clone(),
            };

            let response = match self.runtime.transport.send(request).await {
                Ok(response) => response,
                // SDK shouldRetry (retry.js:4-6): transport failures in the
                // ETIMEDOUT/ECONNRESET set, only; other non-HTTP errors are
                // rethrown as-is (fork netlify.ts:84, the parity row).
                Err(DeployError::Transport { ref code, .. })
                    if attempt < MAX_RETRY
                        && code
                            .as_ref()
                            .is_some_and(|code| code == "ETIMEDOUT" || code == "ECONNRESET") =>
                {
                    // Network retry has no response → the default 5s delay
                    // (retry.js:20-22).
                    attempt += 1;
                    self.runtime
                        .sleeper
                        .sleep_ms(sdk::DEFAULT_RETRY_DELAY_MS as u64)
                        .await;
                    continue;
                }
                Err(other) => return Err(other),
            };

            if response.status == 429 && attempt < MAX_RETRY {
                // SDK waitForRetry (`retry.js`): `wait = max(reset*1000 − now,
                // 1000)`; a missing header rides the default 5e3. The math
                // runs in `Number` doubles like the SDK — the reset header is
                // an integral second count, and epoch ms (≈2^41) is exact in
                // the f64 mantissa. The i64→f64 casts below are exact (small
                // constants); the float→int cast is Rust's saturating cast,
                // never a trap.
                attempt += 1;
                let default_ms = sdk::DEFAULT_RETRY_DELAY_MS as f64;
                let min_ms = sdk::MIN_RETRY_DELAY_MS as f64;
                let wait = match response.header(sdk::RATE_LIMIT_RESET_HEADER) {
                    Some(reset) => {
                        let reset_seconds = reset.parse::<f64>().unwrap_or(0.0);
                        let wait = (reset_seconds * 1000.0) - (self.runtime.clock.now_ms() as f64);
                        if wait.is_finite() { wait } else { default_ms }
                    }
                    None => default_ms,
                };
                self.runtime.sleeper.sleep_ms(wait.max(min_ms) as u64).await;
                continue;
            }

            return Self::finish(response, path);
        }
    }

    /// The fork's `handleApiError` (`netlify.ts:76-85`) on a finished
    /// response.
    fn finish(response: HttpResponse, path: &str) -> RestResult {
        if response.status < 400 {
            return parse_body(&response.body, "netlify", path);
        }

        if response.status == 401 || response.status == 403 {
            return Err(DeployError::InvalidCredentials);
        }

        Err(DeployError::ServiceUnavailable {
            service: "netlify".into(),
            reason: format!("Netlify API error: {}", response.status_text),
        })
    }

    /// `listSites(params)` → GET /sites (the fork's `testConnection` passes
    /// only `per_page: 1`; `listProjects` passes `{per_page: 100, page}`).
    pub(super) async fn list_sites(&self, page: Option<&str>, per_page: &str) -> RestResult {
        let mut query = vec![("per_page", per_page.to_string())];
        if let Some(page) = page {
            query.push(("page", page.to_string()));
        }

        self.call(HttpMethod::Get, "/sites", query, None).await
    }

    /// `listSitesForAccount({account_slug, ...params})` →
    /// GET /{account_slug}/sites.
    pub(super) async fn list_sites_for_account(
        &self,
        account_slug: &str,
        page: &str,
        per_page: &str,
    ) -> RestResult {
        self.call(
            HttpMethod::Get,
            &format!("/{account_slug}/sites"),
            vec![
                ("per_page", per_page.to_string()),
                ("page", page.to_string()),
            ],
            None,
        )
        .await
    }

    /// `getSite({siteId})` → GET /sites/{site_id} (raw path substitution).
    pub(super) async fn get_site(&self, site_id: &str) -> RestResult {
        self.call(
            HttpMethod::Get,
            &format!("/sites/{site_id}"),
            Vec::new(),
            None,
        )
        .await
    }

    /// `listSiteDeploys({site_id, per_page})` →
    /// GET /sites/{site_id}/deploys?per_page={per_page}.
    pub(super) async fn list_site_deploys(&self, site_id: &str, per_page: &str) -> RestResult {
        self.call(
            HttpMethod::Get,
            &format!("/sites/{site_id}/deploys"),
            vec![("per_page", per_page.to_string())],
            None,
        )
        .await
    }

    /// `getDeploy({deployId})` → GET /deploys/{deploy_id}.
    pub(super) async fn get_deploy(&self, deploy_id: &str) -> RestResult {
        self.call(
            HttpMethod::Get,
            &format!("/deploys/{deploy_id}"),
            Vec::new(),
            None,
        )
        .await
    }

    /// `createSiteBuild({site_id, clear_cache})` →
    /// POST /sites/{site_id}/builds?clear_cache={true|false}.
    ///
    /// Pinned quirk: the fork computes `clear_cache: options?.clearCache ||
    /// false`, so the key is ALWAYS in the query (fork
    /// `netlify.test.ts:397-401`).
    pub(super) async fn create_site_build(&self, site_id: &str, clear_cache: bool) -> RestResult {
        self.call(
            HttpMethod::Post,
            &format!("/sites/{site_id}/builds"),
            vec![("clear_cache", clear_cache.to_string())],
            None,
        )
        .await
    }

    /// `cancelSiteDeploy({deployId})` → POST /deploys/{deploy_id}/cancel.
    pub(super) async fn cancel_site_deploy(&self, deploy_id: &str) -> RestResult {
        self.call(
            HttpMethod::Post,
            &format!("/deploys/{deploy_id}/cancel"),
            Vec::new(),
            None,
        )
        .await
    }

    /// `listHooksBySiteId({site_id})` → GET /hooks?site_id={site_id}.
    pub(super) async fn list_hooks_by_site_id(&self, site_id: &str) -> RestResult {
        self.call(
            HttpMethod::Get,
            "/hooks",
            vec![("site_id", site_id.to_string())],
            None,
        )
        .await
    }

    /// `createHookBySiteId({site_id, body})` →
    /// POST /hooks?site_id={site_id} with body `{type:'url', event,
    /// data:{url}}`.
    pub(super) async fn create_hook_by_site_id(&self, site_id: &str, body: &Value) -> RestResult {
        self.call(
            HttpMethod::Post,
            "/hooks",
            vec![("site_id", site_id.to_string())],
            Some(body.to_string().into_bytes()),
        )
        .await
    }

    /// `deleteHook({hook_id})` → DELETE /hooks/{hook_id}.
    pub(super) async fn delete_hook(&self, hook_id: &str) -> RestResult {
        self.call(
            HttpMethod::Delete,
            &format!("/hooks/{hook_id}"),
            Vec::new(),
            None,
        )
        .await
    }
}
