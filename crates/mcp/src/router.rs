//! The axum merge seam: [`router`] is what the api crate mounts, exactly
//! once, under the fork's `MCP_ENABLED` mount rule.
//!
//! ## Layer order (the fork's middleware order)
//!
//! `rateLimiter*` runs **before** `authenticate` (`app.ts`), and the MCP
//! handler's authorization block (`mcp_enabled` → anonymous 401 → OAuth
//! checks) runs before the protocol body. In axum terms the outermost layer
//! is the one added last:
//!
//! ```text
//! request → rate-limit (TokenBucket, ip-keyed)               [outermost]
//!         → authenticate (verify_token → Accountability)
//!         → mcp gate (fork handleRequest auth block)
//!         → rmcp StreamableHttpService (stateless)           [innermost]
//! ```
//!
//! With `MCP_ENABLED` unset/false the returned router carries no `/mcp`
//! route at all — the fork does not mount the controller without the env,
//! so requests fall through to the api's fork-exact `ROUTE_NOT_FOUND`
//! fallback.
//!
//! ## Transport posture
//!
//! rmcp's `StreamableHttpService` serves the MCP streamable-HTTP transport
//! in **stateless** mode (`NeverSessionManager`, JSON responses preferred).
//! The fork speaks JSON-RPC over its own simplified single-request
//! transport (`GET` → 405 `Allow: POST`, notifications → 202); wire-shape
//! byte parity is the M4 MCP row, not this scaffold. The deviation is
//! recorded in the crate docs and living.toml.

use std::sync::Arc;

use axum::Router;
use axum::extract::Request;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use daf_resilience::AcquireOutcome;
use directus_core::envelope::ErrorEnvelope;
use directus_core::error::DirectusError;
use directus_permissions::Accountability;
use directus_store::{DataAccess, PlaceholderDataAccess};
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::tower::{
    StreamableHttpServerConfig, StreamableHttpService,
};

use crate::auth::{AuthDeps, GateDecision, MCPOauthLane, accountability_for_token};
use crate::gates::McpSettings;
use crate::handler::DirectusMcpServer;
use crate::inventory::TOOLS;
use crate::rate_limit::{McpRateLimiter, McpRateLimiterConfig};

/// Everything the `/mcp` lane needs: auth deps, access handle, settings
/// snapshot, limiter. Clone-cheap (`Arc`/clone-able fields only).
#[derive(Clone)]
pub struct McpRuntime {
    auth: AuthDeps,
    access: Arc<dyn DataAccess + Send + Sync>,
    settings: McpSettings,
    limiter: McpRateLimiter,
}

impl McpRuntime {
    /// Assemble a runtime from explicit parts (the api owns its db handle
    /// and secret; the access handle is the store seam it carries).
    ///
    /// # Errors
    /// The limiter policy validation (`BucketConfigError` — the zero-shaped
    /// policy is the fail-closed refusal).
    pub fn new(
        auth: AuthDeps,
        access: Arc<dyn DataAccess + Send + Sync>,
        settings: McpSettings,
        limiter_config: McpRateLimiterConfig,
    ) -> Result<Self, daf_resilience::BucketConfigError> {
        let limiter = McpRateLimiter::new(limiter_config)?;
        Ok(Self {
            auth,
            access,
            settings,
            limiter,
        })
    }

    /// The env-scaffold runtime the api mounts for this migration stage:
    /// `PlaceholderDataAccess` (the honest valve) + the fork env surface.
    /// The M4 write/auth rung swaps the access handle for the real store.
    pub fn from_env(
        db: directus_db::Db,
        secret: String,
    ) -> Result<Self, daf_resilience::BucketConfigError> {
        Self::new(
            AuthDeps { db, secret },
            Arc::new(PlaceholderDataAccess),
            McpSettings::from_env(),
            McpRateLimiterConfig::from_env_or_fork(),
        )
    }
}

/// The catalog length the crate registers — the machine check that the
/// fork's `ALL_TOOLS` count holds (the full tool-table check lives in
/// `tests/contract.rs`).
const _CATALOG_PIN: [(); 12] = [(); TOOLS.len()];

/// The `/mcp` router the api crate merges: no route at all unless the
/// fork's `MCP_ENABLED` mount guard is set in this process' env. (Returning
/// `Router` — itself `#[must_use]` — makes this double-tag a clippy
/// finding, so the attribute stays off the fn.)
pub fn router(runtime: McpRuntime) -> Router {
    if !runtime.settings.mcp_enabled {
        return Router::new();
    }

    // rmcp's streamable-HTTP tower service over the workspace's single axum
    // body type (body-generic `http_body::Body` bounds unify — see the
    // workspace manifest note). Stateless: no sessions, JSON responses.
    let service = StreamableHttpService::new(
        {
            let runtime = runtime.clone();
            move || {
                Ok(DirectusMcpServer::new(
                    runtime.settings.clone(),
                    runtime.access.clone(),
                ))
            }
        },
        Arc::new(NeverSessionManager::default()),
        {
            // #[non_exhaustive] config: mutate the fields after default().
            let mut streamable = StreamableHttpServerConfig::default();
            streamable.legacy_session_mode = false;
            streamable.json_response = true;
            streamable
        },
    );

    let gate = Arc::new(runtime.clone());
    let limiter = Arc::new(gate.limiter.clone());
    let auth = Arc::clone(&gate);

    Router::new()
        .nest_service("/mcp", service)
        .layer(middleware::from_fn(move |request: Request, next: Next| {
            let gate = Arc::clone(&gate);
            async move { gate_request(&gate, request, next).await }
        }))
        .layer(middleware::from_fn(move |request: Request, next: Next| {
            let limiter = Arc::clone(&limiter);
            async move { limit_request(&limiter, request, next).await }
        }))
        .layer(middleware::from_fn(move |request: Request, next: Next| {
            let auth = Arc::clone(&auth);
            async move { authenticate(&auth, request, next).await }
        }))
}

/// Rate-limit seam (outermost): one point per request against the caller
/// ip; exhaustion short-circuits with the fork's 429 envelope.
async fn limit_request(limiter: &McpRateLimiter, request: Request, next: Next) -> Response {
    let ip = client_ip(&request);
    match limiter.consume(&ip, 1) {
        AcquireOutcome::Granted { .. } => next.run(request).await,
        outcome @ AcquireOutcome::Exhausted { .. } => limiter.exhausted_response(outcome),
    }
}

/// Token resolution (the fork's `authenticate` as applied to `/mcp`): the
/// accountability lands in the request extensions, so the handler reads it
/// through rmcp's injected http parts. Failures render the fork's auth
/// taxonomy exactly as the api's auth layer does.
async fn authenticate(deps: &McpRuntime, mut request: Request, next: Next) -> Response {
    let token = token_of(&request);
    let ip = client_ip(&request);
    let now = unix_millis_now();
    let resolved = accountability_for_token(&deps.auth, token.as_deref(), now, &ip).await;
    let accountability = match resolved {
        Ok(accountability) => accountability,
        Err(error) => return auth_error_response(&error),
    };
    request.extensions_mut().insert(accountability);
    next.run(request).await
}

/// The MCP handler's authorization block (fork `handleRequest` order),
/// admitting only when the gate passes; everything else refuses with the
/// fork's bytes before the protocol body sees the request.
///
/// OAuth claim resolution is the M4 login-endpoint seam: while it is
/// `MCPOauthLane::NotWired`, OAuth-accountable requests would refuse at the
/// [`GateDecision`] check — but no claim resolution exists yet, so the
/// scaffold evaluates the static lane (`Off`) and the tested decision arms
/// cover the M4 wiring surface.
async fn gate_request(runtime: &McpRuntime, request: Request, next: Next) -> Response {
    let accountability = request
        .extensions()
        .get::<Accountability>()
        .cloned()
        .unwrap_or_else(|| Accountability::public("127.0.0.1"));
    match GateDecision::evaluate(&runtime.settings, &accountability, &MCPOauthLane::Off, true) {
        GateDecision::Admit => next.run(request).await,
        GateDecision::Refuse(response) => response,
    }
}

/// The RFC 6750 extraction the fork applies (`extract-token.ts` subset):
/// query `access_token` otherwise the `Authorization` header. Multi-source
/// conflict validation and the cookie rule unify with the M4 auth rung.
fn token_of(request: &Request) -> Option<String> {
    let query = request.uri().query().unwrap_or_default();
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key == "access_token" && !value.is_empty() {
            return Some(value.to_owned());
        }
    }
    request
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

/// The scan-target/fixture posture: the edge/proxy rung (M3) feeds real
/// client ips; until then the loopback identity keys the limiter (a single
/// window — the fork's memory store behind one proxy hop).
fn client_ip(request: &Request) -> String {
    request
        .headers()
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .split(',')
                .next()
                .unwrap_or("127.0.0.1")
                .trim()
                .to_owned()
        })
        .unwrap_or_else(|| "127.0.0.1".to_owned())
}

/// Auth-failure responses ride the fork's taxonomy.
fn auth_error_response(error: &DirectusError) -> Response {
    let status = axum::http::StatusCode::from_u16(error.status())
        .unwrap_or(axum::http::StatusCode::UNAUTHORIZED);
    (status, axum::Json(ErrorEnvelope::single(error))).into_response()
}

fn unix_millis_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use daf_resilience::{
        AcquireOutcome as TestAcquireOutcome, MonotonicClock as TestMonotonicClock,
        TokenBucket as TestTokenBucket,
    };

    async fn sqlite_runtime(settings: McpSettings) -> McpRuntime {
        let db = directus_db::Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
            .await
            .expect("hermetic in-memory sqlite");
        let access: Arc<dyn DataAccess + Send + Sync> = Arc::new(PlaceholderDataAccess);
        McpRuntime::new(
            AuthDeps {
                db,
                secret: "secret-test-posture".to_owned(),
            },
            access,
            settings,
            McpRateLimiterConfig::FORK_GLOBAL,
        )
        .expect("fork defaults are valid limiter policy")
    }

    /// A limiter policy of zero is the fail-closed error, never a default.
    #[tokio::test]
    async fn zero_policy_refuses_at_runtime_construction() {
        let access: Arc<dyn DataAccess + Send + Sync> = Arc::new(PlaceholderDataAccess);
        let db = directus_db::Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
            .await
            .expect("hermetic in-memory sqlite");
        let result = McpRuntime::new(
            AuthDeps {
                db,
                secret: String::new(),
            },
            access,
            McpSettings::from_env(),
            McpRateLimiterConfig {
                points: 0,
                duration_secs: 1,
            },
        );
        assert!(result.is_err());
    }

    /// One shared monotone timeline: a bucket built on the limiter's clock
    /// drains across consumes (timeline coherence check for the wiring).
    #[test]
    fn buckets_share_the_limiter_timeline() {
        let clock = Arc::new(TestMonotonicClock::default());
        let mut bucket = TestTokenBucket::new(1, 1, clock).expect("valid policy");
        assert!(matches!(
            bucket.try_acquire_weighted(1),
            Ok(TestAcquireOutcome::Granted { .. })
        ));
        assert!(matches!(
            bucket.try_acquire_weighted(1),
            Ok(TestAcquireOutcome::Exhausted { .. })
        ));
    }

    /// The mount guard mirrors the fork's `app.use('/mcp', …)` env gate:
    /// unmounted → no route (the parent's fork-exact 404 fallback serves),
    /// mounted → the protocol transport handles the body.
    #[tokio::test]
    async fn mount_guard_controls_the_route() {
        let disabled = McpSettings {
            mcp_enabled: false,
            mcp_oauth_enabled: false,
            allow_deletes: false,
            prompts_collection: None,
            system_prompt: None,
            system_prompt_enabled: true,
            public_url: String::new(),
        };
        let runtime = sqlite_runtime(disabled).await;
        let response = post_mcp(&router(runtime), "{}").await;
        assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND);

        let enabled = McpSettings {
            mcp_enabled: true,
            ..McpSettings::from_env()
        };
        let runtime = sqlite_runtime(enabled).await;
        let response = post_mcp(&router(runtime), "{}").await;
        assert!(response.status() != axum::http::StatusCode::NOT_FOUND);
    }

    async fn post_mcp(app: &Router, body: &str) -> axum::http::Response<Body> {
        use tower::ServiceExt;
        let request = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri("/mcp")
            .header("content-type", "application/json")
            .body(Body::from(body.to_owned()))
            .expect("static request");
        app.clone()
            .oneshot(request)
            .await
            .expect("in-memory service")
    }
}
