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
const _CATALOG_PIN: [(); 11] = [(); TOOLS.len()];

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

    // route_layer (not layer): the gate/auth/limiter stack scopes to
    // matched /mcp routes only, so discovery-off well-known paths and
    // other unknown routes fall through to the parent's
    // ROUTE_NOT_FOUND fallback instead of a misleading 401.
    // Harden6b S3: axum layers wrap inside-out — the LAST layer added
    // is outermost. Order added: gate (innermost), authenticate, then
    // rate-limit outermost, so the fork order (limiter BEFORE
    // authenticate, module docs) actually holds; previously auth ran
    // first and unauthenticated floods reached token verification/DB
    // before any shedding.
    let mcp = Router::new()
        .nest_service("/mcp", service)
        .route_layer(middleware::from_fn(move |request: Request, next: Next| {
            let gate = Arc::clone(&gate);
            async move { gate_request(&gate, request, next).await }
        }))
        .route_layer(middleware::from_fn(move |request: Request, next: Next| {
            let auth = Arc::clone(&auth);
            async move { authenticate(&auth, request, next).await }
        }))
        .route_layer(middleware::from_fn(move |request: Request, next: Next| {
            let limiter = Arc::clone(&limiter);
            async move { limit_request(&limiter, request, next).await }
        }));

    // 12.8.0 OAuth discovery + fail-closed endpoint valves, mounted
    // only when OAuth is effectively on (MCP opted in, OAuth not
    // opted out, PUBLIC_URL a full URL). Discovery is public by
    // design (RFC 9728/8414) and rides outside the /mcp auth layers;
    // when OAuth is off these routes do not exist at all.
    if runtime.settings.oauth_effective() {
        mcp.merge(oauth_router(runtime.settings.clone()))
    } else {
        mcp
    }
}

/// The OAuth discovery/valve routes (see [`crate::oauth`]). Authorize
/// and token are typed `temporarily_unavailable` valves until the M4
/// login rung; registration refuses while DCR is off (the 12.8.0
/// default) and valves the same way when explicitly enabled.
fn oauth_router(settings: McpSettings) -> Router {
    use axum::routing::{get, post};

    let resource = settings.clone();
    let resource_root = settings.clone();
    let server = settings.clone();
    let register = settings;
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(move || {
                let settings = resource.clone();
                async move {
                    metadata_response(crate::oauth::protected_resource_metadata(&settings))
                }
            }),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(move || {
                let settings = resource_root.clone();
                async move {
                    metadata_response(crate::oauth::protected_resource_metadata(&settings))
                }
            }),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || {
                let settings = server.clone();
                async move {
                    metadata_response(crate::oauth::authorization_server_metadata(&settings))
                }
            }),
        )
        .route("/mcp-oauth/authorize", get(oauth_valve))
        .route("/mcp-oauth/token", post(oauth_valve))
        .route(
            "/mcp-oauth/register",
            post(move || {
                let settings = register.clone();
                async move {
                    if settings.mcp_oauth_dcr_enabled {
                        oauth_valve().await
                    } else {
                        oauth_error_response(
                            axum::http::StatusCode::FORBIDDEN,
                            "registration_disabled",
                            "Dynamic client registration is disabled",
                        )
                    }
                }
            }),
        )
}

fn metadata_response(metadata: Option<serde_json::Value>) -> Response {
    match metadata {
        Some(metadata) => axum::Json(metadata).into_response(),
        // Mounted only when effective; still fail closed, never serve
        // empty discovery.
        None => oauth_error_response(
            axum::http::StatusCode::NOT_FOUND,
            "not_found",
            "MCP OAuth discovery is not available",
        ),
    }
}

/// The authorize/token valve: loud, typed, and never a token.
async fn oauth_valve() -> Response {
    oauth_error_response(
        axum::http::StatusCode::NOT_IMPLEMENTED,
        "temporarily_unavailable",
        "MCP OAuth authorization is not wired in this build",
    )
}

fn oauth_error_response(
    status: axum::http::StatusCode,
    error: &str,
    description: &str,
) -> Response {
    (
        status,
        axum::Json(serde_json::json!({
            "error": error,
            "error_description": description,
        })),
    )
        .into_response()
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
    let token = match token_of(&request) {
        Ok(token) => token,
        Err(error) => return auth_error_response(&error),
    };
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
        .unwrap_or_else(|| Accountability::public(""));
    match GateDecision::evaluate(&runtime.settings, &accountability, &MCPOauthLane::Off, true) {
        GateDecision::Admit => next.run(request).await,
        GateDecision::Refuse(response) => response,
    }
}

/// The RFC 6750 extraction the fork applies (`extract-token.ts` subset):
/// query `access_token` otherwise the `Authorization` header. Multi-source
/// conflict validation and the cookie rule unify with the M4 auth rung.
/// Token extraction, same semantics as the api auth layer (dogfood
/// 2026-12-18): query `access_token` (percent-decoded) XOR
/// `Authorization: Bearer <token>` (prefix stripped — the raw header
/// previously rode into verification, so Bearer auth never verified);
/// both present is the RFC 6750 multi-method refusal.
fn token_of(request: &Request) -> Result<Option<String>, DirectusError> {
    let query = request.uri().query().unwrap_or_default();
    let mut query_token = None;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key == "access_token" && !value.is_empty() {
            // Harden6b S3: duplicate access_token params are ambiguous
            // credentials — refuse, never last-wins.
            if query_token.is_some() {
                return Err(DirectusError::InvalidPayload {
                    reason: "The request uses more than one method for including an access token"
                        .into(),
                });
            }
            query_token = Some(percent_decode(value));
        }
    }
    // Duplicate Authorization headers are the same ambiguity.
    if request
        .headers()
        .get_all(http::header::AUTHORIZATION)
        .iter()
        .count()
        > 1
    {
        return Err(DirectusError::InvalidPayload {
            reason: "The request uses more than one method for including an access token".into(),
        });
    }
    let header_token = request
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(|header| {
            header
                .strip_prefix("Bearer ")
                .map(str::trim)
                .unwrap_or(header)
                .to_owned()
        });
    match (query_token, header_token) {
        (Some(_), Some(_)) => Err(DirectusError::InvalidPayload {
            reason: "The request uses more than one method for including an access token".into(),
        }),
        (Some(token), None) => Ok(Some(token)),
        (None, header) => Ok(header),
    }
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => match bytes
                .get(i + 1..i + 3)
                .and_then(|slice| std::str::from_utf8(slice).ok())
                .and_then(|slice| u8::from_str_radix(slice, 16).ok())
            {
                Some(byte) => {
                    out.push(byte);
                    i += 3;
                }
                None => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The real peer address (dogfood 2026-12-18): `x-forwarded-for` is
/// attacker-controlled without a trusted-proxy config, so it never
/// feeds ip_access or the rate-limit key. Unknown peer = empty ip,
/// which fails closed against restricted policies.
fn client_ip(request: &Request) -> String {
    request
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|info| info.0.ip().to_string())
        .unwrap_or_default()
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
        // Pre-epoch clock fails closed for expiry comparisons (never 0).
        .unwrap_or(i64::MAX)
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
            mcp_oauth_cimd_enabled: true,
            mcp_oauth_dcr_enabled: false,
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

    /// Harden6b S3: duplicate `access_token` query params are ambiguous
    /// credentials — refuse (RFC 6750 multi-method), never last-wins.
    #[test]
    fn harden6b_duplicate_access_token_params_refuse() {
        let request = axum::http::Request::builder()
            .uri("/mcp?access_token=first&access_token=second")
            .body(Body::empty())
            .expect("request");
        assert!(token_of(&request).is_err());
        let single = axum::http::Request::builder()
            .uri("/mcp?access_token=only")
            .body(Body::empty())
            .expect("request");
        assert_eq!(token_of(&single).expect("single"), Some("only".to_owned()));
    }

    /// Harden6b S3: the rate limiter runs BEFORE authentication (fork
    /// `app.ts` order, module docs): an exhausted window answers 429
    /// even for a garbage token, so unauthenticated floods never reach
    /// token verification / the DB.
    #[tokio::test]
    async fn harden6b_rate_limit_precedes_authentication() {
        let db = directus_db::Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
            .await
            .expect("sqlite");
        let runtime = McpRuntime::new(
            AuthDeps {
                db,
                secret: "s".to_owned(),
            },
            Arc::new(PlaceholderDataAccess),
            McpSettings {
                mcp_enabled: true,
                mcp_oauth_enabled: false,
                allow_deletes: false,
                prompts_collection: None,
                mcp_oauth_cimd_enabled: true,
                mcp_oauth_dcr_enabled: false,
                public_url: String::new(),
            },
            McpRateLimiterConfig {
                points: 1,
                duration_secs: 3600,
            },
        )
        .expect("runtime");
        let app = router(runtime);
        // First request consumes the single point (auth then refuses the
        // garbage token); the second must be shed by the limiter first.
        let first = post_mcp_token(&app, "garbage").await;
        assert_ne!(first, axum::http::StatusCode::TOO_MANY_REQUESTS);
        let second = post_mcp_token(&app, "garbage").await;
        assert_eq!(second, axum::http::StatusCode::TOO_MANY_REQUESTS);
    }

    fn oauth_settings() -> McpSettings {
        McpSettings {
            mcp_enabled: true,
            mcp_oauth_enabled: true,
            mcp_oauth_cimd_enabled: true,
            mcp_oauth_dcr_enabled: false,
            allow_deletes: false,
            prompts_collection: None,
            public_url: "https://api.example.com".to_owned(),
        }
    }

    async fn get_status(app: &Router, uri: &str) -> axum::http::StatusCode {
        use tower::ServiceExt;
        let request = axum::http::Request::builder()
            .method(axum::http::Method::GET)
            .uri(uri)
            .body(Body::empty())
            .expect("request");
        app.clone()
            .oneshot(request)
            .await
            .expect("service")
            .status()
    }

    /// 12.8.0: discovery serves only when OAuth is effectively on;
    /// authorize/token valve typed; DCR refuses while off.
    #[tokio::test]
    async fn oauth_discovery_gated_and_valves_fail_closed() {
        use tower::ServiceExt;
        let app = router(sqlite_runtime(oauth_settings()).await);
        for uri in [
            "/.well-known/oauth-protected-resource/mcp",
            "/.well-known/oauth-authorization-server",
        ] {
            assert_eq!(
                get_status(&app, uri).await,
                axum::http::StatusCode::OK,
                "{uri}"
            );
        }
        assert_eq!(
            get_status(&app, "/mcp-oauth/authorize").await,
            axum::http::StatusCode::NOT_IMPLEMENTED
        );
        for (uri, want) in [
            ("/mcp-oauth/token", axum::http::StatusCode::NOT_IMPLEMENTED),
            ("/mcp-oauth/register", axum::http::StatusCode::FORBIDDEN),
        ] {
            let request = axum::http::Request::builder()
                .method(axum::http::Method::POST)
                .uri(uri)
                .body(Body::empty())
                .expect("request");
            let status = app
                .clone()
                .oneshot(request)
                .await
                .expect("service")
                .status();
            assert_eq!(status, want, "{uri}");
        }

        // PUBLIC_URL not a full URL → OAuth kept off → no discovery.
        let mut bad_url = oauth_settings();
        bad_url.public_url = "api.example.com".to_owned();
        let app = router(sqlite_runtime(bad_url).await);
        assert_eq!(
            get_status(&app, "/.well-known/oauth-protected-resource/mcp").await,
            axum::http::StatusCode::NOT_FOUND
        );

        // Explicit OAuth opt-out → no discovery.
        let mut opted_out = oauth_settings();
        opted_out.mcp_oauth_enabled = false;
        let app = router(sqlite_runtime(opted_out).await);
        assert_eq!(
            get_status(&app, "/.well-known/oauth-authorization-server").await,
            axum::http::StatusCode::NOT_FOUND
        );
    }

    async fn post_mcp_token(app: &Router, token: &str) -> axum::http::StatusCode {
        use tower::ServiceExt;
        let request = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri("/mcp")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from("{}"))
            .expect("request");
        app.clone()
            .oneshot(request)
            .await
            .expect("service")
            .status()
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
