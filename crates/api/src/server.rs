//! Route table + the middleware stack in the fork's effective order
//! (`api/src/app.ts`): extract-token → authenticate → schema → sanitize-query
//! (route-level within handlers) → routes → notFound → errorHandler.
//!
//! # The Track C console seam (router-seam integration point)
//!
//! The console (`directus_web::router()`, one nested scope under `/console`)
//! merges into THIS router — the scaffold-documented one-call hook. The merge
//! happens after the api's state/middleware close, which is the intended
//! posture, not an accident:
//!
//! * **Additive by construction.** The scoped nest cannot collide with any
//!   route here; the `ROUTE_NOT_FOUND` fallback stays intact outside the
//!   scope and the console renders its own 404 shell inside it.
//! * **The UI does not ride the api's auth middleware.** The console is a
//!   *direct API consumer* (crates/web/CONTRACT.toml `[consumer]`): it talks
//!   HTTP to the api (its parity probes hit this process' own listen
//!   address) and carries tokens itself — exactly like the fork, whose
//!   Studio static app is served outside the authed api router. Riding
//!   `auth_layer` would 401 the console shell itself and double-authenticate
//!   the UI's probe traffic; merging after `with_state` keeps the fork's
//!   express shape (authenticated router + unauthenticated app host) in one
//!   process.
//! * **Feature posture.** `console` is a default-ON feature (dev serves the
//!   console from this binary); API-only builds compile the merge out with
//!   `--no-default-features` and nothing changes below the seam (see the
//!   feature docs in Cargo.toml).

use crate::auth;
use crate::collections;
use crate::items;
use crate::ladder::resolve_valve;
use crate::permissions;
use crate::reads;
use crate::relations;
use crate::state::AppState;
use axum::extract::DefaultBodyLimit;
use axum::extract::{ConnectInfo, Request};
use axum::http::header;
use axum::http::{StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, head, patch, post};
use axum::{Json, Router};
use directus_core::envelope::ErrorEnvelope;
use directus_core::error::DirectusError;
use directus_permissions::Accountability;
use directus_query::qs::parse_qs;

/// `GET /graphql` serves two fork surfaces on one path: HTTP
/// GraphQL (`graphql_get`) and the graphql-ws upgrade
/// (`websocket::ws_graphql`, default WEBSOCKETS_GRAPHQL_PATH).
/// Dispatch on the Upgrade header; a non-upgrade GET never reaches
/// the WS controller and an upgrade never reaches HTTP GraphQL.
#[allow(clippy::too_many_arguments)] // axum extractors, one per surface need
async fn graphql_get_or_ws(
    state: axum::extract::State<AppState>,
    peer: auth::PeerIp,
    query: axum::extract::Query<std::collections::HashMap<String, String>>,
    headers: axum::http::HeaderMap,
    uri: Uri,
    raw_query: axum::extract::RawQuery,
    acc: items::Accountable,
    upgrade: Result<
        axum::extract::ws::WebSocketUpgrade,
        axum::extract::ws::rejection::WebSocketUpgradeRejection,
    >,
) -> Response {
    let is_upgrade = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if is_upgrade {
        crate::websocket::ws_graphql(state, peer, query, headers, upgrade).await
    } else {
        crate::graphql::graphql_get(state, uri, raw_query, acc).await
    }
}

/// Request-plane resource bounds (threat hunt lane A, 2026-12-25).
/// Previously the only body bound was axum's implicit 2 MiB extractor
/// default (unpinned in code, and it silently made the configured
/// 100 MiB upload cap unreachable), in-flight concurrency was
/// unbounded (buffered-body memory scaled with connections), and no
/// request timeout existed (slow body drip held a handler forever).
/// Bounded-gate posture, explicitly NOT fork parity.
pub const MAX_JSON_BODY_BYTES: usize = 2 * 1024 * 1024;
/// In-flight api requests; excess sheds typed 429 immediately.
pub const MAX_IN_FLIGHT: usize = 128;
/// Whole-request budget (auth + body read + handler).
pub const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// Concurrent multipart uploads (each may buffer the upload cap).
pub const MAX_CONCURRENT_UPLOADS: usize = 2;
/// Accepted TCP connections; excess sockets drop immediately.
pub const MAX_CONNECTIONS: usize = 512;
/// Header-read budget per connection (slowloris bound).
pub const HEADER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

fn in_flight_gate() -> &'static std::sync::Arc<tokio::sync::Semaphore> {
    static GATE: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    GATE.get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT)))
}

fn upload_gate() -> &'static std::sync::Arc<tokio::sync::Semaphore> {
    static GATE: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    GATE.get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_UPLOADS)))
}

fn shed_429(limit: usize) -> Response {
    let reset = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or_default()
        + 1_000;
    items::error_response(&DirectusError::hit_rate_limit(limit as u32, reset))
}

/// Outermost api guard: in-flight cap + whole-request timeout.
/// Sheds before auth/DB work; a timeout drops the handler future
/// (transactions roll back on drop) and renders the typed 408.
async fn request_guard(request: Request, next: Next) -> Response {
    let Ok(_permit) = in_flight_gate().clone().try_acquire_owned() else {
        return shed_429(MAX_IN_FLIGHT);
    };
    match tokio::time::timeout(REQUEST_TIMEOUT, next.run(request)).await {
        Ok(response) => response,
        Err(_elapsed) => items::error_response(&DirectusError::Timeout {
            category: "request".into(),
            duration_ms: REQUEST_TIMEOUT.as_millis() as i64,
        }),
    }
}

/// Pre-body gate for file writes: authorisation and the upload
/// concurrency cap run BEFORE the body extractor buffers up to the
/// upload cap, so anonymous/non-admin callers never make the server
/// buffer a large body. The handler re-checks (defense in depth).
async fn files_write_gate(request: Request, next: Next) -> Response {
    let is_write = matches!(
        *request.method(),
        axum::http::Method::POST | axum::http::Method::PATCH
    );
    if !is_write {
        return next.run(request).await;
    }
    let authorised = request
        .extensions()
        .get::<Accountability>()
        .is_some_and(|acc| acc.admin || acc.app);
    if !authorised {
        return items::error_response(&DirectusError::Forbidden {
            reason: Some(
                "You don't have permission to access collection \"directus_files\" or it does not exist. Queried in root."
                    .into(),
            ),
        });
    }
    let Ok(_permit) = upload_gate().clone().try_acquire_owned() else {
        return shed_429(MAX_CONCURRENT_UPLOADS);
    };
    next.run(request).await
}

/// Bounded serve loop replacing bare `axum::serve` (lane A):
/// connection cap, explicit header-read timeout + header count,
/// HTTP/2 stream cap. Excess connections drop immediately
/// (fail closed); accept errors back off briefly.
pub async fn serve(listener: tokio::net::TcpListener, app: Router) -> std::io::Result<()> {
    serve_with_limits(listener, app, HEADER_READ_TIMEOUT, MAX_CONNECTIONS).await
}

/// [`serve`] with explicit limits (tests drive short timeouts).
pub async fn serve_with_limits(
    listener: tokio::net::TcpListener,
    app: Router,
    header_read_timeout: std::time::Duration,
    max_connections: usize,
) -> std::io::Result<()> {
    use tower::ServiceExt as _;
    let connections = std::sync::Arc::new(tokio::sync::Semaphore::new(max_connections));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                tracing::warn!(%error, "accept failed; backing off");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let app = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = hyper::service::service_fn(
                move |request: axum::http::Request<hyper::body::Incoming>| {
                    let app = app.clone();
                    async move {
                        let (mut parts, body) = request.into_parts();
                        parts.extensions.insert(ConnectInfo(peer));
                        let request =
                            axum::http::Request::from_parts(parts, axum::body::Body::new(body));
                        let response = app
                            .oneshot(request)
                            .await
                            .unwrap_or_else(|error| match error {});
                        Ok::<_, std::convert::Infallible>(response)
                    }
                },
            );
            let mut builder =
                hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
            builder
                .http1()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(header_read_timeout)
                .max_headers(100);
            builder.http2().max_concurrent_streams(64_u32);
            let io = hyper_util::rt::TokioIo::new(stream);
            if let Err(error) = builder.serve_connection_with_upgrades(io, service).await {
                tracing::debug!(%error, "connection closed with error");
            }
        });
    }
}

fn upload_cap_bytes(state: &AppState) -> usize {
    usize::try_from(state.config.files_max_upload_bytes).unwrap_or(usize::MAX)
}

/// The api's router: the read-slice routes plus the console mount (feature
/// `console`, default on), built on the shared app state.
pub fn router(state: AppState) -> Router {
    let ws_rest_path = state.config.ws_rest_path.clone();
    let ws_graphql_path = state.config.ws_graphql_path.clone();
    let app = Router::new()
        .route("/server/ping", get(ping))
        .route("/server/info", get(info))
        // items read/write slice; POST /items/:collection/query is NOT routed
        // (fork removed it → fallback ROUTE_NOT_FOUND bytes)
        .route(
            "/items/{collection}",
            get(items::read_many)
                .post(items::create_one)
                .patch(items::update_many)
                .delete(items::delete_many),
        )
        .route(
            "/items/{collection}/{id}",
            get(items::read_one)
                .post(not_found_post)
                .patch(items::update_one)
                .delete(items::delete_one),
        )
        .route("/server/health", get(health))
        // the M4 auth routes (fork `app.use('/auth', authRouter)` +
        // `router.use('/login', createLocalAuthRouter(...))` — local always
        // registered): POST /auth/login · /auth/refresh · /auth/logout
        .route("/auth", get(auth::surfaces::providers))
        .route("/auth/login", post(auth::login))
        .route("/auth/login/{provider}", get(auth::oauth::provider_login))
        .route(
            "/auth/login/{provider}/callback",
            get(auth::oauth::provider_callback),
        )
        .route(
            "/auth/password/request",
            post(auth::surfaces::password_request),
        )
        .route("/auth/password/reset", post(auth::surfaces::password_reset))
        .route("/auth/refresh", post(auth::refresh))
        .route("/auth/logout", post(auth::logout))
        .route("/users/invite", post(auth::surfaces::users_invite))
        .route(
            "/users/invite/accept",
            post(auth::surfaces::users_invite_accept),
        )
        .route("/users/register", post(auth::surfaces::users_register))
        .route(
            "/users/register/verify-email",
            get(auth::surfaces::register_verify_email),
        )
        .route("/users/me/tfa/generate", post(auth::surfaces::tfa_generate))
        .route("/users/me/tfa/enable", post(auth::surfaces::tfa_enable))
        .route("/users/me/tfa/disable", post(auth::surfaces::tfa_disable))
        .route(
            "/users/{id}/tfa/disable",
            post(auth::surfaces::admin_tfa_disable),
        )
        // ── the schema-apply rung (fork `app.use('/collections',
        // collectionsRouter)` etc.): the application path POST /collections,
        // /relations, /permissions (+ /policies) — real DDL + meta writes in
        // the fork's single-request transaction scopes. The GET/update/delete
        // surfaces arrive with the schema-management read rung; GETs fall to
        // the ROUTE_NOT_FOUND fallback (recorded in CONTRACT).
        .route(
            "/collections",
            get(reads::collections_many).post(collections::create),
        )
        .route("/collections/{collection}", get(reads::collections_one))
        .route("/fields", get(reads::fields_many))
        .route("/fields/{collection}", get(reads::fields_for_collection))
        .route("/fields/{collection}/{field}", get(reads::fields_one))
        .route(
            "/relations",
            get(reads::relations_many).post(relations::create),
        )
        .route(
            "/relations/{collection}",
            get(reads::relations_for_collection),
        )
        .route("/relations/{collection}/{field}", get(reads::relations_one))
        .route(
            "/permissions",
            get(reads::permissions_many).post(permissions::create),
        )
        .route(
            "/permissions/{id}",
            patch(crate::management::permissions_update)
                .delete(crate::management::permissions_delete),
        )
        .route(
            "/policies",
            get(reads::policies_many).post(permissions::create_policy),
        )
        .route(
            "/policies/{id}",
            get(reads::policies_one)
                .patch(crate::management::policies_update)
                .delete(crate::management::policies_delete),
        )
        .route(
            "/users",
            get(reads::users_many).post(crate::management::users_create),
        )
        .route(
            "/users/me",
            get(reads::users_me).patch(crate::management::users_me_update),
        )
        .route(
            "/users/{id}",
            get(reads::users_one)
                .patch(crate::management::users_update)
                .delete(crate::management::users_delete),
        )
        .route(
            "/roles",
            get(reads::roles_many).post(crate::management::roles_create),
        )
        .route(
            "/roles/{id}",
            get(reads::roles_one)
                .patch(crate::management::roles_update)
                .delete(crate::management::roles_delete),
        )
        .route(
            "/access",
            get(reads::access_many).post(crate::management::access_create),
        )
        .route(
            "/access/{id}",
            patch(crate::management::access_update).delete(crate::management::access_delete),
        )
        // Management surfaces rung (2026-12-25): files/flows/operations/
        // presets/folders CRUD, settings singleton, schema snapshot/diff,
        // minimal GraphQL, assets valve, read-only management lists.
        .route(
            "/files",
            get(crate::management::files_many)
                .post(crate::files::files_create)
                .layer(DefaultBodyLimit::max(upload_cap_bytes(&state)))
                .layer(middleware::from_fn(files_write_gate)),
        )
        .route(
            "/files/{id}",
            get(crate::management::files_one)
                .patch(crate::files::files_update)
                .delete(crate::files::files_delete)
                .layer(DefaultBodyLimit::max(upload_cap_bytes(&state)))
                .layer(middleware::from_fn(files_write_gate)),
        )
        .route("/assets/{id}", get(crate::files::assets_one))
        .route(
            "/flows",
            get(crate::management::flows_many).post(crate::management::flows_create),
        )
        .route(
            "/flows/{id}",
            get(crate::management::flows_one)
                .patch(crate::management::flows_update)
                .delete(crate::management::flows_delete),
        )
        .route(
            "/operations",
            get(crate::management::operations_many).post(crate::management::operations_create),
        )
        .route(
            "/operations/{id}",
            get(crate::management::operations_one)
                .patch(crate::management::operations_update)
                .delete(crate::management::operations_delete),
        )
        .route(
            "/presets",
            get(crate::management::presets_many).post(crate::management::presets_create),
        )
        .route(
            "/presets/{id}",
            get(crate::management::presets_one)
                .patch(crate::management::presets_update)
                .delete(crate::management::presets_delete),
        )
        .route(
            "/folders",
            get(crate::management::folders_many).post(crate::management::folders_create),
        )
        .route(
            "/folders/{id}",
            get(crate::management::folders_one)
                .patch(crate::management::folders_update)
                .delete(crate::management::folders_delete),
        )
        .route(
            "/settings",
            get(crate::management::settings_read).patch(crate::management::settings_update),
        )
        // 12.8.0 licence-status surface (directus-rs's own state,
        // divergence-labelled, admin-only; see license_status.rs).
        .route(
            "/license/status",
            get(crate::license_status::license_status),
        )
        .route("/schema/snapshot", get(crate::schema_diff::schema_snapshot))
        .route("/schema/diff", post(crate::schema_diff::schema_diff))
        .route("/schema/apply", post(crate::schema_diff::schema_apply))
        .route(
            "/graphql",
            post(crate::graphql::graphql).get(graphql_get_or_ws),
        )
        .route(
            "/graphql/system",
            post(crate::graphql::graphql).get(crate::graphql::graphql_get),
        )
        // Import/export + utils + tus rung (2026-12-25). Tus routes
        // mount unconditionally but refuse ROUTE_NOT_FOUND unless
        // TUS_ENABLED (oracle default posture, tus.rs).
        .route(
            "/utils/random/string",
            get(crate::utils::random_string_handler),
        )
        .route("/utils/hash/generate", post(crate::utils::hash_generate))
        .route("/utils/hash/verify", post(crate::utils::hash_verify))
        .route("/utils/cache/clear", post(crate::utils::cache_clear))
        .route(
            "/utils/sort/{collection}",
            post(crate::utils::sort_collection),
        )
        .route(
            "/utils/export/{collection}",
            post(crate::utils::export_collection),
        )
        .route(
            "/utils/import/{collection}",
            post(crate::utils::import_collection),
        )
        .route("/utils/revert/{id}", post(crate::utils::revert))
        .route(
            "/files/tus",
            post(crate::tus::tus_create)
                .get(crate::tus::tus_get)
                .options(crate::tus::tus_options),
        )
        .route(
            "/files/tus/{id}",
            head(crate::tus::tus_head)
                .patch(crate::tus::tus_patch)
                .delete(crate::tus::tus_delete),
        )
        // Extensions/flows execution + Studio shell slice (2026-12-25):
        // allowlisted flow trigger, registry read surface, auth-gated
        // static shell + module manifest (shell-not-parity).
        .route(
            "/flows/trigger/{id}",
            post(crate::extensions_studio::flows_trigger)
                .get(crate::extensions_studio::flows_trigger),
        )
        .route(
            "/extensions",
            get(crate::extensions_studio::extensions_many),
        )
        .route("/admin", get(crate::extensions_studio::admin_shell))
        .route("/admin/{*path}", get(crate::extensions_studio::admin_shell))
        .route("/studio", get(crate::extensions_studio::studio_shell))
        .route(
            "/studio/modules.json",
            get(crate::extensions_studio::studio_manifest),
        )
        .route(
            "/studio/{*path}",
            get(crate::extensions_studio::studio_shell),
        )
        // Management writes completion (2026-12-26): translations/
        // dashboards/panels/notifications/shares CRUD with oracle
        // privilege posture; activity/revisions scoped reads.
        .route(
            "/translations",
            get(crate::management::translations_many).post(crate::management::translations_create),
        )
        .route(
            "/translations/{id}",
            get(crate::management::translations_one)
                .patch(crate::management::translations_update)
                .delete(crate::management::translations_delete),
        )
        .route(
            "/dashboards",
            get(crate::management::dashboards_many).post(crate::management::dashboards_create),
        )
        .route(
            "/dashboards/{id}",
            get(crate::management::dashboards_one)
                .patch(crate::management::dashboards_update)
                .delete(crate::management::dashboards_delete),
        )
        .route(
            "/panels",
            get(crate::management::panels_many).post(crate::management::panels_create),
        )
        .route(
            "/panels/{id}",
            get(crate::management::panels_one)
                .patch(crate::management::panels_update)
                .delete(crate::management::panels_delete),
        )
        .route(
            "/notifications",
            get(crate::management::notifications_many)
                .post(crate::management::notifications_create),
        )
        .route(
            "/notifications/{id}",
            get(crate::management::notifications_one)
                .patch(crate::management::notifications_update)
                .delete(crate::management::notifications_delete),
        )
        .route(
            "/shares",
            get(crate::management::shares_many).post(crate::management::shares_create),
        )
        .route("/shares/auth", post(crate::management::shares_auth))
        .route("/shares/info/{id}", get(crate::management::shares_info))
        .route(
            "/shares/{id}",
            get(crate::management::shares_one)
                .patch(crate::management::shares_update)
                .delete(crate::management::shares_delete),
        )
        .route(
            "/versions",
            get(crate::versions::versions_many).post(crate::versions::versions_create),
        )
        .route(
            "/versions/{id}",
            get(crate::versions::versions_one)
                .patch(crate::versions::versions_update)
                .delete(crate::versions::versions_delete),
        )
        .route(
            "/versions/{id}/promote",
            post(crate::versions::versions_promote),
        )
        .route("/activity", get(crate::management::activity_many))
        .route("/activity/{id}", get(crate::management::activity_one))
        .route("/revisions", get(crate::management::revisions_many))
        .route("/revisions/{id}", get(crate::management::revisions_one));
    // WebSocket controllers mount at their configured paths
    // (fork WEBSOCKETS_REST_PATH / WEBSOCKETS_GRAPHQL_PATH). The
    // GraphQL default path already carries the upgrade GET above;
    // a custom GraphQL path mounts its own GET. Handlers refuse
    // typed 404 while WEBSOCKETS_ENABLED is off (fork unmounted).
    let app = if ws_rest_path == "/graphql" {
        app
    } else {
        app.route(&ws_rest_path, get(crate::websocket::ws_rest))
    };
    let app = if ws_graphql_path == "/graphql" || ws_graphql_path == ws_rest_path {
        app
    } else {
        app.route(&ws_graphql_path, get(crate::websocket::ws_graphql))
    };
    let app = app
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(middleware::from_fn_with_state(state.clone(), auth_layer))
        // Harden6b S6 baseline headers + Leo decision 2026-12-25:
        // Secure cookie/HSTS only when TLS-terminated behind an
        // explicitly trusted proxy; CORS exact-origin allowlist,
        // deny-by-absence otherwise. Plain-HTTP local dev keeps
        // working without insecure production defaults.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers,
        ))
        // Lane A bounds: explicit body cap (route-level upload cap
        // above overrides for /files), then the outermost
        // in-flight/timeout guard.
        .layer(DefaultBodyLimit::max(MAX_JSON_BODY_BYTES))
        .layer(middleware::from_fn(request_guard))
        .with_state(state.clone());

    // ── Track C console seam (router-seam integration point) ──────────
    let app = merge_console(app);

    // ── MCP parity lane (rmcp protocol server; `MCP_ENABLED` gate) ─────
    merge_mcp(app, &state)
}

/// The MCP parity-lane seam: `directus_mcp::router()` merges exactly once,
/// feature-gated (`mcp`, default ON) and mount-gated by the fork's
/// `MCP_ENABLED` env inside the mcp crate (gate off → no /mcp route → the
/// parent's fork-exact `ROUTE_NOT_FOUND` fallback, matching `app.ts`, which
/// routes `/mcp` only when the env flag is set).
#[cfg(feature = "mcp")]
fn merge_mcp(app: Router, state: &AppState) -> Router {
    let runtime = state
        .mcp_runtime()
        .expect("MCP lane runtime assembles (limiter policy validation)");
    app.merge(directus_mcp::router(runtime))
}

/// API-only posture: the router leaves this seam byte-identical to the
/// pre-lane router (no new routes, no middleware change).
#[cfg(not(feature = "mcp"))]
fn merge_mcp(app: Router, _state: &AppState) -> Router {
    app
}

/// The scaffold-documented ONE-CALL merge (`crates/web/src/router.rs`):
/// `app.merge(directus_web::router())`. Feature-gated: `console` default-ON,
/// API-only builds compile this out entirely (see the module docs).
#[cfg(feature = "console")]
fn merge_console(app: Router) -> Router {
    app.merge(directus_web::router())
}

/// API-only posture: the router leaves this seam byte-identical to the
/// pre-console router (no new routes, no middleware change).
#[cfg(not(feature = "console"))]
fn merge_console(app: Router) -> Router {
    app
}

/// `/server/ping` — byte-identical to the fork (body `pong`, text/html).
async fn ping() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        "pong",
    )
        .into_response()
}

/// `/server/health` — the fork gates health behind permissions (quirk 1):
/// anonymous → plain `ForbiddenError` bytes; authenticated → the fork's
/// service shape (its `observedValue` timings are request-time measurements —
/// excluded from byte parity, harness-normalized like other timestamps).
async fn health(accountability: items::Accountable) -> Response {
    if accountability.0.user.is_none() && !accountability.0.admin {
        return items::error_response(&DirectusError::Forbidden { reason: None });
    }
    // Detail (release id, checks) is admin-only: an authenticated
    // non-admin gets the status-only shape (Node oracle, campaign
    // 2026-12-25). Version detail must not ride mere authentication.
    if !accountability.0.admin {
        return Json(serde_json::json!({ "status": "ok" })).into_response();
    }

    Json(serde_json::json!({
        "status": "ok",
        "releaseId": "12.7.0",
        "serviceId": "/",
        "checks": {}
    }))
    .into_response()
}

/// Wrong method on a known route: the typed `METHOD_NOT_ALLOWED`
/// envelope + `Allow` header (fork error-handler shape), never axum's
/// empty default 405 (campaign 2026-12-25). `allowed` mirrors the
/// route table above; unknown paths never reach here (fallback 404).
async fn method_not_allowed(method: axum::http::Method, uri: Uri) -> Response {
    let path = uri.path();
    let allowed: &[&str] = match path {
        "/server/ping" | "/server/info" | "/server/health" => &["GET"],
        "/auth/login"
        | "/auth/refresh"
        | "/auth/logout"
        | "/auth/password/request"
        | "/auth/password/reset"
        | "/users/invite"
        | "/users/invite/accept"
        | "/users/register"
        | "/users/me/tfa/generate"
        | "/users/me/tfa/enable"
        | "/users/me/tfa/disable" => &["POST"],
        "/auth" | "/users/register/verify-email" => &["GET"],
        _ if path.starts_with("/auth/login/") => &["GET"],
        _ if path.starts_with("/users/") && path.ends_with("/tfa/disable") => &["POST"],
        "/collections" | "/relations" | "/permissions" | "/policies" | "/users" | "/roles"
        | "/access" | "/files" | "/flows" | "/operations" | "/presets" | "/folders"
        | "/translations" | "/dashboards" | "/panels" | "/notifications" | "/shares" => {
            &["GET", "POST"]
        }
        "/users/me" | "/settings" => &["GET", "PATCH"],
        "/schema/snapshot" | "/extensions" | "/studio" | "/studio/modules.json" => &["GET"],
        "/flows/trigger/{id}" => &["GET", "POST"],
        "/schema/diff"
        | "/schema/apply"
        | "/utils/hash/generate"
        | "/utils/hash/verify"
        | "/utils/cache/clear" => &["POST"],
        "/utils/random/string" => &["GET"],
        "/files/tus" => &["GET", "POST", "OPTIONS"],
        "/graphql" | "/graphql/system" => &["GET", "POST"],
        "/websocket" => &["GET"],
        "/fields" | "/activity" | "/revisions" => &["GET"],
        "/shares/auth" => &["POST"],
        "/license/status" => &["GET"],
        _ if path.starts_with("/flows/trigger/") => &["GET", "POST"],
        _ if path.starts_with("/studio/") => &["GET"],
        _ if path.starts_with("/items/") => &["GET", "POST", "PATCH", "DELETE"],
        _ if path.starts_with("/collections/")
            || path.starts_with("/fields/")
            || path.starts_with("/relations/") =>
        {
            &["GET"]
        }
        _ if path.starts_with("/users/")
            || path.starts_with("/roles/")
            || path.starts_with("/policies/")
            || path.starts_with("/permissions/")
            || path.starts_with("/access/")
            || path.starts_with("/files/")
            || path.starts_with("/flows/")
            || path.starts_with("/operations/")
            || path.starts_with("/presets/")
            || path.starts_with("/folders/")
            || path.starts_with("/translations/")
            || path.starts_with("/dashboards/")
            || path.starts_with("/panels/")
            || path.starts_with("/notifications/")
            || path.starts_with("/shares/") =>
        {
            &["GET", "PATCH", "DELETE"]
        }
        _ if path.starts_with("/utils/sort/")
            || path.starts_with("/utils/export/")
            || path.starts_with("/utils/import/")
            || path.starts_with("/utils/revert/") =>
        {
            &["POST"]
        }
        _ if path.starts_with("/files/tus/") => &["HEAD", "PATCH", "DELETE"],
        _ if path.starts_with("/assets/") => &["GET"],
        _ => &[],
    };
    crate::http::error_response(&DirectusError::MethodNotAllowed {
        allowed: allowed.iter().map(|m| (*m).to_owned()).collect(),
        current: method.to_string(),
    })
}

/// `/server/info` — M0 shape (settings-table values arrive with M4).
async fn info() -> Response {
    Json(serde_json::json!({
        "data": {
            "project": {
                "project_name": "Directus",
                "default_language": "en-US",
            }
        }
    }))
    .into_response()
}

/// Unknown routes → the fork's 404 `ROUTE_NOT_FOUND` shape (the removed
/// `POST /items/:collection/query` parity target rides here: the path in the
/// message is the request path, exactly as `not-found.ts` renders it).
async fn not_found(uri: Uri) -> Response {
    let error = DirectusError::RouteNotFound {
        path: uri.path().to_owned(),
    };

    let status = StatusCode::from_u16(error.status()).unwrap_or(StatusCode::NOT_FOUND);
    (status, Json(ErrorEnvelope::single(&error))).into_response()
}

/// The fork's express router has no POST handlers under the two-segment items
/// path, so POST /items/:collection/:id falls through to its not-found
/// handler (`next()` past the GET-only routes) — same bytes, matched route.
async fn not_found_post(uri: Uri) -> Response {
    not_found(uri).await
}

/// authenticate middleware (fork `authenticate.ts` + `get-accountability-for-token.ts`):
/// token resolution → accountability into request extensions; failures render
/// the taxonomy (InvalidCredentials 401 / InvalidToken 403 / TokenExpired 401).
async fn auth_layer(
    state: axum::extract::State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    // WebSocket upgrade GETs authenticate inside the controllers
    // (handshake message / connection_init / strict token), with
    // fork-shaped refusals; the HTTP auth layer must not pre-empt
    // them with JSON taxonomy errors.
    if *request.method() == axum::http::Method::GET
        && (request.uri().path() == state.config.ws_rest_path
            || request.uri().path() == state.config.ws_graphql_path)
    {
        let ip = request
            .extensions()
            .get::<ConnectInfo<std::net::SocketAddr>>()
            .map(|info| info.0.ip().to_string())
            .unwrap_or_default();
        request.extensions_mut().insert(Accountability::public(&ip));
        return next.run(request).await;
    }

    let raw_query = request.uri().query().map(str::to_owned);

    let query_token = raw_query
        .as_deref()
        .map(parse_qs)
        .unwrap_or_default()
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);

    let header_token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());

    // fork `middleware/extract-token.ts:39-45`: the SESSION cookie fills the
    // token slot only when no query/header token is present (excluded from
    // the RFC6750 multi-method rule).
    let cookie_token =
        crate::auth::cookie_value(request.headers(), &state.config.session_cookie_name);

    let token = match crate::state::extract_token_with_cookie(
        query_token.as_deref(),
        header_token,
        cookie_token,
    ) {
        Ok(token) => token,
        Err(error) => return items::error_response(&error),
    };

    let now_unix_ms = unix_millis_now();
    // The real peer address (dogfood 2026-12-18): ip_access policies are
    // enforced against the socket peer, never a hardcoded loopback and
    // never a forwarded header (no trusted-proxy config exists in this
    // rung, so x-forwarded-for is attacker-controlled). No connect info
    // (in-process dispatch) = unknown peer = empty ip, which fails
    // closed against restricted policies.
    let ip_owned = request
        .extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|info| info.0.ip().to_string())
        .unwrap_or_default();
    let ip = ip_owned.as_str();

    // Identity-recheck cache (Leo decision 2026-12-25): reads may
    // ride the ≤5 s cache; mutations/admin paths always recheck
    // fresh (and refresh the cache), so revocation is immediate
    // where it can do damage and ≤5 s on reads.
    let is_read = matches!(
        *request.method(),
        axum::http::Method::GET | axum::http::Method::HEAD
    );
    let verify = if is_read {
        directus_auth::verify_token_cached_read(
            &state.db,
            token,
            &state.config.secret,
            now_unix_ms,
            ip,
        )
        .await
    } else {
        directus_auth::verify_token(&state.db, token, &state.config.secret, now_unix_ms, ip).await
    };
    let identity = match verify {
        Ok(identity) => identity,
        Err(error) => {
            return items::error_response(&resolve_valve("authenticate", error));
        }
    };

    let accountability = Accountability::from_identity(
        identity.user,
        identity.role,
        identity.roles,
        identity.admin,
        identity.app,
        identity.session,
        identity.share,
        ip,
    );

    request.extensions_mut().insert(accountability);

    let path = request.uri().path().to_owned();
    let response = next.run(request).await;
    // Identity-affecting mutations invalidate the identity cache
    // immediately (next read rechecks, no TTL wait): DOS-B-05
    // prefix planes (incl. `/{id}` forms) + defensive-rung widening
    // (/shares, /users/me via /users prefix), on success only (a
    // refused mutation changed nothing).
    if !is_read && response.status().is_success() && invalidates_identity_cache(&path) {
        directus_auth::invalidate_identity_cache(None);
    }
    response
}

/// Whether a mutation path can change who a principal is or what
/// they may do (DOS-B-05): identity/policy planes plus logout.
/// Prefix match so `/{id}` forms count; the planes are top-level
/// route roots, so no user collection can shadow them here.
fn invalidates_identity_cache(path: &str) -> bool {
    const PLANES: &[&str] = &[
        "/permissions",
        "/policies",
        "/access",
        "/users",
        "/roles",
        "/auth/logout",
        "/shares",
    ];
    PLANES.iter().any(|plane| {
        path == *plane
            || path
                .strip_prefix(plane)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Baseline headers + TLS-proxy posture (Leo decision 2026-12-25).
/// HSTS and forced `Secure` cookies apply ONLY when the request is
/// TLS-terminated at an explicitly trusted proxy
/// (`crate::state::tls_terminated`); spoofed forwarded headers from
/// untrusted peers change nothing. CORS answers exact allowlisted
/// origins only (preflight included); everything else stays
/// deny-by-absence.
async fn security_headers(
    state: axum::extract::State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|info| info.0.ip());
    // Proxy-drift fail-closed (lane C 2026-12-25): once trusted proxies
    // are configured the deployment is declared TLS-terminated, so
    // Secure/HSTS posture is asserted even when this request's peer/proto
    // no longer matches (proxy IP drift, direct-origin bypass). Drift
    // breaks the cookie loudly over plain HTTP instead of silently
    // issuing it insecure. No trusted proxies = local-dev plain HTTP.
    let tls = !state.config.trusted_proxies.is_empty()
        || crate::state::tls_terminated(
            peer,
            request
                .headers()
                .get("x-forwarded-proto")
                .and_then(|value| value.to_str().ok()),
            &state.config.trusted_proxies,
        );
    let origin = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let cors_allowed = origin.as_deref().is_some_and(|origin| {
        state
            .config
            .cors_allowed_origins
            .iter()
            .any(|o| o == origin)
    });
    let is_preflight = request.method() == axum::http::Method::OPTIONS
        && request
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);

    let mut response = if is_preflight {
        // Preflight never reaches handlers/auth: allowed origin gets
        // the grant, anything else gets a bare 204 with no ACAO
        // (browser blocks; deny-by-absence preserved).
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(request).await
    };

    let headers = response.headers_mut();
    // DOS-B-04 (threat hunt 2026-12-25): authenticated API responses
    // must never be shared-cacheable. Only the auth routes set
    // Cache-Control; items/files/assets/users responses rode with
    // none, so a shared cache keying on URL alone could serve one
    // principal's (cookie-auth) response to another. Default every
    // API response to `private, no-cache` + credential Vary unless
    // the handler already set a policy.
    if !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("private, no-cache"),
        );
    }
    {
        let existing_vary = headers
            .get(header::VARY)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let mut vary: Vec<&str> = Vec::new();
        if !existing_vary.contains("authorization") {
            vary.push("Authorization");
        }
        if !existing_vary.contains("cookie") {
            vary.push("Cookie");
        }
        if !vary.is_empty() {
            let joined = if existing_vary.is_empty() {
                vary.join(", ")
            } else {
                format!("{}, {}", existing_vary, vary.join(", "))
            };
            if let Ok(value) = header::HeaderValue::from_str(&joined) {
                headers.insert(header::VARY, value);
            }
        }
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::X_FRAME_OPTIONS,
        header::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    if tls {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            header::HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
        // Force Secure on every Set-Cookie that lacks it.
        let cookies: Vec<header::HeaderValue> = headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| {
                let text = value.to_str().unwrap_or_default();
                if text
                    .split(';')
                    .any(|part| part.trim().eq_ignore_ascii_case("secure"))
                {
                    value.clone()
                } else {
                    header::HeaderValue::from_str(&format!("{text}; Secure"))
                        .unwrap_or_else(|_| value.clone())
                }
            })
            .collect();
        if !cookies.is_empty() {
            headers.remove(header::SET_COOKIE);
            for cookie in cookies {
                headers.append(header::SET_COOKIE, cookie);
            }
        }
    }
    if cors_allowed
        && let Some(origin) = origin
        && let Ok(value) = header::HeaderValue::from_str(&origin)
    {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            header::HeaderValue::from_static("true"),
        );
        // Append Origin to the credential Vary set above (DOS-B-04),
        // never replace it.
        let vary = headers
            .get(header::VARY)
            .and_then(|value| value.to_str().ok())
            .map(|existing| format!("{existing}, Origin"))
            .unwrap_or_else(|| "Origin".to_owned());
        if let Ok(value) = header::HeaderValue::from_str(&vary) {
            headers.insert(header::VARY, value);
        }
        if is_preflight {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                header::HeaderValue::from_static("GET, POST, PATCH, DELETE, OPTIONS"),
            );
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                header::HeaderValue::from_static("Authorization, Content-Type"),
            );
            headers.insert(
                header::ACCESS_CONTROL_MAX_AGE,
                header::HeaderValue::from_static("600"),
            );
        }
    }
    response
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
    use tower::ServiceExt;

    async fn test_state() -> AppState {
        let db = directus_db::Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
            .await
            .expect("sqlite");
        db.execute_in_transaction(&[
            directus_db::Sql::raw(
                "CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY)",
            ),
            directus_db::Sql::raw(
                "CREATE TABLE directus_fields (id INTEGER PRIMARY KEY, collection VARCHAR(64), field VARCHAR(64))",
            ),
            directus_db::Sql::raw(
                "CREATE TABLE directus_relations (id INTEGER PRIMARY KEY, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64))",
            ),
        ])
        .await
        .expect("seed registry tables");
        let schema = std::sync::Arc::new(
            directus_schema::SchemaRegistry::connect(&db)
                .await
                .expect("registry"),
        );
        let mut config = crate::state::ApiConfig::fork_login_defaults("test-secret");
        config.trusted_proxies = vec!["127.0.0.1".parse().expect("ip")];
        config.cors_allowed_origins = vec!["https://app.example".to_owned()];
        AppState {
            db,
            schema,
            config,
            login_attempts_limiter: directus_auth::login::LoginAttemptsLimiter::default(),
        }
    }

    async fn cookie_route() -> Response {
        (
            StatusCode::OK,
            [(
                header::SET_COOKIE,
                "directus_session_token=x; HttpOnly; SameSite=Lax",
            )],
            "ok",
        )
            .into_response()
    }

    /// Baseline headers; CORS deny-by-absence for unlisted origins;
    /// no HSTS/Secure on plain HTTP (local dev posture).
    #[tokio::test]
    async fn harden6b_security_headers_and_no_cors_allow() {
        // Local-dev posture: no trusted proxies configured.
        let mut state = test_state().await;
        state.config.trusted_proxies.clear();
        let app = Router::new()
            .route("/server/ping", get(ping))
            .layer(middleware::from_fn_with_state(state, security_headers));
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/server/ping")
                    .header(header::ORIGIN, "https://evil.example")
                    .body(axum::body::Body::empty())
                    .expect("request"),
            )
            .await
            .expect("service");
        let headers = response.headers();
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        assert!(
            !headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            "unlisted origin: CORS deny-by-absence"
        );
        assert!(
            !headers.contains_key(header::STRICT_TRANSPORT_SECURITY),
            "no HSTS without trusted TLS termination"
        );
    }

    /// Trusted proxy + forwarded https ⇒ HSTS + Secure cookie;
    /// proxy drift / direct-origin bypass (untrusted peer, trusted
    /// proxies configured) ⇒ posture STILL asserted (lane C: drift
    /// must not silently lose Secure/HSTS); allowlisted origin ⇒
    /// exact ACAO + credentials.
    #[tokio::test]
    async fn tls_proxy_posture_and_cors_allowlist() {
        let state = test_state().await;
        let app = Router::new()
            .route("/cookie", get(cookie_route))
            .layer(middleware::from_fn_with_state(state, security_headers));

        let trusted: std::net::SocketAddr = "127.0.0.1:40000".parse().expect("addr");
        let mut request = axum::http::Request::builder()
            .uri("/cookie")
            .header("x-forwarded-proto", "https")
            .header(header::ORIGIN, "https://app.example")
            .body(axum::body::Body::empty())
            .expect("request");
        request.extensions_mut().insert(ConnectInfo(trusted));
        let response = app.clone().oneshot(request).await.expect("service");
        let headers = response.headers();
        assert!(headers.contains_key(header::STRICT_TRANSPORT_SECURITY));
        assert!(
            headers[header::SET_COOKIE]
                .to_str()
                .expect("cookie")
                .ends_with("; Secure"),
            "Secure forced under TLS termination"
        );
        assert_eq!(
            headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            "https://app.example"
        );
        assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_CREDENTIALS], "true");

        // Drift/bypass: same headers, untrusted peer, but trusted
        // proxies ARE configured — posture must not silently drop.
        let untrusted: std::net::SocketAddr = "203.0.113.9:40000".parse().expect("addr");
        let mut request = axum::http::Request::builder()
            .uri("/cookie")
            .header("x-forwarded-proto", "https")
            .body(axum::body::Body::empty())
            .expect("request");
        request.extensions_mut().insert(ConnectInfo(untrusted));
        let response = app.oneshot(request).await.expect("service");
        let headers = response.headers();
        assert!(
            headers.contains_key(header::STRICT_TRANSPORT_SECURITY),
            "proxy drift must not silently lose HSTS posture"
        );
        assert!(
            headers[header::SET_COOKIE]
                .to_str()
                .expect("cookie")
                .contains("Secure"),
            "proxy drift must not issue an insecure cookie"
        );
    }

    /// DOS-B-05: every privilege-plane mutation path invalidates the
    /// identity cache, including `/{id}` forms; lookalike prefixes
    /// and content planes do not.
    #[test]
    fn identity_invalidation_covers_privilege_planes() {
        for path in [
            "/permissions",
            "/permissions/42",
            "/policies",
            "/policies/abc",
            "/access",
            "/access/abc",
            "/users",
            "/users/user-victim",
            "/users/me",
            "/roles",
            "/roles/abc",
            "/auth/logout",
        ] {
            assert!(invalidates_identity_cache(path), "{path} invalidates");
        }
        for path in [
            "/items/posts",
            "/usersx",
            "/policiesx/1",
            "/auth/login",
            "/files",
        ] {
            assert!(!invalidates_identity_cache(path), "{path} does not");
        }
    }

    /// Campaign 2026-12-25: wrong-method on a known route must render the
    /// typed METHOD_NOT_ALLOWED envelope + Allow, never axum's empty 405.
    #[tokio::test]
    async fn method_not_allowed_renders_typed_envelope() {
        let app = router(test_state().await);
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .method("DELETE")
                    .uri("/server/ping")
                    .body(axum::body::Body::empty())
                    .expect("request"),
            )
            .await
            .expect("service");
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            response
                .headers()
                .get(header::ALLOW)
                .and_then(|v| v.to_str().ok()),
            Some("GET")
        );
        let bytes = axum::body::to_bytes(response.into_body(), 8192)
            .await
            .expect("body");
        let body = String::from_utf8_lossy(&bytes);
        assert!(
            body.contains("METHOD_NOT_ALLOWED"),
            "typed envelope, got: {body}"
        );
    }

    /// Campaign 2026-12-25: authenticated non-admin health is status-only
    /// (Node oracle shape); release/checks detail is admin-only; anon 403.
    #[tokio::test]
    async fn health_detail_is_admin_only() {
        let mut plain = Accountability::public("127.0.0.1");
        plain.user = Some("user-plain".into());
        let response = health(items::Accountable(plain)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 8192)
            .await
            .expect("body");
        assert_eq!(String::from_utf8_lossy(&bytes), "{\"status\":\"ok\"}");

        let mut admin = Accountability::public("127.0.0.1");
        admin.user = Some("user-admin".into());
        admin.admin = true;
        let response = health(items::Accountable(admin)).await;
        let bytes = axum::body::to_bytes(response.into_body(), 8192)
            .await
            .expect("body");
        assert!(String::from_utf8_lossy(&bytes).contains("releaseId"));
    }
}
