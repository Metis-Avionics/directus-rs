//! Route table + the middleware stack in the fork's effective order
//! (`api/src/app.ts`): extract-token → authenticate → schema → sanitize-query
//! (route-level within handlers) → routes → notFound → errorHandler.

use crate::items;
use crate::ladder::resolve_valve;
use crate::state::AppState;
use axum::extract::Request;
use axum::http::header;
use axum::http::{StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use directus_core::envelope::ErrorEnvelope;
use directus_core::error::DirectusError;
use directus_permissions::Accountability;
use directus_query::qs::parse_qs;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/server/ping", get(ping))
        .route("/server/info", get(info))
        // items read/write slice; POST /items/:collection/query is NOT routed
        // (fork removed it → fallback ROUTE_NOT_FOUND bytes)
        .route(
            "/items/{collection}",
            get(items::read_many).post(items::create_one),
        )
        .route(
            "/items/{collection}/{id}",
            get(items::read_one).post(not_found_post),
        )
        .route("/server/health", get(health))
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(state.clone(), auth_layer))
        .with_state(state)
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

    Json(serde_json::json!({
        "status": "ok",
        "releaseId": "12.7.0",
        "serviceId": "/",
        "checks": {}
    }))
    .into_response()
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

    let token = match crate::state::extract_token(query_token.as_deref(), header_token) {
        Ok(token) => token,
        Err(error) => return items::error_response(&error),
    };

    let now_unix_ms = unix_millis_now();
    let ip = "127.0.0.1"; // fixture/capture posture; proxy rung feeds real IPs

    let identity =
        match directus_auth::verify_token(&state.db, token, &state.config.secret, now_unix_ms, ip)
            .await
        {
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
        ip,
    );

    request.extensions_mut().insert(accountability);

    next.run(request).await
}

fn unix_millis_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}
