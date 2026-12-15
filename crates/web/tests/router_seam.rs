//! The router merge-seam battery: prove the merge contract documented in
//! `src/router.rs` — the console mounts under `/console`, api-like routes
//! survive the merge, and the API fallback stays intact outside the scope.
//!
//! The api crate itself is NOT a dependency (it merges this crate, not the
//! other way around), so the api side of the merge is a faithful minimal
//! replica here: `/server/ping` byte-equal + a `ROUTE_NOT_FOUND` fallback
//! built from the same directus-core taxonomy the api crate's
//! `http::error_response` uses.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use directus_core::envelope::ErrorEnvelope;
use directus_core::error::DirectusError;
use directus_web::router;
use tower::ServiceExt;

/// The api crate's fallback replica (same construction as
/// crates/api/src/http.rs::error_response, from the same core taxonomy).
async fn fork_not_found(uri: axum::http::Uri) -> Response {
    let error = DirectusError::RouteNotFound {
        path: uri.path().to_owned(),
    };
    (
        StatusCode::from_u16(error.status()).expect("spec statuses are valid"),
        Json(ErrorEnvelope::single(&error)),
    )
        .into_response()
}

fn merged_app() -> Router {
    Router::new()
        .route(
            "/server/ping",
            get(|| async {
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    "pong",
                )
            }),
        )
        .fallback(fork_not_found)
        .merge(router())
}

async fn body_html(response: Response) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    String::from_utf8_lossy(bytes.as_ref()).into_owned()
}

fn get_request(path: &str) -> Request<Body> {
    Request::builder()
        .uri(path)
        .body(Body::empty())
        .expect("static request shape")
}

/// The console landing SSRs inside the nested scope.
#[tokio::test]
async fn the_console_landing_server_renders_inside_the_scope() {
    let response = merged_app()
        .oneshot(get_request("/console"))
        .await
        .expect("in-memory call");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            // dioxus's SSR handler may negotiate charset suffixes — prefix match
            // keeps the assertion on the media type.
            .map(|ct| ct.split(';').next().expect("prefix").trim().to_owned()),
        Some("text/html".to_owned()),
    );
    let html = body_html(response).await;
    assert!(html.contains("data-testid=\"console-landing\""));
    assert!(html.contains("directus-rs console"));
}

/// API-like routes survive the merge untouched (the byte-equal pong).
#[tokio::test]
async fn api_routes_survive_the_merge() {
    let response = merged_app()
        .oneshot(get_request("/server/ping"))
        .await
        .expect("in-memory call");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/html; charset=utf-8")
    );
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    assert_eq!(bytes.as_ref(), b"pong");
}

/// Out-of-scope unknown paths keep the API's ROUTE_NOT_FOUND envelope.
#[tokio::test]
async fn out_of_scope_paths_keep_the_fork_404_envelope() {
    let response = merged_app()
        .oneshot(get_request("/definitely/not/a/route"))
        .await
        .expect("in-memory call");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let value: serde_json::Value = serde_json::from_slice(bytes.as_ref()).expect("envelope json");
    let envelope = ErrorEnvelope::from_wire(&value).expect("fork-shaped envelope");
    assert_eq!(envelope.errors[0].extensions["code"], "ROUTE_NOT_FOUND");
}

/// Unknown paths INSIDE the scope render the console's own not-found shell —
/// the nested fallback, not the API envelope.
#[tokio::test]
async fn in_scope_unknown_paths_render_the_console_404_shell() {
    let response = merged_app()
        .oneshot(get_request("/console/nope/nothing"))
        .await
        .expect("in-memory call");
    assert_eq!(response.status(), StatusCode::OK);
    let html = body_html(response).await;
    assert!(html.contains("data-testid=\"console-not-found\""));
    assert!(html.contains("/nope/nothing"));
}
