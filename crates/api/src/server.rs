//! Route table and the explicit middleware wiring point.

use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use directus_core::envelope::DataEnvelope;
use directus_core::error::DirectusError;
use serde_json::json;

/// Build the route table. New native routes plug in here; the rung ladder in
/// crates/router decides, per request, whether they are served natively or
/// fall through to the Node fork.
pub fn router() -> Router {
    // ── Middleware wiring point ────────────────────────────────────────────
    // Layers mount inside `middleware_stack` in the fork's effective order
    // (api/src/middleware/*): cors → rate-limiter → extract-token →
    // authenticate → schema → sanitize-query → respond. M0 mounts only the
    // request-tracing slot; every later layer (and the Governor rung ladder)
    // composes there, so the order stays reviewable in one place.
    let app = Router::new()
        .route("/server/ping", get(ping))
        .route("/server/info", get(info))
        .fallback(route_not_found);
    middleware_stack(app)
}

/// Explicit middleware slot — keep the composition here, never scattered.
fn middleware_stack(app: Router) -> Router {
    app.layer(middleware::from_fn(trace_layer))
}

/// `/server/ping` — health probe. Byte-identical to the fork: body `pong`,
/// `Content-Type: text/html; charset=utf-8` (express `res.send('pong')`,
/// `api/src/app.ts`).
async fn ping() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        "pong",
    )
}

/// `/server/info` — project descriptor wrapped in the fork's `{ data }`
/// envelope, with the `respond` middleware's non-caching headers (`Cache-Control:
/// no-cache`, `Vary`, api/src/middleware/respond.ts).
///
/// The *keys* mirror the fork's `ServerService.serverInfo()` project read
/// (`api/src/services/server.ts`). Values are settings-table data on real
/// instances — the settings service replaces the placeholders at M1 and the
/// golden capture pins the exact bytes (docs/CONFORMANCE.md).
async fn info() -> impl IntoResponse {
    let payload = DataEnvelope::new(json!({
        "project": {
            "project_name": "Directus",
            "project_descriptor": null,
            "project_logo": null,
            "project_color": null,
            "default_appearance": "auto",
            "default_theme_light": null,
            "default_theme_dark": null,
            "theme_light_overrides": null,
            "theme_dark_overrides": null,
            "default_language": "en-US",
            "public_foreground": null,
            "public_background": null,
            "public_favicon": null,
            "public_note": null,
            "custom_css": "",
            "public_registration": false,
            "public_registration_verify_email": false,
        }
    }));

    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
            (
                header::VARY,
                HeaderValue::from_static("Origin, Cache-Control"),
            ),
        ],
        Json(payload),
    )
}

/// Unknown routes throw the fork's 404 shape (`RouteNotFoundError`).
async fn route_not_found(uri: Uri) -> Response {
    crate::http::error_response(&DirectusError::RouteNotFound {
        path: uri.path().to_owned(),
    })
}

/// Request-boundary tracing: the M0 resident of the middleware slot.
async fn trace_layer(request: Request, next: Next) -> Response {
    tracing::debug!(
        method = %request.method(),
        path = %request.uri().path(),
        "native rung handling request"
    );
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    /// The fallback handler produces the fork's 404 wire shape end-to-end.
    #[tokio::test]
    async fn fallback_constructs_route_not_found() {
        let response = route_not_found("/nope".parse::<Uri>().unwrap()).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let parsed = directus_core::envelope::ErrorEnvelope::from_wire(&body).unwrap();
        let entry = &parsed.errors[0];
        assert_eq!(entry.extensions["code"], "ROUTE_NOT_FOUND");
        assert_eq!(entry.message, "Route /nope doesn't exist.");
    }

    /// `/server/ping` is byte-identical to the fork: `pong`, text/html.
    #[tokio::test]
    async fn ping_matches_fork_wire() {
        let app = router();
        let request = Request::builder()
            .uri("/server/ping")
            .body(Body::empty())
            .expect("static request");
        let response = app.oneshot(request).await.expect("in-memory call");

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("text/html; charset=utf-8")
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("static test body");
        assert_eq!(body.as_ref(), b"pong");
    }

    /// `/server/info` carries the `{ data }` envelope and the respond
    /// middleware's no-cache headers.
    #[tokio::test]
    async fn info_matches_fork_envelope() {
        let app = router();
        let request = Request::builder()
            .uri("/server/info")
            .body(Body::empty())
            .expect("static request");
        let response = app.oneshot(request).await.expect("in-memory call");

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-cache")
        );

        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("static test body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["data"]["project"]["project_name"], "Directus");
        assert_eq!(body["data"]["project"]["default_language"], "en-US");
    }

    /// Unknown routes surface the taxonomy, not axum's default 404.
    #[tokio::test]
    async fn unknown_routes_are_route_not_found() {
        let app = router();
        let request = Request::builder()
            .uri("/definitely/not/a/route")
            .body(Body::empty())
            .expect("static request");
        let response = app.oneshot(request).await.expect("in-memory call");

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("static test body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["errors"][0]["extensions"]["code"], "ROUTE_NOT_FOUND");
        assert_eq!(
            body["errors"][0]["message"],
            "Route /definitely/not/a/route doesn't exist."
        );
    }
}
