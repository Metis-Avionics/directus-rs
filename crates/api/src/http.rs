//! The error wire contract: [`DirectusError`] → axum [`Response`].
//!
//! Fork parity (`api/src/middleware/errors/error-handler.ts`, commit `68857f7`):
//! status = error status, body = `{ errors: [{ message, extensions: { …, code } }] }`,
//! and `MethodNotAllowedError` adds the `Allow` header built from its
//! `allowed` extension (joined with `", "`).

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use directus_core::envelope::ErrorEnvelope;
use directus_core::error::DirectusError;

/// Render the Directus error wire response. All handlers raise errors as
/// [`DirectusError`] or return this response directly.
pub fn error_response(error: &DirectusError) -> Response {
    let status = StatusCode::from_u16(error.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = (status, Json(ErrorEnvelope::single(error))).into_response();

    if let DirectusError::MethodNotAllowed { allowed, .. } = error {
        // Fork: res.header('Allow', error.extensions.allowed.join(', ')).split
        if let Ok(allow) = HeaderValue::from_str(&allowed.join(", ")) {
            response.headers_mut().insert(header::ALLOW, allow);
        }
    }

    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_map_from_the_taxonomy() {
        let cases = [
            (DirectusError::InvalidCredentials, StatusCode::UNAUTHORIZED),
            (DirectusError::InvalidToken, StatusCode::FORBIDDEN),
            (
                DirectusError::ContentTooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (
                DirectusError::RangeNotSatisfiable {
                    start: None,
                    end: None,
                },
                StatusCode::RANGE_NOT_SATISFIABLE,
            ),
            (
                DirectusError::UnsupportedMediaType {
                    media_type: "text/csv".into(),
                    where_: "body".into(),
                },
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            (DirectusError::TokenExpired, StatusCode::UNAUTHORIZED),
        ];
        for (error, status) in cases {
            assert_eq!(error_response(&error).status(), status, "{error:?}");
        }
    }

    /// `Allow` header must match the fork's join, including its separator.
    #[test]
    fn method_not_allowed_sets_allow_header() {
        let error = DirectusError::MethodNotAllowed {
            allowed: vec!["GET".into(), "POST".into()],
            current: "DELETE".into(),
        };
        let response = error_response(&error);

        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            response
                .headers()
                .get(header::ALLOW)
                .and_then(|value| value.to_str().ok()),
            Some("GET, POST")
        );
    }
}
