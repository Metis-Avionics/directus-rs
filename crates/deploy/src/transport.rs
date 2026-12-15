//! The HTTP transport seam — the fork's `axiosRequest` surface
//! (`api/src/deployment/deployment.ts:33-61`) abstracted so the adapter code
//! is behavior-testable against recorded transports.
//!
//! The fork builds every provider call as
//! `axios.request({url: new URL(endpoint, apiUrl), method, validateStatus: () => true,
//! headers, data})`. This module mirrors the *request/response* shape only:
//! URL construction and header policy live in the adapters (where the fork's
//! per-driver request builders are), the transport is a seam the parity tests
//! fill with recorded mock behavior (`tests/vercel_parity.rs` mirrors the
//! fork's `getAxios`/SDK mocks) and the api integration rung fills with a live
//! TLS client.

use async_trait::async_trait;

use crate::error::DeployError;

/// Fork `DeploymentRequestOptions['method']` — the four verbs the drivers use
/// (`GET` default, `POST`/`PATCH`/`DELETE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `PATCH`.
    Patch,
    /// `DELETE`.
    Delete,
}

impl HttpMethod {
    /// The uppercase verb, serialized as axios does.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

/// A fully-formed HTTP request (fork `axios.request` config).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Uppercase verb.
    pub method: HttpMethod,
    /// Absolute URL (already query-encoded — adapter-owned, per the fork's
    /// builders).
    pub url: String,
    /// Header pairs, in insertion order (authorization first, as the fork's
    /// merges produce).
    pub headers: Vec<(String, String)>,
    /// Raw body bytes when present (fork `data`).
    pub body: Option<Vec<u8>>,
}

/// An HTTP response (fork axios response subset). Header names are looked up
/// case-insensitively via [`HttpResponse::header`] — axios normalizes
/// `x-ratelimit-*` to lowercase; this stays transport-agnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code (fork `validateStatus: () => true` — all statuses
    /// reach the mapping layer, none are thrown by the transport).
    pub status: u16,
    /// The status line text (fork `statusText`, the base of SDK error
    /// messages).
    pub status_text: String,
    /// Header pairs in arrival order.
    pub headers: Vec<(String, String)>,
    /// Raw body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// First header value matching `name` case-insensitively (axios keeps the
    /// first occurrence for scalar reads).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// The network seam. `send` must never throw for HTTP statuses — statuses
/// propagate as data (fork `validateStatus: () => true`); only transport-level
/// failures error as [`DeployError::Transport`].
#[async_trait]
pub trait HttpTransport: Send + Sync {
    /// Send the request and return the full response.
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, DeployError>;
}

/// URL query building helpers shared by the adapters.
pub mod query {
    /// Percent-encode one string exactly like JS `encodeURIComponent`
    /// (unreserved set `A-Za-z0-9-_.!~*'()` plus alnum; fork sites that
    /// percent-encode: Vercel `listDeployments`/`getDeployment`/logs-event/
    /// webhook-delete path segments and `URL` construction).
    ///
    /// Deviation note (D4 family): for the fork's exercised value set the two
    /// encoders agree; this one is deterministic and unit-pinned.
    #[must_use]
    pub fn encode_uri_component(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        for byte in input.as_bytes() {
            let c = *byte;
            if c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
                )
            {
                out.push(c as char);
            } else {
                out.push('%');
                out.push_str(&format!("{c:02X}"));
            }
        }
        out
    }

    /// Append `key=value` to a URL path/query, choosing `?` vs `&` (fork
    /// axios appends serialized params onto the URL's search params).
    #[must_use]
    pub fn append_param(url: &str, key: &str, value: &str) -> String {
        let sep = if url.contains('?') { '&' } else { '?' };
        format!("{url}{sep}{key}={value}")
    }
}
