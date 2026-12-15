//! The `request` operation (fork `api/src/operations/request/index.ts`) — the
//! HTTP op riding the TRANSPORT SEAM.
//!
//! Fork handler shape (probe-verified):
//! * `headers` is the fork's `{header, value}[] | null` shape folded into a
//!   map (`headers?.reduce(...)`) — duplicate keys: the LAST entry wins; a
//!   missing `header` folds its value under the literal `"undefined"` text
//!   key (the fork's object-key coercion).
//! * the default `Content-Type: application/json` attaches when the map has
//!   NO exact-case `Content-Type` key AND the body is `typeof 'object'` or a
//!   JSON-valid string (`null` bodies included — `typeof null === 'object'`).
//! * the URL rides npm `encodeurl` (`utils::encode_url`).
//! * success → `{status, statusText, headers, data}` (fork response object
//!   copy; axios parses JSON response bodies into objects, everything else
//!   stays strings).
//! * an HTTP error WITH a response throws `JSON.stringify(response-shape)` —
//!   the flows classification parses that string back — so the reject data is
//!   THE SAME `{status, statusText, headers, data}` object.
//! * a transport failure WITHOUT a response throws the axios error instance —
//!   the wire row is `{name: 'AxiosError', message}` (the serializeErrors
//!   convention; the axios `code`/`toJSON` surface is the ledger row
//!   `transport_error_bytes`).
//!
//! ## The seam
//!
//! [`FlowTransport`] is the async seam the api rung wires its real client
//! into (fork: a shared axios instance with the node agents). The seam may
//! carry the node's daf-crypto identity for outbound mTLS when the rung
//! mounts it ([`IdentityHandle`]-shaped, `no-credential` by default — this
//! engine never synthesizes credentials). The unwired default
//! ([`NoTransport`]) routes the NotImplemented valve so the caller falls
//! back instead of faking a request.

use async_trait::async_trait;
use serde_json::{Map, Value as Json};
use std::collections::BTreeMap;

use crate::engine::{FlowOperation, KeyedData, OperationContext};
use directus_core::error::DirectusError;

use crate::error::OperationError;

use super::utils;

/// The outbound request the transport executes (URL rides RAW here; the
/// transport applies the fork's `encodeurl` contraction itself, or the op
/// pre-encodes — the fork encodes at the axios call site, mirrored here).
#[derive(Debug, Clone, PartialEq)]
pub struct FlowHttpRequest {
    /// The encoded request-line URL.
    pub url: String,
    /// The HTTP method, as the option carried it (axios lowercases
    /// internally; the wire method rides upper-case here).
    pub method: String,
    /// Header pairs, in fork order (duplicates preserved — the transport
    /// folds them its own way).
    pub headers: Vec<(String, String)>,
    /// The request body, when the option carried one.
    pub body: Option<Json>,
}

/// The issued response surface — ONLY `{status, statusText, headers, data}`
/// crosses back (fork copy-out). The map keys ride the transport's snapshot
/// (axios normalizes header names lowercase).
#[derive(Debug, Clone, PartialEq)]
pub struct FlowHttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// HTTP status text (axios `statusText`; HTTP/2 responses ride `""`).
    pub status_text: String,
    /// Response headers (deterministic order for the wire shape).
    pub headers: BTreeMap<String, String>,
    /// The response body — axios parses JSON content into objects, strings
    /// otherwise (the transport reports the parsed form).
    pub data: Json,
}

/// Why a transport call failed.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum TransportFailure {
    /// A real transport error WITHOUT a response (fork: axios error → reject
    /// row `{name: 'AxiosError', message}`).
    #[error("{reason}")]
    NoResponse {
        /// The transport's reason (message bytes are the transport's own).
        reason: String,
    },
    /// The seam is not wired — the op routes NotImplemented (the ladder).
    #[error("the flows transport seam is not wired")]
    Unwired,
}

/// A non-secret identity marker for outbound mTLS (daf-crypto identity
/// material rides the api rung's transport; the seam accepts the HANDLE —
/// the keyring/cert wiring never crosses this surface).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IdentityHandle {
    /// The identity label (e.g. the node name) — presence marker only.
    pub label: Option<String>,
}

impl IdentityHandle {
    /// The no-credential default (fork: axios with plain agents).
    pub fn none() -> Self {
        Self::default()
    }
}

/// The async HTTP seam behind the flows `request` op.
///
/// CONTRACT (implementor duties, loud): treat the URL as already encoded; on
/// redirects re-issue from THIS surface; never expose response fields beyond
/// [`FlowHttpResponse`]; mount the node's daf-crypto identity for mTLS only
/// when the rung configured it — `IdentityHandle::none()` is the default
/// posture.
#[async_trait]
pub trait FlowTransport: Send + Sync {
    /// Execute one request.
    ///
    /// # Errors
    /// [`TransportFailure`] on any transport-level failure.
    async fn execute(
        &self,
        request: FlowHttpRequest,
        identity: &IdentityHandle,
    ) -> Result<FlowHttpResponse, TransportFailure>;
}

/// The unwired transport: routes the NotImplemented valve.
pub struct NoTransport;

#[async_trait]
impl FlowTransport for NoTransport {
    async fn execute(
        &self,
        _request: FlowHttpRequest,
        _identity: &IdentityHandle,
    ) -> Result<FlowHttpResponse, TransportFailure> {
        Err(TransportFailure::Unwired)
    }
}

/// The `request` op over a transport seam.
pub struct RequestOperation {
    transport: std::sync::Arc<dyn FlowTransport>,
}

impl RequestOperation {
    /// Builds the request op over the transport seam.
    pub fn new(transport: std::sync::Arc<dyn FlowTransport>) -> Self {
        Self { transport }
    }
}

#[async_trait]
impl FlowOperation for RequestOperation {
    fn op_type(&self) -> &'static str {
        "request"
    }

    async fn execute(
        &self,
        options: Json,
        _data: &KeyedData,
        _context: &OperationContext,
    ) -> Result<Json, OperationError> {
        // fork: `url: encodeUrl(url)` — the option rides String() coercion
        // FIRST (`encodeUrl(String(url))`), so numbers/nulls stringify and
        // the axios surface classifies them (Invalid URL rows are the
        // transport's).
        let url = match options.get("url") {
            Some(value) => utils::js_string(value),
            None => "undefined".to_string(),
        };
        let method = options
            .get("method")
            .map(utils::js_string)
            .unwrap_or_else(|| "GET".to_string());
        let body = options.get("body").cloned();
        let headers = fold_headers(options.get("headers"))?;
        let mut custom_headers = headers;
        let has_content_type = custom_headers
            .iter()
            .any(|(name, _)| name == "Content-Type");
        // fork: `typeof body === 'object' || isValidJSON(body)` — null rides
        // the object arm (typeof null === 'object').
        let body_wants_json = body
            .as_ref()
            .map(|value| is_object_typeof(value) || utils::is_valid_json(value))
            .unwrap_or(false);
        if !has_content_type && body_wants_json {
            custom_headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }
        let request = FlowHttpRequest {
            url: utils::encode_url(&url),
            method,
            headers: custom_headers,
            body,
        };
        match self
            .transport
            .execute(request, &IdentityHandle::none())
            .await
        {
            Ok(response) => {
                let mut map = Map::new();
                map.insert("status".into(), Json::from(response.status));
                map.insert("statusText".into(), Json::String(response.status_text));
                map.insert("headers".into(), headers_json(&response.headers));
                map.insert("data".into(), response.data);
                let shape = Json::Object(map);
                // axios's default validateStatus: 2xx resolves, everything
                // else THROWS the JSON.stringified response — the flows
                // classification JSON-parses that string back into THE SAME
                // shape as the reject data (fork byte shape).
                if !(200..300).contains(&response.status) {
                    return Err(OperationError::FaultString { data: shape });
                }
                Ok(shape)
            }
            Err(TransportFailure::NoResponse { reason }) => Err(OperationError::Fault {
                kind: "axios_error".to_string(),
                message: reason.clone(),
                data: crate::error::error_row("AxiosError", &reason),
            }),
            // The unwired seam rides the ladder.
            Err(TransportFailure::Unwired) => {
                Err(OperationError::Valve(DirectusError::NotImplemented))
            }
        }
    }
}

/// fork `headers?.reduce(...)`: array entries fold into name/value pairs;
/// non-arrays throw the fork's `headers.reduce is not a function`; entry
/// `header` coercion follows object-key rules (`undefined` text included).
fn fold_headers(headers: Option<&Json>) -> Result<Vec<(String, String)>, OperationError> {
    let Some(headers) = headers else {
        return Ok(Vec::new());
    };
    let Json::Array(entries) = headers else {
        return Err(OperationError::Fault {
            kind: "type_error".to_string(),
            message: "headers.reduce is not a function".to_string(),
            data: crate::error::error_row("TypeError", "headers.reduce is not a function"),
        });
    };
    let mut folded = Vec::with_capacity(entries.len());
    for entry in entries {
        let name = match entry.get("header") {
            Some(value) => match value {
                // obj[undefined] folds under the literal "undefined" text.
                Json::Null => "undefined".to_string(),
                other => utils::js_string(other),
            },
            None => "undefined".to_string(),
        };
        let value = entry
            .get("value")
            .map(utils::js_string)
            .unwrap_or_else(|| "undefined".to_string());
        folded.push((name, value));
    }
    Ok(folded)
}

/// Headers as the fork's copy-out object (lowercase-normalized keys are the
/// transport's; order rides the BTreeMap determinism — ledger row
/// `response_header_order`).
fn headers_json(headers: &BTreeMap<String, String>) -> Json {
    let mut map = Map::new();
    for (name, value) in headers {
        map.insert(name.clone(), Json::String(value.clone()));
    }
    Json::Object(map)
}

/// JS `typeof body === 'object'` over JSON (objects, arrays AND null).
fn is_object_typeof(value: &Json) -> bool {
    matches!(value, Json::Object(_) | Json::Array(_) | Json::Null)
}
