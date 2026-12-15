//! The `directus:api` parity module — the sandbox SDK surface, **exactly**
//! `log`, `sleep`, `request` with fork-shaped signatures and behaviors
//! (fork: `api/src/extensions/lib/sandbox/sdk/sdk.ts` + `sdk/generators/*.ts`;
//! the SDK-surface-parity rule is machine-checked, CONTRACT.toml).
//!
//! Fork fidelity notes (each cite-checked at stage time):
//! * `log(message)` is SYNC (`async: false` in sdk.ts); `sleep(ms)` and
//!   `request(url, options?)` are async (the engine ops resolve them to
//!   promises; Rust-side the sleep executor rides tokio time behind the
//!   `host` feature).
//! * Error strings are byte-exact from the generators:
//!   `No permission to access "log"` / `"sleep"` / `"request"`,
//!   `Request url has to be of type string`, `Request options has to be of
//!   type object`, `Request method has to be of type string`, `Request body
//!   has to be of type string or object`, `Request headers has to be of
//!   type object`, `No permission to request "<url>"`,
//!   `No permission to use request method "<method>"`.
//! * The method grant check is CASE-SENSITIVE against the granted wire
//!   spellings (fork: `permissions.methods.includes(methodCopied ?? 'GET')`)
//!   — an extension passing `"delete"` with `["DELETE"]` granted is denied,
//!   exactly as in the fork.
//! * The URL check runs on the RAW url BEFORE any encoding
//!   (`request.ts` scope-checks the copied url, then issues
//!   `encodeUrl(urlCopied)`) and is re-asserted after every redirect hop
//!   (axios `beforeRedirect`).
//! * JSON-value conventions (v1 op layer rides `serde_json::Value`): a
//!   `null` body passes the fork's typeof check (`typeof null === 'object'`)
//!   — carried faithfully; `null` HEADERS are fail-closed-rejected here while
//!   the fork would pass them to axios (a quirk-row candidate, recorded in
//!   CONTRACT.toml; golden capture owns the final word).
//! * Negative/zero sleep durations clamp to a weightless (0 ms) wait in the
//!   port (`node:timers/promises` treats sub-millisecond/negative delays
//!   near-instantly; the negative suite pins the clamp).

use serde_json::Value;

use crate::scope::{RequestMethod, SandboxScope, no_permission_message};

/// The module specifier the vendor-only resolver serves this API as
/// ([`crate::policy::PARITY_SPECIFIER`] — one authority, two spellings).
pub const MODULE_SPECIFIER: &str = crate::policy::PARITY_SPECIFIER;

/// The EXACT SDK surface (`sandbox/sdk/sdk.ts`: `getSdk()` rows) — the
/// CONTRACT-checked set; adding a fourth name breaks the parity contract.
pub const SDK_SURFACE: [&str; 3] = ["log", "sleep", "request"];

/// Fork-shaped SDK failure: `TypeError` for argument-type faults, `Error`
/// for permission faults; the message rides byte-exact in both cases.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParityError {
    /// The fork's `throw new TypeError(<message>)`.
    #[error("{message}")]
    /// A fork-parity TypeError (the extension raised an expected fault).
    TypeError {
        /// The byte-exact message the fork threw.
        message: String,
    },
    /// The fork's `throw new Error(<message>)` (permission denials).
    #[error("{message}")]
    /// A fork-parity permission denial.
    Permission {
        /// The byte-exact message the fork threw.
        message: String,
    },
}

impl ParityError {
    fn type_error(message: impl Into<String>) -> Self {
        Self::TypeError {
            message: message.into(),
        }
    }

    fn permission(message: impl Into<String>) -> Self {
        Self::Permission {
            message: message.into(),
        }
    }
}

/// The typed sleep an extension asked for (validated + clamped). The fork
/// rides node timers-promises `setTimeout(ms)`; the tokio executor rides
/// behind the `host` feature — the pure-logic instruction compiles always
/// (weightless in tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SleepInstruction {
    /// Clamped millisecond wait (negative/zero → 0 = weightless).
    pub milliseconds: u64,
}

/// The validated, scope-checked outgoing request — everything the parity
/// check can prove BEFORE a transport executes it. The URL rides raw (the
/// transport applies the npm `encodeurl` contraction per the fork's axios
/// call; scope checks NEVER see the encoded form).
#[derive(Debug, Clone, PartialEq)]
pub struct ScopedRequest {
    /// Raw, scope-checked URL.
    pub url: String,
    /// The resolved method (options omit ⇒ [`RequestMethod::Get`], checked
    /// against the grant like any other).
    pub method: RequestMethod,
    /// `None` when `options.body` was absent; otherwise a fork-allowed body
    /// value (string | object | array | null — the fork's typeof check).
    pub body: Option<Value>,
    /// Headers as copied from options (`object` only — null is rejected
    /// fail-closed here, see module notes).
    pub headers: serde_json::Map<String, Value>,
}

/// The issued response surface — ONLY `{status, statusText, headers, data}`
/// crosses back (fork: `result.status/statusText/headers/data`; `data` is the
/// string body). `BTreeMap` keeps the header snapshot deterministic. Debug
/// (manual, below) redacts body bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct RequestOutcome {
    /// HTTP status code.
    pub status: u16,
    /// HTTP status text (axios `statusText`).
    pub status_text: String,
    /// Response headers.
    pub headers: std::collections::BTreeMap<String, String>,
    /// The response body as a string.
    pub data: String,
}

impl std::fmt::Debug for RequestOutcome {
    /// Debug never leaks body bytes (the data field is redacted to length).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestOutcome")
            .field("status", &self.status)
            .field("status_text", &self.status_text)
            .field("headers", &self.headers)
            .field("data_len", &self.data.len())
            .finish()
    }
}

impl RequestOutcome {
    /// The JS surface — ONLY `{status, statusText, headers, data}` crosses
    /// back, field order mirroring the fork's copy-out object literal
    /// (`request.ts` returns `{ status, statusText, headers, data }` exactly).
    /// Header keys ride transport order in the fork's axios object; this v1
    /// map is sorted (BTreeMap) — a byte-order parity candidate for the
    /// golden-capture lane, recorded in the CONTRACT.toml `event_bridge` row.
    pub fn to_js(&self) -> Value {
        serde_json::json!({
            "status": self.status,
            "statusText": self.status_text,
            "headers": self.headers,
            "data": self.data,
        })
    }
}

/// Transport failure — the only request-surface error shape that is NOT a
/// scope/argument fault (fork surfaces axios's raw rejection string).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("request transport failure: {reason}")]
pub struct TransportError {
    /// The transport's own reason string (axios error message parity is a
    /// golden-capture concern, not a scope concern).
    pub reason: String,
}

/// The outbound-HTTP seam behind `directus:api.request`. The fork delegates
/// to its shared axios instance (`getAxios()`, cookies/proxy aware); this
/// host defers that wiring to the engine feature and keeps the parity check
/// (scope + argument validation) transport-independent — v1 seams are typed,
/// the reqwest-backed implementor lands with the engine loop.
///
/// CONTRACT (implementor duties, loud): apply `encodeurl`-shaped encoding
/// for the request line; re-assert the URL scope on every redirect hop
/// before following (fork `beforeRedirect` — reuse
/// [`ParityApi::assert_url_in_scope`]); never expose response fields beyond
/// [`RequestOutcome`].
pub trait RequestTransport {
    /// Execute one scoped request.
    ///
    /// # Errors
    /// [`TransportError`] on any transport-level failure.
    fn execute(&self, request: &ScopedRequest) -> Result<RequestOutcome, TransportError>;
}

/// The parity API bound to one extension's sandbox scope. Every method
/// fail-closes on its scope gate FIRST (the fork checks the permission
/// before touching the argument values).
#[derive(Debug, Clone)]
pub struct ParityApi<'scope> {
    scope: &'scope SandboxScope,
}

impl<'scope> ParityApi<'scope> {
    /// Bind to an extension's scope.
    pub fn new(scope: &'scope SandboxScope) -> Self {
        Self { scope }
    }

    /// `sdk.log(message)` — sync. Scope gate: `log` granted; argument gate:
    /// `message` must be a JSON string (`typeof string`).
    ///
    /// # Errors
    /// [`ParityError`] with the fork-exact message class.
    pub fn log(&self, message: &Value) -> Result<(), ParityError> {
        if !self.scope.allows_log() {
            return Err(ParityError::permission(no_permission_message("log")));
        }
        if !message.is_string() {
            return Err(ParityError::type_error(
                "Log message has to be of type string",
            ));
        }
        // The fork: `logger.info(messageCopied)`.
        tracing::info!("{}", message.as_str().expect("string checked above"));
        Ok(())
    }

    /// `sdk.sleep(ms)` — async on the wire; here typed into an instruction.
    /// Scope gate: `sleep` granted; argument gate: a JSON number.
    ///
    /// # Errors
    /// [`ParityError`] with the fork-exact message class.
    pub fn sleep_instruction(&self, milliseconds: &Value) -> Result<SleepInstruction, ParityError> {
        if !self.scope.allows_sleep() {
            return Err(ParityError::permission(no_permission_message("sleep")));
        }
        if !milliseconds.is_number() {
            return Err(ParityError::type_error(
                "Sleep milliseconds has to be of type number",
            ));
        }
        let raw = milliseconds.as_f64().expect("number checked above");
        // Clamp: negatives and sub-millisecond waits are weightless (see
        // module notes — v1 port decision, negative suite pins it).
        Ok(SleepInstruction {
            milliseconds: raw.max(0.0) as u64,
        })
    }

    /// `sdk.request(url, options?)` — async on the wire; here typed into the
    /// scope-checked descriptor the transport executes. Validation order is
    /// the fork's: url type → options type → request-capability gate → url
    /// scope → per-field types → method grant.
    ///
    /// # Errors
    /// [`ParityError`] with the fork-exact message class.
    pub fn request(
        &self,
        url: &Value,
        options: Option<&Value>,
    ) -> Result<ScopedRequest, ParityError> {
        if !url.is_string() {
            return Err(ParityError::type_error(
                "Request url has to be of type string",
            ));
        }
        if options.is_some_and(|options| !options.is_object() && !options.is_null()) {
            return Err(ParityError::type_error(
                "Request options has to be of type object",
            ));
        }
        let Some(request_scope) = self.scope.request_scope() else {
            return Err(ParityError::permission(no_permission_message("request")));
        };
        let url_str = url.as_str().expect("string checked above");
        self.assert_url_in_scope(url_str)?;
        let fields = fields_of(options);
        let method = granted_method(&fields, request_scope)?;
        let scope_body = scope_body(&fields)?;
        let scope_headers = scope_headers(&fields)?;
        Ok(ScopedRequest {
            url: url_str.to_string(),
            method,
            body: scope_body,
            headers: scope_headers,
        })
    }

    /// The fork's `assertUrlIsInScope` — `No permission to request "<url>"`.
    /// Public so redirects re-ride the SAME check (transport contract).
    ///
    /// # Errors
    /// [`ParityError::Permission`] when the URL matches no scope.
    pub fn assert_url_in_scope(&self, url: &str) -> Result<(), ParityError> {
        let Some(request_scope) = self.scope.request_scope() else {
            return Err(ParityError::permission(no_permission_message("request")));
        };
        if request_scope.url_in_scope(url) {
            Ok(())
        } else {
            Err(ParityError::permission(format!(
                "No permission to request \"{url}\""
            )))
        }
    }
}

/// Options fields: JSON `null` (and absence) ride as "absent" — the op layer
/// distinguishes true absence once the JS host lands; the Value layer can't.
fn fields_of(options: Option<&Value>) -> serde_json::Map<String, Value> {
    match options {
        Some(Value::Object(map)) => map.clone(),
        _ => serde_json::Map::new(),
    }
}

/// Method resolution + grant: default `GET`, case-sensitive wire-spelling
/// match (module notes), typed parse only AFTER the string gate passes.
fn granted_method(
    fields: &serde_json::Map<String, Value>,
    request_scope: &crate::scope::RequestScope,
) -> Result<RequestMethod, ParityError> {
    let raw = match fields.get("method") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => Some(raw.as_str()),
        Some(_) => {
            return Err(ParityError::type_error(
                "Request method has to be of type string",
            ));
        }
    };
    let wire = raw.unwrap_or("GET");
    if !request_scope.methods.iter().any(|m| m.as_str() == wire) {
        return Err(ParityError::permission(format!(
            "No permission to use request method \"{wire}\""
        )));
    }
    Ok(RequestMethod::parse(wire).expect("grant matched a wire spelling"))
}

/// Body gate: `undefined | string | object` in the fork's typeof terms —
/// JSON: absent/null (undefined-shaped), string, object, array. Numbers and
/// booleans reject (`typeof true === 'boolean'`).
fn scope_body(fields: &serde_json::Map<String, Value>) -> Result<Option<Value>, ParityError> {
    match fields.get("body") {
        None | Some(Value::Null) => Ok(None),
        value @ (Some(Value::String(_)) | Some(Value::Array(_)) | Some(Value::Object(_))) => {
            Ok(value.cloned())
        }
        Some(_) => Err(ParityError::type_error(
            "Request body has to be of type string or object",
        )),
    }
}

/// Headers gate: `undefined | object` — JSON object with any value types
/// (the fork only checks the container; values ride axios as-is).
fn scope_headers(
    fields: &serde_json::Map<String, Value>,
) -> Result<serde_json::Map<String, Value>, ParityError> {
    match fields.get("headers") {
        None | Some(Value::Null) => Ok(serde_json::Map::new()),
        Some(Value::Object(map)) => Ok(map.clone()),
        Some(_) => Err(ParityError::type_error(
            "Request headers has to be of type object",
        )),
    }
}
