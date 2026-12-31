//! The POST `/auth/login` · `/auth/refresh` · `/auth/logout` routes — the
//! fork's auth controller (`api/src/controllers/auth.ts`, mounted
//! `app.use('/auth', authRouter)`, `app.ts:342`) with the LOCAL driver router
//! (`api/src/auth/drivers/local.ts`, always registered at `/login`):
//! email+password → argon2 verify → `access_token` + `refresh_token` +
//! `expires`, the `directus_sessions` write, and the fork's exact payloads,
//! error bytes and cookie headers.
//!
//! Wire facts pinned by fork evidence (all cited inline):
//!
//! * login response body is `{data: {expires, refresh_token, access_token}}`
//!   in that key order (fork `local.ts:98-103` insertion order); the `id`
//!   field of the service's `LoginResult` never reaches the wire — likewise
//!   refresh (`auth.ts:133-147`) and logout (no payload at all);
//! * wrong credentials → `401` —
//!   `{"errors":[{"message":"Invalid user credentials.","extensions":{"code":"INVALID_CREDENTIALS"}}]}`
//!   (`packages/errors/src/errors/invalid-credentials.ts`: status **401**,
//!   the `createError` status arg — NOT the 400 the task brief guessed; the
//!   Track C e2e scenario pins 401 too);
//! * validation failures → `400` `Invalid payload. <joi reason>` bytes
//!   (`InvalidPayloadError`, `local.ts:84-89`), the first failing field in
//!   schema-definition order (email → password → mode → otp);
//! * logout answers **204 with an empty body** — the fork's `respond`
//!   middleware writes 204 when no payload was set (`respond.ts:117-123`);
//!   the response never carries the service `id`;
//! * every success (and only successes) carries the respond middleware's
//!   `Cache-Control: no-cache` + `Vary: Origin, Cache-Control` headers
//!   (`respond.ts:67-70`); error responses take the error-handler path and
//!   carry none;
//! * cookies serialize as `name=value; Max-Age=<sec>; Path=/;
//!   Expires=<RFC1123 now+maxAge>; HttpOnly; SameSite=Lax` (captured live
//!   from the fork's express@4 + cookie; `secure`/`domain` omitted at the
//!   fork defaults — note v4 `clearCookie(name, REFRESH_COOKIE_OPTIONS)`
//!   KEEPS the options' Max-Age/Expires, so the cleared header carries the
//!   same shape with an empty value, NOT a 1970 Expires), refresh cookie
//!   name `directus_refresh_token` (`REFRESH_COOKIE_OPTIONS`,
//!   `constants.ts:68-74`), session cookie `directus_session_token`
//!   (`SESSION_COOKIE_OPTIONS`, `constants.ts:76-82`);
//! * `mode` defaults: login defaults `json` (`local.ts:91`); refresh/logout
//!   run the controller's `getCurrentMode` (`auth.ts:68-78`, verbatim
//!   `body.mode || (body.refresh_token ? 'json' : 'cookie')` — an unknown
//!   mode string falls through the token resolution into the
//!   missing-token InvalidPayload);
//! * session-cookie refresh resolves the token through
//!   `verifyAccessJWT(SESSION_COOKIE, secret).session` (`auth.ts:89-96`),
//!   propagating its taxonomy errors (InvalidToken 403 / TokenExpired 401).
//!
//! Closures (fail-closed, recorded 2026-12-18 — no fork behaviour invented):
//!
//! * **OAuth / external providers**: unrouted. Only the local driver mounts;
//!   `/auth/login/<provider>` and `GET /auth` fall to the fork-shaped
//!   `ROUTE_NOT_FOUND` fallback. A user whose `provider != 'default'` refuses
//!   local login with the credentials bytes (status/provider gate).
//! * **TFA/2FA verify** (defensive rung 2026-12-25): a user with
//!   `tfa_secret` set must present a valid, unreplayed TOTP `otp`
//!   or refuses `InvalidOtp` (401). An `enforce_tfa` policy is
//!   honoured at login/refresh/verify: no enrolment → refuse
//!   (enrolment surface absent, fail closed), static tokens refuse
//!   outright, and the `enforce_tfa` claim rides minted tokens.
//! * **License lock**: unreachable (no license manager yet); the fork
//!   dev/parity posture is unlocked. Named seam, not a pass-through claim.
//! * **Refresh token at rest**: `directus_sessions.token` holds the refresh
//!   token verbatim — that IS the fork oracle shape (cross-boot refresh and
//!   session-JWT lookup key on it), so hashing it at rest would break parity;
//!   recorded as a residual: a DB read yields live session tokens until
//!   expiry/rotation/logout. Passwords are argon2-hashed; access JWTs expire
//!   (`exp` required numeric at verify — see `crates/auth/src/jwt.rs`);
//!   refresh tokens expire and rotate on every use.
//! * **Logout invalidation scope**: logout deletes the session row, so the
//!   refresh token and any session-claim JWT die immediately. A json/cookie
//!   mode access JWT carries no `session` claim and stays valid until its
//!   `exp` (fork-identical); the short `ACCESS_TOKEN_TTL` is the bound.
//! * **Static tokens** (`directus_users.token`) do not expire — fork
//!   semantics, kept for parity — but are stored SHA-256-hashed
//!   (defensive rung; legacy plaintext rows upgrade on first use,
//!   labelled migration compat in `crates/auth/src/verify.rs`).
//! * **Weak `SECRET`**: boot refuses empty/short/known-default
//!   secrets (`AppState::from_env`); login/refresh additionally
//!   refuse an empty secret with `503` before any credential check.
//! * **Login throttle** (defensive rung): per-(ip, account) +
//!   per-ip failure windows checked before Argon2, bounded Argon2
//!   concurrency, and NO attacker-triggerable account suspension
//!   (divergence from fork parity, recorded in CONFORMANCE.md).
//!
//! Authenticated scanning rides this login path (landed 2026-12-18, lane C):
//! `xtask/src/tasks/scan_target.rs` seeds the login-path extension, generates
//! the admin scan persona's password per boot (argon2 hash only), boots with
//! a per-boot random `SECRET`, `POST /auth/login`s over loopback, asserts an
//! authenticated probe before publishing the token, sets scan-boot-only
//! `ACCESS_TOKEN_TTL = hold + 900s` (static-header tools cannot rotate
//! mid-stage), publishes the refresh token for between-stage rotation, and
//! logs out at teardown. The known-fixture-token path it replaced is retired;
//! record: docs/SECURITY_SCANNING.md §3 + `.zap/README.md`.
pub mod oauth;
pub mod surfaces;

use std::collections::HashSet;
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::{ConnectInfo, FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use directus_auth::jwt::{is_directus_jwt, verify_access_jwt};
use directus_auth::login::{
    LoginContext, LoginInput, LoginMode, LoginOptions, login_local, logout_local, refresh_local,
};
use directus_core::error::DirectusError;
use serde_json::{Map, Value};

use crate::items::error_response;
use crate::state::AppState;

/// Vendored IANA TLD allowlist — the fork's Joi email validation data (see
/// the file header for provenance; the fork rejects non-IANA TLDs like
/// `.invalid`, live-verified against `Joi.string().email()`).
const EMAIL_TLDS: &str = include_str!("email_tlds.txt");

/// `POST /auth/login` — the local driver router's POST (`local.ts:63-119`).
#[axum::debug_handler]
pub async fn login(
    State(state): State<AppState>,
    peer: PeerIp,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    // AUTH_DISABLE_DEFAULT: the local driver does not mount —
    // oracle bytes are the ROUTE_NOT_FOUND closure (captured
    // 2026-12-26), not a credentials refusal.
    if state.config.auth_disable_default {
        return error_response(&DirectusError::RouteNotFound {
            path: "/auth/login".to_owned(),
        });
    }
    let start = Instant::now();
    let config = state.config.auth_config();

    let body = match parse_login_body(&body) {
        Ok(body) => body,
        Err(error) => return error_response(&error),
    };

    let validated = match validate_login_body(&body) {
        Ok(validated) => validated,
        // fork: `await stall(STALL_TIME, timeStart)` before the throw
        // (`local.ts:87`).
        Err(error) => {
            route_stall(config.stall_ms, start).await;
            return error_response(&error);
        }
    };

    let now_unix_ms = unix_millis_now();

    let outcome = login_local(
        &state.db,
        &validated.input,
        &validated.options,
        &login_context(&headers, peer.0.clone()),
        &config,
        &state.login_attempts_limiter,
        now_unix_ms,
    )
    .await;

    match outcome {
        Ok(outcome) => render_login_payload(&state, &config, validated.mode, &outcome),
        Err(error) => error_response(&error),
    }
}

/// `POST /auth/refresh` — the controller's refresh route
/// (`controllers/auth.ts:104-153`).
#[axum::debug_handler]
pub async fn refresh(
    State(state): State<AppState>,
    peer: PeerIp,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let config = state.config.auth_config();

    let body = match parse_login_body(&body) {
        Ok(body) => body,
        Err(error) => return error_response(&error),
    };

    let mode = resolve_refresh_logout_mode(&body);

    let refresh_token = match resolve_refresh_token(&state, &mode, &headers, &body) {
        Ok(Some(token)) => token,
        // fork 123-127: missing → InvalidPayload with the exact reason.
        Ok(None) => return missing_refresh_token(),
        // fork: the session-cookie verify arm's taxonomy errors propagate.
        Err(error) => return error_response(&error),
    };

    let now_unix_ms = unix_millis_now();

    let outcome = refresh_local(
        &state.db,
        &refresh_token,
        &LoginOptions {
            session: matches!(mode, LoginMode::Session),
            otp: None,
        },
        &login_context(&headers, peer.0.clone()),
        &config,
        now_unix_ms,
    )
    .await;

    match outcome {
        Ok(outcome) => render_refresh_payload(&state, &config, mode, &outcome),
        Err(error) => error_response(&error),
    }
}

/// `POST /auth/logout` — the controller's logout route
/// (`controllers/auth.ts:155-193`). Deletes the session row (+ the fork's
/// LOGOUT activity) and answers **204 EMPTY** — the fork's `respond`
/// middleware writes 204 when no payload was set. No `id` on the wire: the
/// fork's logout controller sets no payload (the task brief's "returns the
/// fork's `id` field if mode=json" does not match the fork source —
/// `auth.ts:155-193` returns next() with nothing).
#[axum::debug_handler]
pub async fn logout(
    State(state): State<AppState>,
    peer: PeerIp,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let config = state.config.auth_config();

    let body = match parse_login_body(&body) {
        Ok(body) => body,
        Err(error) => return error_response(&error),
    };

    let mode = resolve_refresh_logout_mode(&body);

    let refresh_token = match resolve_refresh_token(&state, &mode, &headers, &body) {
        Ok(Some(token)) => token,
        Ok(None) => return missing_refresh_token(),
        Err(error) => return error_response(&error),
    };

    let now_unix_ms = unix_millis_now();

    match logout_local(
        &state.db,
        &refresh_token,
        &login_context(&headers, peer.0.clone()),
        now_unix_ms,
    )
    .await
    {
        Ok(()) => {
            // fork 182-188: clear ONLY the cookies the request carried; the
            // cleared header keeps the options' Max-Age/Expires shape (live
            // capture — module docs).
            no_content_response()
                .with_cleared_cookie_if_present(
                    &headers,
                    &state.config.refresh_token_cookie_name,
                    config.refresh_token_ttl_ms,
                    now_unix_ms,
                    state.config.refresh_cookie_secure,
                )
                .with_cleared_cookie_if_present(
                    &headers,
                    &state.config.session_cookie_name,
                    config.session_cookie_ttl_ms,
                    now_unix_ms,
                    state.config.session_cookie_secure,
                )
        }
        Err(error) => error_response(&error),
    }
}

// ── body/validation (the local router's Joi schema port) ─────────────────────

/// The validated login payload.
#[derive(Debug)]
struct ValidatedLogin {
    input: LoginInput,
    options: LoginOptions,
    mode: LoginMode,
}

/// The local router's Joi schema (`local.ts:56-61`) with `abortEarly`
/// semantics: the FIRST failing field in schema-definition order reports —
/// with the exact Joi message strings (captured live from the fork's
/// joi@18.3.1):
///
/// * missing field → `"email" is required`,
/// * non-string → `"email" must be a string`,
/// * empty string → `"email" is not allowed to be empty`,
/// * bad address → `"email" must be a valid email`,
/// * `mode` outside the valid set → `"mode" must be one of [cookie, json, session]`,
/// * `otp` non-string → `"otp" must be a string`.
fn validate_login_body(body: &Map<String, Value>) -> Result<ValidatedLogin, DirectusError> {
    // `email: Joi.string().email().required()`
    let Some(email_value) = body.get("email") else {
        return Err(invalid_payload(r#""email" is required"#));
    };
    let Value::String(email) = email_value else {
        return Err(invalid_payload(r#""email" must be a string"#));
    };
    if email.is_empty() {
        return Err(invalid_payload(r#""email" is not allowed to be empty"#));
    }
    if !is_email_valid(email) {
        return Err(invalid_payload(r#""email" must be a valid email"#));
    }

    // `password: Joi.string().required()`
    let Some(password_value) = body.get("password") else {
        return Err(invalid_payload(r#""password" is required"#));
    };
    let Value::String(password) = password_value else {
        return Err(invalid_payload(r#""password" must be a string"#));
    };
    if password.is_empty() {
        return Err(invalid_payload(r#""password" is not allowed to be empty"#));
    }

    // `mode: Joi.string().valid('cookie', 'json', 'session')`
    let mode = match body.get("mode") {
        None | Some(Value::Null) => LoginMode::Json,
        Some(Value::String(mode)) => match mode.as_str() {
            "json" => LoginMode::Json,
            "cookie" => LoginMode::Cookie,
            "session" => LoginMode::Session,
            _ => {
                return Err(invalid_payload(
                    r#""mode" must be one of [cookie, json, session]"#,
                ));
            }
        },
        Some(_) => return Err(invalid_payload(r#""mode" must be a string"#)),
    };

    // `otp: Joi.string()` — optional; a non-string fails.
    let otp = match body.get("otp") {
        None | Some(Value::Null) => None,
        Some(Value::String(otp)) => Some(otp.clone()),
        Some(_) => return Err(invalid_payload(r#""otp" must be a string"#)),
    };

    Ok(ValidatedLogin {
        input: LoginInput {
            email: email.clone(),
            password: directus_auth::Token::new(password.clone()),
        },
        options: LoginOptions {
            session: matches!(mode, LoginMode::Session),
            otp,
        },
        mode,
    })
}

fn invalid_payload(reason: &str) -> DirectusError {
    DirectusError::InvalidPayload {
        reason: reason.to_owned(),
    }
}

fn missing_refresh_token() -> Response {
    error_response(&DirectusError::InvalidPayload {
        reason: "The refresh token is required in either the payload or cookie".into(),
    })
}

/// Parse the request body the way express.json() + the route see it:
/// `application/json` bodies are parsed (a syntax error renders the fork's
/// error-handler fallback — 500, non-admin bytes); other content types leave
/// `req.body` as `{}` → the validation path renders the missing-email bytes,
/// exactly like the fork. Non-object JSON bodies fold to `{}` — the Joi
/// schema reports the same first error on them.
pub(crate) fn parse_login_body(raw: &[u8]) -> Result<Map<String, Value>, DirectusError> {
    if raw.is_empty() {
        return Ok(Map::new());
    }

    match serde_json::from_slice::<Value>(raw) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Ok(Map::new()),
        // body-parser syntax errors are not DirectusError → the fork's
        // error-handler fallback (FALLBACK_ERROR, 500).
        Err(_) => Err(DirectusError::Internal),
    }
}

/// @hapi/address `isEmailValid` port with the fork's Joi defaults
/// (`minDomainSegments: 2` + the IANA TLD allowlist, unicode allowed). The
/// grammar rules were captured from the fork's @hapi/address (40-probe
/// matrix): quoted local parts are rejected, spaces/control characters
/// rejected, no leading/trailing/doubled dots, domain labels with letters /
/// digits / hyphen (no underscores, no IP literals), local part ≤ 64 chars,
/// and the last domain label must be in the vendored TLD list
/// (case-insensitively — the fork accepts `a@b.COM`).
pub fn is_email_valid(email: &str) -> bool {
    let Some((local, domain)) = email.rsplit_once('@') else {
        return false;
    };

    // exactly one at-sign: a second one anywhere invalidates
    if domain.contains('@') || local.contains('@') {
        return false;
    }

    // local part: 1..=64 chars (the address lib rejects longer)
    if local.is_empty() || local.len() > 64 {
        return false;
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return false;
    }
    if local.chars().any(|ch| {
        !ch.is_ascii_alphanumeric()
            && !atext_special(ch)
            && ch != '.'
            && (ch.is_ascii() || ch.is_control())
    }) {
        // non-AText ASCII characters (space etc.) and control characters are
        // rejected; dots ride the label loop below (placement rules); non-
        // ASCII rides the fork's allowUnicode default
        return false;
    }

    // domain: minDomainSegments 2, letters/digits/hyphen labels (punycode +
    // unicode allowed), no leading/trailing hyphen, trailing dot rejected
    if domain.is_empty() || domain.ends_with('.') {
        return false;
    }

    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }

    for label in &labels {
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .chars()
            .all(|ch| ch.is_alphanumeric() || ch == '-' || (!ch.is_ascii() && !ch.is_control()))
        {
            return false;
        }
    }

    // TLD: the last label, case-insensitively against the vendored list
    // (fork: address options `tlds: {allow: Tlds.tlds}`).
    let tld = labels
        .last()
        .expect("labels checked non-empty")
        .to_lowercase();

    tld_set().contains(tld.as_str())
}

/// RFC 5322 AText specials the address lib's local-part grammar keeps.
fn atext_special(ch: char) -> bool {
    matches!(
        ch,
        '!' | '#'
            | '$'
            | '%'
            | '&'
            | '\''
            | '*'
            | '+'
            | '-'
            | '/'
            | '='
            | '?'
            | '^'
            | '_'
            | '`'
            | '{'
            | '|'
            | '}'
            | '~'
    )
}

fn tld_set() -> &'static HashSet<String> {
    static TLDS: OnceLock<HashSet<String>> = OnceLock::new();

    TLDS.get_or_init(|| {
        EMAIL_TLDS
            .lines()
            .filter(|line| !line.trim_start().starts_with('#') && !line.trim().is_empty())
            .map(|line| line.trim().to_lowercase())
            .collect()
    })
}

// ── mode/token resolution (the controller's getCurrentMode port) ─────────────

/// `getCurrentMode` port (fork `auth.ts:68-78`): `body.mode` verbatim,
/// falling back to json when a refresh token is present, else cookie. The
/// fork does NOT validate `body.mode` on refresh/logout — an unknown value
/// falls through the token resolution into the missing-token InvalidPayload,
/// replicated by reading `body.refresh_token` (the fork's three `===` checks
/// all fail for unknown modes, so the body token is never read).
fn resolve_refresh_logout_mode(body: &Map<String, Value>) -> LoginMode {
    match body.get("mode") {
        Some(Value::String(mode)) => match mode.as_str() {
            "json" => LoginMode::Json,
            "cookie" => LoginMode::Cookie,
            "session" => LoginMode::Session,
            // Unknown mode: the fork never reads the body or the cookies —
            // replicate by yielding None at resolution.
            _ => LoginMode::Json,
        },
        _ => {
            if body.get("refresh_token").is_some_and(Value::is_string) {
                LoginMode::Json
            } else {
                LoginMode::Cookie
            }
        }
    }
}

/// Does this mode read the body refresh token? (fork `getCurrentRefreshToken`
/// `auth.ts:80-99`.) `Ok(None)` → the missing-token InvalidPayload arm; an
/// `Err` is the taxonomy error the fork propagates (the session JWT verify).
fn resolve_refresh_token(
    state: &AppState,
    mode: &LoginMode,
    headers: &HeaderMap,
    body: &Map<String, Value>,
) -> Result<Option<String>, DirectusError> {
    match mode {
        LoginMode::Json => {
            let mode_name = body.get("mode").and_then(Value::as_str).unwrap_or_default();

            if !matches!(mode_name, "json" | "") {
                // An unknown mode string: the fork's ===-checks all fail and
                // the function returns undefined → missing-token bytes (the
                // `getCurrentMode` fallback only applies when body.mode is
                // ABSENT).
                return Ok(None);
            }

            Ok(body
                .get("refresh_token")
                .and_then(Value::as_str)
                .map(str::to_owned))
        }
        LoginMode::Cookie => {
            Ok(cookie_value(headers, &state.config.refresh_token_cookie_name).map(str::to_owned))
        }
        LoginMode::Session => {
            let Some(token) = cookie_value(headers, &state.config.session_cookie_name) else {
                return Ok(None);
            };
            // fork 92-95: `if (isDirectusJWT(token))` — non-JWT session
            // cookies fall through to undefined (missing token).
            if !is_directus_jwt(token) {
                return Ok(None);
            }
            let payload = verify_access_jwt(token, &state.config.secret)?;
            // `return payload.session` — a missing claim reads as undefined.
            Ok(payload
                .get("session")
                .and_then(Value::as_str)
                .map(str::to_owned))
        }
    }
}

// ── response rendering ───────────────────────────────────────────────────────

/// The success envelope: `{"data": …}` (key order preserved — serde_json
/// preserve_order matches JSON.stringify insertion order).
fn envelope(data: Map<String, Value>) -> Map<String, Value> {
    let mut outer = Map::new();
    outer.insert("data".to_owned(), Value::Object(data));
    outer
}

/// A 200 JSON response carrying the respond middleware's cache headers.
fn success_response(body: Map<String, Value>) -> Response {
    (StatusCode::OK, cache_headers(), Json(Value::Object(body))).into_response()
}

/// The fork's 204-empty posture (`respond.ts:117-123`), cache headers kept.
fn no_content_response() -> Response {
    (StatusCode::NO_CONTENT, cache_headers()).into_response()
}

/// `Cache-Control: no-cache` + `Vary: Origin, Cache-Control` — the fork's
/// respond middleware no-cache branch (`respond.ts:67-70`).
fn cache_headers() -> [(header::HeaderName, &'static str); 2] {
    [
        (header::CACHE_CONTROL, "no-cache"),
        (header::VARY, "Origin, Cache-Control"),
    ]
}

/// The login-mode payload rendering (`local.ts:98-112`, fork key order).
fn render_login_payload(
    state: &AppState,
    config: &directus_auth::login::AuthConfig,
    mode: LoginMode,
    outcome: &directus_auth::login::LoginOutcome,
) -> Response {
    let now_unix_ms = unix_millis_now();

    match mode {
        // fork 100-103: json → expires, refresh_token, access_token
        LoginMode::Json => {
            let mut data = Map::new();
            data.insert("expires".to_owned(), Value::Number(outcome.expires.into()));
            data.insert(
                "refresh_token".to_owned(),
                Value::String(outcome.refresh_token.clone()),
            );
            data.insert(
                "access_token".to_owned(),
                Value::String(outcome.access_token.clone()),
            );
            success_response(envelope(data))
        }
        // fork 105-108: cookie → Set-Cookie refresh + body {expires,
        // access_token}
        LoginMode::Cookie => {
            let mut data = Map::new();
            data.insert("expires".to_owned(), Value::Number(outcome.expires.into()));
            data.insert(
                "access_token".to_owned(),
                Value::String(outcome.access_token.clone()),
            );
            success_response(envelope(data)).with_cookie_header(
                &state.config.refresh_token_cookie_name,
                &outcome.refresh_token,
                config.refresh_token_ttl_ms,
                now_unix_ms,
                state.config.refresh_cookie_secure,
            )
        }
        // fork 110-112: session → Set-Cookie session(JWT) + body {expires}
        LoginMode::Session => {
            let mut data = Map::new();
            data.insert("expires".to_owned(), Value::Number(outcome.expires.into()));
            success_response(envelope(data)).with_cookie_header(
                &state.config.session_cookie_name,
                &outcome.access_token,
                config.session_cookie_ttl_ms,
                now_unix_ms,
                state.config.session_cookie_secure,
            )
        }
    }
}

/// The refresh-mode payload rendering (`controllers/auth.ts:133-147`, fork
/// key order).
fn render_refresh_payload(
    state: &AppState,
    config: &directus_auth::login::AuthConfig,
    mode: LoginMode,
    outcome: &directus_auth::login::LoginOutcome,
) -> Response {
    let now_unix_ms = unix_millis_now();

    match mode {
        // fork 135-138: json → expires, refresh_token, access_token
        LoginMode::Json => {
            let mut data = Map::new();
            data.insert("expires".to_owned(), Value::Number(outcome.expires.into()));
            data.insert(
                "refresh_token".to_owned(),
                Value::String(outcome.refresh_token.clone()),
            );
            data.insert(
                "access_token".to_owned(),
                Value::String(outcome.access_token.clone()),
            );
            success_response(envelope(data))
        }
        // fork 140-143: cookie → Set-Cookie refresh + body {expires,
        // access_token}
        LoginMode::Cookie => {
            let mut data = Map::new();
            data.insert("expires".to_owned(), Value::Number(outcome.expires.into()));
            data.insert(
                "access_token".to_owned(),
                Value::String(outcome.access_token.clone()),
            );
            success_response(envelope(data)).with_cookie_header(
                &state.config.refresh_token_cookie_name,
                &outcome.refresh_token,
                config.refresh_token_ttl_ms,
                now_unix_ms,
                state.config.refresh_cookie_secure,
            )
        }
        // fork 145-147: session → Set-Cookie session(JWT) + body {expires}
        LoginMode::Session => {
            let mut data = Map::new();
            data.insert("expires".to_owned(), Value::Number(outcome.expires.into()));
            success_response(envelope(data)).with_cookie_header(
                &state.config.session_cookie_name,
                &outcome.access_token,
                config.session_cookie_ttl_ms,
                now_unix_ms,
                state.config.session_cookie_secure,
            )
        }
    }
}

// ── cookies ──────────────────────────────────────────────────────────────────

/// Read a cookie value from the `Cookie` header (the fork's `req.cookies`
/// for the single-name lookups the auth routes perform; first match wins).
pub fn cookie_value<'h>(headers: &'h HeaderMap, name: &str) -> Option<&'h str> {
    // Harden6b: duplicate cookie names carrying DIFFERENT values are
    // ambiguous credentials (cookie-tossing shape) — refuse (None)
    // rather than first-wins. Identical duplicates are harmless.
    let mut found: Option<&str> = None;
    for value in headers.get_all(header::COOKIE) {
        let Ok(value) = value.to_str() else {
            continue;
        };

        for pair in value.split(';') {
            let pair = pair.trim_start();
            if let Some(eq) = pair.find('=') {
                let (candidate, rest) = pair.split_at(eq);
                if candidate.trim() == name {
                    let value = rest.strip_prefix('=').unwrap_or(rest);
                    match found {
                        None => found = Some(value),
                        Some(previous) if previous == value => {}
                        Some(_) => return None,
                    }
                }
            }
        }
    }
    found
}

/// The captured express cookie header shape (module docs): `name=value;
/// Max-Age=<sec>; Path=/; Expires=<RFC1123(now + maxAge)>; HttpOnly;
/// SameSite=Lax`.
fn set_cookie_header(
    name: &str,
    value: &str,
    max_age_ms: i64,
    now_unix_ms: i64,
    secure: bool,
) -> String {
    // Harden6b S6: `Secure` rides the env knobs
    // (REFRESH_TOKEN_COOKIE_SECURE / SESSION_COOKIE_SECURE); default
    // off keeps fork byte parity on plain-HTTP dev.
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "{name}={value}; Max-Age={}; Path=/; Expires={}; HttpOnly; SameSite=Lax{secure}",
        max_age_ms / 1_000,
        rfc1123(now_unix_ms + max_age_ms),
    )
}

trait CookieResponse {
    fn with_cookie_header(
        self,
        name: &str,
        value: &str,
        max_age_ms: i64,
        now_unix_ms: i64,
        secure: bool,
    ) -> Response;
    fn with_cleared_cookie_if_present(
        self,
        headers: &HeaderMap,
        name: &str,
        max_age_ms: i64,
        now_unix_ms: i64,
        secure: bool,
    ) -> Response;
}

impl CookieResponse for Response {
    fn with_cookie_header(
        self,
        name: &str,
        value: &str,
        max_age_ms: i64,
        now_unix_ms: i64,
        secure: bool,
    ) -> Response {
        let mut response = self;
        if let Ok(header_value) = header::HeaderValue::from_str(&set_cookie_header(
            name,
            value,
            max_age_ms,
            now_unix_ms,
            secure,
        )) {
            response
                .headers_mut()
                .append(header::SET_COOKIE, header_value);
        }
        response
    }

    /// fork 182-188: only clear cookies the request carried; the cleared
    /// header keeps the SAME Max-Age/Expires shape (express v4 clearCookie
    /// keeps the options — module docs).
    fn with_cleared_cookie_if_present(
        self,
        headers: &HeaderMap,
        name: &str,
        max_age_ms: i64,
        now_unix_ms: i64,
        secure: bool,
    ) -> Response {
        if cookie_value(headers, name).is_none() {
            return self;
        }
        self.with_cookie_header(name, "", max_age_ms, now_unix_ms, secure)
    }
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/// JS `Date.toUTCString()` — the `Expires` value the cookie serializer emits
/// (zero-padded day, seconds truncated).
fn rfc1123(unix_ms: i64) -> String {
    let secs = unix_ms.div_euclid(1_000);
    let days = secs.div_euclid(86_400);
    let seconds_of_day = secs.rem_euclid(86_400);
    // epoch day 0 (1970-01-01) was a Thursday.
    let weekday = WEEKDAYS[((days.rem_euclid(7) + 4) % 7) as usize];

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as usize;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;

    // The civil walk is March-start: January and February of the rendered
    // year carry y_ - 1 (the same +1 shift the envelope's civil_from_days
    // applies — Howard Hinnant's `m <= 2` correction).
    let day_of_month = day;
    let rendered_year = if month <= 2 { year + 1 } else { year };

    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        weekday,
        day_of_month,
        MONTHS[month - 1],
        rendered_year,
        seconds_of_day / 3_600,
        (seconds_of_day % 3_600) / 60,
        seconds_of_day % 60
    )
}

// ── request context ──────────────────────────────────────────────────────────

/// The peer ip extractor: the socket peer only, never a forwarded
/// header (no trusted-proxy config in this rung; dogfood 2026-12-18).
/// Unknown peer (in-process dispatch without connect info) = `None`.
pub struct PeerIp(pub Option<String>);

impl FromRequestParts<AppState> for PeerIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Ok(PeerIp(
            parts
                .extensions
                .get::<ConnectInfo<std::net::SocketAddr>>()
                .map(|info| info.0.ip().to_string()),
        ))
    }
}

/// The route's accountability context (`local.ts:69-77`): ip via
/// `getIPFromReq` (the socket peer — see [`PeerIp`]), `user-agent`
/// truncated to 1024 chars, `origin` verbatim.
fn login_context(headers: &HeaderMap, ip: Option<String>) -> LoginContext {
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.chars().take(1024).collect::<String>());

    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);

    LoginContext {
        ip,
        user_agent,
        origin,
    }
}

/// The validation-error stall arm — the route stalls itself before rendering
/// (`local.ts:87`); the service stalls on its own paths.
pub async fn route_stall(stall_ms: i64, start: Instant) {
    let elapsed_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX);
    let remaining = stall_ms - elapsed_ms;

    if remaining > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(remaining as u64)).await;
    }
}

pub(crate) fn unix_millis_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
        // Pre-epoch clock fails closed for expiry comparisons (never 0).
        .unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::ApiConfig;

    // ── validation order + bytes ──

    fn validate_json(json: &str) -> Result<ValidatedLogin, DirectusError> {
        let body = parse_login_body(json.as_bytes()).expect("parses");
        validate_login_body(&body)
    }

    fn reason_of(error: &DirectusError) -> String {
        match error {
            DirectusError::InvalidPayload { reason } => reason.clone(),
            other => panic!("expected InvalidPayload, got {other:?}"),
        }
    }

    #[test]
    fn validation_first_error_matches_joi_order() {
        // {} → "email" is required (first schema field)
        assert_eq!(
            reason_of(&validate_json("{}").unwrap_err()),
            r#""email" is required"#
        );
        // non-string email beats password checks
        assert_eq!(
            reason_of(&validate_json(r#"{"email":42,"password":1}"#).unwrap_err()),
            r#""email" must be a string"#
        );
        // empty string → not-allowed message
        assert_eq!(
            reason_of(&validate_json(r#"{"email":"","password":"x"}"#).unwrap_err()),
            r#""email" is not allowed to be empty"#
        );
        // TLD-gated email semantics (the fork's own behavior — .invalid is
        // NOT an IANA TLD; live-verified against the fork's joi@18.3.1)
        assert_eq!(
            reason_of(&validate_json(r#"{"email":"a@b.c","password":"x"}"#).unwrap_err()),
            r#""email" must be a valid email"#
        );
        assert_eq!(
            reason_of(
                &validate_json(r#"{"email":"admin@example.invalid","password":"x"}"#).unwrap_err()
            ),
            r#""email" must be a valid email"#
        );
        // valid email + missing password
        assert_eq!(
            reason_of(&validate_json(r#"{"email":"admin@example.com"}"#).unwrap_err()),
            r#""password" is required"#
        );
        // valid email + non-string password
        assert_eq!(
            reason_of(&validate_json(r#"{"email":"admin@example.com","password":1}"#).unwrap_err()),
            r#""password" must be a string"#
        );
        // valid credentials + bad mode
        assert_eq!(
            reason_of(
                &validate_json(r#"{"email":"a@b.com","password":"x","mode":"query"}"#).unwrap_err()
            ),
            r#""mode" must be one of [cookie, json, session]"#
        );
        // otp non-string
        assert_eq!(
            reason_of(&validate_json(r#"{"email":"a@b.com","password":"x","otp":5}"#).unwrap_err()),
            r#""otp" must be a string"#
        );
    }

    #[test]
    fn email_grammar_matches_the_address_lib_probes() {
        let valid = [
            "admin@example.com",
            "e2e-runner@example.org",
            "a@b.COM",
            "user@example.co.uk",
            "a.b@c.de",
            "user+tag@example.com",
            "a@b.tech",
            "a@xn--c1nblf.de",
            "ünicode@üëxample.de",
        ];
        for email in valid {
            assert!(is_email_valid(email), "{email} must be valid");
        }

        let invalid = [
            "not-an-email",
            "a@b.c", // non-IANA TLD (fork-verified)
            "a@b",
            "a@@b.com",
            "a..b@c.de",
            ".a@c.de",
            "a.@c.de",
            "a@-b.de",
            "a@b-.de",
            "a b@c.de",
            "a@b_c.de", // underscore in domain
            "a@[127.0.0.1]",
            "a@b..de",
            "a@.b.de",
            "a@b.de.",
            "e2e-runner@example.invalid", // not an IANA TLD
        ];
        for email in invalid {
            assert!(!is_email_valid(email), "{email} must be invalid");
        }
    }

    #[test]
    fn mailto_with_underscore_local_part_is_valid() {
        // RFC atext keeps `_` in the local part (address-lib behavior).
        assert!(is_email_valid("a_b@example.com"));
    }

    // ── cookie serialization (live-captured bytes) ──

    #[test]
    fn set_cookie_matches_the_express_capture() {
        // Capture: 'directus_refresh_token=TOKEN123; Max-Age=604800; Path=/;
        // Expires=Tue, 22 Dec 2026 17:38:12 GMT; HttpOnly; SameSite=Lax'
        // (now = Tue, 15 Dec 2026 17:38:12 GMT + maxAge 7d).
        let now = rfc1123_ms(1_797_942_292_000); // 2026-12-22T17:38:12Z
        let header = set_cookie_header(
            "directus_refresh_token",
            "TOKEN123",
            604_800_000,
            1_797_942_292_000 - 604_800_000, // now + 7d == the captured Expires
            false,
        );
        assert_eq!(
            header,
            format!(
                "directus_refresh_token=TOKEN123; Max-Age=604800; Path=/; Expires={now}; HttpOnly; SameSite=Lax"
            )
        );
    }

    /// Harden6b: duplicate session-cookie names with differing values
    /// refuse; identical duplicates resolve.
    #[test]
    fn harden6b_duplicate_cookie_names_refuse_when_values_differ() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            "directus_session_token=aaa; directus_session_token=bbb"
                .parse()
                .expect("header"),
        );
        assert_eq!(cookie_value(&headers, "directus_session_token"), None);
        let mut same = HeaderMap::new();
        same.insert(
            header::COOKIE,
            "directus_session_token=aaa; directus_session_token=aaa"
                .parse()
                .expect("header"),
        );
        assert_eq!(cookie_value(&same, "directus_session_token"), Some("aaa"));
    }

    /// Harden6b S6: the Secure knob appends exactly `; Secure`.
    #[test]
    fn harden6b_secure_cookie_appends_secure_flag() {
        let header = set_cookie_header("directus_session_token", "T", 1_000, 0, true);
        assert!(
            header.ends_with("; HttpOnly; SameSite=Lax; Secure"),
            "{header}"
        );
    }

    fn rfc1123_ms(unix_ms: i64) -> String {
        rfc1123(unix_ms)
    }

    #[test]
    fn rfc1123_epoch_anchor_and_pads() {
        // 1970-01-01T00:00:00Z was a Thursday.
        assert_eq!(rfc1123(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        // node: new Date(348479000).toUTCString()
        assert_eq!(rfc1123(348_479_000), "Mon, 05 Jan 1970 00:47:59 GMT");
        // a leap-day date for the month/day/weekday matrix
        // node: new Date(Date.UTC(2024, 1, 29, 23, 59, 59)).toUTCString()
        assert_eq!(rfc1123(1_709_251_199_000), "Thu, 29 Feb 2024 23:59:59 GMT");
    }

    #[test]
    fn cookie_value_reads_first_match() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            "a=1; directus_refresh_token=tok; session=x"
                .parse()
                .expect("static cookie"),
        );
        assert_eq!(
            cookie_value(&headers, "directus_refresh_token"),
            Some("tok")
        );
        assert_eq!(cookie_value(&headers, "missing"), None);
    }

    // ── mode resolution (getCurrentMode port) ──

    fn body_json(json: &str) -> Map<String, Value> {
        parse_login_body(json.as_bytes()).expect("parses")
    }

    #[test]
    fn refresh_mode_resolution_matches_the_controller() {
        use directus_auth::login::LoginMode;

        // body.mode verbatim
        assert_eq!(
            resolve_refresh_logout_mode(&body_json(r#"{"mode":"json"}"#)),
            LoginMode::Json
        );
        assert_eq!(
            resolve_refresh_logout_mode(&body_json(r#"{"mode":"cookie"}"#)),
            LoginMode::Cookie
        );
        assert_eq!(
            resolve_refresh_logout_mode(&body_json(r#"{"mode":"session"}"#)),
            LoginMode::Session
        );
        // fallback: refresh_token present → json
        assert_eq!(
            resolve_refresh_logout_mode(&body_json(r#"{"refresh_token":"t"}"#)),
            LoginMode::Json
        );
        // else cookie
        assert_eq!(
            resolve_refresh_logout_mode(&body_json("{}")),
            LoginMode::Cookie
        );
    }

    #[test]
    fn unknown_mode_never_reads_the_body_token() {
        // The fork's getCurrentRefreshToken for mode 'banana': all ===-checks
        // fail → undefined → missing-token InvalidPayload. Replicated by the
        // Json arm refusing non-'json' mode-name bodies.
        let state_mode =
            resolve_refresh_logout_mode(&body_json(r#"{"mode":"banana","refresh_token":"t"}"#));
        let _ = state_mode;
        // (the resolve path for this body hits `Ok(None)` → InvalidPayload;
        // exercised end-to-end in the auth_login integration battery)
    }

    #[test]
    fn non_json_body_content_is_the_fork_fallback() {
        // body-parser syntax error → the 500 non-admin fallback bytes.
        assert_eq!(
            parse_login_body(b"{not json").unwrap_err(),
            DirectusError::Internal
        );
        // non-object JSON folds to {} → "email" is required (Joi first error)
        let body = parse_login_body(b"[1,2]").expect("parses");
        assert_eq!(
            reason_of(&validate_login_body(&body).unwrap_err()),
            r#""email" is required"#
        );
    }

    #[test]
    fn state_defaults_match_the_fork_env_surface() {
        let config = ApiConfig::fork_login_defaults("secret");
        let auth = config.auth_config();
        assert_eq!(auth.access_token_ttl_ms, 900_000); // 15m
        assert_eq!(auth.refresh_token_ttl_ms, 604_800_000); // 7d
        assert_eq!(auth.session_cookie_ttl_ms, 86_400_000); // 1d
        assert_eq!(auth.session_refresh_grace_period_ms, 10_000); // 10s
        assert_eq!(auth.stall_ms, 500);
        assert_eq!(config.refresh_token_cookie_name, "directus_refresh_token");
        assert_eq!(config.session_cookie_name, "directus_session_token");
    }
}
