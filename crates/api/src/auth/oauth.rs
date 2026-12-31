//! Generic OAuth2 / OpenID Connect driver (2026-12-26 lane).
//!
//! Authorization-code flow with PKCE S256, single-use hashed
//! `state`, derived `nonce`, discovery-document endpoint pinning
//! (same-origin as the configured issuer — SSRF posture: config
//! names the IdP, the IdP cannot redirect our server-side fetches
//! elsewhere), id_token verification (RS256 via JWKS, HS256 via
//! client secret; other algs refuse typed), userinfo claim merge,
//! and the linking matrix from the 2026-12-26 OAuth lane spec:
//! default refuse, no auto-link by email unless the provider
//! explicitly opts in AND the email is verified, `(provider, sub)`
//! is the identity key, role claims never grant admin.
//!
//! Session minting reuses `directus_auth::mint_external_session`
//! (same claims/session row/side-effects/TFA gate as local login).
//! Share sessions cannot SSO: this surface never reads or mints
//! share claims.
//!
//! State rows live in `directus_oauth_states` (ours), identity
//! links in `directus_oauth_links` (ours; fork-seeded users are
//! also found via `provider` + `external_identifier`). The PKCE
//! verifier and nonce are derived from the state secret + server
//! secret, never stored.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use directus_auth::ProviderConfig;
use directus_core::error::DirectusError;
use directus_db::{Sql, SqlDialect};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::Duration;

use super::unix_millis_now;
use crate::items::error_response;
use crate::state::AppState;

const STATE_TTL_MS: i64 = 10 * 60 * 1_000;
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BODY_BYTES: usize = 256 * 1024;

fn forbidden(reason: &str) -> DirectusError {
    DirectusError::Forbidden {
        reason: Some(reason.to_owned()),
    }
}

fn unavailable(reason: &str) -> DirectusError {
    DirectusError::ServiceUnavailable {
        service: "oauth".into(),
        reason: reason.to_owned(),
    }
}

fn qid(state: &AppState, ident: &str) -> String {
    state.db.dialect().quote_identifier(ident)
}

fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn b64url_decode(text: &str) -> Result<Vec<u8>, DirectusError> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text.trim_end_matches('='))
        .map_err(|_| forbidden("Invalid token encoding."))
}

fn sha256_hex(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// PKCE verifier derived from the state secret: 43-char base64url
/// SHA-256 of `secret:state`. Never stored; recomputed at callback.
fn derive_verifier(server_secret: &str, state_secret: &str) -> String {
    b64url(&Sha256::digest(
        format!("pkce:{server_secret}:{state_secret}").as_bytes(),
    ))
}

fn derive_nonce(server_secret: &str, state_secret: &str) -> String {
    b64url(&Sha256::digest(
        format!("nonce:{server_secret}:{state_secret}").as_bytes(),
    ))
}

fn percent_encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn find_provider<'a>(state: &'a AppState, name: &str) -> Option<&'a ProviderConfig> {
    state
        .config
        .auth_providers
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(name))
}

fn route_not_found(provider: &str, callback: bool) -> Response {
    let path = if callback {
        format!("/auth/login/{provider}/callback")
    } else {
        format!("/auth/login/{provider}")
    };
    error_response(&DirectusError::RouteNotFound { path })
}

async fn ensure_tables(state: &AppState) -> Result<(), DirectusError> {
    let states = Sql::raw(format!(
        "CREATE TABLE IF NOT EXISTS {} ({} VARCHAR(64) PRIMARY KEY, {} VARCHAR(128) NOT NULL, {} VARCHAR(2048) NULL, {} VARCHAR(16) NOT NULL, {} BIGINT NOT NULL, {} BIGINT NULL)",
        qid(state, "directus_oauth_states"),
        qid(state, "state_hash"),
        qid(state, "provider"),
        qid(state, "redirect_to"),
        qid(state, "mode"),
        qid(state, "expires_at"),
        qid(state, "consumed_at"),
    ));
    let links = Sql::raw(format!(
        "CREATE TABLE IF NOT EXISTS {} ({} VARCHAR(128) NOT NULL, {} VARCHAR(255) NOT NULL, {} VARCHAR(36) NOT NULL, PRIMARY KEY ({}, {}))",
        qid(state, "directus_oauth_links"),
        qid(state, "provider"),
        qid(state, "external_identifier"),
        qid(state, "user_id"),
        qid(state, "provider"),
        qid(state, "external_identifier"),
    ));
    state
        .db
        .execute_in_transaction(&[states, links])
        .await
        .map_err(|_| unavailable("oauth state store unavailable"))
}

struct Endpoints {
    authorize: String,
    token: String,
    userinfo: Option<String>,
    jwks: Option<String>,
    issuer: Option<String>,
}

fn http_client() -> Result<reqwest::Client, DirectusError> {
    reqwest::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| unavailable("oauth http client unavailable"))
}

async fn fetch_json(url: &str, bearer: Option<&str>) -> Result<Value, DirectusError> {
    let client = http_client()?;
    let mut request = client.get(url);
    if let Some(token) = bearer {
        request = request.bearer_auth(token);
    }
    let response = request
        .send()
        .await
        .map_err(|_| unavailable("identity provider unreachable"))?;
    if !response.status().is_success() {
        return Err(unavailable("identity provider refused the request"));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|_| unavailable("identity provider response unreadable"))?;
    if bytes.len() > MAX_BODY_BYTES {
        return Err(unavailable("identity provider response too large"));
    }
    serde_json::from_slice(&bytes).map_err(|_| unavailable("identity provider response malformed"))
}

fn origin_of(url: &str) -> Option<String> {
    directus_auth::validate_redirect_target(url)
        .ok()
        .map(|(origin, _)| origin)
}

/// Resolve provider endpoints. OIDC: fetch the discovery document
/// from the configured issuer and pin every endpoint to the
/// issuer origin (a compromised/misconfigured discovery document
/// must not turn our server into an SSRF client). OAuth2: the
/// configured endpoints verbatim (already https/loopback-checked
/// at boot).
async fn resolve_endpoints(provider: &ProviderConfig) -> Result<Endpoints, DirectusError> {
    match provider.driver {
        directus_auth::ProviderDriver::Oauth2 => Ok(Endpoints {
            authorize: provider.authorize_url.clone().unwrap_or_default(),
            token: provider.token_url.clone().unwrap_or_default(),
            userinfo: provider.userinfo_url.clone(),
            jwks: None,
            issuer: None,
        }),
        directus_auth::ProviderDriver::OpenId => {
            let issuer = provider.issuer_url.clone().unwrap_or_default();
            let issuer = issuer.trim_end_matches('/').to_owned();
            let discovery_url = format!("{issuer}/.well-known/openid-configuration");
            let doc = fetch_json(&discovery_url, None).await?;
            let doc_issuer = doc
                .get("issuer")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim_end_matches('/');
            if doc_issuer != issuer {
                return Err(unavailable("discovery issuer mismatch"));
            }
            let issuer_origin = origin_of(&issuer).ok_or_else(|| unavailable("bad issuer"))?;
            let endpoint = |key: &str, required: bool| -> Result<Option<String>, DirectusError> {
                match doc.get(key).and_then(Value::as_str) {
                    Some(url) => {
                        if origin_of(url).as_deref() != Some(issuer_origin.as_str()) {
                            return Err(unavailable(
                                "discovery endpoint outside issuer origin refused",
                            ));
                        }
                        Ok(Some(url.to_owned()))
                    }
                    None if required => Err(unavailable("discovery document incomplete")),
                    None => Ok(None),
                }
            };
            Ok(Endpoints {
                authorize: endpoint("authorization_endpoint", true)?.unwrap_or_default(),
                token: endpoint("token_endpoint", true)?.unwrap_or_default(),
                userinfo: endpoint("userinfo_endpoint", false)?,
                jwks: endpoint("jwks_uri", false)?,
                issuer: Some(issuer),
            })
        }
    }
}

/// `GET /auth/login/:provider` — start the flow: validate the
/// post-login redirect against the exact-match allowlist BEFORE
/// redirecting, persist a single-use hashed state, 302 to the
/// IdP authorize endpoint with PKCE S256 + nonce.
pub async fn provider_login(
    State(state): State<AppState>,
    Path(provider_name): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let Some(provider) = find_provider(&state, &provider_name).cloned() else {
        return route_not_found(&provider_name, false);
    };
    match login_start(&state, &provider, &query, &headers).await {
        Ok(response) => response,
        Err(error) => error_response(&error),
    }
}

async fn login_start(
    state: &AppState,
    provider: &ProviderConfig,
    query: &HashMap<String, String>,
    headers: &HeaderMap,
) -> Result<Response, DirectusError> {
    let redirect_to = match query.get("redirect") {
        Some(target) if !target.is_empty() => {
            if !directus_auth::redirect_allowed(&provider.redirect_allow_list, target) {
                return Err(forbidden("Redirect target is not allowlisted."));
            }
            Some(target.clone())
        }
        _ => None,
    };
    let mode = match query.get("mode").map(String::as_str) {
        None | Some("cookie") => "cookie",
        Some("json") => "json",
        Some(_) => return Err(forbidden("Unknown login mode.")),
    };
    let request_origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| {
            headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(|host| format!("http://{host}"))
        });
    let base = directus_auth::callback_base(
        &state.config.auth_allowed_public_urls,
        state.config.public_url.as_deref(),
        request_origin.as_deref(),
    )
    .ok_or_else(|| unavailable("no allowed public URL configured for SSO callback"))?;
    let callback_url = format!("{base}/auth/login/{}/callback", provider.name);

    let endpoints = resolve_endpoints(provider).await?;
    ensure_tables(state).await?;
    let state_secret = directus_auth::nanoid64();
    let now = unix_millis_now();
    let mut insert = Sql::raw(format!(
        "INSERT INTO {} ({}, {}, {}, {}, {}, {}) VALUES (",
        qid(state, "directus_oauth_states"),
        qid(state, "state_hash"),
        qid(state, "provider"),
        qid(state, "redirect_to"),
        qid(state, "mode"),
        qid(state, "expires_at"),
        qid(state, "consumed_at"),
    ));
    insert.push_bind(Value::String(sha256_hex(&state_secret)));
    insert.text.push_str(", ");
    insert.push_bind(Value::String(provider.name.clone()));
    insert.text.push_str(", ");
    match &redirect_to {
        Some(target) => insert.push_bind(Value::String(target.clone())),
        None => insert.text.push_str("NULL"),
    }
    insert.text.push_str(", ");
    insert.push_bind(Value::String(mode.to_owned()));
    insert.text.push_str(", ");
    insert.push_bind(Value::from(now.saturating_add(STATE_TTL_MS)));
    insert.text.push_str(", NULL)");
    state
        .db
        .execute_in_transaction(&[insert])
        .await
        .map_err(|_| unavailable("oauth state store unavailable"))?;

    let verifier = derive_verifier(&state.config.secret, &state_secret);
    let challenge = b64url(&Sha256::digest(verifier.as_bytes()));
    let nonce = derive_nonce(&state.config.secret, &state_secret);
    let params: Vec<(&str, String)> = vec![
        ("response_type", "code".into()),
        ("client_id", provider.client_id.clone()),
        ("redirect_uri", callback_url),
        ("scope", provider.scope.clone()),
        ("state", state_secret),
        ("nonce", nonce),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256".into()),
    ];
    let query_string = params
        .iter()
        .map(|(k, v)| format!("{k}={}", percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let separator = if endpoints.authorize.contains('?') {
        '&'
    } else {
        '?'
    };
    let location = format!("{}{separator}{query_string}", endpoints.authorize);
    Ok((StatusCode::FOUND, [(header::LOCATION, location)], "").into_response())
}

/// `GET /auth/login/:provider/callback` — consume the state
/// (single-use), exchange the code server-side with the PKCE
/// verifier, verify claims, apply the linking matrix, mint the
/// same session local login mints.
pub async fn provider_callback(
    State(state): State<AppState>,
    Path(provider_name): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let Some(provider) = find_provider(&state, &provider_name).cloned() else {
        return route_not_found(&provider_name, true);
    };
    match callback(&state, &provider, &query, &headers).await {
        Ok(response) => response,
        Err(error) => error_response(&error),
    }
}

struct ConsumedState {
    redirect_to: Option<String>,
    mode: String,
}

async fn consume_state(
    state: &AppState,
    provider: &ProviderConfig,
    state_secret: &str,
) -> Result<ConsumedState, DirectusError> {
    ensure_tables(state).await?;
    let hash = sha256_hex(state_secret);
    let mut select = Sql::raw(format!(
        "SELECT {} AS provider, {} AS redirect_to, {} AS mode, {} AS expires_at, {} AS consumed_at FROM {} WHERE {} = ",
        qid(state, "provider"),
        qid(state, "redirect_to"),
        qid(state, "mode"),
        qid(state, "expires_at"),
        qid(state, "consumed_at"),
        qid(state, "directus_oauth_states"),
        qid(state, "state_hash"),
    ));
    select.push_bind(Value::String(hash.clone()));
    let rows = state
        .db
        .fetch_rows(&select)
        .await
        .map_err(|_| unavailable("oauth state store unavailable"))?;
    let row = rows
        .into_iter()
        .next()
        .ok_or_else(|| forbidden("Invalid or expired SSO state."))?;
    let now = unix_millis_now();
    let expires_at = row.get("expires_at").and_then(Value::as_i64).unwrap_or(0);
    if row.get("provider").and_then(Value::as_str) != Some(provider.name.as_str())
        || expires_at <= now
        || !row.get("consumed_at").is_none_or(Value::is_null)
    {
        return Err(forbidden("Invalid or expired SSO state."));
    }
    // Single-use under race: only the update flipping consumed_at
    // from NULL wins; verify by re-reading our stamp.
    let mut update = Sql::raw(format!(
        "UPDATE {} SET {} = ",
        qid(state, "directus_oauth_states"),
        qid(state, "consumed_at")
    ));
    update.push_bind(Value::from(now));
    update
        .text
        .push_str(&format!(" WHERE {} = ", qid(state, "state_hash")));
    update.push_bind(Value::String(hash.clone()));
    update.text.push_str(&format!(
        " AND {} IS NULL AND {} > ",
        qid(state, "consumed_at"),
        qid(state, "expires_at")
    ));
    update.push_bind(Value::from(now));
    state
        .db
        .execute_in_transaction(&[update])
        .await
        .map_err(|_| unavailable("oauth state store unavailable"))?;
    let mut verify = Sql::raw(format!(
        "SELECT {} AS consumed_at FROM {} WHERE {} = ",
        qid(state, "consumed_at"),
        qid(state, "directus_oauth_states"),
        qid(state, "state_hash"),
    ));
    verify.push_bind(Value::String(hash));
    let rows = state
        .db
        .fetch_rows(&verify)
        .await
        .map_err(|_| unavailable("oauth state store unavailable"))?;
    let stamped = rows
        .first()
        .and_then(|r| r.get("consumed_at"))
        .and_then(Value::as_i64);
    if stamped != Some(now) {
        return Err(forbidden("Invalid or expired SSO state."));
    }
    Ok(ConsumedState {
        redirect_to: row
            .get("redirect_to")
            .and_then(Value::as_str)
            .map(str::to_owned),
        mode: row
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("cookie")
            .to_owned(),
    })
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let inner: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    let outer: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    let inner_hash = Sha256::digest([inner.as_slice(), message].concat());
    Sha256::digest([outer.as_slice(), inner_hash.as_slice()].concat()).to_vec()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// RS256 PKCS#1 v1.5 verification against a JWK (n, e).
/// Public-key operation only; the encoded message must be exactly
/// `0x00 0x01 0xFF..0xFF 0x00 DigestInfo(SHA-256) || H`.
fn verify_rs256(signing_input: &[u8], signature: &[u8], n_b64: &str, e_b64: &str) -> bool {
    use num_bigint::BigUint;
    let (Ok(n_bytes), Ok(e_bytes)) = (b64url_decode(n_b64), b64url_decode(e_b64)) else {
        return false;
    };
    if n_bytes.is_empty() || e_bytes.is_empty() || signature.is_empty() {
        return false;
    }
    let n = BigUint::from_bytes_be(&n_bytes);
    let e = BigUint::from_bytes_be(&e_bytes);
    let s = BigUint::from_bytes_be(signature);
    if s >= n {
        return false;
    }
    let m = s.modpow(&e, &n);
    let k = n_bytes.len();
    let em = m.to_bytes_be();
    if em.len() > k {
        return false;
    }
    let mut padded = vec![0u8; k - em.len()];
    padded.extend_from_slice(&em);
    // DigestInfo prefix for SHA-256.
    const DIGEST_INFO: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    let hash = Sha256::digest(signing_input);
    if k < DIGEST_INFO.len() + hash.len() + 11 {
        return false;
    }
    let mut expected = vec![0x00, 0x01];
    expected.extend(std::iter::repeat_n(
        0xff,
        k - DIGEST_INFO.len() - hash.len() - 3,
    ));
    expected.push(0x00);
    expected.extend_from_slice(&DIGEST_INFO);
    expected.extend_from_slice(&hash);
    constant_time_eq(&padded, &expected)
}

async fn verify_id_token(
    provider: &ProviderConfig,
    endpoints: &Endpoints,
    id_token: &str,
    expected_nonce: &str,
) -> Result<Map<String, Value>, DirectusError> {
    let parts: Vec<&str> = id_token.split('.').collect();
    if parts.len() != 3 {
        return Err(forbidden("Invalid id_token."));
    }
    let header: Value = serde_json::from_slice(&b64url_decode(parts[0])?)
        .map_err(|_| forbidden("Invalid id_token."))?;
    let claims: Value = serde_json::from_slice(&b64url_decode(parts[1])?)
        .map_err(|_| forbidden("Invalid id_token."))?;
    let signature = b64url_decode(parts[2])?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let alg = header.get("alg").and_then(Value::as_str).unwrap_or("");
    let signature_ok = match alg {
        "HS256" => {
            let expected = hmac_sha256(provider.client_secret.as_bytes(), signing_input.as_bytes());
            constant_time_eq(&expected, &signature)
        }
        "RS256" => {
            let jwks_url = endpoints
                .jwks
                .as_deref()
                .ok_or_else(|| unavailable("provider publishes no JWKS"))?;
            let jwks = fetch_json(jwks_url, None).await?;
            let kid = header.get("kid").and_then(Value::as_str);
            let keys = jwks
                .get("keys")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut ok = false;
            for key in &keys {
                if key.get("kty").and_then(Value::as_str) != Some("RSA") {
                    continue;
                }
                if let Some(kid) = kid
                    && key.get("kid").and_then(Value::as_str) != Some(kid)
                {
                    continue;
                }
                let (Some(n), Some(e)) = (
                    key.get("n").and_then(Value::as_str),
                    key.get("e").and_then(Value::as_str),
                ) else {
                    continue;
                };
                if verify_rs256(signing_input.as_bytes(), &signature, n, e) {
                    ok = true;
                    break;
                }
            }
            ok
        }
        _ => false,
    };
    if !signature_ok {
        return Err(forbidden("Invalid id_token signature."));
    }
    let claims = claims
        .as_object()
        .cloned()
        .ok_or_else(|| forbidden("Invalid id_token."))?;
    let now_s = unix_millis_now().div_euclid(1_000);
    if claims.get("exp").and_then(Value::as_i64).unwrap_or(0) <= now_s {
        return Err(forbidden("Expired id_token."));
    }
    if let Some(issuer) = &endpoints.issuer
        && claims
            .get("iss")
            .and_then(Value::as_str)
            .map(|iss| iss.trim_end_matches('/'))
            != Some(issuer.trim_end_matches('/'))
    {
        return Err(forbidden("id_token issuer mismatch."));
    }
    let aud_ok = match claims.get("aud") {
        Some(Value::String(aud)) => aud == &provider.client_id,
        Some(Value::Array(auds)) => auds
            .iter()
            .any(|aud| aud.as_str() == Some(provider.client_id.as_str())),
        _ => false,
    };
    if !aud_ok {
        return Err(forbidden("id_token audience mismatch."));
    }
    if claims.get("nonce").and_then(Value::as_str) != Some(expected_nonce) {
        return Err(forbidden("id_token nonce mismatch."));
    }
    Ok(claims)
}

struct ExternalIdentity {
    sub: String,
    email: Option<String>,
    email_verified: bool,
    first_name: Option<String>,
    last_name: Option<String>,
}

fn claim_str(claims: &Map<String, Value>, key: &str) -> Option<String> {
    claims
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

async fn fetch_user_row(
    state: &AppState,
    sql: Sql,
) -> Result<Option<Map<String, Value>>, DirectusError> {
    let rows = state
        .db
        .fetch_rows(&sql)
        .await
        .map_err(|_| unavailable("oauth user store unavailable"))?;
    Ok(rows.into_iter().next())
}

async fn user_by_id(
    state: &AppState,
    user_id: &str,
) -> Result<Option<Map<String, Value>>, DirectusError> {
    let mut sql = Sql::raw(format!(
        "SELECT {} AS id, {} AS email, {} AS status, {} AS provider FROM {} WHERE {} = ",
        qid(state, "id"),
        qid(state, "email"),
        qid(state, "status"),
        qid(state, "provider"),
        qid(state, "directus_users"),
        qid(state, "id"),
    ));
    sql.push_bind(Value::String(user_id.to_owned()));
    fetch_user_row(state, sql).await
}

/// The linking matrix. Returns the user id to mint a session for.
async fn resolve_user(
    state: &AppState,
    provider: &ProviderConfig,
    identity: &ExternalIdentity,
) -> Result<String, DirectusError> {
    // 1. Known (provider, sub) link — identity key wins over email.
    let mut sql = Sql::raw(format!(
        "SELECT {} AS user_id FROM {} WHERE {} = ",
        qid(state, "user_id"),
        qid(state, "directus_oauth_links"),
        qid(state, "provider"),
    ));
    sql.push_bind(Value::String(provider.name.clone()));
    sql.text
        .push_str(&format!(" AND {} = ", qid(state, "external_identifier")));
    sql.push_bind(Value::String(identity.sub.clone()));
    if let Some(row) = fetch_user_row(state, sql).await?
        && let Some(user_id) = row.get("user_id").and_then(Value::as_str)
    {
        let user = user_by_id(state, user_id)
            .await?
            .ok_or_else(|| forbidden("Linked account no longer exists."))?;
        if user.get("status").and_then(Value::as_str) != Some("active") {
            return Err(forbidden("Account is not active."));
        }
        return Ok(user_id.to_owned());
    }
    // 2. Fork-seeded external user (provider + external_identifier).
    let mut sql = Sql::raw(format!(
        "SELECT {} AS id, {} AS status FROM {} WHERE {} = ",
        qid(state, "id"),
        qid(state, "status"),
        qid(state, "directus_users"),
        qid(state, "provider"),
    ));
    sql.push_bind(Value::String(provider.name.clone()));
    sql.text
        .push_str(&format!(" AND {} = ", qid(state, "external_identifier")));
    sql.push_bind(Value::String(identity.sub.clone()));
    if let Some(row) = fetch_user_row(state, sql).await?
        && let Some(user_id) = row.get("id").and_then(Value::as_str)
    {
        if row.get("status").and_then(Value::as_str) != Some("active") {
            return Err(forbidden("Account is not active."));
        }
        return Ok(user_id.to_owned());
    }
    // 3. Email collision: refuse auto-link unless explicitly
    //    enabled AND the IdP verified the email.
    let Some(email) = &identity.email else {
        return Err(forbidden(
            "Identity provider returned no email; refusing to create an account.",
        ));
    };
    if state.config.auth_require_verified_email && !identity.email_verified {
        return Err(forbidden("Verified email required."));
    }
    let mut sql = Sql::raw(format!(
        "SELECT {} AS id, {} AS status, {} AS provider FROM {} WHERE {} = ",
        qid(state, "id"),
        qid(state, "status"),
        qid(state, "provider"),
        qid(state, "directus_users"),
        qid(state, "email"),
    ));
    sql.push_bind(Value::String(email.clone()));
    if let Some(row) = fetch_user_row(state, sql).await? {
        let existing_id = row
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if !provider.allow_email_linking || !identity.email_verified {
            return Err(forbidden(
                "An account with this email already exists; SSO auto-linking is disabled.",
            ));
        }
        if row.get("status").and_then(Value::as_str) != Some("active") {
            return Err(forbidden("Account is not active."));
        }
        insert_link(state, provider, &identity.sub, &existing_id).await?;
        return Ok(existing_id);
    }
    // 4. New user only when the provider allows public
    //    registration (oracle-captured default: refused).
    if !provider.allow_public_registration {
        return Err(DirectusError::InvalidCredentials);
    }
    //    Configured default role or roleless, never admin
    //    by claim. Status active only with a verified email when
    //    the deployment requires it (checked above); otherwise the
    //    IdP assertion is the enrolment proof.
    let user_id = uuid::Uuid::new_v4().to_string();
    let mut insert = Sql::raw(format!(
        "INSERT INTO {} ({}, {}, {}, {}, {}, {}, {}, {}) VALUES (",
        qid(state, "directus_users"),
        qid(state, "id"),
        qid(state, "email"),
        qid(state, "status"),
        qid(state, "role"),
        qid(state, "provider"),
        qid(state, "external_identifier"),
        qid(state, "first_name"),
        qid(state, "last_name"),
    ));
    let binds: [Option<&str>; 8] = [
        Some(&user_id),
        Some(email),
        Some("active"),
        provider.default_role_id.as_deref(),
        Some(&provider.name),
        Some(&identity.sub),
        identity.first_name.as_deref(),
        identity.last_name.as_deref(),
    ];
    for (i, bind) in binds.iter().enumerate() {
        if i > 0 {
            insert.text.push_str(", ");
        }
        match bind {
            Some(value) => insert.push_bind(Value::String((*value).to_owned())),
            None => insert.text.push_str("NULL"),
        }
    }
    insert.text.push(')');
    state
        .db
        .execute_in_transaction(&[insert])
        .await
        .map_err(|_| unavailable("oauth user store unavailable"))?;
    insert_link(state, provider, &identity.sub, &user_id).await?;
    Ok(user_id)
}

async fn insert_link(
    state: &AppState,
    provider: &ProviderConfig,
    sub: &str,
    user_id: &str,
) -> Result<(), DirectusError> {
    let mut insert = Sql::raw(format!(
        "INSERT INTO {} ({}, {}, {}) VALUES (",
        qid(state, "directus_oauth_links"),
        qid(state, "provider"),
        qid(state, "external_identifier"),
        qid(state, "user_id"),
    ));
    insert.push_bind(Value::String(provider.name.clone()));
    insert.text.push_str(", ");
    insert.push_bind(Value::String(sub.to_owned()));
    insert.text.push_str(", ");
    insert.push_bind(Value::String(user_id.to_owned()));
    insert.text.push(')');
    state
        .db
        .execute_in_transaction(&[insert])
        .await
        .map_err(|_| unavailable("oauth link store unavailable"))
}

async fn callback(
    state: &AppState,
    provider: &ProviderConfig,
    query: &HashMap<String, String>,
    headers: &HeaderMap,
) -> Result<Response, DirectusError> {
    if query.contains_key("error") {
        return Err(forbidden("Identity provider refused the login."));
    }
    let code = query
        .get("code")
        .filter(|c| !c.is_empty())
        .ok_or_else(|| forbidden("Missing authorization code."))?;
    let state_secret = query
        .get("state")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| forbidden("Missing SSO state."))?;
    let consumed = consume_state(state, provider, state_secret).await?;
    let endpoints = resolve_endpoints(provider).await?;

    // Callback URL must byte-match the login-start derivation.
    let request_origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| {
            headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(|host| format!("http://{host}"))
        });
    let base = directus_auth::callback_base(
        &state.config.auth_allowed_public_urls,
        state.config.public_url.as_deref(),
        request_origin.as_deref(),
    )
    .ok_or_else(|| unavailable("no allowed public URL configured for SSO callback"))?;
    let callback_url = format!("{base}/auth/login/{}/callback", provider.name);

    let verifier = derive_verifier(&state.config.secret, state_secret);
    let client = http_client()?;
    let form: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", callback_url.as_str()),
        ("code_verifier", verifier.as_str()),
    ];
    let body = form
        .iter()
        .map(|(k, v)| format!("{k}={}", percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let response = client
        .post(&endpoints.token)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .basic_auth(&provider.client_id, Some(&provider.client_secret))
        .body(body)
        .send()
        .await
        .map_err(|_| unavailable("identity provider unreachable"))?;
    if !response.status().is_success() {
        return Err(forbidden("Authorization code exchange refused."));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|_| unavailable("identity provider response unreadable"))?;
    if bytes.len() > MAX_BODY_BYTES {
        return Err(unavailable("identity provider response too large"));
    }
    let token_response: Value = serde_json::from_slice(&bytes)
        .map_err(|_| unavailable("identity provider response malformed"))?;
    let access_token = token_response
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| forbidden("Identity provider returned no access token."))?
        .to_owned();

    let mut claims = Map::new();
    if let Some(id_token) = token_response.get("id_token").and_then(Value::as_str) {
        let nonce = derive_nonce(&state.config.secret, state_secret);
        claims = verify_id_token(provider, &endpoints, id_token, &nonce).await?;
    } else if provider.driver == directus_auth::ProviderDriver::OpenId {
        return Err(forbidden("Identity provider returned no id_token."));
    }
    if let Some(userinfo_url) = &endpoints.userinfo {
        let userinfo = fetch_json(userinfo_url, Some(&access_token)).await?;
        if let Some(userinfo) = userinfo.as_object() {
            if let (Some(id_sub), Some(info_sub)) = (
                claims.get("sub").and_then(Value::as_str),
                userinfo.get("sub").and_then(Value::as_str),
            ) && id_sub != info_sub
            {
                return Err(forbidden("Userinfo subject mismatch."));
            }
            for (key, value) in userinfo {
                claims.entry(key.clone()).or_insert_with(|| value.clone());
            }
        }
    }
    let sub = claim_str(&claims, "sub")
        .ok_or_else(|| forbidden("Identity provider returned no subject."))?;
    let name = claim_str(&claims, "name");
    let (first_name, last_name) = match (
        claim_str(&claims, "given_name"),
        claim_str(&claims, "family_name"),
        name,
    ) {
        (Some(first), last, _) => (Some(first), last),
        (None, last, Some(full)) => {
            let mut parts = full.splitn(2, ' ');
            (
                parts.next().map(str::to_owned),
                last.or_else(|| parts.next().map(str::to_owned)),
            )
        }
        (None, last, None) => (None, last),
    };
    let identity = ExternalIdentity {
        sub,
        email: claim_str(&claims, "email"),
        email_verified: claims
            .get("email_verified")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        first_name,
        last_name,
    };
    let user_id = resolve_user(state, provider, &identity).await?;
    let context = directus_auth::login::LoginContext {
        ip: None,
        user_agent: headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
        origin: headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
    };
    let outcome = directus_auth::mint_external_session(
        &state.db,
        &user_id,
        &context,
        &state.config.auth_config(),
        unix_millis_now(),
    )
    .await?;

    if consumed.mode == "json" {
        return Ok(Json(serde_json::json!({
            "data": {
                "expires": outcome.expires,
                "refresh_token": outcome.refresh_token,
                "access_token": outcome.access_token,
            }
        }))
        .into_response());
    }
    // Cookie mode: refresh cookie + redirect to the allowlisted
    // target (re-validated; the stored value was checked at login
    // start, config may have changed since) or the root.
    let target = consumed
        .redirect_to
        .filter(|t| directus_auth::redirect_allowed(&provider.redirect_allow_list, t))
        .unwrap_or_else(|| "/".to_owned());
    let secure = if state.config.refresh_cookie_secure {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{}={}; Path=/; HttpOnly; SameSite=Lax{secure}",
        state.config.refresh_token_cookie_name, outcome.refresh_token
    );
    Ok((
        StatusCode::FOUND,
        [(header::LOCATION, target), (header::SET_COOKIE, cookie)],
        "",
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_and_nonce_derivation_stable_and_distinct() {
        let v = derive_verifier("secret", "state1");
        assert_eq!(v.len(), 43);
        assert_eq!(v, derive_verifier("secret", "state1"));
        assert_ne!(v, derive_verifier("secret", "state2"));
        assert_ne!(derive_nonce("secret", "state1"), v);
    }

    #[test]
    fn hmac_sha256_rfc4231_case1() {
        let mac = hmac_sha256(&[0x0b; 20], b"Hi There");
        let hex: String = mac.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn rs256_rejects_garbage() {
        assert!(!verify_rs256(b"a.b", &[1, 2, 3], "AA", "AQAB"));
        assert!(!verify_rs256(b"a.b", &[], "AA", "AQAB"));
    }
}
