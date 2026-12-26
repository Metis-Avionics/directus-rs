//! Missing auth surfaces (auth-providers lane, 2026-12-25): provider
//! discovery + generic-provider login valve, TFA enrol/disable,
//! password reset, invite, register. Smallest real fail-closed slice
//! on top of the defensive auth rung (TOTP verify at login already
//! landed there — reused via `directus_auth::verify_totp`, not
//! duplicated).
//!
//! Node shapes (Directus controllers, as inventoried in the parity
//! packs; exact fork bytes for these routes were NOT captured, so
//! error bytes here are our typed taxonomy, labelled as such):
//! `GET /auth` → `{data:{providers:[{name,driver}]}}`;
//! `GET /auth/login/:provider[/callback]`; `POST /auth/password/request|reset`;
//! `POST /users/invite`, `POST /users/invite/accept`;
//! `POST /users/register`; `POST /users/me/tfa/generate|enable|disable`.
//!
//! Posture:
//! * Unconfigured/unknown provider → `ROUTE_NOT_FOUND` (prior closure
//!   bytes). Configured generic provider → typed valve: the
//!   redirect/callback driver is not built, so login degrades loudly
//!   to 503 via the ladder, never a fake redirect or session.
//! * Discovery lists name+driver only; client secrets never leave
//!   config (redacted `Debug`, absent here).
//! * Reset request is enumeration-safe: identical 204 whether or not
//!   the email exists. Tokens are hashed/expiring/single-use
//!   (`directus_auth::providers`); delivery is the typed mail valve —
//!   no email is sent and none is claimed.
//! * Invite is admin-only; register refuses typed unless explicitly
//!   enabled in config; TFA enrol/disable are own-account only
//!   (share sessions refuse), enrolment additionally requires
//!   current-password proof (defensive divergence from the fork,
//!   labelled) and a valid OTP for the new secret before anything
//!   is persisted.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use directus_core::error::DirectusError;
use directus_db::{Sql, SqlDialect};
use serde_json::{Map, Value};

use super::{is_email_valid, parse_login_body, unix_millis_now};
use crate::items::{Accountable, error_response};
use crate::state::AppState;

fn invalid_payload(reason: &str) -> DirectusError {
    DirectusError::InvalidPayload {
        reason: reason.to_owned(),
    }
}

fn forbidden(reason: &str) -> DirectusError {
    DirectusError::Forbidden {
        reason: Some(reason.to_owned()),
    }
}

fn no_content() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

fn data_response(data: Value) -> Response {
    Json(serde_json::json!({ "data": data })).into_response()
}

fn body_map(raw: &[u8]) -> Result<Map<String, Value>, DirectusError> {
    parse_login_body(raw)
}

fn required_string<'a>(
    body: &'a Map<String, Value>,
    field: &str,
) -> Result<&'a str, DirectusError> {
    match body.get(field) {
        None => Err(invalid_payload(&format!("\"{field}\" is required"))),
        Some(Value::String(value)) if !value.is_empty() => Ok(value),
        Some(Value::String(_)) => Err(invalid_payload(&format!(
            "\"{field}\" is not allowed to be empty"
        ))),
        Some(_) => Err(invalid_payload(&format!("\"{field}\" must be a string"))),
    }
}

fn required_email(body: &Map<String, Value>) -> Result<&str, DirectusError> {
    let email = required_string(body, "email")?;
    if is_email_valid(email) {
        Ok(email)
    } else {
        Err(invalid_payload("\"email\" must be a valid email"))
    }
}

fn required_new_password(body: &Map<String, Value>) -> Result<&str, DirectusError> {
    let password = required_string(body, "password")?;
    // Ours (fork password policy is settings-driven): floor of 8.
    if password.chars().count() < 8 {
        return Err(invalid_payload(
            "\"password\" length must be at least 8 characters long",
        ));
    }
    Ok(password)
}

fn qid(state: &AppState, ident: &str) -> String {
    state.db.dialect().quote_identifier(ident)
}

fn db_unavailable(error: directus_db::DbError) -> DirectusError {
    tracing::error!(%error, "auth surface db failed");
    DirectusError::ServiceUnavailable {
        service: "database".into(),
        reason: "auth surface unavailable".into(),
    }
}

async fn user_by_email(
    state: &AppState,
    email: &str,
) -> Result<Option<Map<String, Value>>, DirectusError> {
    let mut sql = Sql::raw(format!(
        "SELECT {} AS id, {} AS status, {} AS provider FROM {} WHERE {} = ",
        qid(state, "id"),
        qid(state, "status"),
        qid(state, "provider"),
        qid(state, "directus_users"),
        qid(state, "email"),
    ));
    sql.push_bind(Value::String(email.to_owned()));
    let rows = state.db.fetch_rows(&sql).await.map_err(db_unavailable)?;
    Ok(rows.into_iter().next())
}

async fn user_field(
    state: &AppState,
    user_id: &str,
    field: &str,
) -> Result<Option<String>, DirectusError> {
    let mut sql = Sql::raw(format!(
        "SELECT {} AS value FROM {} WHERE {} = ",
        qid(state, field),
        qid(state, "directus_users"),
        qid(state, "id"),
    ));
    sql.push_bind(Value::String(user_id.to_owned()));
    let rows = state.db.fetch_rows(&sql).await.map_err(db_unavailable)?;
    Ok(rows
        .into_iter()
        .next()
        .and_then(|row| row.get("value").and_then(Value::as_str).map(str::to_owned)))
}

/// Set password hash + status, null the static token, revoke every
/// session and pre-change access JWT. Shared by reset/invite-accept.
async fn set_password_and_revoke(
    state: &AppState,
    user_id: &str,
    new_password: &str,
    status: Option<&str>,
) -> Result<(), DirectusError> {
    let hash = directus_auth::hash_password(new_password)?;
    let mut sql = Sql::raw(format!(
        "UPDATE {} SET {} = ",
        qid(state, "directus_users"),
        qid(state, "password")
    ));
    sql.push_bind(Value::String(hash));
    sql.text
        .push_str(&format!(", {} = NULL", qid(state, "token")));
    if let Some(status) = status {
        sql.text.push_str(&format!(", {} = ", qid(state, "status")));
        sql.push_bind(Value::String(status.to_owned()));
    }
    sql.text
        .push_str(&format!(" WHERE {} = ", qid(state, "id")));
    sql.push_bind(Value::String(user_id.to_owned()));
    state
        .db
        .execute_in_transaction(&[sql])
        .await
        .map_err(db_unavailable)?;
    directus_auth::revoke_user_tokens(user_id, unix_millis_now());
    directus_auth::revoke_user_sessions(&state.db, user_id).await?;
    Ok(())
}

fn new_user_id() -> String {
    // UUID-shaped (36 chars, fits directus_users.id VARCHAR(36)).
    let raw = directus_auth::nanoid64();
    let hex: String = raw
        .bytes()
        .map(|b| format!("{:x}", b % 16))
        .collect::<String>()
        .chars()
        .take(32)
        .collect();
    format!(
        "{}-{}-4{}-a{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[13..16],
        &hex[17..20],
        &hex[20..32]
    )
}

async fn create_user(
    state: &AppState,
    email: &str,
    status: &str,
    role: Option<&str>,
    password_hash: Option<&str>,
    first_name: Option<&str>,
    last_name: Option<&str>,
) -> Result<String, DirectusError> {
    let id = new_user_id();
    let mut sql = Sql::raw(format!(
        "INSERT INTO {} ({}, {}, {}, {}, {}, {}, {}, {}) VALUES (",
        qid(state, "directus_users"),
        qid(state, "id"),
        qid(state, "email"),
        qid(state, "password"),
        qid(state, "status"),
        qid(state, "role"),
        qid(state, "provider"),
        qid(state, "first_name"),
        qid(state, "last_name"),
    ));
    let binds: [Option<&str>; 8] = [
        Some(&id),
        Some(email),
        password_hash,
        Some(status),
        role,
        Some(directus_auth::DEFAULT_AUTH_PROVIDER),
        first_name,
        last_name,
    ];
    for (i, bind) in binds.iter().enumerate() {
        if i > 0 {
            sql.text.push_str(", ");
        }
        match bind {
            Some(value) => sql.push_bind(Value::String((*value).to_owned())),
            None => sql.text.push_str("NULL"),
        }
    }
    sql.text.push(')');
    state
        .db
        .execute_in_transaction(&[sql])
        .await
        .map_err(db_unavailable)?;
    Ok(id)
}

// ── provider discovery + login valve ────────────────────────────────────────

/// `GET /auth` — provider discovery. Oracle shape (captured
/// 2026-12-26, Node 11.17.4): `{data: [{name, driver}],
/// disableDefault: bool}` — external providers only, name+driver
/// only. No secrets, no endpoints, no allowlists.
pub async fn providers(State(state): State<AppState>) -> Response {
    let list: Vec<Value> = state
        .config
        .auth_providers
        .iter()
        .map(|provider| {
            serde_json::json!({
                "name": provider.name,
                "driver": provider.driver.as_str(),
            })
        })
        .collect();
    Json(serde_json::json!({
        "data": list,
        "disableDefault": state.config.auth_disable_default,
    }))
    .into_response()
}

// ── password reset ──────────────────────────────────────────────────────────

/// `POST /auth/password/request` `{email}` — always 204 for a
/// well-formed email (enumeration-safe). If an active local user
/// exists, a hashed/expiring/single-use token is issued and handed
/// to the mail valve (unwired: not sent, not claimed, not logged).
pub async fn password_request(State(state): State<AppState>, body: axum::body::Bytes) -> Response {
    let body = match body_map(&body).and_then(|body| required_email(&body).map(str::to_owned)) {
        Ok(email) => email,
        Err(error) => return error_response(&error),
    };
    if let Ok(Some(user)) = user_by_email(&state, &body).await {
        let active_local = user.get("status").and_then(Value::as_str) == Some("active")
            && user.get("provider").and_then(Value::as_str)
                == Some(directus_auth::DEFAULT_AUTH_PROVIDER);
        if active_local && let Some(user_id) = user.get("id").and_then(Value::as_str) {
            match directus_auth::issue_one_time_token(
                &state.db,
                user_id,
                "password_reset",
                directus_auth::RESET_TOKEN_TTL_MS,
                unix_millis_now(),
            )
            .await
            {
                Ok(token) => {
                    let _ = directus_auth::MailValve::Unwired.deliver_one_time_token(
                        "password_reset",
                        &body,
                        &token,
                    );
                }
                Err(error) => return error_response(&error),
            }
        }
    }
    no_content()
}

/// `POST /auth/password/reset` `{token, password}` — consume the
/// token (single-use/expiring), set the password, revoke sessions,
/// static token and pre-change JWTs. Bad token → credentials bytes.
pub async fn password_reset(State(state): State<AppState>, body: axum::body::Bytes) -> Response {
    let parsed = body_map(&body).and_then(|body| {
        Ok((
            required_string(&body, "token")?.to_owned(),
            required_new_password(&body)?.to_owned(),
        ))
    });
    let (token, password) = match parsed {
        Ok(pair) => pair,
        Err(error) => return error_response(&error),
    };
    let user_id = match directus_auth::consume_one_time_token(
        &state.db,
        &token,
        "password_reset",
        unix_millis_now(),
    )
    .await
    {
        Ok(user_id) => user_id,
        Err(error) => return error_response(&error),
    };
    match set_password_and_revoke(&state, &user_id, &password, None).await {
        Ok(()) => no_content(),
        Err(error) => error_response(&error),
    }
}

// ── invite ──────────────────────────────────────────────────────────────────

/// `POST /users/invite` `{email, role?}` — admin only. Creates an
/// `invited` local user and issues a hashed/expiring/single-use
/// invite token to the mail valve (unwired). Existing email refuses
/// typed (an admin can already enumerate users; no oracle added).
pub async fn users_invite(
    State(state): State<AppState>,
    Accountable(acc): Accountable,
    body: axum::body::Bytes,
) -> Response {
    // Oracle order (captured 2026-12-26): payload validation
    // (`"role" is required`) fires before the permission check.
    let parsed = body_map(&body).and_then(|body| {
        Ok((
            required_email(&body)?.to_owned(),
            Some(required_string(&body, "role")?.to_owned()),
        ))
    });
    if parsed.is_ok() && !acc.admin {
        return error_response(&DirectusError::Forbidden {
            reason: Some(
                "You don't have permission to access collection \"directus_users\" or it does not exist. Queried in root."
                    .to_owned(),
            ),
        });
    }
    let (email, role) = match parsed {
        Ok(pair) => pair,
        Err(error) => return error_response(&error),
    };
    match user_by_email(&state, &email).await {
        Ok(Some(_)) => {
            return error_response(&invalid_payload("\"email\" is already registered"));
        }
        Ok(None) => {}
        Err(error) => return error_response(&error),
    }
    let user_id =
        match create_user(&state, &email, "invited", role.as_deref(), None, None, None).await {
            Ok(id) => id,
            Err(error) => return error_response(&error),
        };
    match directus_auth::issue_one_time_token(
        &state.db,
        &user_id,
        "invite",
        directus_auth::INVITE_TOKEN_TTL_MS,
        unix_millis_now(),
    )
    .await
    {
        Ok(token) => {
            let _ =
                directus_auth::MailValve::Unwired.deliver_one_time_token("invite", &email, &token);
            no_content()
        }
        Err(error) => error_response(&error),
    }
}

/// `POST /users/invite/accept` `{token, password}` — consume the
/// invite token, activate the user with the chosen password, revoke
/// anything pre-existing. Bad token → credentials bytes.
pub async fn users_invite_accept(
    State(state): State<AppState>,
    body: axum::body::Bytes,
) -> Response {
    let parsed = body_map(&body).and_then(|body| {
        Ok((
            required_string(&body, "token")?.to_owned(),
            required_new_password(&body)?.to_owned(),
        ))
    });
    let (token, password) = match parsed {
        Ok(pair) => pair,
        Err(error) => return error_response(&error),
    };
    let user_id =
        match directus_auth::consume_one_time_token(&state.db, &token, "invite", unix_millis_now())
            .await
        {
            Ok(user_id) => user_id,
            Err(error) => return error_response(&error),
        };
    match set_password_and_revoke(&state, &user_id, &password, Some("active")).await {
        Ok(()) => no_content(),
        Err(error) => error_response(&error),
    }
}

// ── register ────────────────────────────────────────────────────────────────

/// `POST /users/register` `{email, password, first_name?, last_name?}`
/// — refuses typed unless public registration is explicitly enabled
/// in config (default off). Enabled: creates an active local user
/// with no role (role assignment is an admin act, never self-service).
pub async fn users_register(State(state): State<AppState>, body: axum::body::Bytes) -> Response {
    if !state.config.public_registration_enabled {
        // Oracle bytes (captured 2026-12-26): generic FORBIDDEN.
        return error_response(&DirectusError::Forbidden { reason: None });
    }
    let parsed = body_map(&body).and_then(|body| {
        Ok((
            required_email(&body)?.to_owned(),
            required_new_password(&body)?.to_owned(),
            body.get("first_name")
                .and_then(Value::as_str)
                .map(str::to_owned),
            body.get("last_name")
                .and_then(Value::as_str)
                .map(str::to_owned),
        ))
    });
    let (email, password, first_name, last_name) = match parsed {
        Ok(tuple) => tuple,
        Err(error) => return error_response(&error),
    };
    match user_by_email(&state, &email).await {
        Ok(Some(_)) => return error_response(&invalid_payload("\"email\" is already registered")),
        Ok(None) => {}
        Err(error) => return error_response(&error),
    }
    let hash = match directus_auth::hash_password(&password) {
        Ok(hash) => hash,
        Err(error) => return error_response(&error),
    };
    // Verified-email deployments enrol as `unverified` and issue a
    // hashed single-use verify token to the mail valve; the
    // account activates only via `GET /users/register/verify-email`.
    let status = if state.config.auth_require_verified_email {
        "unverified"
    } else {
        "active"
    };
    match create_user(
        &state,
        &email,
        status,
        None,
        Some(&hash),
        first_name.as_deref(),
        last_name.as_deref(),
    )
    .await
    {
        Ok(user_id) => {
            if status == "unverified" {
                match directus_auth::issue_one_time_token(
                    &state.db,
                    &user_id,
                    "email_verify",
                    directus_auth::RESET_TOKEN_TTL_MS,
                    unix_millis_now(),
                )
                .await
                {
                    Ok(token) => {
                        let _ = directus_auth::MailValve::Unwired.deliver_one_time_token(
                            "email_verify",
                            &email,
                            &token,
                        );
                    }
                    Err(error) => return error_response(&error),
                }
            }
            no_content()
        }
        Err(error) => error_response(&error),
    }
}

/// `GET /users/register/verify-email?token=...` — consume the
/// verify token (single-use/expiring) and activate the account.
/// Bad/replayed token → oracle `INVALID_TOKEN` 403 (captured
/// 2026-12-26).
pub async fn register_verify_email(
    State(state): State<AppState>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let Some(token) = query.get("token").filter(|t| !t.is_empty()) else {
        return error_response(&DirectusError::InvalidToken);
    };
    let user_id = match directus_auth::consume_one_time_token(
        &state.db,
        token,
        "email_verify",
        unix_millis_now(),
    )
    .await
    {
        Ok(user_id) => user_id,
        Err(error) => return error_response(&error),
    };
    let mut sql = Sql::raw(format!(
        "UPDATE {} SET {} = ",
        qid(&state, "directus_users"),
        qid(&state, "status")
    ));
    sql.push_bind(Value::String("active".to_owned()));
    sql.text
        .push_str(&format!(" WHERE {} = ", qid(&state, "id")));
    sql.push_bind(Value::String(user_id));
    match state.db.execute_in_transaction(&[sql]).await {
        Ok(()) => no_content(),
        Err(error) => error_response(&db_unavailable(error)),
    }
}

// ── TFA enrol / disable (own account only) ──────────────────────────────────

fn own_user(acc: &directus_permissions::Accountability) -> Result<&str, DirectusError> {
    // Share sessions and public callers never enrol/disable TFA.
    if acc.session.is_some() {
        return Err(forbidden("Share sessions cannot manage TFA."));
    }
    acc.user.as_deref().ok_or(DirectusError::InvalidCredentials)
}

/// `POST /users/me/tfa/generate` — fresh secret + otpauth URL for the
/// caller. Nothing is persisted until `enable` proves possession.
pub async fn tfa_generate(
    State(state): State<AppState>,
    Accountable(acc): Accountable,
) -> Response {
    let user_id = match own_user(&acc) {
        Ok(id) => id.to_owned(),
        Err(error) => return error_response(&error),
    };
    let account = user_field(&state, &user_id, "email")
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| user_id.clone());
    let secret = directus_auth::generate_tfa_secret();
    data_response(serde_json::json!({
        "secret": secret,
        "otpauth_url": directus_auth::otpauth_url(&secret, &account),
    }))
}

/// `POST /users/me/tfa/enable` `{secret, otp, password}` — persists
/// `tfa_secret` only after current-password proof (defensive
/// divergence, labelled in module docs) and a valid, unreplayed OTP
/// for the new secret. Already-enrolled refuses (disable first).
pub async fn tfa_enable(
    State(state): State<AppState>,
    Accountable(acc): Accountable,
    body: axum::body::Bytes,
) -> Response {
    let user_id = match own_user(&acc) {
        Ok(id) => id.to_owned(),
        Err(error) => return error_response(&error),
    };
    let parsed = body_map(&body).and_then(|body| {
        Ok((
            required_string(&body, "secret")?.to_owned(),
            required_string(&body, "otp")?.to_owned(),
            required_string(&body, "password")?.to_owned(),
        ))
    });
    let (secret, otp, password) = match parsed {
        Ok(tuple) => tuple,
        Err(error) => return error_response(&error),
    };
    match user_field(&state, &user_id, "tfa_secret").await {
        Ok(Some(existing)) if !existing.is_empty() => {
            return error_response(&forbidden("TFA is already enabled; disable it first."));
        }
        Ok(_) => {}
        Err(error) => return error_response(&error),
    }
    let stored_hash = match user_field(&state, &user_id, "password").await {
        Ok(hash) => hash,
        Err(error) => return error_response(&error),
    };
    let password_ok = stored_hash
        .as_deref()
        .is_some_and(|hash| directus_auth::verify_password(&password, hash).is_ok());
    if !password_ok {
        return error_response(&DirectusError::InvalidCredentials);
    }
    if !directus_auth::verify_totp(&user_id, &secret, &otp, unix_millis_now()) {
        // Oracle bytes (captured 2026-12-26): 400 INVALID_PAYLOAD.
        return error_response(&invalid_payload("\"otp\" is invalid"));
    }
    let mut sql = Sql::raw(format!(
        "UPDATE {} SET {} = ",
        qid(&state, "directus_users"),
        qid(&state, "tfa_secret")
    ));
    sql.push_bind(Value::String(secret));
    sql.text
        .push_str(&format!(" WHERE {} = ", qid(&state, "id")));
    sql.push_bind(Value::String(user_id));
    match state.db.execute_in_transaction(&[sql]).await {
        Ok(()) => no_content(),
        Err(error) => error_response(&db_unavailable(error)),
    }
}

/// `POST /users/me/tfa/disable` `{otp}` — clears `tfa_secret` only
/// with a valid, unreplayed OTP for the enrolled secret.
pub async fn tfa_disable(
    State(state): State<AppState>,
    Accountable(acc): Accountable,
    body: axum::body::Bytes,
) -> Response {
    let user_id = match own_user(&acc) {
        Ok(id) => id.to_owned(),
        Err(error) => return error_response(&error),
    };
    let otp =
        match body_map(&body).and_then(|body| required_string(&body, "otp").map(str::to_owned)) {
            Ok(otp) => otp,
            Err(error) => return error_response(&error),
        };
    let stored = match user_field(&state, &user_id, "tfa_secret").await {
        Ok(secret) => secret,
        Err(error) => return error_response(&error),
    };
    let Some(secret) = stored.filter(|s| !s.is_empty()) else {
        // Oracle bytes (captured 2026-12-26).
        return error_response(&invalid_payload(&format!(
            "User \"{user_id}\" doesn't have TFA enabled"
        )));
    };
    if !directus_auth::verify_totp(&user_id, &secret, &otp, unix_millis_now()) {
        return error_response(&DirectusError::InvalidOtp);
    }
    let mut sql = Sql::raw(format!(
        "UPDATE {} SET {} = NULL WHERE {} = ",
        qid(&state, "directus_users"),
        qid(&state, "tfa_secret"),
        qid(&state, "id")
    ));
    sql.push_bind(Value::String(user_id));
    match state.db.execute_in_transaction(&[sql]).await {
        Ok(()) => no_content(),
        Err(error) => error_response(&db_unavailable(error)),
    }
}

/// `POST /users/{id}/tfa/disable` — admin TFA reset for another
/// user (oracle: admin 204, app 403 generic FORBIDDEN, captured
/// 2026-12-26). Clears the secret and revokes the target's
/// sessions + pre-change JWTs. Self-disable through this route
/// still requires the own-account OTP path (no admin-route bypass
/// for self — stricter, ledgered).
pub async fn admin_tfa_disable(
    State(state): State<AppState>,
    Accountable(acc): Accountable,
    Path(target): Path<String>,
) -> Response {
    if !acc.admin {
        return error_response(&DirectusError::Forbidden { reason: None });
    }
    if acc.user.as_deref() == Some(target.as_str()) {
        return error_response(&forbidden(
            "Use the own-account TFA disable route with an OTP.",
        ));
    }
    let mut sql = Sql::raw(format!(
        "UPDATE {} SET {} = NULL WHERE {} = ",
        qid(&state, "directus_users"),
        qid(&state, "tfa_secret"),
        qid(&state, "id")
    ));
    sql.push_bind(Value::String(target.clone()));
    if let Err(error) = state.db.execute_in_transaction(&[sql]).await {
        return error_response(&db_unavailable(error));
    }
    directus_auth::revoke_user_tokens(&target, unix_millis_now());
    if let Err(error) = directus_auth::revoke_user_sessions(&state.db, &target).await {
        return error_response(&error);
    }
    no_content()
}
