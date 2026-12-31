//! Auth-provider config + one-time token lifecycle (auth-providers lane,
//! 2026-12-25; Leo-authorised local/loopback only, nothing pushed).
//!
//! Provenance: base `6ebadd9`; the in-flight defensive auth work in
//! `directus-remaining-defensive-2026-12-25/auth-wt` (HEAD `c73a756` +
//! uncommitted diff: TOTP verify at login, `enforce_tfa`, throttle,
//! revocation, hashed static tokens) is reused, not duplicated — this
//! module adds only the missing surfaces on top: generic OAuth2/OIDC
//! provider *configuration + discovery* (the redirect/callback driver
//! itself is a typed valve, never a fake login), TFA enrolment secret
//! generation (verification reuses [`crate::hardening::verify_totp`]),
//! and the password-reset / invite token lifecycle.
//!
//! Fail-closed rules:
//! * A provider named in `AUTH_PROVIDERS` with incomplete or unsafe
//!   config refuses boot, naming the missing field — never its value.
//!   Client secrets are never logged, never serialised, and redacted
//!   in `Debug`.
//! * Provider endpoints must be `https://` (plain `http://` only for
//!   loopback, so a local mock IdP works without weakening prod).
//! * One-time tokens (reset/invite) are stored SHA-256-hashed only,
//!   expire, and are single-use: consumption is a conditional update
//!   (`consumed_at IS NULL AND expires_at > now`) so a replayed or
//!   raced token loses. The plaintext exists only in the caller's
//!   hands for the mail valve; it is never stored or logged.
//! * No email is sent here. Delivery is the typed [`MailValve`]:
//!   callers hand the token to it and it records `Unwired` loudly
//!   instead of pretending mail left the process.

use std::fmt;

use directus_core::error::DirectusError;
use directus_db::{Db, Sql, SqlDialect};
use serde_json::Value;

/// Which generic driver a provider is configured as (fork
/// `AUTH_<PROVIDER>_DRIVER` values for the generic drivers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderDriver {
    /// Generic OAuth2 (`oauth2`).
    Oauth2,
    /// Generic OpenID Connect (`openid`).
    OpenId,
}

impl ProviderDriver {
    /// The fork driver spelling, as discovery reports it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oauth2 => "oauth2",
            Self::OpenId => "openid",
        }
    }
}

/// One configured generic provider. `client_secret` is write-only:
/// redacted in `Debug`, absent from every serialisation (discovery
/// reports name + driver only).
#[derive(Clone, PartialEq, Eq)]
pub struct ProviderConfig {
    /// Provider name as listed in `AUTH_PROVIDERS` (lowercase).
    pub name: String,
    /// Generic driver kind.
    pub driver: ProviderDriver,
    /// OAuth client id.
    pub client_id: String,
    /// OAuth client secret — never logged or serialised.
    pub client_secret: String,
    /// OIDC issuer URL (discovery document base); `openid` only.
    pub issuer_url: Option<String>,
    /// OAuth2 authorize endpoint; `oauth2` only.
    pub authorize_url: Option<String>,
    /// OAuth2 token endpoint; `oauth2` only.
    pub token_url: Option<String>,
    /// OAuth2 userinfo endpoint; `oauth2` only.
    pub userinfo_url: Option<String>,
    /// `AUTH_<NAME>_REDIRECT_ALLOW_LIST`: exact-match post-login
    /// redirect targets. Empty = no post-login redirect beyond the
    /// default landing. Never prefix-matched.
    pub redirect_allow_list: Vec<String>,
    /// `AUTH_<NAME>_SCOPE`: requested scopes (space-separated).
    pub scope: String,
    /// `AUTH_<NAME>_DEFAULT_ROLE_ID`: role for newly created SSO
    /// users. `None` = roleless. Never admin by claim.
    pub default_role_id: Option<String>,
    /// `AUTH_<NAME>_ALLOW_EMAIL_LINKING`: explicit opt-in to link
    /// an SSO identity to an existing local account by verified
    /// email. Default false (takeover guard, ledgered divergence
    /// where the fork links).
    pub allow_email_linking: bool,
    /// `AUTH_<NAME>_ALLOW_PUBLIC_REGISTRATION` (default false,
    /// oracle-captured 2026-12-26: unknown SSO user refused
    /// until enabled).
    pub allow_public_registration: bool,
}

impl fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderConfig")
            .field("name", &self.name)
            .field("driver", &self.driver)
            .field("client_id", &self.client_id)
            .field("client_secret", &"***")
            .field("issuer_url", &self.issuer_url)
            .field("authorize_url", &self.authorize_url)
            .field("token_url", &self.token_url)
            .field("userinfo_url", &self.userinfo_url)
            .field("redirect_allow_list", &self.redirect_allow_list)
            .field("scope", &self.scope)
            .field("default_role_id", &self.default_role_id)
            .field("allow_email_linking", &self.allow_email_linking)
            .finish()
    }
}

fn endpoint_ok(url: &str) -> bool {
    if let Some(rest) = url.strip_prefix("https://") {
        return !rest.is_empty() && !rest.starts_with('/');
    }
    // Plain http only to loopback (local mock IdP); anything else
    // would send codes/secrets over cleartext.
    for prefix in ["http://127.0.0.1", "http://localhost", "http://[::1]"] {
        if let Some(rest) = url.strip_prefix(prefix) {
            return rest.is_empty() || rest.starts_with(':') || rest.starts_with('/');
        }
    }
    false
}

/// Strict boolean env parse: only `true`/`false` (case-insensitive,
/// trimmed). Anything else refuses boot — no truthy-string guessing
/// on security switches (`AUTH_DISABLE_DEFAULT` etc.).
pub fn parse_strict_bool(name: &str, raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!(
            "invalid {name}: must be true or false; refusing to boot"
        )),
    }
}

/// Validate an absolute redirect/public URL: https, or http only to
/// loopback; no userinfo, no fragment, no wildcard. Returns the
/// (origin, path) split on success. Error names no value.
#[allow(clippy::result_unit_err)] // unit = invalid target, caller names the env var
pub fn validate_redirect_target(url: &str) -> Result<(String, String), ()> {
    if url.contains('*')
        || url.contains('#')
        || url.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(());
    }
    let (scheme, rest) = url.split_once("://").ok_or(())?;
    if scheme != "https" && scheme != "http" {
        return Err(());
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(());
    }
    if scheme == "http" {
        let host = authority
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(authority)
            .trim_matches(['[', ']']);
        if !matches!(host, "127.0.0.1" | "localhost" | "::1") {
            return Err(());
        }
    }
    Ok((format!("{scheme}://{authority}"), path.to_owned()))
}

/// Parse `AUTH_ALLOWED_PUBLIC_URLS`: comma list of absolute base
/// URLs (origin + optional subpath; no query/fragment/userinfo).
pub fn parse_allowed_public_urls(raw: Option<&str>) -> Result<Vec<String>, String> {
    let Some(raw) = raw.map(str::trim).filter(|r| !r.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for entry in raw.split(',') {
        let entry = entry.trim().trim_end_matches('/');
        if entry.is_empty() {
            continue;
        }
        if entry.contains('?') {
            return Err(
                "AUTH_ALLOWED_PUBLIC_URLS entries must not carry a query; refusing to boot".into(),
            );
        }
        validate_redirect_target(entry).map_err(|_| {
            "AUTH_ALLOWED_PUBLIC_URLS entry must be absolute https (or loopback http) without userinfo/fragment/wildcard; refusing to boot".to_owned()
        })?;
        out.push(entry.to_owned());
    }
    Ok(out)
}

/// Derive the callback base for a login start. The request origin
/// must exact-match a listed origin and sit under its subpath on a
/// segment boundary (`/app` matches `/app/...`, never `/apple`);
/// otherwise fall back to `PUBLIC_URL`; if neither yields a base,
/// refuse (fail closed, no open redirect).
pub fn callback_base(
    allowed_public_urls: &[String],
    public_url: Option<&str>,
    request_origin: Option<&str>,
) -> Option<String> {
    if let Some(origin) = request_origin {
        let origin = origin.trim().trim_end_matches('/');
        for allowed in allowed_public_urls {
            if let Ok((allowed_origin, allowed_path)) = validate_redirect_target(allowed) {
                let allowed_path = allowed_path.trim_end_matches('/');
                if origin == allowed_origin
                    || (origin.starts_with(&allowed_origin)
                        && origin[allowed_origin.len()..].starts_with('/')
                        && (allowed_path.is_empty()
                            || &origin[allowed_origin.len()..] == allowed_path
                            || origin[allowed_origin.len()..]
                                .starts_with(&format!("{allowed_path}/"))))
                {
                    return Some(origin.to_owned());
                }
            }
        }
    }
    public_url
        .map(|u| u.trim().trim_end_matches('/').to_owned())
        .filter(|u| validate_redirect_target(u).is_ok())
}

/// Exact-match post-login redirect check. No prefix matching, ever.
pub fn redirect_allowed(allow_list: &[String], target: &str) -> bool {
    allow_list.iter().any(|entry| entry == target)
}

/// Parse the generic-provider env surface. `get` is injected so the
/// parser is pure/testable; production passes `std::env::var(..).ok()`.
///
/// Surface (fork-shaped): `AUTH_PROVIDERS=name1,name2`, then per
/// provider `AUTH_<NAME>_DRIVER` (`oauth2`|`openid`),
/// `AUTH_<NAME>_CLIENT_ID`, `AUTH_<NAME>_CLIENT_SECRET`, and either
/// `AUTH_<NAME>_ISSUER_URL` (openid) or `AUTH_<NAME>_AUTHORIZE_URL` +
/// `_TOKEN_URL` + `_USERINFO_URL` (oauth2). Any named provider that is
/// incomplete, duplicated, named `default` (reserved for local), or
/// points at a non-https non-loopback endpoint refuses boot. Errors
/// name fields, never values.
pub fn parse_providers(
    get: impl Fn(&str) -> Option<String>,
) -> Result<Vec<ProviderConfig>, String> {
    let Some(list) = get("AUTH_PROVIDERS") else {
        return Ok(Vec::new());
    };
    let mut providers: Vec<ProviderConfig> = Vec::new();
    for raw_name in list.split(',') {
        let name = raw_name.trim().to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        if name == crate::login::DEFAULT_AUTH_PROVIDER {
            return Err(
                "AUTH_PROVIDERS must not redefine the reserved 'default' local provider".into(),
            );
        }
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(format!(
                "AUTH_PROVIDERS entry {name:?} is not a valid provider name"
            ));
        }
        if providers.iter().any(|p| p.name == name) {
            return Err(format!("AUTH_PROVIDERS lists provider {name:?} twice"));
        }
        let prefix = format!("AUTH_{}_", name.to_ascii_uppercase().replace('-', "_"));
        let required = |suffix: &str| -> Result<String, String> {
            get(&format!("{prefix}{suffix}"))
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("{prefix}{suffix} is required for provider {name:?} (refusing to boot with a half-configured provider)"))
        };
        let driver = match required("DRIVER")?.to_ascii_lowercase().as_str() {
            "oauth2" => ProviderDriver::Oauth2,
            "openid" => ProviderDriver::OpenId,
            other => {
                return Err(format!(
                    "{prefix}DRIVER={other:?} is not a supported generic driver (oauth2|openid); refusing to boot"
                ));
            }
        };
        let endpoint = |suffix: &str| -> Result<String, String> {
            let url = required(suffix)?;
            if endpoint_ok(&url) {
                Ok(url)
            } else {
                Err(format!(
                    "{prefix}{suffix} must be https:// (http:// only for loopback); refusing to boot"
                ))
            }
        };
        let (issuer_url, authorize_url, token_url, userinfo_url) = match driver {
            ProviderDriver::OpenId => (Some(endpoint("ISSUER_URL")?), None, None, None),
            ProviderDriver::Oauth2 => (
                None,
                Some(endpoint("AUTHORIZE_URL")?),
                Some(endpoint("TOKEN_URL")?),
                Some(endpoint("USERINFO_URL")?),
            ),
        };
        let redirect_allow_list = match get(&format!("{prefix}REDIRECT_ALLOW_LIST")) {
            Some(raw) if !raw.trim().is_empty() => {
                let mut list = Vec::new();
                for entry in raw.split(',') {
                    let entry = entry.trim();
                    if entry.is_empty() {
                        continue;
                    }
                    validate_redirect_target(entry).map_err(|_| {
                        format!(
                            "{prefix}REDIRECT_ALLOW_LIST entry must be an absolute https (or loopback http) URL without userinfo/fragment/wildcard; refusing to boot"
                        )
                    })?;
                    list.push(entry.to_owned());
                }
                list
            }
            _ => Vec::new(),
        };
        let scope = get(&format!("{prefix}SCOPE"))
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| match driver {
                ProviderDriver::OpenId => "openid email profile".to_owned(),
                ProviderDriver::Oauth2 => "email profile".to_owned(),
            });
        if scope
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || " _-.:/".contains(c)))
        {
            return Err(format!(
                "{prefix}SCOPE carries invalid characters; refusing to boot"
            ));
        }
        let default_role_id = get(&format!("{prefix}DEFAULT_ROLE_ID"))
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let allow_email_linking = match get(&format!("{prefix}ALLOW_EMAIL_LINKING")) {
            Some(raw) => parse_strict_bool(&format!("{prefix}ALLOW_EMAIL_LINKING"), &raw)?,
            None => false,
        };
        let allow_public_registration = match get(&format!("{prefix}ALLOW_PUBLIC_REGISTRATION")) {
            Some(raw) => parse_strict_bool(&format!("{prefix}ALLOW_PUBLIC_REGISTRATION"), &raw)?,
            None => false,
        };
        let client_id = required("CLIENT_ID")?;
        let cs_value = required("CLIENT_SECRET")?;
        providers.push(ProviderConfig {
            name,
            driver,
            client_id,
            client_secret: cs_value,
            issuer_url,
            authorize_url,
            token_url,
            userinfo_url,
            redirect_allow_list,
            scope,
            default_role_id,
            allow_email_linking,
            allow_public_registration,
        });
    }
    Ok(providers)
}

// ── mail valve ───────────────────────────────────────────────────────────────

/// Typed email-delivery valve. No mail lane is wired in this binary;
/// handing a token here records that fact loudly instead of faking a
/// send. The token itself is never logged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailValve {
    /// No mail transport configured (the only posture today).
    Unwired,
}

impl MailValve {
    /// Accept a one-time token for delivery. Returns `Err(())` =
    /// not delivered (valve), so callers must not claim an email was
    /// sent. `purpose`/`email` are log-safe; the token is dropped.
    #[allow(clippy::result_unit_err)] // unit = mail unwired valve
    pub fn deliver_one_time_token(
        self,
        purpose: &str,
        email: &str,
        _token: &str,
    ) -> Result<(), ()> {
        tracing::warn!(
            purpose,
            email,
            "mail lane unwired: one-time token issued but NOT emailed (typed valve, no fake send)"
        );
        Err(())
    }
}

// ── one-time tokens (reset / invite) ────────────────────────────────────────

/// Password-reset token lifetime (1 h; ours — the fork rides a signed
/// JWT, we ride a hashed row so single-use is enforceable).
pub const RESET_TOKEN_TTL_MS: i64 = 60 * 60 * 1_000;
/// Invite token lifetime (7 d; ours, same reasoning).
pub const INVITE_TOKEN_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1_000;

fn qid(db: &Db, ident: &str) -> String {
    db.dialect().quote_identifier(ident)
}

fn db_err(error: directus_db::DbError) -> DirectusError {
    tracing::error!(%error, "auth token store failed");
    DirectusError::ServiceUnavailable {
        service: "database".into(),
        reason: "auth token store unavailable".into(),
    }
}

/// Create the token table if absent. This is our table (the fork
/// carries reset/invite state in signed JWTs + user status); DDL is
/// deliberately portable (VARCHAR/BIGINT) across sqlite/pg/mysql.
pub async fn ensure_auth_tokens_table(db: &Db) -> Result<(), DirectusError> {
    let sql = Sql::raw(format!(
        "CREATE TABLE IF NOT EXISTS {} ({} VARCHAR(64) PRIMARY KEY, {} VARCHAR(36) NOT NULL, {} VARCHAR(32) NOT NULL, {} BIGINT NOT NULL, {} BIGINT NULL)",
        qid(db, "directus_auth_tokens"),
        qid(db, "token_hash"),
        qid(db, "user_id"),
        qid(db, "purpose"),
        qid(db, "expires_at"),
        qid(db, "consumed_at"),
    ));
    db.execute_in_transaction(&[sql]).await.map_err(db_err)
}

/// SHA-256 hex of a one-time token — the only stored form.
pub fn hash_one_time_token(token: &str) -> String {
    crate::hardening::hash_static_token(token)
        .trim_start_matches(crate::hardening::STATIC_TOKEN_HASH_PREFIX)
        .to_owned()
}

/// Issue a one-time token for `user_id`/`purpose`, invalidating any
/// prior unconsumed token for the same pair (a fresh request kills
/// the old link). Returns the plaintext exactly once, for the mail
/// valve; only its hash is stored.
pub async fn issue_one_time_token(
    db: &Db,
    user_id: &str,
    purpose: &str,
    ttl_ms: i64,
    now_unix_ms: i64,
) -> Result<String, DirectusError> {
    ensure_auth_tokens_table(db).await?;
    let token = crate::login::nanoid64();
    let mut delete = Sql::raw(format!(
        "DELETE FROM {} WHERE {} = ",
        qid(db, "directus_auth_tokens"),
        qid(db, "user_id")
    ));
    delete.push_bind(Value::String(user_id.to_owned()));
    delete
        .text
        .push_str(&format!(" AND {} = ", qid(db, "purpose")));
    delete.push_bind(Value::String(purpose.to_owned()));
    delete
        .text
        .push_str(&format!(" AND {} IS NULL", qid(db, "consumed_at")));

    let mut insert = Sql::raw(format!(
        "INSERT INTO {} ({}, {}, {}, {}, {}) VALUES (",
        qid(db, "directus_auth_tokens"),
        qid(db, "token_hash"),
        qid(db, "user_id"),
        qid(db, "purpose"),
        qid(db, "expires_at"),
        qid(db, "consumed_at"),
    ));
    insert.push_bind(Value::String(hash_one_time_token(&token)));
    insert.text.push_str(", ");
    insert.push_bind(Value::String(user_id.to_owned()));
    insert.text.push_str(", ");
    insert.push_bind(Value::String(purpose.to_owned()));
    insert.text.push_str(", ");
    insert.push_bind(Value::from(now_unix_ms.saturating_add(ttl_ms)));
    insert.text.push_str(", NULL)");

    db.execute_in_transaction(&[delete, insert])
        .await
        .map_err(db_err)?;
    Ok(token)
}

/// Consume a one-time token: succeeds exactly once, only before
/// expiry, only for its purpose. Returns the owning user id.
/// Unknown/expired/replayed/wrong-purpose all refuse identically
/// (`InvalidCredentials` bytes — no oracle about which arm failed).
pub async fn consume_one_time_token(
    db: &Db,
    token: &str,
    purpose: &str,
    now_unix_ms: i64,
) -> Result<String, DirectusError> {
    ensure_auth_tokens_table(db).await?;
    let hash = hash_one_time_token(token);
    let mut select = Sql::raw(format!(
        "SELECT {} AS user_id, {} AS expires_at, {} AS consumed_at FROM {} WHERE {} = ",
        qid(db, "user_id"),
        qid(db, "expires_at"),
        qid(db, "consumed_at"),
        qid(db, "directus_auth_tokens"),
        qid(db, "token_hash"),
    ));
    select.push_bind(Value::String(hash.clone()));
    select
        .text
        .push_str(&format!(" AND {} = ", qid(db, "purpose")));
    select.push_bind(Value::String(purpose.to_owned()));
    let rows = db.fetch_rows(&select).await.map_err(db_err)?;
    let Some(row) = rows.into_iter().next() else {
        return Err(DirectusError::InvalidToken);
    };
    let expires_at = row.get("expires_at").and_then(Value::as_i64).unwrap_or(0);
    if expires_at <= now_unix_ms || !row.get("consumed_at").is_none_or(Value::is_null) {
        return Err(DirectusError::InvalidToken);
    }
    let Some(user_id) = row
        .get("user_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        return Err(DirectusError::InvalidToken);
    };
    // Single-use under race: only the update that flips consumed_at
    // from NULL wins; verify by re-reading our stamp.
    let mut update = Sql::raw(format!(
        "UPDATE {} SET {} = ",
        qid(db, "directus_auth_tokens"),
        qid(db, "consumed_at")
    ));
    update.push_bind(Value::from(now_unix_ms));
    update
        .text
        .push_str(&format!(" WHERE {} = ", qid(db, "token_hash")));
    update.push_bind(Value::String(hash.clone()));
    update.text.push_str(&format!(
        " AND {} IS NULL AND {} > ",
        qid(db, "consumed_at"),
        qid(db, "expires_at")
    ));
    update.push_bind(Value::from(now_unix_ms));
    db.execute_in_transaction(&[update]).await.map_err(db_err)?;

    let mut verify = Sql::raw(format!(
        "SELECT {} AS consumed_at FROM {} WHERE {} = ",
        qid(db, "consumed_at"),
        qid(db, "directus_auth_tokens"),
        qid(db, "token_hash"),
    ));
    verify.push_bind(Value::String(hash));
    let rows = db.fetch_rows(&verify).await.map_err(db_err)?;
    let stamped = rows
        .first()
        .and_then(|row| row.get("consumed_at"))
        .and_then(Value::as_i64);
    if stamped == Some(now_unix_ms) {
        Ok(user_id)
    } else {
        Err(DirectusError::InvalidToken)
    }
}

// ── TFA enrolment secret ────────────────────────────────────────────────────

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Generate a fresh TOTP secret: 20 random bytes, base32 (the fork's
/// otplib shape, 32 chars). Not persisted by generation — enrolment
/// persists only after the user proves possession with a valid OTP
/// (see the api surface), so an abandoned generate changes nothing.
pub fn generate_tfa_secret() -> String {
    use std::io::Read;
    let mut bytes = [0u8; 20];
    let mut urandom = std::fs::File::open("/dev/urandom").expect("entropy /dev/urandom opens");
    urandom.read_exact(&mut bytes).expect("20 random bytes");
    let mut out = String::with_capacity(32);
    for chunk in bytes.chunks(5) {
        let mut bits: u64 = 0;
        for byte in chunk {
            bits = (bits << 8) | u64::from(*byte);
        }
        bits <<= 40 - 8 * chunk.len();
        for i in 0..8 {
            out.push(BASE32[((bits >> (35 - 5 * i)) & 31) as usize] as char);
        }
    }
    out
}

/// The `otpauth://` URL authenticator apps enrol from. Carries the
/// secret by design — it goes to the enrolling user only, never logs.
pub fn otpauth_url(secret: &str, account: &str) -> String {
    let account: String = account
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "@._-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    let account = account.replace('@', "%40");
    format!(
        "otpauth://totp/Directus:{account}?secret={secret}&period=30&digits=6&algorithm=SHA1&issuer=Directus"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn getter(map: HashMap<&str, &str>) -> impl Fn(&str) -> Option<String> {
        move |key| map.get(key).map(|v| (*v).to_owned())
    }

    #[test]
    fn unconfigured_is_empty_not_error() {
        assert!(parse_providers(getter(HashMap::new())).unwrap().is_empty());
    }

    #[test]
    fn complete_oidc_and_oauth2_parse_and_secret_redacted() {
        let providers = parse_providers(getter(HashMap::from([
            ("AUTH_PROVIDERS", "corp,legacy"),
            ("AUTH_CORP_DRIVER", "openid"),
            ("AUTH_CORP_CLIENT_ID", "cid"),
            ("AUTH_CORP_CLIENT_SECRET", "s3cr3t-value"),
            ("AUTH_CORP_ISSUER_URL", "https://idp.example.com"),
            ("AUTH_LEGACY_DRIVER", "oauth2"),
            ("AUTH_LEGACY_CLIENT_ID", "cid2"),
            ("AUTH_LEGACY_CLIENT_SECRET", "other-secret"),
            (
                "AUTH_LEGACY_AUTHORIZE_URL",
                "https://idp.example.com/authorize",
            ),
            ("AUTH_LEGACY_TOKEN_URL", "https://idp.example.com/token"),
            (
                "AUTH_LEGACY_USERINFO_URL",
                "https://idp.example.com/userinfo",
            ),
        ])))
        .unwrap();
        assert_eq!(providers.len(), 2);
        let debug = format!("{:?}", providers[0]);
        assert!(!debug.contains("s3cr3t-value"), "secret in Debug: {debug}");
    }

    #[test]
    fn half_configured_and_unsafe_refuse_without_leaking_values() {
        for map in [
            HashMap::from([("AUTH_PROVIDERS", "corp"), ("AUTH_CORP_DRIVER", "openid")]),
            HashMap::from([
                ("AUTH_PROVIDERS", "corp"),
                ("AUTH_CORP_DRIVER", "openid"),
                ("AUTH_CORP_CLIENT_ID", "cid"),
                ("AUTH_CORP_CLIENT_SECRET", "s3cr3t-value"),
                ("AUTH_CORP_ISSUER_URL", "http://idp.example.com"),
            ]),
            HashMap::from([("AUTH_PROVIDERS", "default")]),
            HashMap::from([("AUTH_PROVIDERS", "corp,corp")]),
            HashMap::from([
                ("AUTH_PROVIDERS", "corp"),
                ("AUTH_CORP_DRIVER", "saml"),
                ("AUTH_CORP_CLIENT_ID", "cid"),
                ("AUTH_CORP_CLIENT_SECRET", "s3cr3t-value"),
            ]),
        ] {
            let err = parse_providers(getter(map)).unwrap_err();
            assert!(!err.contains("s3cr3t-value"), "value leaked: {err}");
        }
        // Loopback http is the one cleartext allowance (mock IdP).
        assert!(
            parse_providers(getter(HashMap::from([
                ("AUTH_PROVIDERS", "mock"),
                ("AUTH_MOCK_DRIVER", "openid"),
                ("AUTH_MOCK_CLIENT_ID", "cid"),
                ("AUTH_MOCK_CLIENT_SECRET", "x"),
                ("AUTH_MOCK_ISSUER_URL", "http://127.0.0.1:8080"),
            ])))
            .is_ok()
        );
    }

    #[test]
    fn strict_bool_and_redirect_allowlist_fail_closed() {
        assert!(parse_strict_bool("X", "true").unwrap());
        assert!(!parse_strict_bool("X", " False ").unwrap());
        for bad in ["yes", "1", "on", "treu", ""] {
            assert!(parse_strict_bool("X", bad).is_err(), "{bad}");
        }
        // Exact match only: prefix/suffix tricks refuse.
        let list = vec!["https://app.example.com/welcome".to_owned()];
        assert!(redirect_allowed(&list, "https://app.example.com/welcome"));
        assert!(!redirect_allowed(
            &list,
            "https://app.example.com/welcome.evil.com"
        ));
        assert!(!redirect_allowed(
            &list,
            "https://app.example.com/welcome/extra"
        ));
        assert!(!redirect_allowed(&list, "https://app.example.com/wel"));
        for bad in [
            "https://user@app.example.com/",
            "https://app.example.com/#frag",
            "https://*.example.com/",
            "http://app.example.com/",
            "//app.example.com/",
            "/relative",
        ] {
            assert!(validate_redirect_target(bad).is_err(), "{bad}");
        }
        assert!(validate_redirect_target("http://127.0.0.1:8080/cb").is_ok());
    }

    #[test]
    fn allowed_public_urls_segment_boundary() {
        let allowed =
            parse_allowed_public_urls(Some("https://app.example.com/app,https://x.example.com"))
                .unwrap();
        assert_eq!(
            callback_base(&allowed, None, Some("https://app.example.com/app")).as_deref(),
            Some("https://app.example.com/app")
        );
        assert_eq!(
            callback_base(&allowed, None, Some("https://app.example.com/apple")),
            None
        );
        assert_eq!(
            callback_base(&allowed, None, Some("https://evil.example.com")),
            None
        );
        assert_eq!(
            callback_base(
                &allowed,
                Some("https://pub.example.com"),
                Some("https://evil.example.com")
            )
            .as_deref(),
            Some("https://pub.example.com")
        );
        assert!(parse_allowed_public_urls(Some("https://a.example.com/?q=1")).is_err());
        assert!(parse_allowed_public_urls(Some("http://a.example.com")).is_err());
    }

    #[test]
    fn redirect_allow_list_parses_and_refuses_wildcard() {
        let ok = parse_providers(getter(HashMap::from([
            ("AUTH_PROVIDERS", "corp"),
            ("AUTH_CORP_DRIVER", "openid"),
            ("AUTH_CORP_CLIENT_ID", "cid"),
            ("AUTH_CORP_CLIENT_SECRET", "x"),
            ("AUTH_CORP_ISSUER_URL", "https://idp.example.com"),
            (
                "AUTH_CORP_REDIRECT_ALLOW_LIST",
                "https://app.example.com/welcome,http://127.0.0.1:3000/done",
            ),
        ])))
        .unwrap();
        assert_eq!(ok[0].redirect_allow_list.len(), 2);
        assert_eq!(ok[0].scope, "openid email profile");
        assert!(!ok[0].allow_email_linking);
        let bad = parse_providers(getter(HashMap::from([
            ("AUTH_PROVIDERS", "corp"),
            ("AUTH_CORP_DRIVER", "openid"),
            ("AUTH_CORP_CLIENT_ID", "cid"),
            ("AUTH_CORP_CLIENT_SECRET", "x"),
            ("AUTH_CORP_ISSUER_URL", "https://idp.example.com"),
            ("AUTH_CORP_REDIRECT_ALLOW_LIST", "https://*.example.com/"),
        ])));
        assert!(bad.is_err());
    }

    #[test]
    fn tfa_secret_is_base32_32_chars_and_unique() {
        let a = generate_tfa_secret();
        let b = generate_tfa_secret();
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|c| BASE32.contains(&c)));
        assert_ne!(a, b);
        assert!(otpauth_url(&a, "a@example.com").contains(&a));
    }
}
