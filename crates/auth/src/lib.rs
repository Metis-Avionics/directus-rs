//! `directus-auth` — session and credential domain types.
//!
//! M0 scope: plain data with the invariants tests can pin now:
//!
//! * [`Token`] never leaks its secret through [`Debug`]
//!   (`Token(***)`) — logs and panic messages must not carry credentials.
//! * [`Session::is_expired`] treats a missing expiry as "no expiry", matching
//!   static-token semantics.
//!
//! Token *verification* for the read engine is implemented in M1
//! ([`crate::verify`]): session/static token resolution with the fork's exact
//! taxonomy errors, and HS256 access-token verification ported from
//! `api/src/utils/jwt.ts` ([`crate::jwt`]). The M4 LOGIN side — password
//! authentication, session rows and refresh/logout — is [`crate::login`],
//! the `AuthenticationService.login/refresh/logout` port.

pub mod hardening;
pub mod jwt;
pub mod login;
pub mod providers;
pub mod verify;

pub use hardening::{
    ARGON2_MAX_CONCURRENT, Argon2Permit, MIN_SECRET_LEN, STATIC_TOKEN_HASH_PREFIX, argon2_permit,
    hash_static_token, is_hashed_static_token, revoke_user_tokens, token_revoked, validate_secret,
    verify_totp,
};
pub use jwt::{TokenClaims, decode_claims, is_directus_jwt, sign_access_jwt, verify_access_jwt};
pub use login::{
    ARGON2_PERMITS, AuthConfig, DEFAULT_AUTH_PROVIDER, LOGIN_THROTTLE_MAX_PER_IP,
    LOGIN_THROTTLE_MAX_PER_PAIR, LOGIN_THROTTLE_WINDOW, LoginAttemptsLimiter, LoginContext,
    LoginInput, LoginMode, LoginOptions, LoginOutcome, SessionRow, hash_password,
    hash_password_bounded, login_local, logout_local, mint_external_session, nanoid64,
    refresh_local, verify_password, verify_password_bounded,
};
pub use providers::{
    INVITE_TOKEN_TTL_MS, MailValve, ProviderConfig, ProviderDriver, RESET_TOKEN_TTL_MS,
    callback_base, consume_one_time_token, ensure_auth_tokens_table, generate_tfa_secret,
    hash_one_time_token, issue_one_time_token, otpauth_url, parse_allowed_public_urls,
    parse_providers, parse_strict_bool, redirect_allowed, validate_redirect_target,
};
pub use verify::{
    IDENTITY_CACHE_TTL, PolicyGlobals, VerifiedIdentity, fetch_global_access, fetch_policy_globals,
    fetch_roles_tree, invalidate_identity_cache, revoke_user_sessions, verify_token,
    verify_token_cached_read,
};

use std::fmt;

/// Bearer token: static system/API tokens, session access tokens, shares, or
/// OAuth grants. Deliberately opaque.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Token(String);

impl Token {
    /// Wraps the raw bearer material. There is no Copy/Display: a token is
    /// secret-bearing, never printable.
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    /// Unreadable outside the auth engine — callers needing the raw bytes go
    /// through the auth crate's (future M4) verification API, not this.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

/// Redacted debug rendering: the secret never leaks through logs or panics.
impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(***)")
    }
}

/// Which token flavor opened a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// Long-lived static token (`directus_users.token`).
    Static,
    /// Short-lived access token minted by login/refresh flows.
    Access,
    /// Refresh token presented at `/auth/refresh`.
    Refresh,
    /// A public share session.
    Share,
}

/// An authenticated (or anonymous) request identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// The opaque token the session authenticated with.
    pub token: Token,
    /// Which token family the session came from.
    pub kind: TokenKind,
    /// `directus_users.id`, `None` for fully public accountability.
    pub account: Option<String>,
    /// `directus_roles.id`, when verified against a user.
    pub role: Option<String>,
    /// Unix-epoch milliseconds; `None` means "does not expire" (static tokens).
    pub expires_at_unix_ms: Option<i64>,
    /// Public-share origin, when the session rides a share link.
    pub share: Option<String>,
}

impl Session {
    /// Public (unauthenticated) accountability.
    pub fn public() -> Self {
        Self {
            token: Token::new(String::new()),
            kind: TokenKind::Static,
            account: None,
            role: None,
            expires_at_unix_ms: None,
            share: None,
        }
    }

    /// `now_unix_ms` is injected so expiry logic stays pure and testable.
    /// A missing expiry never expires (static-token semantics).
    pub fn is_expired(&self, now_unix_ms: i64) -> bool {
        self.expires_at_unix_ms
            .is_some_and(|expires| expires <= now_unix_ms)
    }
}

/// Login payload for `/auth/login` (M4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    /// The login email (the fork's `identifier`).
    pub email: String,
    /// The submitted password, as an opaque token value.
    pub password: Token,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(expires_at_unix_ms: Option<i64>) -> Session {
        Session {
            token: Token::new("shhh"),
            kind: TokenKind::Access,
            account: Some("0000-1111".into()),
            role: Some("2f9f...".into()),
            expires_at_unix_ms,
            share: None,
        }
    }

    #[test]
    fn token_debug_is_redacted() {
        let token = Token::new("super-secret-opaque-value");
        let rendered = format!("{token:?}");
        assert_eq!(rendered, "Token(***)");
        assert!(!rendered.contains("super-secret-opaque-value"));
    }

    #[test]
    fn expiry_boundary_is_inclusive_and_none_never_expires() {
        assert!(!session(Some(1_700_000_000_000)).is_expired(1_699_999_999_999));
        assert!(session(Some(1_700_000_000_000)).is_expired(1_700_000_000_000));
        assert!(session(Some(1_700_000_000_000)).is_expired(1_900_000_000_000 + 42));
        assert!(!session(None).is_expired(i64::MAX));
    }

    #[test]
    fn public_accountability_has_no_account() {
        let public = Session::public();
        assert_eq!(public.account, None);
        assert!(!public.is_expired(0));
    }
}
