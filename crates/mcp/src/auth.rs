//! The MCP transport's auth seam — the fork's `handleRequest` auth block
//! (`api/src/ai/mcp/server.ts`) plus its ` authenticate` upstream.
//!
//! Static-token lane exists today: the same `getAccountabilityForToken`
//! port the api's auth layer runs (`directus_auth::verify_token`). The
//! OAuth lane is a typed scaffold seam — the scope/audience/transport
//! decision logic mirrors the fork, but claim resolution (MCP OAuth
//! clients, RFC 8414/9728 metadata, login endpoint) lands with the M4 auth
//! rung and reports the loud valve until then.
//!
//! Token extraction note: the fork's `extract-token.ts` (RFC 6750
//! multi-method rule) is currently ported in two places (api state, here)
//! pending the M4 rung unifying it in `directus-auth` — recorded in
//! CONTRACT.toml deviations; the M4 wave must flip this module to the
//! single authority.

use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use directus_core::envelope::ErrorEnvelope;
use directus_core::error::DirectusError;
use directus_db::Db;
use directus_permissions::Accountability;

use crate::gates::{McpOauthClaims, McpSettings};

/// Header names the 401/403 auth-failure responses carry (fork sets both).
pub const WWW_AUTHENTICATE: HeaderName = HeaderName::from_static("www-authenticate");
/// The fork's `Access-Control-Expose-Headers` disclosure on the challenge.
pub const EXPOSE_HEADERS: HeaderName = HeaderName::from_static("access-control-expose-headers");

/// Static-token resolution inputs shared by the transport middleware.
#[derive(Clone)]
pub struct AuthDeps {
    /// The database handle session/static tokens resolve against.
    pub db: Db,
    /// `SECRET` — the fork's access-token signing key.
    pub secret: String,
}

impl std::fmt::Debug for AuthDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Tokens ride a redacted Debug (crates/auth convention); the secret
        // must never render.
        f.debug_struct("AuthDeps").finish_non_exhaustive()
    }
}

/// The OAuth lane state. `NotWired` is the M4 valve: typed, loud, never a
/// fake pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MCPOauthLane {
    /// No OAuth accountability reached the lane (`accountability.oauth` unset).
    Off,
    /// The OAuth lane is scaffold-not-wired: transport/scope/audience checks
    /// refuse loudly until the M4 login endpoint lands claim resolution.
    NotWired,
    /// Resolved claims (the M4 seam — tests drive this arm).
    Claims(McpOauthClaims),
}

impl MCPOauthLane {
    /// Whether the request rides OAuth accountability at all.
    pub fn is_oauth(&self) -> bool {
        matches!(self, Self::NotWired | Self::Claims(_))
    }
}

/// Verify an access token and resolve the caller's accountability — the
/// fork's `authenticate` middleware as it applies to `/mcp` (the MCP lane
/// sits behind `app.use(authenticate)` like every other route).
pub async fn accountability_for_token(
    deps: &AuthDeps,
    token: Option<&str>,
    now_unix_ms: i64,
    ip: &str,
) -> Result<Accountability, DirectusError> {
    let identity =
        directus_auth::verify_token(&deps.db, token, &deps.secret, now_unix_ms, ip).await?;
    Ok(Accountability::from_identity(
        identity.user,
        identity.role,
        identity.roles,
        identity.admin,
        identity.app,
        identity.session,
        identity.share,
        ip,
    ))
}

/// The fork's `buildMcpWWWAuthenticateHeader` (RFC 9728 attribute shape).
/// Error codes are the fork's OAuth error vocabulary (`invalid_request`,
/// `insufficient_scope`, `invalid_token`).
pub fn build_www_authenticate(metadata_url: &str, error: Option<&str>) -> String {
    let mut header = format!(
        "Bearer resource_metadata=\"{metadata_url}\", scope=\"{}\"",
        crate::inventory::MCP_ACCESS_SCOPE
    );
    if let Some(error) = error {
        header.push_str(&format!(", error=\"{error}\""));
    }
    header
}

/// The `401`/`403` auth-failure response the fork sends (`sendUnauthorized`):
/// empty body, `WWW-Authenticate` + exposed-header disclosure.
pub fn unauthorized_response(settings: &McpSettings, error: Option<&str>, status: u16) -> Response {
    let metadata_url = settings.mcp_urls().metadata_url;
    let mut response = (
        StatusCode::from_u16(status).unwrap_or(StatusCode::UNAUTHORIZED),
        Body::empty(),
    )
        .into_response();
    if let Ok(value) = HeaderValue::from_str(&build_www_authenticate(&metadata_url, error)) {
        response.headers_mut().insert(WWW_AUTHENTICATE, value);
    }
    response
        .headers_mut()
        .insert(EXPOSE_HEADERS, HeaderValue::from_static("WWW-Authenticate"));
    response
}

/// The fork's `ForbiddenError { reason: "MCP must be enabled" }` wire shape.
pub fn settings_disabled_response() -> Response {
    forbidden_response("MCP must be enabled")
}

/// The fork's `ForbiddenError { reason: "MCP OAuth must be enabled" }` wire
/// shape (`req.accountability?.oauth && (env.MCP_OAUTH_ENABLED !== true ||
/// mcp_oauth_enabled !== true)` — the controller's OAuth flag gate).
pub fn oauth_disabled_response() -> Response {
    forbidden_response("MCP OAuth must be enabled")
}

fn forbidden_response(reason: &str) -> Response {
    let error = DirectusError::Forbidden {
        reason: Some(reason.to_owned()),
    };
    let status = StatusCode::from_u16(error.status()).unwrap_or(StatusCode::FORBIDDEN);
    (status, axum::Json(ErrorEnvelope::single(&error))).into_response()
}

/// The pre-protocol authorization gate — the fork's controller + `handleRequest`
/// auth block, in the fork's order:
///
/// 1. `mcp_enabled` settings gate → `403 FORBIDDEN `("MCP must be enabled")
///    envelope;
/// 2. unauthenticated (no user, no role, not admin) → `401` + `WWW-Auth…`;
/// 3. OAuth lane with `mcp_oauth_enabled` off → `403 FORBIDDEN`
///    ("MCP OAuth must be enabled") envelope;
/// 4. OAuth lane: header-only transport → `401 invalid_request`,
///    scope `mcp:access` → `403 insufficient_scope`, audience → `401
///    invalid_token`.
pub enum GateDecision {
    /// Let the request through to the protocol handler.
    Admit,
    /// Refuse with the fork's exact response bytes.
    Refuse(Response),
}

const FORBIDDEN_STATUS: u16 = 403;
const UNAUTHORIZED_STATUS: u16 = 401;

impl GateDecision {
    /// Evaluate the gate for one resolved accountability + OAuth lane.
    pub fn evaluate(
        settings: &McpSettings,
        accountability: &Accountability,
        oauth: &MCPOauthLane,
        token_from_header_only: bool,
    ) -> Self {
        if !settings.mcp_enabled {
            return Self::Refuse(settings_disabled_response());
        }

        let unauthenticated =
            accountability.user.is_none() && accountability.role.is_none() && !accountability.admin;
        if unauthenticated {
            return Self::Refuse(unauthorized_response(settings, None, UNAUTHORIZED_STATUS));
        }

        if oauth.is_oauth() {
            if !settings.oauth_effective() {
                return Self::Refuse(oauth_disabled_response());
            }
            if !token_from_header_only {
                return Self::Refuse(unauthorized_response(
                    settings,
                    Some("invalid_request"),
                    UNAUTHORIZED_STATUS,
                ));
            }
            match oauth {
                MCPOauthLane::Claims(claims) => {
                    if !claims.has_mcp_access() {
                        return Self::Refuse(unauthorized_response(
                            settings,
                            Some("insufficient_scope"),
                            FORBIDDEN_STATUS,
                        ));
                    }
                    if !claims.audience_matches(&settings.mcp_urls().resource_url) {
                        return Self::Refuse(unauthorized_response(
                            settings,
                            Some("invalid_token"),
                            UNAUTHORIZED_STATUS,
                        ));
                    }
                }
                // The M4 seam refuses loud even for a scoped client: no
                // claim resolution happened, so nothing may be admitted.
                MCPOauthLane::NotWired => {
                    return Self::Refuse(unauthorized_response(
                        settings,
                        Some("invalid_token"),
                        UNAUTHORIZED_STATUS,
                    ));
                }
                MCPOauthLane::Off => {}
            }
        }

        Self::Admit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(oauth: bool) -> McpSettings {
        McpSettings {
            mcp_enabled: true,
            mcp_oauth_enabled: oauth,
            allow_deletes: false,
            prompts_collection: None,
            mcp_oauth_cimd_enabled: true,
            mcp_oauth_dcr_enabled: false,
            public_url: "https://api.example.com".to_owned(),
        }
    }

    /// The WWW-Authenticate header is the fork's RFC 9728 construction.
    #[test]
    fn www_authenticate_matches_fork_header() {
        assert_eq!(
            build_www_authenticate(
                "https://api.example.com/.well-known/oauth-protected-resource/mcp",
                None
            ),
            "Bearer resource_metadata=\"https://api.example.com/.well-known/oauth-protected-resource/mcp\", scope=\"mcp:access\""
        );
        assert_eq!(
            build_www_authenticate(
                "/.well-known/oauth-protected-resource/mcp",
                Some("insufficient_scope")
            ),
            "Bearer resource_metadata=\"/.well-known/oauth-protected-resource/mcp\", scope=\"mcp:access\", error=\"insufficient_scope\""
        );
    }

    /// Anonymous → 401 with the WWW-Authenticate + expose headers (fork's
    /// unauthenticated branch).
    #[test]
    fn anonymous_requests_refuse_with_401_bearer_challenge() {
        let decision = GateDecision::evaluate(
            &settings(false),
            &Accountability::public("127.0.0.1"),
            &MCPOauthLane::Off,
            true,
        );
        let GateDecision::Refuse(response) = decision else {
            panic!("anonymous must refuse");
        };
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let headers = response.headers();
        assert_eq!(
            headers.get(WWW_AUTHENTICATE).map(|v| v.to_str().unwrap()),
            Some(
                build_www_authenticate(
                    "https://api.example.com/.well-known/oauth-protected-resource/mcp",
                    None
                )
                .as_str()
            )
        );
        assert_eq!(
            headers.get(EXPOSE_HEADERS).map(|v| v.to_str().unwrap()),
            Some("WWW-Authenticate")
        );
    }

    /// Non-OAuth lane with an authenticated caller admits through; a
    /// disabled settings flag refuses with the fork's 403 envelope bytes.
    #[test]
    fn authenticated_static_lane_admits_and_disabled_settings_refuses() {
        let admin = Accountability::from_identity(
            Some("u1".to_owned()),
            None,
            Vec::new(),
            true,
            true,
            None,
            None,
            "127.0.0.1",
        );
        assert!(matches!(
            GateDecision::evaluate(&settings(false), &admin, &MCPOauthLane::Off, true),
            GateDecision::Admit
        ));

        let mut disabled = settings(false);
        disabled.mcp_enabled = false;
        let GateDecision::Refuse(response) =
            GateDecision::evaluate(&disabled, &admin, &MCPOauthLane::Off, true)
        else {
            panic!("disabled settings must refuse");
        };
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    /// OAuth lane ordering: transport (401 invalid_request) → scope
    /// (403 insufficient_scope) → audience (401 invalid_token).
    #[test]
    fn oauth_lane_refusals_follow_the_fork_order_and_codes() {
        let admin = Accountability::from_identity(
            Some("u1".to_owned()),
            None,
            Vec::new(),
            true,
            true,
            None,
            None,
            "127.0.0.1",
        );
        let scoped = crate::gates::McpOauthClaims {
            scopes: vec![crate::inventory::MCP_ACCESS_SCOPE.to_owned()],
            audience: vec!["https://api.example.com/mcp".to_owned()],
        };
        let code = |response: Response| {
            response
                .headers()
                .get(WWW_AUTHENTICATE)
                .map(|v| v.to_str().unwrap().to_owned())
                .expect("challenge present")
        };

        let refused =
            match GateDecision::evaluate(&settings(true), &admin, &MCPOauthLane::NotWired, false) {
                GateDecision::Refuse(response) => response,
                GateDecision::Admit => panic!("cookie/query transport must refuse"),
            };
        assert!(code(refused).contains("error=\"invalid_request\""));

        let refused = match GateDecision::evaluate(
            &settings(false),
            &admin,
            &MCPOauthLane::Claims(scoped.clone()),
            true,
        ) {
            GateDecision::Refuse(response) => response,
            GateDecision::Admit => panic!("oauth accountability requires mcp_oauth_enabled"),
        };
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);

        let unscoped = crate::gates::McpOauthClaims {
            scopes: vec!["openid".to_owned()],
            audience: scoped.audience.clone(),
        };
        let refused = match GateDecision::evaluate(
            &settings(true),
            &admin,
            &MCPOauthLane::Claims(unscoped),
            true,
        ) {
            GateDecision::Refuse(response) => response,
            GateDecision::Admit => panic!("missing mcp:access scope must refuse"),
        };
        assert!(code(refused).contains("error=\"insufficient_scope\""));
    }
}
