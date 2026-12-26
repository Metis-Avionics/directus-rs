//! MCP OAuth discovery + Client ID Metadata Document (CIMD) valves
//! (Directus 12.8.0 delta, original implementation).
//!
//! 12.8.0 turns MCP OAuth and CIMD on by default (MCP itself stays
//! opt-in, dynamic client registration stays off) and keeps OAuth off
//! when `PUBLIC_URL` is not a full URL. This module carries the
//! bounded, safely-buildable slice of that delta:
//!
//! * RFC 9728 protected-resource metadata and RFC 8414
//!   authorization-server metadata, served only when the lane is
//!   effectively on (see [`crate::gates::McpSettings::oauth_effective`]);
//! * pure CIMD validation: a `client_id` that is an https metadata URL
//!   plus the fetched document's shape, checked fail-closed. Fetching
//!   the document (SSRF surface: redirects, private addresses, size and
//!   time caps) is NOT wired here — [`fetch_cimd_document`] is a loud
//!   valve, never a silent accept;
//! * the authorize/token/register endpoints are fail-closed valves in
//!   the router (typed refusal), so discovery never advertises a flow
//!   this build cannot complete honestly. Full OAuth (consent, code
//!   issuance, token minting) remains the M4 login-endpoint rung.

use serde_json::{Value, json};

use crate::gates::McpSettings;
use crate::inventory::MCP_ACCESS_SCOPE;

/// RFC 9728 protected-resource metadata for the `/mcp` resource.
/// `None` when OAuth is not effectively on — discovery must not
/// advertise a lane that will refuse every client.
pub fn protected_resource_metadata(settings: &McpSettings) -> Option<Value> {
    if !settings.oauth_effective() {
        return None;
    }
    let urls = settings.mcp_urls();
    Some(json!({
        "resource": urls.resource_url,
        "authorization_servers": [urls.issuer_url],
        "scopes_supported": [MCP_ACCESS_SCOPE],
        "bearer_methods_supported": ["header"],
    }))
}

/// RFC 8414 authorization-server metadata. The authorize/token
/// endpoints named here are the router's fail-closed valves until the
/// M4 login rung lands; `registration_endpoint` is advertised only
/// when dynamic client registration is explicitly enabled (12.8.0
/// keeps it off by default), and CIMD support mirrors its own flag.
pub fn authorization_server_metadata(settings: &McpSettings) -> Option<Value> {
    if !settings.oauth_effective() {
        return None;
    }
    let urls = settings.mcp_urls();
    let base = urls.issuer_url.trim_end_matches('/');
    let mut metadata = json!({
        "issuer": urls.issuer_url,
        "authorization_endpoint": format!("{base}/mcp-oauth/authorize"),
        "token_endpoint": format!("{base}/mcp-oauth/token"),
        "scopes_supported": [MCP_ACCESS_SCOPE],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "client_id_metadata_document_supported": settings.mcp_oauth_cimd_enabled,
    });
    if settings.mcp_oauth_dcr_enabled {
        metadata["registration_endpoint"] = json!(format!("{base}/mcp-oauth/register"));
    }
    Some(metadata)
}

/// Why a CIMD `client_id` / metadata document refused. Every variant is
/// a refusal: CIMD is an unauthenticated client-identity claim, so any
/// doubt closes the lane for that client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CimdError {
    /// CIMD is disabled in settings.
    Disabled,
    /// `client_id` is not an https URL with a host and a path.
    InvalidClientId,
    /// `client_id` carries userinfo or a fragment (never legitimate in
    /// a metadata URL; both are confusion/SSRF bait).
    ClientIdHasUserinfoOrFragment,
    /// The document is not a JSON object, or its `client_id` does not
    /// exactly match the URL it was fetched from.
    DocumentClientIdMismatch,
    /// `redirect_uris` missing/empty, or an entry is not https (http
    /// is accepted only for loopback, per OAuth native-app practice).
    InvalidRedirectUris,
    /// `grant_types` / `response_types` ask for anything beyond the
    /// authorization-code flow this lane will ever serve.
    UnsupportedGrantOrResponseType,
    /// `token_endpoint_auth_method` asks for a shared secret — CIMD
    /// clients are public clients; secrets cannot ride a public URL.
    UnsupportedTokenAuthMethod,
    /// Fetching the metadata document is not wired in this build.
    FetchNotWired,
}

impl std::fmt::Display for CimdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::Disabled => "CIMD is disabled",
            Self::InvalidClientId => "client_id is not an https metadata URL",
            Self::ClientIdHasUserinfoOrFragment => {
                "client_id must not carry userinfo or a fragment"
            }
            Self::DocumentClientIdMismatch => "metadata document client_id does not match its URL",
            Self::InvalidRedirectUris => "metadata document redirect_uris are invalid",
            Self::UnsupportedGrantOrResponseType => {
                "metadata document asks for an unsupported grant/response type"
            }
            Self::UnsupportedTokenAuthMethod => {
                "metadata document asks for an unsupported token auth method"
            }
            Self::FetchNotWired => "CIMD document fetching is not wired in this build",
        };
        f.write_str(message)
    }
}

impl std::error::Error for CimdError {}

/// Split an absolute URL into (scheme, authority, path) without a URL
/// crate: enough for the fail-closed shape checks here. Query and
/// fragment are returned separately so callers can refuse them.
fn split_url(url: &str) -> Option<(&str, &str, &str, bool)> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let (authority, tail) = match rest.find(['/', '?', '#']) {
        Some(index) => rest.split_at(index),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.chars().any(char::is_whitespace) {
        return None;
    }
    let has_fragment = tail.contains('#');
    let path = tail.split(['?', '#']).next().unwrap_or_default();
    Some((scheme, authority, path, has_fragment))
}

/// Host part of an authority (`host`, `host:port`, `[v6]:port`).
fn host_of(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or_default();
    }
    authority.split(':').next().unwrap_or_default()
}

/// Whether `url` is a full http(s) URL with a host (the 12.8.0
/// `PUBLIC_URL` rule: OAuth stays off without one).
pub fn is_full_http_url(url: &str) -> bool {
    match split_url(url.trim()) {
        Some((scheme, authority, _, _)) => {
            (scheme == "http" || scheme == "https")
                && !authority.contains('@')
                && !host_of(authority).is_empty()
        }
        None => false,
    }
}

/// Validate a CIMD `client_id`: it must be the https URL of the
/// client's metadata document (host + non-root path, no userinfo, no
/// fragment). Pure shape check — no network.
pub fn validate_cimd_client_id(settings: &McpSettings, client_id: &str) -> Result<(), CimdError> {
    if !settings.mcp_oauth_cimd_enabled {
        return Err(CimdError::Disabled);
    }
    let (scheme, authority, path, has_fragment) =
        split_url(client_id).ok_or(CimdError::InvalidClientId)?;
    if authority.contains('@') || has_fragment {
        return Err(CimdError::ClientIdHasUserinfoOrFragment);
    }
    if scheme != "https" || path.len() < 2 {
        return Err(CimdError::InvalidClientId);
    }
    Ok(())
}

/// Validate a fetched CIMD metadata document against the `client_id`
/// URL it came from. Fail-closed on every field this lane relies on;
/// unknown extra fields are ignored (metadata documents may carry
/// more than we consume).
pub fn validate_cimd_document(client_id: &str, document: &Value) -> Result<(), CimdError> {
    let Some(map) = document.as_object() else {
        return Err(CimdError::DocumentClientIdMismatch);
    };
    if map.get("client_id").and_then(Value::as_str) != Some(client_id) {
        return Err(CimdError::DocumentClientIdMismatch);
    }
    let redirects = map
        .get("redirect_uris")
        .and_then(Value::as_array)
        .filter(|uris| !uris.is_empty())
        .ok_or(CimdError::InvalidRedirectUris)?;
    for uri in redirects {
        let Some(uri) = uri.as_str() else {
            return Err(CimdError::InvalidRedirectUris);
        };
        let Some((scheme, authority, _, has_fragment)) = split_url(uri) else {
            return Err(CimdError::InvalidRedirectUris);
        };
        let host = host_of(authority);
        let loopback = matches!(host, "localhost" | "127.0.0.1" | "::1");
        if has_fragment
            || authority.contains('@')
            || !(scheme == "https" || (scheme == "http" && loopback))
        {
            return Err(CimdError::InvalidRedirectUris);
        }
    }
    if let Some(grants) = map.get("grant_types") {
        let Some(grants) = grants.as_array() else {
            return Err(CimdError::UnsupportedGrantOrResponseType);
        };
        if grants
            .iter()
            .any(|grant| !matches!(grant.as_str(), Some("authorization_code" | "refresh_token")))
        {
            return Err(CimdError::UnsupportedGrantOrResponseType);
        }
    }
    if let Some(responses) = map.get("response_types") {
        let Some(responses) = responses.as_array() else {
            return Err(CimdError::UnsupportedGrantOrResponseType);
        };
        if responses
            .iter()
            .any(|response| response.as_str() != Some("code"))
        {
            return Err(CimdError::UnsupportedGrantOrResponseType);
        }
    }
    if let Some(method) = map.get("token_endpoint_auth_method")
        && !matches!(method.as_str(), Some("none" | "private_key_jwt"))
    {
        return Err(CimdError::UnsupportedTokenAuthMethod);
    }
    Ok(())
}

/// Fetching a CIMD document over the network is deliberately not wired
/// in this build: it is an SSRF surface (redirects, private/loopback
/// targets, DNS rebinding, size/time caps) that needs its own rung.
/// Until then every CIMD client refuses loud here, after the pure
/// shape checks pass — never a silent accept.
pub fn fetch_cimd_document(settings: &McpSettings, client_id: &str) -> Result<Value, CimdError> {
    validate_cimd_client_id(settings, client_id)?;
    Err(CimdError::FetchNotWired)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> McpSettings {
        McpSettings {
            mcp_enabled: true,
            mcp_oauth_enabled: true,
            mcp_oauth_cimd_enabled: true,
            mcp_oauth_dcr_enabled: false,
            allow_deletes: false,
            prompts_collection: None,
            public_url: "https://api.example.com".to_owned(),
        }
    }

    #[test]
    fn discovery_only_when_oauth_effective() {
        let on = settings();
        let resource = protected_resource_metadata(&on).expect("metadata");
        assert_eq!(resource["resource"], "https://api.example.com/mcp");
        assert_eq!(resource["scopes_supported"][0], "mcp:access");
        let server = authorization_server_metadata(&on).expect("metadata");
        assert_eq!(server["issuer"], "https://api.example.com");
        assert_eq!(server["client_id_metadata_document_supported"], true);
        // DCR off by default: no registration endpoint advertised.
        assert!(server.get("registration_endpoint").is_none());

        // MCP itself opt-in: lane off → no discovery, whatever OAuth says.
        let mut off = settings();
        off.mcp_enabled = false;
        assert!(protected_resource_metadata(&off).is_none());
        assert!(authorization_server_metadata(&off).is_none());

        // 12.8.0 PUBLIC_URL rule: not a full URL → OAuth kept off.
        for bad in ["", "api.example.com", "/relative", "ftp://api.example.com"] {
            let mut s = settings();
            s.public_url = bad.to_owned();
            assert!(!s.oauth_effective(), "{bad:?}");
            assert!(protected_resource_metadata(&s).is_none(), "{bad:?}");
            assert!(s.oauth_disabled_reason().is_some(), "{bad:?}");
        }

        // Explicit OAuth off → no discovery.
        let mut s = settings();
        s.mcp_oauth_enabled = false;
        assert!(protected_resource_metadata(&s).is_none());
    }

    #[test]
    fn cimd_client_id_shape_fail_closed() {
        let s = settings();
        assert!(
            validate_cimd_client_id(&s, "https://client.example.com/oauth/client.json").is_ok()
        );
        for bad in [
            "http://client.example.com/client.json",
            "https://client.example.com",
            "https://client.example.com/",
            "not-a-url",
            "",
        ] {
            assert_eq!(
                validate_cimd_client_id(&s, bad),
                Err(CimdError::InvalidClientId),
                "{bad}"
            );
        }
        for bad in [
            "https://user@client.example.com/client.json",
            "https://client.example.com/client.json#frag",
        ] {
            assert_eq!(
                validate_cimd_client_id(&s, bad),
                Err(CimdError::ClientIdHasUserinfoOrFragment),
                "{bad}"
            );
        }
        let mut off = settings();
        off.mcp_oauth_cimd_enabled = false;
        assert_eq!(
            validate_cimd_client_id(&off, "https://client.example.com/client.json"),
            Err(CimdError::Disabled)
        );
        // Fetch valve: shape-valid still refuses loud, never accepts.
        assert_eq!(
            fetch_cimd_document(&s, "https://client.example.com/client.json"),
            Err(CimdError::FetchNotWired)
        );
    }

    #[test]
    fn cimd_document_validation_fail_closed() {
        let id = "https://client.example.com/client.json";
        let good = json!({
            "client_id": id,
            "redirect_uris": ["https://client.example.com/callback", "http://localhost:8765/cb"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        });
        assert!(validate_cimd_document(id, &good).is_ok());
        for (doc, err) in [
            (
                json!({"client_id": "https://other.example.com/x.json", "redirect_uris": ["https://a.example.com/cb"]}),
                CimdError::DocumentClientIdMismatch,
            ),
            (json!({"client_id": id}), CimdError::InvalidRedirectUris),
            (
                json!({"client_id": id, "redirect_uris": []}),
                CimdError::InvalidRedirectUris,
            ),
            (
                json!({"client_id": id, "redirect_uris": ["http://evil.example.com/cb"]}),
                CimdError::InvalidRedirectUris,
            ),
            (
                json!({"client_id": id, "redirect_uris": ["https://a.example.com/cb#frag"]}),
                CimdError::InvalidRedirectUris,
            ),
            (
                json!({"client_id": id, "redirect_uris": ["https://a.example.com/cb"], "grant_types": ["client_credentials"]}),
                CimdError::UnsupportedGrantOrResponseType,
            ),
            (
                json!({"client_id": id, "redirect_uris": ["https://a.example.com/cb"], "response_types": ["token"]}),
                CimdError::UnsupportedGrantOrResponseType,
            ),
            (
                json!({"client_id": id, "redirect_uris": ["https://a.example.com/cb"], "token_endpoint_auth_method": "client_secret_basic"}),
                CimdError::UnsupportedTokenAuthMethod,
            ),
        ] {
            assert_eq!(validate_cimd_document(id, &doc), Err(err), "{doc}");
        }
    }
}
