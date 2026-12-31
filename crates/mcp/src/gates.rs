//! The fork's MCP settings gate, carried as a typed scaffold.
//!
//! The fork's `/mcp` controller reads the settings singleton
//! (`mcp_settings` row: `mcp_enabled`, `mcp_oauth_enabled`,
//! `mcp_allow_deletes`, `mcp_prompts_collection`) and throws
//! `ForbiddenError` "MCP must be enabled" when the flag is off. The
//! settings-table read arrives with the M4 write/auth rung; until then
//! this module carries the same flags as the fork's env surface
//! (`MCP_ENABLED`, `MCP_OAUTH_ENABLED`, `MCP_OAUTH_CIMD_ENABLED` — read
//! at fork boot) plus explicitly-named scaffold envs for the
//! settings-only fields.
//!
//! Directus 12.8.0 defaults: MCP OAuth and CIMD are ON by default
//! (including existing projects, via migration), MCP itself stays
//! opt-in, dynamic client registration stays off, the `system-prompt`
//! tool and its two settings are removed, and OAuth is kept off when
//! `PUBLIC_URL` is not a full URL. Those defaults live here.

use crate::inventory::MCP_ACCESS_SCOPE;

/// The MCP settings the fork's handler consults (env scaffold; the
/// settings-table read is the M4 landing point).
#[derive(Debug, Clone)]
pub struct McpSettings {
    /// `mcp_enabled` — the whole lane refuses when false.
    pub mcp_enabled: bool,
    /// `mcp_oauth_enabled` — the OAuth lane refuses when false.
    /// 12.8.0: on by default; explicit opt-out only.
    pub mcp_oauth_enabled: bool,
    /// `mcp_oauth_cimd_enabled` — clients may identify themselves with
    /// a Client ID Metadata Document URL. 12.8.0: on by default.
    pub mcp_oauth_cimd_enabled: bool,
    /// Dynamic client registration. 12.8.0: off by default (rs scaffold
    /// env `MCP_OAUTH_DCR_ENABLED`; no upstream env name is claimed).
    pub mcp_oauth_dcr_enabled: bool,
    /// `mcp_allow_deletes` — the registry's delete gate flips on this.
    pub allow_deletes: bool,
    /// `mcp_prompts_collection` — `None` keeps `prompts/*` loudly refusing.
    pub prompts_collection: Option<String>,
    /// `PUBLIC_URL` (fork `getMcpUrls`) — the OAuth resource/audience URL.
    pub public_url: String,
}

impl McpSettings {
    /// Read the env scaffold. `MCP_ENABLED` (opt-in, default off),
    /// `MCP_OAUTH_ENABLED` and `MCP_OAUTH_CIMD_ENABLED` (12.8.0:
    /// default on, explicit opt-out) mirror the fork's boot-time env;
    /// `MCP_ALLOW_DELETES` / `MCP_PROMPTS_COLLECTION` /
    /// `MCP_OAUTH_DCR_ENABLED` are the named-seam envs standing in for
    /// the settings row until M4. The removed 12.8.0 system-prompt
    /// settings are not read at all — a stale env cannot resurrect
    /// the tool.
    pub fn from_env() -> Self {
        let enabled = env_flag("MCP_ENABLED");
        let oauth_enabled = env_flag("MCP_OAUTH_ENABLED");
        let allow_deletes = env_flag("MCP_ALLOW_DELETES");
        let prompts_collection = std::env::var("MCP_PROMPTS_COLLECTION")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let system_prompt = std::env::var("MCP_SYSTEM_PROMPT")
            .ok()
            .filter(|value| !value.trim().is_empty());
        // Strict parse (2026-12-19 sweep): absent keeps the fork default
        // (enabled); an explicit true/1/on enables; anything else —
        // including garbage — disables. The previous
        // not-false-means-true read turned a typo into an enabled tool.
        let system_prompt_enabled = match std::env::var("MCP_SYSTEM_PROMPT_ENABLED") {
            Err(_) => true,
            Ok(raw) => matches!(raw.trim(), "true" | "1" | "on"),
        };
        let public_url = std::env::var("PUBLIC_URL").unwrap_or_default().to_owned();
        Self {
            mcp_enabled: env_flag("MCP_ENABLED"),
            mcp_oauth_enabled: env_flag_default_on("MCP_OAUTH_ENABLED"),
            mcp_oauth_cimd_enabled: env_flag_default_on("MCP_OAUTH_CIMD_ENABLED"),
            mcp_oauth_dcr_enabled: env_flag("MCP_OAUTH_DCR_ENABLED"),
            allow_deletes: env_flag("MCP_ALLOW_DELETES"),
            prompts_collection: std::env::var("MCP_PROMPTS_COLLECTION")
                .ok()
                .filter(|value| !value.trim().is_empty()),
            public_url: std::env::var("PUBLIC_URL").unwrap_or_default(),
        }
    }

    /// Whether the OAuth lane is effectively on: MCP opted in, OAuth
    /// not opted out, and `PUBLIC_URL` a full http(s) URL (12.8.0
    /// keeps OAuth off otherwise — an issuer/resource pair derived
    /// from a relative URL would be a confused-deputy shape).
    pub fn oauth_effective(&self) -> bool {
        self.oauth_disabled_reason().is_none()
    }

    /// Why OAuth is off, for operator-facing surfaces; `None` when on.
    pub fn oauth_disabled_reason(&self) -> Option<&'static str> {
        if !self.mcp_enabled {
            Some("MCP is not enabled")
        } else if !self.mcp_oauth_enabled {
            Some("MCP OAuth is disabled")
        } else if !crate::oauth::is_full_http_url(&self.public_url) {
            Some("PUBLIC_URL is not a full URL; MCP OAuth is kept off")
        } else {
            None
        }
    }

    /// The fork's `getMcpUrls()` (`api/src/ai/mcp/utils.ts`): canonical
    /// issuer/resource/metadata URLs derived from `PUBLIC_URL`, trailing
    /// slashes stripped, empty url collapsing to `/`.
    pub fn mcp_urls(&self) -> McpUrls {
        let base = self.public_url.trim_end_matches('/').to_owned();
        if base.is_empty() {
            return McpUrls {
                issuer_url: "/".to_owned(),
                resource_url: "/mcp".to_owned(),
                metadata_url: "/.well-known/oauth-protected-resource/mcp".to_owned(),
            };
        }
        McpUrls {
            issuer_url: base.clone(),
            resource_url: format!("{base}/mcp"),
            metadata_url: format!("{base}/.well-known/oauth-protected-resource/mcp"),
        }
    }
}

/// Canonical MCP URLs (fork `getMcpUrls` shape).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpUrls {
    /// The issuer the metadata advertises.
    pub issuer_url: String,
    /// The MCP resource/audience — `PUBLIC_URL/mcp`.
    pub resource_url: String,
    /// The RFC 9728 protected-resource metadata URL.
    pub metadata_url: String,
}

/// The OAuth accountability shape the M4 login endpoint will resolve. All
/// fields are the fork's OAuth-specific checks (`server.ts handleRequest`);
/// today every accessor reports the loud scaffold valve in
/// [`crate::auth::MCPOauthLane::NotWired`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpOauthClaims {
    /// `mcp:access` scope set carried by the access token.
    pub scopes: Vec<String>,
    /// The JWT `aud` claim (must contain the canonical resource URL).
    pub audience: Vec<String>,
}

impl McpOauthClaims {
    /// The `mcp:access` scope check (fork `oauth.scopes.includes(...)`).
    pub fn has_mcp_access(&self) -> bool {
        self.scopes.iter().any(|scope| scope == MCP_ACCESS_SCOPE)
    }

    /// The audience check (fork `oauth.aud.includes(resourceUrl)`).
    pub fn audience_matches(&self, resource_url: &str) -> bool {
        self.audience.iter().any(|aud| aud == resource_url)
    }
}

/// `toBoolean`-shaped env flag (fork env parsing subset: `true|1|on`).
fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .map(|raw| matches!(raw.trim(), "true" | "1" | "on"))
        .unwrap_or(false)
}

/// Default-on env flag (12.8.0 OAuth/CIMD): absent keeps the default;
/// an explicit `true|1|on` enables; anything else — including
/// garbage — is an opt-out. A typo must never silently keep an auth
/// lane on, and must never silently turn one on either: the only
/// paths to on are absence (the documented default) or an explicit
/// true spelling.
fn env_flag_default_on(name: &str) -> bool {
    match std::env::var(name) {
        Err(_) => true,
        Ok(raw) => matches!(raw.trim(), "true" | "1" | "on"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fork `getMcpUrls` on a populated `PUBLIC_URL`.
    #[test]
    fn mcp_urls_derive_from_public_url() {
        let settings = McpSettings {
            mcp_enabled: true,
            mcp_oauth_enabled: false,
            mcp_oauth_cimd_enabled: true,
            mcp_oauth_dcr_enabled: false,
            allow_deletes: false,
            prompts_collection: None,
            public_url: "https://api.example.com/".to_owned(),
        };
        let urls = settings.mcp_urls();
        assert_eq!(urls.issuer_url, "https://api.example.com");
        assert_eq!(urls.resource_url, "https://api.example.com/mcp");
        assert_eq!(
            urls.metadata_url,
            "https://api.example.com/.well-known/oauth-protected-resource/mcp"
        );
    }

    /// Fork `getMcpUrls` with an empty `PUBLIC_URL` collapses to `/`.
    #[test]
    fn mcp_urls_collapse_to_root_when_public_url_is_empty() {
        let settings = McpSettings {
            mcp_enabled: true,
            mcp_oauth_enabled: false,
            mcp_oauth_cimd_enabled: true,
            mcp_oauth_dcr_enabled: false,
            allow_deletes: false,
            prompts_collection: None,
            public_url: String::new(),
        };
        let urls = settings.mcp_urls();
        assert_eq!(urls.resource_url, "/mcp");
        assert_eq!(
            urls.metadata_url,
            "/.well-known/oauth-protected-resource/mcp"
        );
    }

    /// The scope/audience checks are the fork's OAuth gate logic.
    #[test]
    fn oauth_scope_and_audience_checks_mirror_the_fork() {
        let claims = McpOauthClaims {
            scopes: vec!["openid".to_owned(), "mcp:access".to_owned()],
            audience: vec!["https://api.example.com/mcp".to_owned()],
        };
        assert!(claims.has_mcp_access());
        assert!(claims.audience_matches("https://api.example.com/mcp"));
        assert!(!claims.audience_matches("https://api.example.com/other"));

        let no_scope = McpOauthClaims {
            scopes: vec!["openid".to_owned()],
            audience: claims.audience.clone(),
        };
        assert!(!no_scope.has_mcp_access());
    }
}
