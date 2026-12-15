//! The auth contract: credentials ride the environment (names only) — no
//! secrets in code.
//!
//! Fork anchor: the production path stores provider credentials encrypted in
//! `directus_deployments.credentials` (`services/deployment.ts:72-82`) and the
//! service layer decrypts before constructing a driver. That decrypt stays in
//! the api layer ([`crate::registry::get_deployment_driver`] takes the parsed
//! JSON columns); this module adds the bootstrap/dev loader the env contract
//! fixes: `DEPLOY_{NETLIFY|VERCEL}_ACCESS_TOKEN` plus per-provider scope
//! options. A named env source without a token is a loud
//! [`DeployError::MissingEnvAuth`], never an empty-string token.

use std::sync::Arc;

use serde_json::Value;

use crate::error::DeployError;
use crate::runtime::DeployRuntime;
use crate::types::ProviderType;

/// Netlify access token env name.
pub const ENV_NETLIFY_ACCESS_TOKEN: &str = "DEPLOY_NETLIFY_ACCESS_TOKEN";
/// Netlify account slug env name (scope option).
pub const ENV_NETLIFY_ACCOUNT_SLUG: &str = "DEPLOY_NETLIFY_ACCOUNT_SLUG";
/// Vercel access token env name.
pub const ENV_VERCEL_ACCESS_TOKEN: &str = "DEPLOY_VERCEL_ACCESS_TOKEN";
/// Vercel team id env name (scope option).
pub const ENV_VERCEL_TEAM_ID: &str = "DEPLOY_VERCEL_TEAM_ID";

/// Netlify credentials (fork `NetlifyCredentials`, `netlify.ts:21-23`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NetlifyCredentials {
    /// The token the SDK rides as `Authorization: Bearer {access_token}`.
    pub access_token: String,
}

/// Vercel credentials (fork `VercelCredentials`, `vercel.ts:19-21`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VercelCredentials {
    /// The token the driver rides as `Authorization: Bearer {access_token}`.
    pub access_token: String,
}

/// Netlify scope options (fork `NetlifyOptions`, `netlify.ts:25-27`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetlifyOptions {
    /// Restr `listSites` to one account (`listSitesForAccount`).
    pub account_slug: Option<String>,
}

/// Vercel scope options (fork `VercelOptions`, `vercel.ts:23-25`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VercelOptions {
    /// Restrict all API calls to one team (`teamId` query param).
    pub team_id: Option<String>,
}

/// Per-provider credentials, keyed exactly as the fork's driver constructors
/// take them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverCredentials {
    /// Netlify.
    Netlify(NetlifyCredentials),
    /// Vercel.
    Vercel(VercelCredentials),
}

/// Per-provider scope options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverOptions {
    /// Netlify.
    Netlify(NetlifyOptions),
    /// Vercel.
    Vercel(VercelOptions),
}

/// Parse the two JSON columns (`directus_deployments.credentials/options`)
/// into the typed per-provider pairs. Deviation D1: a malformed row is a
/// named construction error — the fork would build the driver and throw at
/// call time, ours refuse to hand out a driver that would fire a malformed
/// request.
///
/// # Errors
/// [`DeployError::InvalidConfig`] for missing non-string `access_token` or a
/// non-string scope option.
pub fn parse_provider_columns(
    provider: ProviderType,
    credentials: &Value,
    options: &Value,
) -> Result<(DriverCredentials, DriverOptions), DeployError> {
    let token = credentials.get("access_token");

    let access_token = match token {
        Some(Value::String(s)) => s.clone(),
        _ => {
            return Err(DeployError::InvalidConfig {
                reason: format!(
                    "credentials.access_token (string) is required for {} (fork types: {}/deployment.ts)",
                    provider.as_str(),
                    "netlify.ts:21 / vercel.ts:20",
                ),
            });
        }
    };

    let bad_option = |reason: String| DeployError::InvalidConfig { reason };

    match provider {
        ProviderType::Netlify => {
            let account_slug = match options.get("account_slug") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.clone()),
                Some(other) => {
                    return Err(bad_option(format!(
                        "options.account_slug must be a string, got {other}"
                    )));
                }
            };

            Ok((
                DriverCredentials::Netlify(NetlifyCredentials { access_token }),
                DriverOptions::Netlify(NetlifyOptions { account_slug }),
            ))
        }
        ProviderType::Vercel => {
            let team_id = match options.get("team_id") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.clone()),
                Some(other) => {
                    return Err(bad_option(format!(
                        "options.team_id must be a string, got {other}"
                    )));
                }
            };

            Ok((
                DriverCredentials::Vercel(VercelCredentials { access_token }),
                DriverOptions::Vercel(VercelOptions { team_id }),
            ))
        }
    }
}

/// The env-loaded credential sources. Construction never fails and never
/// embeds values — `credentials_for` is where a missing token becomes loud.
#[derive(Debug, Clone, Default)]
pub struct DeployCredentialSources {
    netlify_token: Option<String>,
    netlify_slug: Option<String>,
    vercel_token: Option<String>,
    vercel_team: Option<String>,
}

impl DeployCredentialSources {
    /// Read the env contract through an injected lookup (std-env-backed
    /// [`DeployCredentialSources::from_env`], closure-backed for tests).
    #[must_use]
    pub fn from_lookup(get: &dyn Fn(&str) -> Option<String>) -> Self {
        Self {
            netlify_token: get(ENV_NETLIFY_ACCESS_TOKEN),
            netlify_slug: get(ENV_NETLIFY_ACCOUNT_SLUG),
            vercel_token: get(ENV_VERCEL_ACCESS_TOKEN),
            vercel_team: get(ENV_VERCEL_TEAM_ID),
        }
    }

    /// Read the env contract from the process environment.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_lookup(&|name| std::env::var(name).ok().filter(|v| !v.is_empty()))
    }

    /// Typed credentials for a provider, or the loud env-contract error.
    ///
    /// # Errors
    /// [`DeployError::MissingEnvAuth`] when the provider's token env is
    /// unset/empty.
    pub fn credentials_for(
        &self,
        provider: ProviderType,
    ) -> Result<(DriverCredentials, DriverOptions), DeployError> {
        match provider {
            ProviderType::Netlify => {
                let access_token =
                    self.netlify_token
                        .clone()
                        .ok_or(DeployError::MissingEnvAuth {
                            variable: ENV_NETLIFY_ACCESS_TOKEN.into(),
                        })?;

                Ok((
                    DriverCredentials::Netlify(NetlifyCredentials { access_token }),
                    DriverOptions::Netlify(NetlifyOptions {
                        account_slug: self.netlify_slug.clone(),
                    }),
                ))
            }
            ProviderType::Vercel => {
                let access_token =
                    self.vercel_token
                        .clone()
                        .ok_or(DeployError::MissingEnvAuth {
                            variable: ENV_VERCEL_ACCESS_TOKEN.into(),
                        })?;

                Ok((
                    DriverCredentials::Vercel(VercelCredentials { access_token }),
                    DriverOptions::Vercel(VercelOptions {
                        team_id: self.vercel_team.clone(),
                    }),
                ))
            }
        }
    }
}

/// Assemble a provider from the env contract + runtime (typed construction,
/// no JSON round-trip).
///
/// # Errors
/// Propagated from [`DeployCredentialSources::credentials_for`].
pub fn get_driver_from_env(
    provider: ProviderType,
    sources: &DeployCredentialSources,
    runtime: Arc<DeployRuntime>,
) -> Result<Box<dyn crate::driver::DeployDriver>, DeployError> {
    let (credentials, options) = sources.credentials_for(provider)?;

    match (provider, credentials, options) {
        (ProviderType::Vercel, DriverCredentials::Vercel(cred), DriverOptions::Vercel(opts)) => Ok(
            Box::new(crate::vercel::VercelDriver::new(cred, opts, runtime)),
        ),
        (ProviderType::Netlify, DriverCredentials::Netlify(cred), DriverOptions::Netlify(opts)) => {
            Ok(Box::new(crate::netlify::NetlifyDriver::new(
                cred, opts, runtime,
            )))
        }
        (provider, ..) => Err(DeployError::InvalidConfig {
            reason: format!(
                "unreachable credential/provider pairing for {}",
                provider.as_str()
            ),
        }),
    }
}
