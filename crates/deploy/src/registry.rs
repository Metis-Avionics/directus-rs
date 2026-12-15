//! The driver registry — the fork's `api/src/deployment.ts` (95 LOC):
//! `getDeploymentDriver` + `getSupportedProviderTypes`, with the JSON columns
//! the fork's service layer reads parsed into typed credentials (deviation
//! D1: validation at construction) and the verbatim unsupported-provider
//! message on `ProviderType::from_str`.

use std::sync::Arc;

use serde_json::Value;

use crate::driver::DeployDriver;
use crate::env::DriverCredentials;
use crate::env::DriverOptions;
use crate::env::parse_provider_columns;
use crate::error::DeployError;
use crate::netlify::NetlifyDriver;
use crate::runtime::DeployRuntime;
use crate::types::ProviderType;
use crate::vercel::VercelDriver;

/// All supported providers, in the fork registry's map-insertion order
/// (`api/src/deployment.ts:21-22` — `vercel` first; pinned by
/// `api/src/deployment.test.ts:40-49`).
#[must_use]
pub fn supported_provider_types() -> [ProviderType; 2] {
    ProviderType::supported()
}

/// The fork's `getDeploymentDriver(provider, credentials, options)`
/// (`api/src/deployment.ts:34-46`).
///
/// Unsupported providers cannot occur through the closed [`ProviderType`] enum;
/// the fork's verbatim unsupported message lives on `ProviderType::from_str`
/// (`Deployment driver "x" is not supported`, pinned by
/// `api/src/deployment.test.ts:33-37`).
///
/// # Errors
/// [`DeployError::InvalidConfig`] when the credentials/options columns do not
/// parse as the provider's typed shape (never a driver that would fire a
/// malformed request).
pub fn get_deployment_driver(
    provider: ProviderType,
    credentials: &Value,
    options: &Value,
    runtime: Arc<DeployRuntime>,
) -> Result<Box<dyn DeployDriver>, DeployError> {
    let (credentials, options) = parse_provider_columns(provider, credentials, options)?;

    match (provider, credentials, options) {
        (ProviderType::Vercel, DriverCredentials::Vercel(cred), DriverOptions::Vercel(opts)) => {
            Ok(Box::new(VercelDriver::new(cred, opts, runtime)))
        }
        (ProviderType::Netlify, DriverCredentials::Netlify(cred), DriverOptions::Netlify(opts)) => {
            Ok(Box::new(NetlifyDriver::new(cred, opts, runtime)))
        }
        // The per-provider enum arms cannot cross: exhaustiveness is compile-time.
        (provider, ..) => Err(DeployError::InvalidConfig {
            reason: format!(
                "unreachable credential/provider pairing for {}",
                provider.as_str()
            ),
        }),
    }
}
