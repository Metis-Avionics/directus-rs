//! Explicit error taxonomy for the deploy lane.
//!
//! Fork anchor: the drivers throw `InvalidCredentialsError`,
//! `HitRateLimitError`, and `ServiceUnavailableError` from `@directus/errors`
//! (`api/src/deployment/drivers/vercel.ts:2`, `netlify.ts:2`) plus the
//! registry's plain `Error` (`api/src/deployment.ts:42`). The three
//! taxonomy classes map 1:1 via [`DeployError::to_core`]; the rest are
//! deploy-lane-specific and documented against the fork in
//! `docs/deploy-port-surface.md` §5.

use std::borrow::Cow;

use serde::Serialize;
use thiserror::Error;

use crate::types::Ms;

/// The deploy lane's complete error surface. Every variant is either a fork
/// error class (mapped to the core taxonomy) or a documented deviation of it
/// (see the crate-level deviations ledger).
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize)]
pub enum DeployError {
    /// **InvalidCredentialsError** · `INVALID_CREDENTIALS` · 401.
    ///
    /// Fork: HTTP 401/403 from either provider (`vercel.ts:152-155`,
    /// `netlify.ts:77-80`).
    #[error("Invalid user credentials.")]
    InvalidCredentials,

    /// **HitRateLimitError** · `REQUESTS_EXCEEDED` · 429.
    ///
    /// Fork: Vercel 429 after the 3-retry budget (`vercel.ts:138-141`). The
    /// Netlify SDK carries its own 5-retry budget; a 429 surviving it lands
    /// here as well.
    #[error("Your requests exceeded the rate limit.")]
    RateLimited {
        /// The rate limit that was hit (`x-ratelimit-limit`).
        limit: u32,
        /// When the limit resets (epoch ms; Vercel `x-ratelimit-reset` × 1000).
        reset_at_ms: Ms,
    },

    /// **ServiceUnavailableError** · `SERVICE_UNAVAILABLE` · 503.
    #[error("Service '{service}' is unavailable: {reason}")]
    ServiceUnavailable {
        /// The provider that rejected the call (`netlify` / `vercel`).
        service: Cow<'static, str>,
        /// Fork reason text (`'Netlify API error: ' + message` /
        /// `body.error.message`), or the fork fallback text.
        reason: String,
    },

    /// The fork registry error, verbatim message
    /// (`api/src/deployment.ts:42`): `Deployment driver "x" is not supported`.
    #[error("Deployment driver \"{provider}\" is not supported")]
    UnsupportedProvider {
        /// The provider string the caller asked for.
        provider: String,
    },

    /// Provider config (credentials/options) does not parse as the fork's
    /// typed shape. Fork anchor: credentials are typed per provider
    /// (`netlify.ts:21-27`, `vercel.ts:19-25`); malformed rows surface at
    /// driver construction (deviation D1).
    #[error("Deployment config is invalid: {reason}")]
    InvalidConfig {
        /// Which provider's row was rejected, when known.
        reason: String,
    },

    /// The env auth contract named a variable that is absent or empty
    /// (no secrets in code; the crate only knows the names).
    #[error("Missing deployment auth: set {variable}")]
    MissingEnvAuth {
        /// The exact `DEPLOY_*` env name that must be set.
        variable: Cow<'static, str>,
    },

    /// [`crate::runtime::DeployRuntime::live()`] without a wired transport:
    /// every call through it names the operation that asked for the network.
    /// Loud degradation (AGENTS.md §5) — never a silent fallback node.
    #[error("No live transport wired for operation '{operation}'")]
    MissingTransport {
        /// The driver operation that needed the network.
        operation: Cow<'static, str>,
    },

    /// Netlify's live build-log socket is the one seam not stubbed
    /// (deviation D3): the socketeer dial
    /// (`wss://socketeer.services.netlify.com/build/logs`,
    /// `netlify.ts:53`) requires a TLS WebSocket runtime; the log protocol
    /// itself is fully pinned by [`crate::netlify::logs`].
    #[error(
        "Netlify build logs require the live socketeer socket ({wss_url}); the log state machine is in deploy::netlify::logs"
    )]
    LogsRequireLiveSocket {
        /// The deployment whose logs were requested.
        deployment_id: String,
        /// The fork's socket URL, for the integration rung.
        wss_url: Cow<'static, str>,
    },

    /// A provider response body did not parse as the fork's used shape.
    /// Fork equivalent: axios/SDK shape errors surface as thrown TypeErrors
    /// when a field is missing; ours are named (deviation D6/D7 related).
    #[error("Provider '{provider}' returned a malformed response for {endpoint}: {reason}")]
    MalformedResponse {
        /// `netlify` / `vercel`.
        provider: Cow<'static, str>,
        /// The endpoint (base-relative) that produced the body.
        endpoint: String,
        /// What shape failed.
        reason: String,
    },

    /// A webhook body was unreadable even though the signature was valid.
    /// Fork equivalent: `JSON.parse(rawBody)` throws (`vercel.ts:425`,
    /// `netlify.ts:463`); ours reject the event (`None`) rather than panic —
    /// same caller outcome (no event applied), named in the ledger.
    #[error("Malformed webhook payload: {reason}")]
    MalformedWebhookPayload {
        /// What failed to parse.
        reason: String,
    },

    /// A Netlify log frame did not parse (WS protocol). Fork equivalent:
    /// unhandled exception in the message listener (`netlify.ts:354`);
    /// deviation D7.
    #[error("Malformed Netlify log frame: {reason}")]
    MalformedLogFrame {
        /// What failed to parse.
        reason: String,
    },

    /// A provider timestamp could not be represented. Fork equivalent:
    /// `new Date(undefined)` yields `Invalid Date` and propagates; ours
    /// refuse (deviation D6 — no NaN-time semantics).
    #[error("Provider returned an unrepresentable timestamp for '{field}'")]
    UnrepresentableTimestamp {
        /// The body field whose value could not be parsed.
        field: Cow<'static, str>,
    },

    /// Transport-level failure (no HTTP status). Fork equivalent: the driver
    /// rethrows non-HTTP errors as-is (`netlify.ts:84`,
    /// `axiosRequest`'s `validateStatus: () => true`); ours degrade to 503 at
    /// the core mapping, loudly.
    #[error("Transport failure talking to {provider}: {provider_message}")]
    Transport {
        /// `netlify` / `vercel`.
        provider: Cow<'static, str>,
        /// The transport's own message.
        provider_message: String,
        /// The origin's error code when one exists (Node's `error.code`).
        /// The Netlify SDK's retry set is exactly `ETIMEDOUT`/`ECONNRESET`
        /// (`retry.js:40`); other transport failures are rethrown as-is
        /// (fork parity: no silent retry of arbitrary network failures).
        code: Option<Cow<'static, str>>,
    },

    /// Secure entropy failed (`getrandom`); the Netlify webhook secret
    /// generator cannot proceed. Never silently replaced.
    #[error("Secure entropy unavailable: {reason}")]
    EntropyUnavailable {
        /// The OS randomness error text.
        reason: String,
    },

    /// A bounded input was exceeded (deviation D2 — the fork bounds nothing:
    /// `listProjects` paginates forever, webhook arrays are unchecked).
    #[error("Bounded input exceeded: {what} (max {max}, given {given})")]
    BoundsExceeded {
        /// What input is bounded (e.g. `pages`, `webhook targets`).
        what: Cow<'static, str>,
        /// The bound.
        max: u32,
        /// What was given.
        given: u32,
    },

    /// A driver operation was asked to roll back work a provider API cannot
    /// undo. Fork anchor: a build trigger's only reversion is an explicit
    /// `cancelDeployment` call — never automatic.
    #[error("Plan action '{action}' is not reversible (fork provides cancel, not undo)")]
    NotReversible {
        /// The action kind that refused.
        action: Cow<'static, str>,
    },
}

impl DeployError {
    /// Map the fork-taxonomy classes onto the core error enum, 1:1. The other
    /// variants have no honest core representation — the api layer handles
    /// them explicitly (hence `Option`, not a blanket `From`).
    #[must_use]
    pub fn to_core(&self) -> Option<directus_core::error::DirectusError> {
        match self {
            Self::InvalidCredentials => {
                Some(directus_core::error::DirectusError::InvalidCredentials)
            }
            Self::RateLimited { limit, reset_at_ms } => Some(
                directus_core::error::DirectusError::hit_rate_limit(*limit, reset_at_ms.unix_ms()),
            ),
            Self::ServiceUnavailable { service, reason } => {
                Some(directus_core::error::DirectusError::ServiceUnavailable {
                    service: (*service).to_string(),
                    reason: reason.clone(),
                })
            }
            // Transport failures degrade loudly to 503 (AGENTS.md §5): the
            // fork rethrows the raw error to an internal-error path, ours
            // name the provider and surface unavailability.
            Self::Transport {
                provider,
                provider_message,
                ..
            } => Some(directus_core::error::DirectusError::ServiceUnavailable {
                service: (*provider).to_string(),
                reason: provider_message.clone(),
            }),
            _ => None,
        }
    }
}
