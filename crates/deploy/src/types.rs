//! The fork's shared driver-surface types (`packages/types/src/deployment.ts`),
//! mirrored with snake_case wire keys and integral millisecond timestamps.
//!
//! Wire-field parity: the fork's interfaces carry snake_case fields
//! (`created_at`, `project_id`, `error_message`, …) and add optional fields by
//! spread (`...(deploy.published_at && { finished_at: … })`). Here optional
//! fields are `Option<T>` + `skip_serializing_if`, so serialization produces
//! exactly the fork's key set. Timestamps ride [`Ms`] (epoch millis) — the
//! fork's vitest batteries compare `Date` equality, i.e. time values; the ISO
//! wire form is an api-layer concern. `DeploymentConfig`/`StoredProject`/
//! `StoredRun` are DB-row shapes and stay in the api layer (surface §4).

use serde::{Deserialize, Serialize};

use crate::error::DeployError;

/// Milliseconds since the Unix epoch. The fork's `Date` values as vitest
/// compares them (time values only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Ms(i64);

impl Ms {
    /// From an epoch-millis integer (`new Date(createdAt)` on Vercel bodies).
    #[must_use]
    pub const fn from_unix_millis(v: i64) -> Self {
        Self(v)
    }

    /// Parse an RFC 3339 instant (`new Date('2024-01-01T00:00:00Z')` on
    /// Netlify bodies). Fork leniency (`new Date` accepts sloppy inputs) is
    /// mirrored as refusal: unparseable → `None` (deviation D6).
    pub fn from_rfc3339(s: &str) -> Option<Self> {
        let dt =
            time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()?;
        let nanos = dt.unix_timestamp_nanos();
        let millis = nanos.checked_div(1_000_000)?;
        // `checked_{div,try_from}`: an instant beyond the i64 ms range (±2^92
        // years) refuses loudly (`None`) rather than silently truncating.
        i64::try_from(millis).ok().map(Self)
    }

    /// The underlying epoch millis.
    #[must_use]
    pub const fn unix_ms(self) -> i64 {
        self.0
    }
}

/// The supported deployment provider types (fork `ProviderType`,
/// `packages/types/src/deployment.ts:5` — `DEPLOYMENT_PROVIDER_TYPES` order
/// `['vercel', 'netlify']`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProviderType {
    /// Vercel deployments (raw REST to `https://api.vercel.com`).
    #[serde(rename = "vercel")]
    Vercel,
    /// Netlify deployments (REST via the `@netlify/api` SDK subset).
    #[serde(rename = "netlify")]
    Netlify,
}

impl ProviderType {
    /// All supported providers, in the fork registry's map-insertion order
    /// (`api/src/deployment.ts:21-22` — `vercel` first).
    #[must_use]
    pub fn supported() -> [Self; 2] {
        [Self::Vercel, Self::Netlify]
    }

    /// The lowercase provider name (fork string union literal).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vercel => "vercel",
            Self::Netlify => "netlify",
        }
    }
}

impl std::str::FromStr for ProviderType {
    type Err = DeployError;

    /// Fork registry rejection (`api/src/deployment.ts:41-43`), verbatim:
    /// any string outside `vercel`/`netlify` yields the exact
    /// `Deployment driver "x" is not supported` message the registry test
    /// pins (`api/src/deployment.test.ts:33-37`).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "vercel" => Ok(Self::Vercel),
            "netlify" => Ok(Self::Netlify),
            other => Err(DeployError::UnsupportedProvider {
                provider: other.to_string(),
            }),
        }
    }
}

/// `building | ready | error | canceled` (fork `types/src/deployment.ts:18`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Status {
    /// The build is in flight (fork default bucket: queued/initializing/…).
    #[serde(rename = "building")]
    Building,
    /// Published / live.
    #[serde(rename = "ready")]
    Ready,
    /// The build failed.
    #[serde(rename = "error")]
    Error,
    /// The build was cancelled (Netlify-only: Vercel's `CANCELED` maps there
    /// too via the verbatim-passthrough).
    #[serde(rename = "canceled")]
    Canceled,
}

/// A provider timestamp log entry (fork `Log`, `types/src/deployment.ts:62`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Log {
    /// When the provider emitted the frame.
    pub timestamp: Ms,
    /// `stdout | stderr | info` (fork `Log['type']`).
    #[serde(rename = "type")]
    pub log_type: LogLevel,
    /// The cleaned message (Netlify frames are `\r`/ANSI-stripped).
    pub message: String,
}

/// Fork `Log['type']`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LogLevel {
    /// Build output.
    #[serde(rename = "stdout")]
    Stdout,
    /// Build errors.
    #[serde(rename = "stderr")]
    Stderr,
    /// Control-plane reports (Netlify `report` frames; Vercel `command`).
    #[serde(rename = "info")]
    Info,
}

/// A provider project (fork `Project`, `types/src/deployment.ts:32`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Project {
    /// External project id (site id / project id).
    pub id: String,
    /// Human name.
    pub name: String,
    /// Public URL, when the provider exposes one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Detected framework (Vercel only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub framework: Option<String>,
    /// Whether the project has a Git source and can trigger deployments.
    pub deployable: bool,
    /// When the site/project was created (ISO on Netlify, epoch ms on Vercel).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<Ms>,
    /// When the site/project was last updated (same units as `created_at`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<Ms>,
    /// Latest deployment info (only from `get_project`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_deployment: Option<LatestDeployment>,
}

/// Fork `LatestDeployment` (`types/src/deployment.ts:23`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatestDeployment {
    /// Normalized build status.
    pub status: Status,
    /// When the build was created.
    pub created_at: Ms,
    /// When it finished (`published_at` / `readyAt`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<Ms>,
}

/// A deployment run (fork `Deployment`, `types/src/deployment.ts:48`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deployment {
    /// External deployment id (Netlify deploy id / Vercel `uid`).
    pub id: String,
    /// External project id.
    pub project_id: String,
    /// Normalized build status.
    pub status: Status,
    /// Public URL of the deployment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// When the run was created.
    pub created_at: Ms,
    /// When it finished.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<Ms>,
    /// Provider error text on failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    /// Fork `meta` (unused by both drivers except as a type escape).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<serde_json::Value>,
}

/// Fork `Details extends Deployment` (`types/src/deployment.ts:71`) — the log
/// field stays empty for `get_deployment` in both fork drivers (logs ride
/// `get_deployment_logs`); the mirror keeps the field for shape parity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentDetails {
    /// External deployment id.
    pub id: String,
    /// External project id (fork falls back to `''` when absent on Vercel).
    pub project_id: String,
    /// Normalized build status.
    pub status: Status,
    /// Public URL of the deployment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// When the run was created.
    pub created_at: Ms,
    /// When it finished.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<Ms>,
    /// Provider error text on failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    /// Fork `Details.logs?` (never filled by `getDeployment` in either driver).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logs: Option<Vec<Log>>,
}

/// Result of triggering a deployment (fork `TriggerResult`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggerResult {
    /// The created deployment's external id.
    pub deployment_id: String,
    /// Its initial status.
    pub status: Status,
    /// Its URL when the provider returns one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// When it was created.
    pub created_at: Ms,
}

/// Result of registering a webhook (fork `WebhookRegistrationResult`).
///
/// Carries the shared secret to the caller only; it must never be embedded in
/// receipts or logs (receipts log ids, not secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookRegistration {
    /// The registered webhook ids.
    pub webhook_ids: Vec<String>,
    /// The verification secret (Vercel-issued, or the client-generated
    /// Netlify token).
    pub webhook_secret: String,
}

/// Normalized webhook event types (fork `DeploymentWebhookEventType`,
/// `types/src/deployment.ts:103`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WebhookEventType {
    /// `deployment.created`.
    #[serde(rename = "deployment.created")]
    Created,
    /// `deployment.succeeded`.
    #[serde(rename = "deployment.succeeded")]
    Succeeded,
    /// `deployment.error`.
    #[serde(rename = "deployment.error")]
    Error,
    /// `deployment.canceled`.
    #[serde(rename = "deployment.canceled")]
    Canceled,
}

impl WebhookEventType {
    /// The status the fork's `eventTypeToStatus` maps each type to
    /// (`vercel.ts:431-436`).
    #[must_use]
    pub const fn to_status(self) -> Status {
        match self {
            Self::Created => Status::Building,
            Self::Succeeded => Status::Ready,
            Self::Error => Status::Error,
            Self::Canceled => Status::Canceled,
        }
    }
}

/// A parsed, signature-verified provider webhook event
/// (fork `DeploymentWebhookEvent`, `types/src/deployment.ts:112`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WebhookEvent {
    /// Which event fired.
    #[serde(rename = "type")]
    pub event_type: WebhookEventType,
    /// Which provider sent it.
    pub provider: ProviderType,
    /// External project id.
    pub project_external_id: String,
    /// External deployment id.
    pub deployment_external_id: String,
    /// Normalized status.
    pub status: Status,
    /// Deployment URL when the payload carried one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Build target (`production` / `context`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Payload timestamp.
    pub timestamp: Ms,
    /// The raw provider payload (fork keeps it whole).
    pub raw: serde_json::Value,
}

/// Parse a JSON body into a `serde_json::Value`, rejecting empty bodies with a
/// named error (fork: shape failures surface as runtime TypeErrors; ours are
/// named — deviation D6/D7 family).
pub(crate) fn parse_body(
    value: &[u8],
    provider: &'static str,
    endpoint: &str,
) -> Result<serde_json::Value, DeployError> {
    if value.is_empty() {
        return Ok(serde_json::Value::Null);
    }
    serde_json::from_slice(value).map_err(|e| DeployError::MalformedResponse {
        provider: provider.into(),
        endpoint: endpoint.to_string(),
        reason: format!("body is not valid JSON: {e}"),
    })
}
