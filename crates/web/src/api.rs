//! The API-consumer client seam: how the console talks to the Directus API.
//!
//! # The rule (machine-checked, `CONTRACT.toml [consumer]`)
//!
//! The UI is a **direct API consumer** — it consumes the public envelope
//! types from `directus-core` and speaks HTTP to the API; it never links the
//! data plane (`directus-store/db/query/schema/permissions/…` are forbidden
//! dependencies). This mirrors the agents invariant (tools access data ONLY
//! through the gated `directus-store` DataAccess repositories): both
//! surfaces — agents and UI — may only reach data through the API's own
//! permission gate.
//!
//! # Parity probes
//!
//! The parity-health page drives the probe table declared in
//! `CONTRACT.toml [[parity.probes]]` (parsed in [`crate::contract`]): M0 API
//! surfaces whose expectations are fork-cited and record-cited. Each request
//! is an **out-of-process HTTP call** through the fullstack runtime's
//! reqwest re-export — never a direct function call into another crate — and
//! every outcome is decoded into the directus-core envelope types, so what
//! the page renders is exactly the bytes the API produced:
//!
//! * failure responses decode through
//!   [`directus_core::envelope::ErrorEnvelope::from_wire`]; undecodable
//!   bodies become the loud [`ProbeObservation::Malformed`] variant (never
//!   silently retried or rewritten).
//! * an unreachable API is a typed [`ProbeObservation::TransportFailure`]
//!   rendered on the page — loud degradation, no silent fallback (AGENTS.md
//!   §5).
//!
//! The `#[server]` function [`parity_report`] runs inline on the server
//! during SSR today; at M2 (when the `web` hydration target lands) the same
//! call crosses the fullstack boundary as an HTTP server-function call from
//! the hydrated client — same code path, same serialization.

use dioxus::prelude::*;

use crate::contract::{self, ContractError, DEFAULT_SCOPE_PREFIX};
use crate::contract::{ProbeExpectKind, ProbeExpectation};
use serde::{Deserialize, Serialize};

/// Environment variable supplying the API base URL the console consumes
/// (documented in docs/TRACK_C.md; the server binary sets it per
/// deployment; unset = the dev default).
pub const API_BASE_ENV: &str = "DIRECTUS_WEB_API_BASE";
/// Development default: the program dev instance's canonical API address
/// (the REBORN fork capture/program instances use this port convention —
/// see living.toml `\[handover_log\]`.next_agent_instructions).
pub const DEFAULT_API_BASE: &str = "http://127.0.0.1:8055";
/// Probe transport budget: a hung API must fail the probe LOUDLY, quickly.
pub const PROBE_TIMEOUT_SECS: u64 = 10;

/// The API base the console consumes. Deployments point probes at the API
/// through [`API_BASE_ENV`]; when the serving binary provides an override
/// ([`set_api_base_override`] — the one-process posture) it wins over the
/// env, which wins over [`DEFAULT_API_BASE`].
///
/// The override exists because the server process cannot `set_var` at run
/// time (the workspace forbids `unsafe`; edition 2024 made `set_var` unsafe)
/// — the api binary wires its own listen address through this typed channel
/// when [`API_BASE_ENV`] is unset (crates/api/src/main.rs, console feature).
pub fn api_base() -> String {
    if let Some(base) = API_BASE_OVERRIDE.get() {
        return base.clone();
    }
    match std::env::var(API_BASE_ENV) {
        Ok(value) if !value.trim().is_empty() => value,
        _ => DEFAULT_API_BASE.to_owned(),
    }
}

/// The one-process deployment override (TRACK_C.md §10: a deployment serving
/// the API and console from one process points the console at its own listen
/// address). First write wins; later writes are ignored — the override is
/// process-lifetime configuration, not a mutable knob (no unsafe, no env
/// mutation).
pub fn set_api_base_override(base: String) {
    let _ = API_BASE_OVERRIDE.set(base);
}

static API_BASE_OVERRIDE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// The failure payload of the probe server function — typed, not strung.
#[derive(Debug, Clone, PartialEq)]
pub enum ContractProbeFailure {
    /// The embedded contract bytes failed to parse. tests/contract.rs proves
    /// this cannot happen on a green build; a hit at run time is an
    /// escalated build artifact.
    Contract(ContractError),
}

impl std::fmt::Display for ContractProbeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContractProbeFailure::Contract(error) => write!(f, "contract parse failure: {error}"),
        }
    }
}

impl From<ContractError> for ContractProbeFailure {
    fn from(error: ContractError) -> Self {
        ContractProbeFailure::Contract(error)
    }
}

/// The full probe report rendered by the parity-health page.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ParityReport {
    /// The base the probes were pointed at (echoed so the page renders the
    /// surface it actually consumed).
    pub api_base: String,
    /// One row per contract probe, in contract order.
    pub probes: Vec<ProbeOutcome>,
}

/// One probe: expectation (contract) + observation (wire) + the spec match.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProbeOutcome {
    pub expectation: ProbeExpectation,
    pub observed: ProbeObservation,
    /// `Some(true/false)` when the observation is decodable against the
    /// expectation; `None` when nothing comparable arrived (transport /
    /// malformed body).
    pub matches_spec: Option<bool>,
}

/// What actually came back from the API.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProbeObservation {
    /// Raw text body (`Content-Type` non-JSON surfaces, e.g. `pong`).
    RawText { status: u16, body: String },
    /// `{ data: … }` success envelope, canonically serialized.
    Data { status: u16, envelope_json: String },
    /// `{ errors: [{ … }] }` failure envelope, canonically serialized.
    Error { status: u16, envelope_json: String },
    /// A body that matches NEITHER envelope shape — loud, with a bounded
    /// snippet for the page to render verbatim.
    Malformed { status: u16, body_snippet: String },
    /// The API was unreachable / timed out — loud degradation (AGENTS.md §5).
    TransportFailure { reason: String },
}

impl ProbeObservation {
    /// The HTTP status as seen on the wire, for the page's status column.
    pub fn status(&self) -> Option<u16> {
        match self {
            ProbeObservation::RawText { status, .. }
            | ProbeObservation::Data { status, .. }
            | ProbeObservation::Error { status, .. }
            | ProbeObservation::Malformed { status, .. } => Some(*status),
            ProbeObservation::TransportFailure { .. } => None,
        }
    }
}

/// Decode a probe body against its expectation kind — the single code path
/// the SSR server function and the wire tests use. Non-2xx responses that
/// carry a valid failure envelope decode as [`ProbeObservation::Error`];
/// anything else that does not match the expectation's shape is
/// [`ProbeObservation::Malformed`].
pub fn observe_body(expectation: &ProbeExpectation, status: u16, body: &[u8]) -> ProbeObservation {
    match expectation.kind {
        ProbeExpectKind::RawText => ProbeObservation::RawText {
            status,
            body: String::from_utf8_lossy(body).into_owned(),
        },
        ProbeExpectKind::DataEnvelope | ProbeExpectKind::ErrorEnvelope => {
            let value: serde_json::Value = match serde_json::from_slice(body) {
                Ok(value @ serde_json::Value::Object(_)) => value,
                Ok(_) | Err(_) => return malformed(status, body),
            };
            let is_success = (200..300).contains(&status);
            if is_success {
                if expectation.kind == ProbeExpectKind::DataEnvelope && value.get("data").is_some()
                {
                    let envelope_json = canonical_json_of(&value);
                    return ProbeObservation::Data {
                        status,
                        envelope_json,
                    };
                }
                return malformed(status, body);
            }
            match directus_core::envelope::ErrorEnvelope::from_wire(&value) {
                Ok(_) => ProbeObservation::Error {
                    status,
                    envelope_json: canonical_json_of(&value),
                },
                Err(_) => malformed(status, body),
            }
        }
    }
}

fn malformed(status: u16, body: &[u8]) -> ProbeObservation {
    ProbeObservation::Malformed {
        status,
        body_snippet: snippet(body),
    }
}

/// Canonical JSON serialization of a wire body — serde_json is pinned with
/// `preserve_order` workspace-wide, so object keys keep their insertion
/// order (message, extensions…, code last) exactly as the API emitted them.
fn canonical_json_of(value: &serde_json::Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| value.to_string())
}

/// A bounded, char-boundary-safe snippet for the loud Malformed surface.
fn snippet(body: &[u8]) -> String {
    const MAX: usize = 512;
    let lossy = String::from_utf8_lossy(body);
    let mut cut = MAX.min(lossy.len());
    while !lossy.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut text = lossy[..cut].to_owned();
    if cut < lossy.len() {
        text.push('…');
    }
    text
}

/// Spec match computation — the bool the page renders against the contract.
pub fn matches_spec(expectation: &ProbeExpectation, observed: &ProbeObservation) -> Option<bool> {
    match observed {
        ProbeObservation::TransportFailure { .. } => None,
        ProbeObservation::Malformed { .. } => None,
        ProbeObservation::RawText { status, body } => Some(
            expectation.kind == ProbeExpectKind::RawText
                && *status == expectation.status
                && expectation.text.as_deref() == Some(body.as_str()),
        ),
        ProbeObservation::Data {
            status,
            envelope_json,
        } => {
            if expectation.kind != ProbeExpectKind::DataEnvelope {
                return Some(false);
            }
            let value: serde_json::Value = serde_json::from_str(envelope_json).ok()?;
            Some(*status == expectation.status && value.get("data").is_some())
        }
        ProbeObservation::Error {
            status,
            envelope_json,
        } => {
            if expectation.kind != ProbeExpectKind::ErrorEnvelope {
                return Some(false);
            }
            let value = serde_json::from_str::<serde_json::Value>(envelope_json).ok()?;
            let envelope = directus_core::envelope::ErrorEnvelope::from_wire(&value).ok()?;
            let code = envelope.errors.first()?.extensions.get("code")?.as_str()?;
            Some(
                *status == expectation.status
                    && expectation
                        .code
                        .as_deref()
                        .map(|c| c == code)
                        .unwrap_or(true),
            )
        }
    }
}

/// Build the HTTP client for the probes (the fullstack runtime's reqwest
/// re-export — the console's transport edge, declared in the manifest).
/// Construction failure (`None`) degrades every probe to
/// [`ProbeObservation::TransportFailure`] — never a panic.
fn probe_client() -> Option<dioxus_fullstack::reqwest::Client> {
    use std::time::Duration;
    dioxus_fullstack::reqwest::Client::builder()
        .timeout(Duration::from_secs(PROBE_TIMEOUT_SECS))
        .build()
        .ok()
}

/// The server function the parity-health page calls. On SSR it executes
/// inline; at M2 the hydrated client crosses the fullstack boundary — same
/// code path either way. Its route is registered inside the nested console
/// scope by [`crate::router::router`]
/// (DioxusRouterExt::serve_dioxus_application → register_server_functions).
#[dioxus_fullstack::server]
pub async fn parity_report() -> Result<ParityReport, dioxus::prelude::ServerFnError> {
    let contract =
        contract::parse().map_err(|error| dioxus::prelude::ServerFnError::ServerError {
            message: ContractProbeFailure::from(error).to_string(),
            code: 500,
            details: None,
        })?;
    run_probes(&contract)
        .await
        .map_err(|status_note| dioxus::prelude::ServerFnError::ServerError {
            message: status_note,
            code: 500,
            details: None,
        })
}

/// Execute every contract probe against the API base, in contract order.
/// Split from the macro wrapper so the wire tests drive the exact same path
/// the page renders.
pub async fn run_probes(contract: &contract::TrackCContract) -> Result<ParityReport, String> {
    let base = api_base();
    run_probes_against(contract, &base).await
}

/// [`run_probes`] with an explicit base — the loopback wire-test entry
/// point (no env, no shared state; the exact path the page renders).
pub async fn run_probes_against(
    contract: &contract::TrackCContract,
    base: &str,
) -> Result<ParityReport, String> {
    let client = probe_client();
    let mut probes = Vec::with_capacity(contract.parity.probes.len());

    for expectation in contract.probe_expectations() {
        let observed = match client.as_ref() {
            Some(client) => probe_one(client, base, &expectation).await,
            None => ProbeObservation::TransportFailure {
                reason: "probe client could not be constructed".into(),
            },
        };
        let matches = matches_spec(&expectation, &observed);
        probes.push(ProbeOutcome {
            expectation,
            observed,
            matches_spec: matches,
        });
    }

    Ok(ParityReport {
        api_base: base.to_owned(),
        probes,
    })
}

/// One HTTP probe against the API base (GET only — the probe table is a
/// read battery by contract).
async fn probe_one(
    client: &dioxus_fullstack::reqwest::Client,
    base: &str,
    expectation: &ProbeExpectation,
) -> ProbeObservation {
    let url = format!("{}{}", base.trim_end_matches('/'), expectation.path);
    let response = match client.get(&url).send().await {
        Ok(response) => response,
        Err(source) => {
            return ProbeObservation::TransportFailure {
                reason: format!("GET {url} failed: {source}"),
            };
        }
    };

    let status = response.status().as_u16();
    match response.bytes().await {
        Ok(body) => observe_body(expectation, status, body.as_ref()),
        Err(source) => ProbeObservation::TransportFailure {
            reason: format!("GET {url} body failed: {source}"),
        },
    }
}

/// The console scope prefix (contract-driven; compile-time fallback when —
/// test-proven impossible — the contract bytes fail to parse).
pub fn console_scope_prefix() -> String {
    match contract::parse() {
        Ok(contract) => contract.console.scope_prefix,
        Err(_) => DEFAULT_SCOPE_PREFIX.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract;

    /// The contract parses on every CI run (the full parity against the
    /// manifests and living.toml lives in tests/contract.rs).
    #[test]
    fn contract_probes_are_well_formed() {
        let contract = contract::parse().expect("contract parses");
        for expectation in contract.probe_expectations() {
            assert!(expectation.path.starts_with('/'), "probe paths are rooted");
            assert!(matches!(
                expectation.kind,
                ProbeExpectKind::RawText
                    | ProbeExpectKind::DataEnvelope
                    | ProbeExpectKind::ErrorEnvelope
            ));
        }
    }

    /// Envelope decoding: a failure body (fork shape — code last inside
    /// extensions) decodes and spec-matches the FORBIDDEN probe row.
    #[test]
    fn error_envelope_observation_matches_the_contract() {
        let contract = contract::parse().expect("contract parses");
        let expectation = contract
            .probe_expectations()
            .into_iter()
            .find(|probe| probe.probe_id == "health_anonymous")
            .expect("the health_anonymous probe row exists");

        let body = serde_json::json!({
            "errors": [{
                "message": "You don't have permission to access this.",
                "extensions": { "reason": "REBORN policy gate", "code": "FORBIDDEN" }
            }]
        });
        let observation = observe_body(
            &expectation,
            403,
            serde_json::to_vec(&body).expect("serde bytes").as_slice(),
        );
        assert_eq!(observation.status(), Some(403));
        assert_eq!(matches_spec(&expectation, &observation), Some(true));
        match observation {
            ProbeObservation::Error { envelope_json, .. } => {
                // Key order must survive canonical serialization: message
                // first, `code` last inside extensions (preserve_order).
                assert!(envelope_json.starts_with(r#"{"errors":[{"message":"#));
                assert!(
                    envelope_json.ends_with(r#""code":"FORBIDDEN"}}]}"#),
                    "code stays last: {envelope_json}"
                );
            }
            other => panic!("expected Error observation, got {other:?}"),
        }
    }

    /// A body that is neither envelope is LOUD (Malformed with a snippet),
    /// and a raw-text body only matches when the bytes agree exactly.
    #[test]
    fn malformed_and_raw_text_surfaces_are_loud() {
        let contract = contract::parse().expect("contract parses");
        let info = contract
            .probe_expectations()
            .into_iter()
            .find(|probe| probe.probe_id == "server_info")
            .expect("the server_info probe row exists");
        let observed = observe_body(&info, 200, b"<html>not an api</html>");
        assert!(matches!(observed, ProbeObservation::Malformed { .. }));
        assert_eq!(matches_spec(&info, &observed), None);

        let ping = contract
            .probe_expectations()
            .into_iter()
            .find(|probe| probe.probe_id == "ping")
            .expect("the ping probe row exists");
        let observed = observe_body(&ping, 200, b"pong");
        assert_eq!(matches_spec(&ping, &observed), Some(true));
        let observed = observe_body(&ping, 200, b"not-pong");
        assert_eq!(matches_spec(&ping, &observed), Some(false));
    }

    /// The console prefix degrades to the compile-time default, never a panic.
    #[test]
    fn scope_prefix_has_a_total_path() {
        assert!(console_scope_prefix().starts_with('/'));
    }
}
