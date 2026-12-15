//! The run-time parse side of the Track C contract.
//!
//! `CONTRACT.toml` is *machine-checked* by `tests/contract.rs` (include_str!
//! parity against the workspace manifest and `living.toml`). This module is
//! the compile-time-embedded, run-time-parsed counterpart: the parity probes
//! and the console scope prefix are read from these types, so page behavior
//! and the contract cannot drift apart. A parse failure here is impossible
//! to miss — the contract tests fail in CI — but the run-time paths degrade
//! with typed errors, never panics (AGENTS.md §5).
//!
//! Embedded bytes (include_str!) are relative to this source file:
//! `../CONTRACT.toml` (this crate), `../../..` (the workspace root's
//! `Cargo.toml` and `living.toml`).

use serde::{Deserialize, Serialize};

/// The contract file, embedded at compile time (byte-frozen like the fixture
/// matrix convention).
pub const CONTRACT_TOML: &str = include_str!("../CONTRACT.toml");
/// The workspace manifest — the compile-proof surface for the dioxus pin.
pub const WORKSPACE_MANIFEST: &str = include_str!("../../../Cargo.toml");
/// This crate's manifest — the compile-proof surface for the dependency list
/// (the consumer rule) and the dioxus edge.
pub const CRATE_MANIFEST: &str = include_str!("../Cargo.toml");
/// The program record — the cross-check surface for parity codes
/// (`[contract.xtest.error_codes]` in living.toml).
pub const LIVING_TOML: &str = include_str!("../../../living.toml");

/// Typed parse failure of the embedded contract bytes. Loud by construction:
/// tests/contract.rs proves the bytes parse on every CI run; no run-time path
/// swallows this error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ContractError {
    #[error("CONTRACT.toml does not parse as TOML: {0}")]
    Toml(String),
    #[error("CONTRACT.toml is missing the [{0}] section")]
    MissingSection(&'static str),
    #[error("CONTRACT.toml [console].scope_prefix is not a rooted path: {0:?}")]
    ScopePrefix(String),
}

/// The sections every contract must carry (name as parsed → name as reported).
const REQUIRED_SECTIONS: [(&str, &str); 6] = [
    ("console", "console"),
    ("consumer", "consumer"),
    ("parity", "parity"),
    ("a11y", "a11y"),
    ("m5", "m5.parity_gate"),
    ("statuses", "statuses"),
];

/// `CONTRACT.toml` — top level.
#[derive(Debug, Clone, Deserialize)]
pub struct TrackCContract {
    pub schema: u64,
    pub name: String,
    pub record: String,
    pub console: ConsoleContract,
    pub consumer: ConsumerContract,
    pub parity: ParityContract,
    pub a11y: A11yContract,
    pub m5: M5Section,
    pub statuses: StatusVocabulary,
}

/// `[console]` — scope + targets + the signed-off pin.
#[derive(Debug, Clone, Deserialize)]
pub struct ConsoleContract {
    pub ssr_default: bool,
    pub scope_prefix: String,
    pub hydration_targets: Vec<String>,
    pub dioxus_pin: String,
}

/// `[consumer]` — the API-consumer rule, machine-checked against the crate
/// manifest by tests/contract.rs.
#[derive(Debug, Clone, Deserialize)]
pub struct ConsumerContract {
    pub rule: String,
    pub allowed_internal_crates: Vec<String>,
    pub forbidden_internal_crates: Vec<String>,
}

/// `[parity]` + `[[parity.probes]]` — the parity probe table the console
/// health page drives (transport: the fullstack runtime's reqwest).
#[derive(Debug, Clone, Deserialize)]
pub struct ParityContract {
    pub standard: String,
    pub probe_transport: String,
    pub probes: Vec<ParityProbe>,
}

/// One parity probe: a documented M0-API surface the console health page
/// exercises, with the expectation sourced from the fork grammar / record.
#[derive(Debug, Clone, Deserialize)]
pub struct ParityProbe {
    pub id: String,
    pub path: String,
    pub method: String,
    pub expect_kind: ProbeExpectKind,
    pub expect_status: u16,
    #[serde(default)]
    pub expect_text: Option<String>,
    #[serde(default)]
    pub expect_code: Option<String>,
    pub fork_note: String,
    #[serde(default)]
    pub record: Option<String>,
}

/// The expectation shape of a probe.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ProbeExpectKind {
    /// Raw text body (e.g. `pong`).
    RawText,
    /// `{ data: … }` success envelope.
    DataEnvelope,
    /// `{ errors: [{ message, extensions: { …, code } }] }` failure envelope.
    ErrorEnvelope,
}

/// `[a11y]` — the WCAG 2.2 AA e2e contract: the wired axe gate (M2), the
/// dual-driver scope, and the rule-bundle/tooling pins mirrored from
/// `tests/web/package.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct A11yContract {
    pub standard: String,
    pub axe_runner: String,
    pub ladybird_probe: String,
    pub tags: Vec<String>,
    pub schema_enforced_tags: Vec<String>,
    /// The axe-core rule-bundle pin (`tests/web/package.json` mirror —
    /// machine-checked by tests/contract.rs).
    pub axe_core_pin: String,
    /// The Playwright driver pin (same mirror).
    pub playwright_pin: String,
    pub status: A11yStatusRows,
}

/// `[a11y.status]` — loud status rows for the a11y gate pieces.
#[derive(Debug, Clone, Deserialize)]
pub struct A11yStatusRows {
    pub scenario_schema: String,
    pub axe_wiring: String,
    pub ladybird_probe: String,
}

/// `[m5]` — the Studio-replacement gate. The parity *definition* is open;
/// see `docs/TRACK_C.md §Studio-parity` for the candidates the user chooses
/// between. (`[m5.parity_gate]` in the file → the `parity_gate` key here.)
#[derive(Debug, Clone, Deserialize)]
pub struct M5Section {
    pub parity_gate: M5ParityGate,
}

/// `[m5.parity_gate]` rows.
#[derive(Debug, Clone, Deserialize)]
pub struct M5ParityGate {
    pub goal: String,
    pub definition: String,
    pub parity_scenarios_min: u64,
}

/// `[statuses]` — the loud status vocabulary this crate's contract speaks
/// (same discipline as living.toml; validated by tests/contract.rs).
#[derive(Debug, Clone, Deserialize)]
pub struct StatusVocabulary {
    pub schema: u64,
    pub rows: Vec<String>,
}

/// Loud-status vocabulary, mirrored from the policy gate (no soft statuses).
pub const VALID_STATUSES: [&str; 3] = ["planned", "in-progress", "enforced"];

/// The console scope prefix. Parsed from the contract; on (test-proven
/// impossible) parse failure the compile-time fall-back is the documented
/// default — and tests/contract.rs fails the CI gate, so a wrong prefix can
/// never reach a release silently.
pub const DEFAULT_SCOPE_PREFIX: &str = "/console";

/// The parsed contract. `tests/contract.rs` proves this parses on every CI
/// run; run-time callers keep a typed error path anyway.
pub fn parse() -> Result<TrackCContract, ContractError> {
    let value: toml::Value =
        toml::from_str(CONTRACT_TOML).map_err(|e| ContractError::Toml(e.to_string()))?;
    if !value.is_table() {
        return Err(ContractError::Toml("contract is not a TOML table".into()));
    }
    for (parsed, reported) in REQUIRED_SECTIONS {
        if value.get(parsed).is_none() {
            return Err(ContractError::MissingSection(reported));
        }
    }
    let contract: TrackCContract = value
        .try_into()
        .map_err(|e| ContractError::Toml(e.to_string()))?;
    if !contract.console.scope_prefix.starts_with('/') {
        return Err(ContractError::ScopePrefix(contract.console.scope_prefix));
    }
    Ok(contract)
}

/// The loud-status check for values produced by this contract file.
pub fn status_is_valid(status: &str) -> bool {
    VALID_STATUSES.contains(&status)
}

/// Serializable, hash-consistent view of a probe expectation — sent to the
/// parity page alongside the observed outcome.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProbeExpectation {
    pub probe_id: String,
    pub path: String,
    pub method: String,
    pub kind: ProbeExpectKind,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

/// Parse failure → typed `ContractError`; caller decides loudness. The one
/// intended caller is the parity server function (typed ServerFnError) and
/// the contract tests (panic is fine in a test).
impl TrackCContract {
    /// The probe table materialized into the wire view.
    pub fn probe_expectations(&self) -> Vec<ProbeExpectation> {
        self.parity
            .probes
            .iter()
            .map(|probe| ProbeExpectation {
                probe_id: probe.id.clone(),
                path: probe.path.clone(),
                method: probe.method.clone(),
                kind: probe.expect_kind,
                status: probe.expect_status,
                text: probe.expect_text.clone(),
                code: probe.expect_code.clone(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse failure is impossible unless the contract file is malformed —
    /// this unit-level check is the fast tripwire (the full include_str!
    /// parity battery lives in tests/contract.rs).
    #[test]
    fn the_contract_parses_with_every_status_loud() {
        let contract = parse().expect("CONTRACT.toml parses (tests/contract.rs is the CI-proof)");
        assert_eq!(contract.schema, 1);
        for status in [
            contract.a11y.status.scenario_schema.clone(),
            contract.a11y.status.axe_wiring.clone(),
            contract.a11y.status.ladybird_probe.clone(),
        ] {
            assert!(
                status_is_valid(&status),
                "soft status {status:?} is dead (VALID_STATUSES)"
            );
        }
        assert!(!contract.parity.probes.is_empty());
    }
}
