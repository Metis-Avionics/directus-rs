//! The WCAG 2.2 AA a11y gate — **declared here, wired at M2, schema-
//! enforced today**.
//!
//! # The gate (user record: full WCAG 2.2 AA scope)
//!
//! * **axe-core under the Playwright backstop** (chromium + webkit): run
//!   `axe.run` with the contract's tag set on every console route, findings
//!   become [`A11yFinding`] rows, `a11y-clean` expectations assert zero
//!   findings inside the tags.
//! * **Ladybird probe**: the primary run carries its own accessibility
//!   probe (Ladybird's accessibility tree inspection); findings cross-check
//!   the axe results. Divergences land in the engine-compat matrix as
//!   [`crate::divergence::DivergenceClass::A11yFinding`] rows.
//!
//! The `axerc`/axe-core runner is a **documented placeholder, not wired**:
//! running [`axe_gate::gate`] returns the typed
//! [`A11yGateError::AxeRunnerNotWired`]. The scenario schema already
//! enforces the AA tag set on every a11y step (`SCHEMA_ENFORCED_TAGS`,
//! cross-checked against the web crate's `CONTRACT.toml [a11y]` by the
//! check gate), so wiring the runner at M2 activates a contract that is
//! already pinned — no re-plumbing.
//!
//! # M2 wiring contract (for the wave that lands it)
//!
//! 1. Playwright driver process + chromium/webkit binaries provisioned by
//!    the runner (`crate::driver::PlaywrightDriver::probe_engine`).
//! 2. axe-core injected per route page load (`@axe-core/playwright` shape),
//!    tags = the contract's `tags` list (loaded via [`contract_tags`]).
//! 3. Findings rendered in the console page itself are the UI's to fix;
//!    engine gaps go to the divergence matrix, never into silent waivers.

use std::path::Path;

use serde::{Deserialize, Serialize};

/// The AA tag set the SCHEMA enforces on a11y steps today (static mirror of
/// the web crate's contract — cross-checked by the check gate).
pub const SCHEMA_ENFORCED_TAGS: [&str; 3] = ["wcag2a", "wcag2aa", "wcag22aa"];

/// The full tag vocabulary the axe gate will run with (static mirror).
pub const AXE_TAGS: [&str; 4] = ["wcag2a", "wcag2aa", "wcag22aa", "best-practice"];

/// A finding from an a11y gate run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11yFinding {
    pub route: String,
    pub rule: String,
    pub tags: Vec<String>,
    pub impact: String,
    pub target_selector: String,
    pub engine: String,
}

/// The axe gate placeholder — typed refusal until M2 wires the runner.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum A11yGateError {
    #[error("axe-core runner is NOT wired in this scaffold (milestone M2): {reason}")]
    AxeRunnerNotWired { reason: String },
    #[error("ladybird a11y probe is NOT wired in this scaffold (milestone M2): {reason}")]
    LadybirdProbeNotWired { reason: String },
    #[error("a11y gate run failed on {route}: {reason}")]
    RunFailed { route: String, reason: String },
    #[error("a11y findings on {route} ({count}): first = {summary}")]
    Findings {
        route: String,
        count: usize,
        summary: String,
    },
}

/// The axe gate module (runner placeholder).
pub mod axe_gate {
    use super::{A11yFinding, A11yGateError};

    /// Run the axe gate on one console route. Declared placeholder: wired at
    /// M2 with the contract's tag set. NOTHING here fakes a pass.
    pub fn gate(_route: &str) -> Result<Vec<A11yFinding>, A11yGateError> {
        Err(A11yGateError::AxeRunnerNotWired {
            reason: "the axe-core/axerc runner rides the M2 e2e wiring (see module docs)"
                .to_owned(),
        })
    }
}

/// The a11y section of the web crate's `CONTRACT.toml`, parsed from its
/// bytes at the repo root — the single source of truth for tags.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "a11y")]
pub struct ContractA11y {
    pub standard: String,
    pub tags: Vec<String>,
    pub schema_enforced_tags: Vec<String>,
}

/// Load the contract's a11y section from the repo root's web crate.
pub fn contract_tags(root: &Path) -> Result<ContractA11y, String> {
    let path = root.join("crates/web/CONTRACT.toml");
    let text = std::fs::read_to_string(&path)
        .map_err(|source| format!("cannot read {}: {source}", path.display()))?;
    let table: toml::Table = toml::from_str(&text)
        .map_err(|source| format!("CONTRACT.toml does not parse: {source}"))?;
    table
        .get("a11y")
        .map(|value| value.clone().try_into::<ContractA11y>())
        .transpose()
        .map_err(|source| format!("[a11y] section does not parse: {source}"))?
        .ok_or_else(|| "CONTRACT.toml has no [a11y] section".to_owned())
}

/// Cross-check: the static AA tag set of this module equals the contract's
/// `schema_enforced_tags`. The check gate runs this on every `--check`.
pub fn cross_check_contract(root: &Path) -> Result<(), String> {
    let loaded = contract_tags(root)?;
    if loaded.standard != "WCAG 2.2 AA" {
        return Err(format!(
            "contract [a11y].standard is {:?}, expected the WCAG 2.2 AA scope (user record)",
            loaded.standard
        ));
    }
    let static_set: Vec<&str> = SCHEMA_ENFORCED_TAGS.to_vec();
    let contract_set: Vec<String> = loaded.schema_enforced_tags;
    if contract_set != static_set {
        return Err(format!(
            "contract schema_enforced_tags {contract_set:?} != the schema-enforced static set {static_set:?}"
        ));
    }
    Ok(())
}
