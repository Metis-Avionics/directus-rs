//! Typed errors for the e2e harness — no panics on scenario content, no
//! `unwrap` anywhere in this crate's non-test code (the hook quick-greps
//! mirror the discipline).
//!
//! The runner mode additionally speaks a status vocabulary below ([`ScenarioError`]): the honest verdict
//! vocabulary of a wired run (pass / fail / pending-milestone).

/// Failure classes of the schema gate (`--check`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScenarioError {
    /// The file is not TOML at all.
    #[error("{file}: not valid TOML: {message}")]
    Parse { file: String, message: String },
    /// The file parses as TOML but violates the scenario schema.
    #[error("{file}: schema violation: {message}")]
    Schema { file: String, message: String },
    /// The scenario file could not be read.
    #[error("{file}: unreadable: {message}")]
    Io { file: String, message: String },
}

/// Failure classes of a driver adapter run (the stub seams).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DriverError {
    /// The adapter is a declared stub for this milestone — loud, typed,
    /// names the milestone that wires it (no fake TODO soup).
    #[error("driver {driver} is not wired in this scaffold (milestone {milestone}): {reason}")]
    NotWired {
        driver: String,
        milestone: &'static str,
        reason: String,
    },
    /// A wired run failed at a step.
    #[error("scenario {scenario} failed at step {step} ({driver}): {message}")]
    ScenarioFailed {
        scenario: String,
        step: usize,
        driver: String,
        message: String,
    },
    /// The engine behind the adapter refused the run (browser binary,
    /// webdriver endpoint, …) — engine compat material for the divergence
    /// report.
    #[error("engine behind {driver} refused the run: {reason}")]
    EngineRefused { driver: String, reason: String },
    /// An a11y gate run (axe-core under the backstop) is not wired yet.
    #[error("a11y gate ({gate}) is not wired in this scaffold (milestone {milestone}): {reason}")]
    Gate {
        gate: &'static str,
        milestone: &'static str,
        reason: String,
    },
    /// The runner itself could not run (provisioning, stack boot, node
    /// driver process). Never a scenario verdict — loud infrastructure.
    #[error("runner infrastructure failed: {reason}")]
    Infrastructure { reason: String },
}
