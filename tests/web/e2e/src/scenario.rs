//! The scenario schema — the runner-agnostic behavioral contract of the
//! console.
//!
//! Scenarios are TOML files in `tests/web/scenarios/`. The schema is typed
//! ([`Scenario`]) and *self-validating*: [`Scenario::validate`] enforces the
//! invariants the schema gate (`--check`) reports —
//!
//! * the scenario starts with a `navigate` step (a runner needs an entry
//!   point; the base URL is the runner's job, never the scenario's);
//! * every navigate URL is a rooted relative path (no absolute URLs —
//!   environments come from the runner);
//! * the step graph carries at least one expectation;
//! * `error-envelope` expectations use codes that exist in the program
//!   record `[contract.xtest.error_codes]` (checked by the gate with the
//!   record loaded, not here — this module stays record-free);
//! * the driver set is the dual-driver decision: Ladybird WebDriver
//!   **primary**, Playwright **chromium + webkit** backstop (user record —
//!   a one-engine backstop is a schema error);
//! * every `snapshot-a11y` step carries the AA tag set from the web
//!   crate's contract (wcag2a, wcag2aa, wcag22aa — full WCAG 2.2 AA scope).
//! * a step whose expectations belong to a LATER milestone declares it
//!   (`pending = "M4"` on the login steps): the wired runner executes the
//!   step for real against the live stack and records the honest outcome,
//!   but unmet expectations on pending steps are milestone evidence, not
//!   run failures — they surface as `milestone-pending` matrix rows. A
//!   pending marker must name a milestone of the record's vocabulary
//!   (docs/MIGRATION_PHASES.md M2..M5) and carry at least one expectation
//!   (a marker without expectations pins nothing). Removing the marker is
//!   the owning wave's gate: when M4 lands, the login steps go
//!   un-pending and their full expectations start gating.
//!
//! Everything is typed: malformed scenario files produce [`ScenarioError`]s,
//! never panics.

use serde::{Deserialize, Serialize};

use crate::error::ScenarioError;

/// The dual-driver set of a scenario (user record: Ladybird primary,
/// Playwright chromium+webkit backstop).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Drivers {
    pub primary: DriverId,
    pub backstop: Vec<DriverId>,
}

/// A driver adapter identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DriverId {
    LadybirdWebdriver,
    PlaywrightChromium,
    PlaywrightWebkit,
}

impl DriverId {
    pub fn as_str(self) -> &'static str {
        match self {
            DriverId::LadybirdWebdriver => "ladybird-webdriver",
            DriverId::PlaywrightChromium => "playwright-chromium",
            DriverId::PlaywrightWebkit => "playwright-webkit",
        }
    }
}

/// A precondition the runner must satisfy before the scenario's first step
/// (declarative; the runner owns provision).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Precondition {
    SeededAdminUser,
    SeededContent,
    FreshBoot,
    AnonymousSession,
}

/// One scenario: id, drivers, preconditions, steps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scenario {
    pub id: String,
    pub title: String,
    pub drivers: Drivers,
    #[serde(default)]
    pub preconditions: Vec<Precondition>,
    pub steps: Vec<Step>,
}

impl Scenario {
    /// Parse one scenario file's bytes into a validated scenario.
    pub fn parse(file: &str, text: &str) -> Result<Scenario, ScenarioError> {
        let scenario: Scenario = toml::from_str(text).map_err(|source| ScenarioError::Parse {
            file: file.to_owned(),
            message: source.to_string(),
        })?;
        scenario.validate(file)?;
        Ok(scenario)
    }

    /// Schema validation — every invariant as a typed finding.
    pub fn validate(&self, file: &str) -> Result<(), ScenarioError> {
        let violation = |message: String| ScenarioError::Schema {
            file: file.to_owned(),
            message,
        };

        if self.id.is_empty() {
            return Err(violation("`id` is empty".into()));
        }
        if !self
            .id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c == '-' || c.is_ascii_digit())
        {
            return Err(violation(format!(
                "`id` {:?} must be kebab-case ([a-z0-9-])",
                self.id
            )));
        }
        if self.title.trim().is_empty() {
            return Err(violation("`title` is empty".into()));
        }
        if self.steps.is_empty() {
            return Err(violation(
                "no steps — a scenario must have a step graph".into(),
            ));
        }

        // Dual-driver decision: Ladybird primary + BOTH Playwright engines.
        if self.drivers.primary != DriverId::LadybirdWebdriver {
            return Err(violation(format!(
                "primary driver must be ladybird-webdriver, got {}",
                self.drivers.primary.as_str()
            )));
        }
        for required in [DriverId::PlaywrightChromium, DriverId::PlaywrightWebkit] {
            if !self.drivers.backstop.contains(&required) {
                return Err(violation(format!(
                    "backstop must carry both playwright engines; missing {}",
                    required.as_str()
                )));
            }
        }

        // First step must be navigate; URLs stay rooted-relative.
        let Some(first) = self.steps.first() else {
            return Err(violation("no steps".into()));
        };
        if first.action.navigate_url().is_none() {
            return Err(violation("the first step must be a navigate".into()));
        }
        for (index, step) in self.steps.iter().enumerate() {
            let Some(url) = step
                .action
                .navigate_url()
                .filter(|url| !url.starts_with('/'))
            else {
                continue;
            };
            return Err(violation(format!(
                "step {index}: navigate url must be rooted-relative (runner owns the base), got {url:?}"
            )));
        }
        for (index, step) in self.steps.iter().enumerate() {
            let Some(milestone) = step.pending.as_ref() else {
                continue;
            };
            if !MILESTONE_VOCAB.contains(&milestone.as_str()) {
                return Err(violation(format!(
                    "step {index}: pending milestone {milestone:?} is outside the record vocabulary {MILESTONE_VOCAB:?} (docs/MIGRATION_PHASES.md)"
                )));
            }
            if step.expect.is_empty() {
                return Err(violation(format!(
                    "step {index}: pending = {milestone:?} must carry at least one expectation \
                     (a pending marker without expectations pins nothing)"
                )));
            }
        }
        for (index, step) in self.steps.iter().enumerate() {
            let Action::SnapshotA11y { tags } = &step.action else {
                continue;
            };
            let missing: Vec<&str> = crate::a11y::SCHEMA_ENFORCED_TAGS
                .iter()
                .filter(|tag| !tags.contains(&(**tag).to_owned()))
                .copied()
                .collect();
            if !missing.is_empty() {
                return Err(violation(format!(
                    "step {index}: snapshot-a11y is missing the AA tags {missing:?} (WCAG 2.2 AA scope)"
                )));
            }
        }

        // At least one expectation somewhere in the graph.
        let has_expectation = self.steps.iter().any(|step| !step.expect.is_empty());
        if !has_expectation {
            return Err(violation(
                "no expectation anywhere in the step graph".into(),
            ));
        }

        Ok(())
    }

    /// Collect every envelope code the scenario asserts (the gate
    /// cross-checks them against the program record).
    pub fn expected_codes(&self) -> Vec<&str> {
        self.steps
            .iter()
            .flat_map(|step| step.expect.iter())
            .filter_map(|expectation| match expectation {
                Expectation::ErrorEnvelope { code, .. } => Some(code.as_str()),
                _ => None,
            })
            .collect()
    }

    /// Does the scenario exercise the a11y gate at all?
    pub fn has_a11y_steps(&self) -> bool {
        self.steps
            .iter()
            .any(|step| matches!(step.action, Action::SnapshotA11y { .. }))
    }
}

/// One step: an action plus the expectations it must satisfy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    pub action: Action,
    #[serde(default)]
    pub expect: Vec<Expectation>,
    /// The milestone owning the NOT-YET-WIRED behavior this step asserts
    /// (`M2`..`M5` per docs/MIGRATION_PHASES.md). Steps marked pending run
    /// for real; their unmet expectations are recorded as
    /// `milestone-pending` divergence rows instead of run failures.
    #[serde(default)]
    pub pending: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

/// The milestone vocabulary a `pending` declaration may use (the record's
/// phase contract, docs/MIGRATION_PHASES.md).
pub const MILESTONE_VOCAB: [&str; 4] = ["M2", "M3", "M4", "M5"];

/// One step flattened for the driver bridge (the runner's view — index +
/// the typed action/expectation + the pending marker).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputStep {
    pub index: usize,
    pub action: Action,
    #[serde(default)]
    pub expect: Vec<Expectation>,
    #[serde(default)]
    pub pending: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

impl From<(usize, &Step)> for InputStep {
    fn from((index, step): (usize, &Step)) -> Self {
        Self {
            index,
            action: step.action.clone(),
            expect: step.expect.clone(),
            pending: step.pending.clone(),
            note: step.note.clone(),
        }
    }
}

/// The honest verdict of a wired scenario run on ONE engine: pass / fail /
/// pending-milestone (the stage contract — `pending` steps record their
/// evidence instead of faking the expectations).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeStatus {
    Passed,
    Failed,
    PendingMilestone,
}

impl OutcomeStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            OutcomeStatus::Passed => "passed",
            OutcomeStatus::Failed => "failed",
            OutcomeStatus::PendingMilestone => "pending-milestone",
        }
    }
}

/// The runner-agnostic action vocabulary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    Navigate {
        url: String,
    },
    Fill {
        target: String,
        value: String,
    },
    Click {
        target: String,
    },
    Submit {
        target: String,
    },
    WaitVisible {
        target: String,
    },
    /// A11y snapshot: run the axe rule set on the current route (under the
    /// backstop drivers), with the Ladybird probe cross-check. The tags are
    /// the enforced AA set — schema-validated.
    SnapshotA11y {
        tags: Vec<String>,
    },
}

impl Action {
    fn navigate_url(&self) -> Option<&str> {
        match self {
            Action::Navigate { url } => Some(url.as_str()),
            _ => None,
        }
    }
}

/// The typed expectation vocabulary — envelope shapes come first: the UI
/// must surface the API's own envelopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Expectation {
    /// The route lands on the path (client-side router state).
    Route { path: String },
    /// A failure envelope is surfaced with the recorded wire code (and the
    /// exact status when pinned).
    ErrorEnvelope {
        code: String,
        #[serde(default)]
        status: Option<u16>,
    },
    /// A success envelope is rendered (e.g. content rows from `{ data }`).
    DataEnvelope,
    /// A text node is visible verbatim (envelope message parity).
    TextVisible { text: String },
    /// A selector exists and is visible (stable `data-testid` contract).
    ElementVisible { target: String },
    /// The a11y snapshot produced zero findings inside its tags — the gate
    /// verdict is the baseline policy's (crate::a11y::policy).
    A11yClean,
}

impl Expectation {
    /// Human-readable form for the matrix observation cells
    /// (`expected ⟦…⟧` in the divergence report).
    pub fn describe(&self) -> String {
        match self {
            Expectation::Route { path } => format!("route == {path:?}"),
            Expectation::ErrorEnvelope { code, status } => match status {
                Some(status) => format!("error envelope: code {code:?} (HTTP {status})"),
                None => format!("error envelope: code {code:?}"),
            },
            Expectation::DataEnvelope => "data envelope rendered".to_owned(),
            Expectation::TextVisible { text } => format!("text visible: {text:?}"),
            Expectation::ElementVisible { target } => format!("element visible: {target:?}"),
            Expectation::A11yClean => "a11y-clean (zero axe violations inside the tags)".to_owned(),
        }
    }
}
