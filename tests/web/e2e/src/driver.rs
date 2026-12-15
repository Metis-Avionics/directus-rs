//! The dual-driver adapter seams.
//!
//! Every adapter implements [`E2eDriver`]; today both are **typed stubs** —
//! running one returns [`DriverError::NotWired`] naming the milestone that
//! wires it (M2). No fake passes, no silent skips: a stub that claimed to
//! run would be exactly the fake the repo's hygiene rules ban.
//!
//! | adapter                       | role        | engine                     | wiring      |
//! |-------------------------------|-------------|----------------------------|-------------|
//! | [`LadybirdWebDriver`]         | PRIMARY     | Ladybird (WebDriver)       | M2 seam     |
//! | [`PlaywrightDriver`]          | BACKSTOP    | chromium + webkit          | M2 seam     |
//!
//! The axe-core WCAG 2.2 AA gate rides the Playwright backstop adapters
//! (see [`crate::a11y`]); the Ladybird probe cross-check rides the primary.

use crate::divergence::{Divergence, DivergenceClass};
use crate::error::DriverError;
use crate::scenario::{DriverId, Scenario};

/// One engine behind an adapter — identity for the divergence matrix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Engine {
    pub name: &'static str,
    pub family: &'static str,
}

/// The runner-agnostic adapter trait. A wired adapter executes a scenario
/// step-by-step and reports observations per step (for the divergence
/// report) or fails with a typed error.
pub trait E2eDriver {
    fn id(&self) -> DriverId;
    fn engines(&self) -> Vec<Engine>;
    /// Execute the scenario. Wired adapters return per-step outcomes;
    /// stubs refuse loudly.
    fn run(&self, scenario: &Scenario) -> Result<RunReport, DriverError>;
    /// Probe whether the engine is reachable (browser binary, webdriver
    /// endpoint, playwright driver process). Stubs return EngineRefused —
    /// there is nothing to probe yet.
    fn probe_engine(&self) -> Result<EngineProbe, DriverError>;
}

/// Result of a reachability probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineProbe {
    pub engine: Engine,
    pub version: String,
    pub reachable: bool,
}

/// Per-step outcome of a wired run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepOutcome {
    pub step: usize,
    pub action_kind: &'static str,
    pub expectations_met: usize,
    pub expectations_total: usize,
    pub observations: Vec<String>,
}

/// The result of a wired run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReport {
    pub scenario_id: String,
    pub driver: DriverId,
    pub engine_version: String,
    pub steps: Vec<StepOutcome>,
}

impl RunReport {
    /// Any step with unmet expectations fails the run — the report carries
    /// the first failing step for the divergence matrix.
    pub fn first_divergence(&self) -> Option<&StepOutcome> {
        self.steps
            .iter()
            .find(|outcome| outcome.expectations_met < outcome.expectations_total)
    }
}

/// PRIMARY — Ladybird WebDriver adapter (declared stub until M2).
#[derive(Debug, Clone, Copy, Default)]
pub struct LadybirdWebDriver;

impl E2eDriver for LadybirdWebDriver {
    fn id(&self) -> DriverId {
        DriverId::LadybirdWebdriver
    }

    fn engines(&self) -> Vec<Engine> {
        vec![Engine {
            name: "Ladybird",
            family: "SerenityOS browser (WebDriver endpoint)",
        }]
    }

    fn probe_engine(&self) -> Result<EngineProbe, DriverError> {
        Err(DriverError::EngineRefused {
            driver: self.id().as_str().to_owned(),
            reason: "no live WebDriver endpoint in this scaffold — the probe is an M2 seam"
                .to_owned(),
        })
    }

    fn run(&self, _scenario: &Scenario) -> Result<RunReport, DriverError> {
        Err(DriverError::NotWired {
            driver: self.id().as_str().to_owned(),
            milestone: "M2",
            reason: "Ladybird WebDriver adapter is a declared stub; the first live wiring \
                     rides the M2 hydration wave with the console's server binary"
                .to_owned(),
        })
    }
}

/// BACKSTOP — Playwright adapter for one browser engine.
#[derive(Debug, Clone, Copy)]
pub struct PlaywrightDriver {
    pub browser: PlaywrightBrowser,
}

/// The backstop engines (user record: chromium + webkit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaywrightBrowser {
    Chromium,
    Webkit,
}

impl PlaywrightBrowser {
    pub fn driver_id(self) -> DriverId {
        match self {
            PlaywrightBrowser::Chromium => DriverId::PlaywrightChromium,
            PlaywrightBrowser::Webkit => DriverId::PlaywrightWebkit,
        }
    }
}

impl E2eDriver for PlaywrightDriver {
    fn id(&self) -> DriverId {
        self.browser.driver_id()
    }

    fn engines(&self) -> Vec<Engine> {
        vec![Engine {
            name: match self.browser {
                PlaywrightBrowser::Chromium => "Chromium",
                PlaywrightBrowser::Webkit => "WebKit",
            },
            family: "Playwright backstop",
        }]
    }

    fn probe_engine(&self) -> Result<EngineProbe, DriverError> {
        Err(DriverError::EngineRefused {
            driver: self.id().as_str().to_owned(),
            reason: "no playwright driver process in this scaffold — the probe is an M2 seam"
                .to_owned(),
        })
    }

    fn run(&self, _scenario: &Scenario) -> Result<RunReport, DriverError> {
        Err(DriverError::NotWired {
            driver: self.id().as_str().to_owned(),
            milestone: "M2",
            reason: "Playwright backstop adapter is a declared stub; wiring rides the M2 \
                     wave together with the axe-core a11y gate"
                .to_owned(),
        })
    }
}

/// Convenience: the primary + both backstop adapters, in run order.
pub fn dual_driver_set() -> [BoxedDriver; 3] {
    [
        Box::new(LadybirdWebDriver) as BoxedDriver,
        Box::new(PlaywrightDriver {
            browser: PlaywrightBrowser::Chromium,
        }) as BoxedDriver,
        Box::new(PlaywrightDriver {
            browser: PlaywrightBrowser::Webkit,
        }) as BoxedDriver,
    ]
}

/// Boxed adapter handle for the runner.
pub type BoxedDriver = Box<dyn E2eDriver + Send + Sync>;

/// Record a stub refusal as divergence-report material (a refused adapter
/// is itself an observation until M2: the matrix row shows "not wired").
pub fn stub_refusal_divergence(
    scenario_id: &str,
    driver: &DriverId,
    error: &DriverError,
) -> Divergence {
    Divergence {
        scenario: scenario_id.to_owned(),
        step: 0,
        driver: driver.as_str().to_owned(),
        engine: "not-probed (stub)".to_owned(),
        observation: error.to_string(),
        classification: DivergenceClass::EngineCompat,
    }
}
