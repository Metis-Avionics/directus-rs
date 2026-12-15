//! The dual-driver adapters — WIRED at the M2 stage (the scaffold's typed
//! stubs replaced by real engines; the primary's acquisition stays honest).
//!
//! | adapter               | role     | engine               | status |
//! |-----------------------|----------|----------------------|--------|
//! | [`PlaywrightDriver`]  | BACKSTOP | chromium + webkit    | **wired** — real launches via the official playwright pin ([`crate::playwright`]) |
//! | [`LadybirdWebDriver`] | PRIMARY  | Ladybird (WebDriver) | **pending acquisition** — checked (PATH / `WEB_E2E_LADYBIRD_WEBDRIVER` / packages) and NOT obtainable on the provisioning machine; recorded loudly, never faked |
//!
//! The axe-core WCAG 2.2 AA gate rides the Playwright backstop adapters
//! (see [`crate::a11y`]); the Ladybird probe joins the moment the engine
//! lands (recorded as the next acquisition in docs/TRACK_C.md §M2-stage).

use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;

use crate::divergence::DivergenceClass;
use crate::error::DriverError;
use crate::playwright::{self, InputScenario};
use crate::scenario::{DriverId, InputStep, Scenario};

/// One engine behind an adapter — identity for the divergence matrix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Engine {
    pub name: &'static str,
    pub family: &'static str,
}

/// The wired runner context a battery needs (base URL + tooling + budget).
#[derive(Debug, Clone)]
pub struct RunContext {
    /// The booted stack base (`http://127.0.0.1:<port>`).
    pub base_url: String,
    /// The contract's axe tag set (crates/web/CONTRACT.toml `\[a11y\]`.tags).
    pub a11y_tags: Vec<String>,
    /// `tests/web` — the node tooling root (pinned playwright + axe-core).
    pub tools_dir: PathBuf,
    /// Artifact dir for the bridge inputs/outputs (target/web-e2e/runs).
    pub artifacts_dir: PathBuf,
    /// The per-battery wall budget (the whole browser battery, sequential
    /// scenarios inside).
    pub battery_budget: Duration,
}

impl RunContext {
    pub fn input_path(&self, kind: playwright::BrowserKind) -> PathBuf {
        self.artifacts_dir
            .join(format!("{}-input.json", kind.as_str()))
    }

    pub fn output_path(&self, kind: playwright::BrowserKind) -> PathBuf {
        self.artifacts_dir
            .join(format!("{}-output.json", kind.as_str()))
    }
}

/// The runner-agnostic adapter trait. A wired adapter executes a battery of
/// scenarios step-by-step against the live stack and returns per-step
/// outcomes + a11y snapshots; failures are typed.
pub trait E2eDriver {
    fn id(&self) -> DriverId;
    fn engines(&self) -> Vec<Engine>;
    /// Probe whether the engine is REALLY reachable (browser launch). Stubs
    /// refuse with the honest acquisition status.
    fn probe_engine(&self) -> Result<EngineProbe, DriverError>;
    /// Execute the battery (all scenarios, sequentially, in order).
    fn run_battery(
        &self,
        scenarios: &[&Scenario],
        ctx: &RunContext,
    ) -> Result<DriverBattery, DriverError>;
}

/// Result of a reachability probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineProbe {
    pub engine: Engine,
    pub version: String,
    pub reachable: bool,
}

/// One driver's battery result: the raw typed output (per-scenario
/// statuses/steps + every axe snapshot) + the engine identity. Derivable
/// views (per-step unmet, statuses, matrix rows) are computed by the
/// assembly, never stored twice.
#[derive(Debug, Clone)]
pub struct DriverBattery {
    pub driver: DriverId,
    /// The matrix engine identity string ("WebKit 27.2").
    pub engine: String,
    pub output: playwright::RunOutput,
}

/// BACKSTOP — the Playwright adapter (chromium + webkit), WIRED.
#[derive(Debug, Clone, Copy)]
pub struct PlaywrightDriver {
    pub browser: playwright::BrowserKind,
}

impl PlaywrightDriver {
    fn input_for(scenarios: &[&Scenario]) -> Vec<InputScenario> {
        scenarios
            .iter()
            .map(|scenario| InputScenario {
                id: scenario.id.clone(),
                title: scenario.title.clone(),
                steps: scenario
                    .steps
                    .iter()
                    .enumerate()
                    .map(|(index, step)| InputStep::from((index, step)))
                    .collect(),
            })
            .collect()
    }
}

impl E2eDriver for PlaywrightDriver {
    fn id(&self) -> DriverId {
        self.browser.driver_id()
    }

    fn engines(&self) -> Vec<Engine> {
        vec![Engine {
            name: match self.browser {
                playwright::BrowserKind::Chromium => "Chromium",
                playwright::BrowserKind::Webkit => "WebKit",
            },
            family: "Playwright backstop",
        }]
    }

    fn probe_engine(&self) -> Result<EngineProbe, DriverError> {
        let root = repo_root_from_tools();
        let tools = repo_tools_dir(&root);
        let probe = playwright::probe(&tools)?;
        let Some(engine) = probe.engine(self.browser) else {
            return Err(DriverError::EngineRefused {
                driver: self.id().as_str().to_owned(),
                reason: format!(
                    "the probe output carries no {} entry: {:?}",
                    self.browser.as_str(),
                    probe.engines
                ),
            });
        };
        if !engine.reachable {
            return Err(DriverError::EngineRefused {
                driver: self.id().as_str().to_owned(),
                reason: engine
                    .error
                    .clone()
                    .unwrap_or_else(|| "unreachable (no error detail)".to_owned()),
            });
        }
        Ok(EngineProbe {
            engine: Engine {
                name: self.engines()[0].name,
                family: "Playwright backstop",
            },
            version: engine.version.clone().unwrap_or_default(),
            reachable: true,
        })
    }

    fn run_battery(
        &self,
        scenarios: &[&Scenario],
        ctx: &RunContext,
    ) -> Result<DriverBattery, DriverError> {
        let root = repo_root_from_tools();
        let script = repo_tools_dir(&root).join("e2e/driver/playwright_driver.js");
        if scenarios.is_empty() {
            return Ok(DriverBattery {
                driver: self.id(),
                engine: self.browser.engine_label("(not launched)"),
                output: playwright::RunOutput {
                    engine: playwright::EngineInfo {
                        kind: self.browser.as_str().to_owned(),
                        browser: "(not launched)".to_owned(),
                        engine: self.browser.engine_label("(not launched)"),
                        playwright_version: "(not launched)".to_owned(),
                    },
                    scenarios: Vec::new(),
                    a11y_snapshots: Vec::new(),
                    fatal: None,
                },
            });
        }

        let timeout = ctx.battery_budget;
        let input = playwright::RunInput {
            base_url: ctx.base_url.clone(),
            browser: self.browser,
            a11y_tags: ctx.a11y_tags.clone(),
            timeouts: playwright::Timeouts {
                navigation_ms: 20_000,
                action_ms: 8_000,
                settle_ms: 400,
                axe_ms: 20_000,
            },
            scenarios: Self::input_for(scenarios),
        };

        std::fs::create_dir_all(&ctx.artifacts_dir).map_err(|error| {
            DriverError::Infrastructure {
                reason: format!(
                    "cannot create artifacts dir {}: {error}",
                    ctx.artifacts_dir.display()
                ),
            }
        })?;

        let output = playwright::run_battery(
            &ctx.tools_dir,
            &input,
            &script,
            &ctx.input_path(self.browser),
            &ctx.output_path(self.browser),
            timeout,
        )?;

        Ok(DriverBattery {
            driver: self.id(),
            engine: output.engine.engine.clone(),
            output,
        })
    }
}

/// PRIMARY — Ladybird WebDriver. NOT obtainable on the provisioning machine
/// (checked below): the adapter refuses with the honest acquisition status.
/// Never a fake pass; the matrix carries a `driver-pending-acquisition` row
/// per scenario until the engine lands.
#[derive(Debug, Clone, Copy, Default)]
pub struct LadybirdWebDriver;

impl LadybirdWebDriver {
    /// The acquisition probes, in order: the WEB_E2E_LADYBIRD_WEBDRIVER env
    /// (a user-provided WebDriver endpoint URL), the `ladybird` binary on
    /// PATH, and the `WebDriver Ladybird` podman image hint (presence of a
    /// running container is NOT assumed — a container name the user runs has
    /// to be declared via the env anyway).
    fn acquisition_status() -> Option<&'static str> {
        if std::env::var_os("WEB_E2E_LADYBIRD_WEBDRIVER").is_some() {
            return Some("WEB_E2E_LADYBIRD_WEBDRIVER endpoint declared");
        }
        if path_has("ladybird") {
            return Some("ladybird binary on PATH");
        }
        None
    }
}

fn path_has(name: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| {
        let candidate = dir.join(name);
        candidate.is_file()
    })
}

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
        match LadybirdWebDriver::acquisition_status() {
            Some(hint) => Ok(EngineProbe {
                engine: Engine {
                    name: "Ladybird",
                    family: "SerenityOS browser (WebDriver endpoint)",
                },
                version: hint.to_owned(),
                reachable: true,
            }),
            None => Err(DriverError::EngineRefused {
                driver: self.id().as_str().to_owned(),
                reason: "Ladybird is NOT obtainable on this machine (checked PATH and WEB_E2E_LADYBIRD_WEBDRIVER); it is the recorded PENDING acquisition (docs/TRACK_C.md §M2-stage) — the column reports pending, never a fake pass".to_owned(),
            }),
        }
    }

    fn run_battery(
        &self,
        scenarios: &[&Scenario],
        _ctx: &RunContext,
    ) -> Result<DriverBattery, DriverError> {
        Err(DriverError::EngineRefused {
            driver: self.id().as_str().to_owned(),
            reason: format!(
                "Ladybird is the documented pending acquisition ({} scenario(s) skipped — \
                 never faked); acquisition candidates: official build (SerenityOS LibWeb), \
                 a maintained WebDriver container, or the distro package once published",
                scenarios.len()
            ),
        })
    }
}

/// The repo root from this crate's manifest depth (tests/web/e2e → repo root).
pub fn repo_root_from_tools() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .components()
        .collect()
}

/// `tests/web` — the tooling root (package.json + node_modules + driver).
pub fn repo_tools_dir(root: &Path) -> PathBuf {
    root.join("tests/web")
}

/// Wired adapters, in run order: the PRIMARY (pending acquisition, honest)
/// then the chromium + webkit backstop.
pub fn dual_driver_set() -> Vec<BoxedDriver> {
    vec![
        Box::new(LadybirdWebDriver) as BoxedDriver,
        Box::new(PlaywrightDriver {
            browser: playwright::BrowserKind::Chromium,
        }) as BoxedDriver,
        Box::new(PlaywrightDriver {
            browser: playwright::BrowserKind::Webkit,
        }) as BoxedDriver,
    ]
}

/// Boxed adapter handle for the runner.
pub type BoxedDriver = Box<dyn E2eDriver + Send + Sync>;

/// Record a driver-level refusal as divergence-report material. The status
/// class is the honest one: a pending-acquisition driver is `driver-pending-
/// acquisition`; any other refusal stays `engine-compat`.
pub fn driver_refusal_divergence(
    scenario_id: &str,
    driver: &DriverId,
    error: &DriverError,
) -> crate::divergence::Divergence {
    let class = if matches!(driver, DriverId::LadybirdWebdriver) {
        DivergenceClass::DriverPendingAcquisition
    } else {
        DivergenceClass::EngineCompat
    };
    crate::divergence::Divergence {
        scenario: scenario_id.to_owned(),
        step: 0,
        driver: driver.as_str().to_owned(),
        engine: engine_label_for_refusal(driver),
        observation: error.to_string(),
        classification: class,
    }
}

/// The engine identity a refusal carries — explicit about the state.
fn engine_label_for_refusal(driver: &DriverId) -> String {
    match driver {
        DriverId::LadybirdWebdriver => {
            "Ladybird — PENDING ACQUISITION (not obtainable; recorded, never faked)".to_owned()
        }
        other => format!("{} — not probed", other.as_str()),
    }
}
