//! The Playwright node-driver bridge: how the Rust runner drives the official
//! Playwright JS engine (`tests/web/package.json` pin) through a small,
//! auditable Node program (`e2e/driver/playwright_driver.js`).
//!
//! # Why a subprocess, not a Rust binding
//!
//! The chromium + webkit backstop is the USER RECORD's engines; the official
//! Playwright distribution pins the exact browser builds (browsers.json) the
//! a11y/engine evidence must name. Rust bindings to Playwright are stale
//! third-party forks — the runner therefore owns the SCHEMA, the
//! expectations, the divergence report, and the boot lifecycle in Rust, and
//! delegates ONLY the DOM reality (clicks, selectors, axe execution) to the
//! official driver. The bridge is typed on both sides: the runner writes
//! [`RunInput`] JSON, the driver writes [`RunOutput`] JSON, and every
//! failure is a typed [`DriverError`].
//!
//! # Provisioning (loud, never faked)
//!
//! `probe()` launches BOTH engines for real and returns their versions; any
//! provisioning gap surfaces as [`DriverError::EngineRefused`] with the
//! fix-up commands. On hosts without root, `tests/web/provision-webkit-libs.sh`
//! records the extra library dir the driver applies per WebKit launch.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::a11y::A11ySnapshot;
use crate::error::DriverError;
use crate::scenario::{InputStep, OutcomeStatus};

/// The node driver script (committed, auditable) relative to `tests/web`.
const DRIVER_SCRIPT: &str = "e2e/driver/playwright_driver.js";

/// Where the bridge keeps per-run artifacts (gitignored): driver logs and
/// typed input/output — failures leave inspectable evidence behind.
pub fn work_dir(tools_dir: &Path) -> PathBuf {
    let dir = tools_dir.join(".bridge");
    std::fs::create_dir_all(&dir).ok();
    dir
}

/// The browser kinds the dual-driver decision names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BrowserKind {
    Chromium,
    Webkit,
}

impl BrowserKind {
    /// The adapter identity (DriverId) this kind is the engine of.
    pub fn driver_id(self) -> crate::scenario::DriverId {
        match self {
            BrowserKind::Chromium => crate::scenario::DriverId::PlaywrightChromium,
            BrowserKind::Webkit => crate::scenario::DriverId::PlaywrightWebkit,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            BrowserKind::Chromium => "chromium",
            BrowserKind::Webkit => "webkit",
        }
    }

    /// The matrix engine identity (docs/TRACK_C.md format: "WebKit 27.2").
    pub fn engine_label(self, version: &str) -> String {
        match self {
            BrowserKind::Chromium => format!("Chromium {version}"),
            BrowserKind::Webkit => format!("WebKit {version}"),
        }
    }
}

/// `node` invocation readiness: the driver needs node + the pinned tools
/// (`tests/web/node_modules`, provisioned by `pnpm --dir tests/web install`).
pub fn provisioning_check(tools_dir: &Path) -> Result<(), DriverError> {
    let missing = |rel: &str| {
        format!(
            "provision the e2e tooling first: `pnpm --dir {} install` (missing: {rel})",
            tools_dir.display()
        )
    };
    if which("node").is_none() {
        return Err(DriverError::Infrastructure {
            reason: "node is not on PATH — install node >= 20 (the playwright driver needs it)"
                .to_owned(),
        });
    }
    for module in ["playwright/package.json", "axe-core/axe.min.js"] {
        if !tools_dir.join("node_modules").join(module).exists() {
            return Err(DriverError::Infrastructure {
                reason: missing(module),
            });
        }
    }
    let script = tools_dir.join(DRIVER_SCRIPT);
    if !script.exists() {
        return Err(DriverError::Infrastructure {
            reason: format!("driver script missing: {}", script.display()),
        });
    }
    Ok(())
}

/// Minimal PATH lookup (no libc): is `name` an executable on PATH?
fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() && is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|meta| meta.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(_path: &Path) -> bool {
    true
}

/// The probe answer — REAL engine launches (no static file sniffing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeOutput {
    pub playwright_version: String,
    pub engines: Vec<ProbedEngine>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbedEngine {
    pub kind: String,
    /// `None` when the launch failed (the error carries the reason).
    pub version: Option<String>,
    pub reachable: bool,
    pub error: Option<String>,
}

impl ProbeOutput {
    pub fn engine(&self, kind: BrowserKind) -> Option<&ProbedEngine> {
        self.engines
            .iter()
            .find(|engine| engine.kind == kind.as_str())
    }
}

/// Probe both backstop engines: launch each, read its version, close it.
/// A launch failure surfaces with the engine's own error text —
/// provisioning evidence, never a fake pass.
pub fn probe(tools_dir: &Path) -> Result<ProbeOutput, DriverError> {
    provisioning_check(tools_dir)?;
    let out_path = work_dir(tools_dir).join("probe.json");
    let script = tools_dir.join(DRIVER_SCRIPT);
    let finished = bounded_process(
        |cmd| {
            cmd.arg("probe").arg("--out").arg(&out_path);
        },
        tools_dir,
        &script,
        Duration::from_secs(180),
    )?;
    if !finished.success {
        return Err(DriverError::EngineRefused {
            driver: "playwright".to_owned(),
            reason: format!(
                "engine probe failed ({}): {}",
                finished.status,
                finished.stderr.trim()
            ),
        });
    }
    let text = std::fs::read_to_string(&out_path).map_err(|error| DriverError::Infrastructure {
        reason: format!(
            "probe output unreadable ({}): {error} — engine log: {}",
            out_path.display(),
            finished.log_path.display()
        ),
    })?;
    serde_json::from_str(&text).map_err(|error| DriverError::Infrastructure {
        reason: format!("probe output does not parse: {error}"),
    })
}

/// Time budget knobs the driver honors (milliseconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timeouts {
    pub navigation_ms: u64,
    pub action_ms: u64,
    pub settle_ms: u64,
    pub axe_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputScenario {
    pub id: String,
    pub title: String,
    pub steps: Vec<InputStep>,
}

/// The runner → driver contract (tests/web/e2e/driver/playwright_driver.js).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunInput {
    pub base_url: String,
    pub browser: BrowserKind,
    /// The contract's axe tag set (crates/web/CONTRACT.toml `\[a11y\]`.tags).
    pub a11y_tags: Vec<String>,
    pub timeouts: Timeouts,
    pub scenarios: Vec<InputScenario>,
}

/// Per-step outcome as the driver observed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputStep {
    pub index: usize,
    pub action_kind: String,
    /// Expectations met/total as the DRIVER judged them against the DOM;
    /// `snapshot-a11y` steps arrive 0/0 — the Rust a11y gate fills the
    /// verdict from the policy (baseline threshold).
    pub met: usize,
    pub total: usize,
    #[serde(default)]
    pub observations: Vec<String>,
    /// An action error (selector timeout, driver exception) — a step this
    /// runner could not even execute.
    #[serde(default)]
    pub action_error: Option<String>,
    /// Index into `a11y_snapshots` for `snapshot-a11y` steps.
    #[serde(default)]
    pub a11y_snapshot: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputScenario {
    pub id: String,
    pub status: OutcomeStatus,
    pub steps: Vec<OutputStep>,
}

/// The driver → runner contract result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunOutput {
    pub engine: EngineInfo,
    pub scenarios: Vec<OutputScenario>,
    pub a11y_snapshots: Vec<A11ySnapshot>,
    /// A fatal driver failure (context/page crash): the battery is dead —
    /// remaining scenarios are typed-refused, never silently skipped.
    pub fatal: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineInfo {
    pub kind: String,
    pub browser: String,
    /// The matrix engine identity string ("WebKit 27.2").
    pub engine: String,
    pub playwright_version: String,
}

/// One bounded node process: drain threads on both pipes (a chatty driver
/// cannot deadlock the reader), a hard deadline, kill on expiry, and the
/// captured stdio written to a loud log file.
struct Finished {
    success: bool,
    status: String,
    stderr: String,
    log_path: PathBuf,
}

fn bounded_process(
    args: impl FnOnce(&mut Command),
    tools_dir: &Path,
    script: &Path,
    budget: Duration,
) -> Result<Finished, DriverError> {
    let node = which("node").ok_or(DriverError::Infrastructure {
        reason: "node not found on PATH".to_owned(),
    })?;
    let mut cmd = Command::new(&node);
    cmd.arg(script)
        .current_dir(tools_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    args(&mut cmd);

    let mut child = cmd.spawn().map_err(|error| DriverError::Infrastructure {
        reason: format!("spawn driver process: {error}"),
    })?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    // Drain threads — the driver writes progress lines; nobody may block.
    let stdout_holder = spawn_drain(&mut stdout_pipe);
    let stderr_holder = spawn_drain(&mut stderr_pipe);

    let started = Instant::now();
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {}
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(DriverError::Infrastructure {
                    reason: format!("driver wait failed: {error}"),
                });
            }
        }
        if started.elapsed() > budget {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let joined = |holder: std::sync::mpsc::Receiver<String>| -> String {
        holder
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| "<drain lost>".to_owned())
    };
    let stdout = joined(stdout_holder);
    let stderr = joined(stderr_holder);

    // The child is reaped by try_wait/wait above; the exit status comes from
    // the last successful try_wait — re-derive via a fresh wait (returns the
    // cached status).
    let status = child.wait().map_err(|error| DriverError::Infrastructure {
        reason: format!("driver final wait failed: {error}"),
    })?;
    if timed_out {
        return Err(DriverError::Infrastructure {
            reason: format!(
                "the driver exceeded its timeout ({budget:?}) and was killed — log: {}",
                stderr
            ),
        });
    }

    let log_path = work_dir(tools_dir).join("driver-last.log");
    let log_text =
        format!("--- exit: {status} ---\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}");
    let _ = std::fs::write(&log_path, log_text.as_bytes());

    Ok(Finished {
        success: status.success(),
        status: status.to_string(),
        stderr,
        log_path,
    })
}

fn spawn_drain<R: std::io::Read + Send + 'static>(
    pipe: &mut Option<R>,
) -> std::sync::mpsc::Receiver<String> {
    // Take FIRST (ownership), then move the pipe into the thread — the
    // borrow must never escape into the closure.
    let pipe = pipe.take();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        let _ = sender.send(String::from_utf8_lossy(&buf).into_owned());
    });
    receiver
}

/// Execute ONE driver battery: every given scenario against one browser, in
/// order, one browser process (sequential engine use — machine-load bounded),
/// typed both ways. `input_path`/`output_path` are the bridge artifacts.
#[allow(clippy::too_many_arguments)]
pub fn run_battery(
    tools_dir: &Path,
    input: &RunInput,
    script: &Path,
    input_path: &Path,
    output_path: &Path,
    timeout: Duration,
) -> Result<RunOutput, DriverError> {
    provisioning_check(tools_dir)?;
    let input_text =
        serde_json::to_string_pretty(input).map_err(|error| DriverError::Infrastructure {
            reason: format!("run input does not serialize: {error}"),
        })?;
    std::fs::write(input_path, input_text + "\n").map_err(|error| DriverError::Infrastructure {
        reason: format!("cannot write run input ({}): {error}", input_path.display()),
    })?;

    let finished = bounded_process(
        |cmd| {
            cmd.arg("run").arg(input_path).arg("--out").arg(output_path);
        },
        tools_dir,
        script,
        timeout,
    )?;

    let text = match std::fs::read_to_string(output_path) {
        Ok(text) if !text.trim().is_empty() => text,
        _ if finished.success => {
            return Err(DriverError::Infrastructure {
                reason: format!(
                    "the driver exited clean but wrote no output ({}) — log: {}",
                    output_path.display(),
                    finished.log_path.display()
                ),
            });
        }
        _ => {
            return Err(DriverError::Infrastructure {
                reason: format!(
                    "the driver produced no output ({}): {} — log: {}",
                    output_path.display(),
                    finished.stderr.trim(),
                    finished.log_path.display()
                ),
            });
        }
    };

    let parsed: RunOutput =
        serde_json::from_str(&text).map_err(|error| DriverError::Infrastructure {
            reason: format!(
                "run output does not parse ({}): {error} — log: {}",
                output_path.display(),
                finished.log_path.display()
            ),
        })?;

    // A clean driver exit with a fatal record inside is a typed infrastructure
    // failure AFTER the parse — the evidence (scenarios ran so far) is kept.
    if let Some(fatal) = parsed.fatal.as_deref() {
        return Err(DriverError::Infrastructure {
            reason: format!(
                "driver battery fatality: {fatal} — log: {}",
                finished.log_path.display()
            ),
        });
    }
    Ok(parsed)
}
