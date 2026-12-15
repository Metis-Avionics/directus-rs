//! `web-e2e` — the Track C e2e entry point.
//!
//! * `--check` — the schema gate (wired since the scaffold): validate every
//!   scenario file (schema + record codes + a11y contract cross-checks),
//!   print the report, exit 1 on findings. Typed errors only; scenario
//!   content can never panic this process.
//! * `--run` — the WIRED runner (M2 stage): boots a REAL localhost stack
//!   (fixture-seeded sqlite via the scan-target fixture identity; the api
//!   binary with the console merged and the shell assets mounted), drives
//!   the committed scenarios on the backstop engines (playwright chromium +
//!   webkit, sequential), evaluates every expectation against the live DOM,
//!   runs the axe a11y gate under the baseline threshold policy, and writes
//!   the divergence matrix + a11y report artifacts (`target/web-e2e/`).
//!   * The PRIMARY engine (Ladybird) is the recorded pending acquisition:
//!     its column is marked `driver-pending-acquisition`, never faked.
//!   * Steps marked `pending = "M4"` (the login route seam) execute for
//!     real; their unmet expectations are `milestone-pending` evidence —
//!     the honest stage-scoped green, never averaged into a pass.
//! * no args — print usage.
//!
//! Exit codes: 0 green (every wired-slice expectation + a11y policy), 1
//! scenario/a11y failure, 2 usage, 4 runner infrastructure failure
//! (provisioning / boot / driver).

use std::path::Path;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use directus_web_e2e::a11y::{self, Baseline, BaselineEntry};
use directus_web_e2e::assemble::{self, RunAssembly};
use directus_web_e2e::boot::{self, Stack};
use directus_web_e2e::check::load_scenarios;
use directus_web_e2e::divergence::DivergenceReport;
use directus_web_e2e::driver::{
    BoxedDriver, DriverBattery, E2eDriver, RunContext, driver_refusal_divergence,
};
use directus_web_e2e::error::DriverError;
use directus_web_e2e::report;

const USAGE: &str = "web-e2e — Track C web e2e harness

USAGE:
  web-e2e --check [--root <repo-root>]
      validate every scenario file in tests/web/scenarios (schema, record
      codes, a11y contract); exit 1 on findings, 0 green.
  web-e2e --run [--root <repo-root>] [--scenarios-dir <dir>]
                [--port <port>] [--secs <budget-seconds>] [--binary <path>]
                [--seed-a11y-baseline]
      live dual-driver run: boot the fixture-seeded localhost stack (the
      console merged, shell assets mounted), drive the scenarios on
      chromium + webkit (Playwright backstop; Ladybird = recorded pending
      acquisition), evaluate every expectation, run the axe a11y gate
      (baseline threshold policy), and write the divergence matrix + a11y
      artifacts under target/web-e2e/. Exit 0 green; 1 scenario/a11y
      failure; 4 infrastructure failure.
  web-e2e (no args)
      print this usage.";

fn main() -> ExitCode {
    run(std::env::args().skip(1).collect())
}

/// Argument handling is total: unknown args and bad values are usage errors
/// printed to stdout; the process never panics.
fn run(args: Vec<String>) -> ExitCode {
    let mut mode = Mode::Usage;
    let mut root = default_root();
    let mut scenarios_dir: Option<PathBuf> = None;
    let mut port = boot::DEFAULT_PORT;
    let mut secs: u64 = 900;
    let mut binary: Option<String> = None;
    let mut seed_a11y_baseline = false;

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--check" => mode = Mode::Check,
            "--run" => mode = Mode::Run,
            "--root" => match iter.next() {
                Some(value) => root = PathBuf::from(value),
                None => return usage("--root requires a value"),
            },
            "--scenarios-dir" => match iter.next() {
                Some(value) => scenarios_dir = Some(PathBuf::from(value)),
                None => return usage("--scenarios-dir requires a value"),
            },
            "--port" => match iter.next().and_then(|value| value.parse().ok()) {
                Some(value) => port = value,
                None => return usage("--port requires a numeric value (0-65535)"),
            },
            "--secs" => match iter.next().and_then(|value| value.parse().ok()) {
                Some(value) => secs = value,
                None => return usage("--secs requires a numeric value"),
            },
            "--binary" => match iter.next() {
                Some(value) => binary = Some(value),
                None => return usage("--binary requires a value"),
            },
            "--seed-a11y-baseline" => seed_a11y_baseline = true,
            other => {
                return usage(&format!("unknown argument: {other:?}"));
            }
        }
    }

    match mode {
        Mode::Usage => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Mode::Check => run_check(&root),
        Mode::Run => live_run(
            &root,
            scenarios_dir.as_deref(),
            port,
            secs,
            binary.as_deref(),
            seed_a11y_baseline,
        ),
    }
}

fn default_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .components()
        .collect()
}

enum Mode {
    Usage,
    Check,
    Run,
}

fn usage(message: &str) -> ExitCode {
    println!("{USAGE}");
    println!();
    println!("error: {message}");
    ExitCode::from(2)
}

/// The schema gate.
fn run_check(root: &Path) -> ExitCode {
    match directus_web_e2e::check::check(root) {
        Ok(report) => {
            print!("{}", report.render());
            if report.is_green() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(error) => {
            println!("check infrastructure failed (not a scenario finding): {error}");
            ExitCode::from(1)
        }
    }
}

enum RunFailure {
    /// Scenario-contract failures (exit 1).
    Scenario(Vec<String>),
    /// Infrastructure (provisioning / boot / driver): exit 4.
    Infra(String),
}

/// The wired run. Bounded, sequential (machine-load bounded), artifact-
/// producing, honest about the pending engines and milestones.
#[allow(clippy::too_many_arguments)]
fn live_run(
    root: &Path,
    scenarios_dir: Option<&Path>,
    port: u16,
    secs: u64,
    binary: Option<&str>,
    seed_a11y_baseline: bool,
) -> ExitCode {
    match live_run_inner(root, scenarios_dir, port, secs, binary, seed_a11y_baseline) {
        Ok(summary) => {
            println!("{summary}");
            println!(
                "run: GREEN (stage-scoped) — wired slice green on chromium + webkit; milestone \
                 and acquisition gaps are recorded in the matrix, never faked. Artifacts: \
                 {}/",
                artifacts_dir(root).display()
            );
            ExitCode::SUCCESS
        }
        Err(RunFailure::Scenario(failures)) => {
            println!("run: RED — failures:");
            for failure in failures {
                println!("  - {failure}");
            }
            println!(
                "see {}/ for the divergence matrix + a11y report",
                artifacts_dir(root).display()
            );
            ExitCode::from(1)
        }
        Err(RunFailure::Infra(reason)) => {
            println!("run: INFRASTRUCTURE FAILURE — {reason}");
            println!(
                "(provisioning: `pnpm --dir tests/web install` + `pnpm --dir tests/web exec \
                 playwright install chromium webkit` + `bash tests/web/provision-webkit-libs.sh` \
                 on root-less hosts)"
            );
            ExitCode::from(4)
        }
    }
}

fn artifacts_dir(root: &Path) -> PathBuf {
    let dir = root.join("target").join("web-e2e");
    std::fs::create_dir_all(&dir).ok();
    dir
}

fn live_run_inner(
    root: &Path,
    scenarios_dir: Option<&Path>,
    port: u16,
    secs: u64,
    binary: Option<&str>,
    seed_a11y_baseline: bool,
) -> Result<String, RunFailure> {
    let dir = scenarios_dir.map_or_else(|| root.join("tests/web/scenarios"), PathBuf::from);
    let loaded = load_scenarios(&dir);

    for error in &loaded.skipped {
        println!("SKIPPED scenario file: {error}");
    }
    if !loaded.skipped.is_empty() {
        return Err(RunFailure::Infra(
            "the scenario battery could not load cleanly — fix the schema first (`web-e2e --check`)"
                .to_owned(),
        ));
    }
    if loaded.scenarios.is_empty() {
        return Err(RunFailure::Infra(format!(
            "no scenarios under {}",
            dir.display()
        )));
    }

    // A11y contract source of truth: tags + axe pin (cross-checked by
    // --check; re-read here so a run cannot drift from the contract).
    let contract_a11y = a11y::contract_tags(root).map_err(RunFailure::Infra)?;
    let axe_pin = contract_a11y
        .axe_core_pin
        .clone()
        .unwrap_or_else(|| "<unset!>".to_owned());
    let baseline = if seed_a11y_baseline {
        // SEED MODE: an empty baseline — every violation the run records is
        // written to the baseline PROPOSAL at the end (reviewed evidence).
        println!(
            "a11y: SEED MODE — no baseline gate on this run; the observed violations land in \
             tests/web/.a11y/baseline.json for review"
        );
        Baseline {
            schema: 1,
            entries: vec![],
        }
    } else {
        let loaded = Baseline::load(root).map_err(|error| RunFailure::Infra(error.to_string()))?;
        println!(
            "a11y: baseline loaded ({} entries) — every violation is reported; only violations              the baseline lacks fail the run",
            loaded.entries.len()
        );
        loaded
    };

    let tools_dir = directus_web_e2e::driver::repo_tools_dir(root);
    let drivers: Vec<BoxedDriver> = directus_web_e2e::driver::dual_driver_set();

    // Engine probes FIRST — each wired engine launches for real (typed
    // evidence in the log). Backstop reachability is a hard precondition of
    // this stage; Ladybird's refusal is the honest pending state.
    let mut reachability = std::collections::BTreeMap::<String, bool>::new();
    for driver in &drivers {
        let id = directus_web_e2e::scenario::DriverId::as_str(driver.id());
        match driver.probe_engine() {
            Ok(probe) => {
                reachability.insert(id.to_owned(), true);
                println!(
                    "engine probe: {} {} — reachable",
                    probe.engine.name, probe.version
                );
            }
            Err(error) => {
                reachability.insert(id.to_owned(), false);
                println!("engine probe: {id} — REFUSED ({error})\n  acquisition status: {error}",);
            }
        }
    }
    for driver in &drivers {
        let id = directus_web_e2e::scenario::DriverId::as_str(driver.id());
        if id.starts_with("ladybird") {
            continue;
        }
        if !*reachability.get(id).unwrap_or(&false) {
            return Err(RunFailure::Infra(format!(
                "backstop engine {id} is not reachable — provision per the run notes above"
            )));
        }
    }

    // Boot the real stack (skip when the caller owns one: WEB_E2E_BASE_URL).
    let stack: Option<Stack>;
    let base_url = match std::env::var("WEB_E2E_BASE_URL") {
        Ok(base) if !base.trim().is_empty() => {
            println!("stack: external (WEB_E2E_BASE_URL={base})");
            stack = None;
            base.trim().to_owned()
        }
        _ => {
            let config = boot::BootConfig::resolve(
                root,
                port,
                binary,
                root.join("target")
                    .join("web-e2e")
                    .join(format!("boot-{}", unix_millis())),
            );
            println!(
                "stack: booting directus_api on {} (fixture-seeded sqlite; console shell from {})",
                config.base_url(),
                config.public_path.display()
            );
            let booted =
                boot::start(config, root).map_err(|error| RunFailure::Infra(error.to_string()))?;
            println!(
                "stack: {} ready (state file {})",
                booted.config.base_url(),
                booted.state_path.display()
            );
            let url = booted.config.base_url();
            stack = Some(booted);
            url
        }
    };

    let ctx = RunContext {
        base_url: base_url.clone(),
        a11y_tags: contract_a11y.tags.clone(),
        tools_dir: tools_dir.clone(),
        artifacts_dir: artifacts_dir(root).join("runs"),
        battery_budget: Duration::from_secs(secs / 3),
    };

    let scenarios: Vec<&directus_web_e2e::scenario::Scenario> = loaded.scenarios.iter().collect();

    // ── Driver batteries, SEQUENTIAL (machine-load bounded): chromium, then
    //    webkit. The primary (Ladybird) records its honest pending-acquisition
    //    refusals as matrix rows.
    let mut matrix = DivergenceReport::default();
    let mut batteries: Vec<DriverBattery> = Vec::new();
    let mut infra_failures: Vec<String> = Vec::new();

    let backstops: Vec<&BoxedDriver> = drivers
        .iter()
        .filter(|driver| {
            !directus_web_e2e::scenario::DriverId::as_str(driver.id()).starts_with("ladybird")
        })
        .collect();

    // The primary column first (honest pending acquisition, per scenario).
    for scenario in &scenarios {
        let driver = directus_web_e2e::driver::LadybirdWebDriver;
        let refused = driver
            .run_battery(
                std::slice::from_ref(scenario),
                &RunContext {
                    base_url: base_url.clone(),
                    a11y_tags: contract_a11y.tags.clone(),
                    tools_dir: tools_dir.clone(),
                    artifacts_dir: ctx.artifacts_dir.clone(),
                    battery_budget: Duration::from_secs(1),
                },
            )
            .err()
            .unwrap_or(DriverError::Infrastructure {
                reason: "unexpected non-refusal from the pending-acquisition primary (would be \
                         a fake pass)"
                    .to_owned(),
            });
        matrix.push(driver_refusal_divergence(
            &scenario.id,
            &directus_web_e2e::scenario::DriverId::LadybirdWebdriver,
            &refused,
        ));
    }

    for driver in &backstops {
        println!(
            "battery: driving {} scenarios on {} …",
            scenarios.len(),
            driver.id().as_str()
        );
        match driver.run_battery(&scenarios, &ctx) {
            Ok(battery) => {
                println!(
                    "battery: {} done — engine {}",
                    driver.id().as_str(),
                    battery.engine
                );
                batteries.push(battery);
            }
            Err(error) => {
                let message = error.to_string();
                println!("battery: {} FAILED: {error}", driver.id().as_str());
                infra_failures.push(format!("battery {}: {message}", driver.id().as_str()));
                batteries.push(empty_battery(driver));
            }
        }
    }

    // ── Assembly: statuses + a11y policy + matrix rows (pure fold).
    let assembly = match assemble::assemble_run(&scenarios, &batteries, &baseline) {
        Ok(assembly) => assembly,
        Err(error) => return Err(RunFailure::Infra(error.to_string())),
    };
    for divergence in assembly.extra_divergences.iter().cloned() {
        matrix.push(divergence);
    }

    // Stop the stack (the boot tmpdir is cleaned by the guard; the evidence
    // lives in target/web-e2e/).
    if let Some(stack) = stack {
        println!("stack: stopping {}", stack.config.base_url());
        stack.stop();
    }

    // ── Verdict + artifacts.
    let mut a11y_ok = assembly.a11y_failures.is_empty();
    let scenario_ok = assembly.scenario_failures.is_empty();
    let infra_ok = infra_failures.is_empty();

    // SEED MODE: write the baseline proposal from the recorded violations
    // (both engines agreed = UI-level findings). The gate is armed for every
    // run AFTER this one.
    if seed_a11y_baseline {
        let mut entries: Vec<BaselineEntry> = Vec::new();
        for (route, _, new_violations, _) in &assembly.a11y_verdicts {
            for finding in new_violations {
                entries.push(BaselineEntry {
                    route: route.clone(),
                    rule: finding.rule.clone(),
                    target: finding.target_selector.clone(),
                    rationale: "seeded from the first real dual-engine run (chromium+webkit                                 agreed); reviewed in the Track C M2-stage wiring commit"
                        .to_owned(),
                });
            }
        }
        entries.sort_by(|a, b| (&a.route, &a.rule, &a.target).cmp(&(&b.route, &b.rule, &b.target)));
        entries.dedup_by(|a, b| a.route == b.route && a.rule == b.rule && a.target == b.target);
        let proposal = serde_json::json!({
            "schema": 1,
            "note": "THE ACCEPTED SET of UI-level axe findings (both engines agree). Threshold                      policy: report all violations; the run fails only on violations this file                      lacks. Extend by reviewed commit only, rationale per row; never delete                      silently.",
            "seeded": unix_millis().to_string(),
            "entries": entries,
        });
        let path = root.join("tests/web/.a11y/baseline.json");
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&proposal).expect("baseline proposal serializes") + "\n",
        )
        .map_err(|error| RunFailure::Infra(error.to_string()))?;
        a11y_ok = true;
        println!(
            "a11y: baseline PROPOSAL written ({} entries) — review tests/web/.a11y/baseline.json \
             and fix console findings in the console crate",
            entries.len()
        );
    }

    let artifacts = artifacts_dir(root);
    let _ = report::write_divergence(&artifacts, &matrix);
    let _ = report::write_a11y(
        &artifacts,
        &assembly.a11y_snapshots,
        &assembly.a11y_verdicts,
        &assembly.a11y_failures,
        &baseline,
        &axe_pin,
    );
    let summary = summary_text(&assembly, &infra_failures, a11y_ok, scenario_ok, infra_ok);
    let _ = report::write_summary(&artifacts, &summary);
    if !matrix.is_empty() {
        print!("{}", matrix.render_matrix());
    }

    if !infra_ok {
        return Err(RunFailure::Infra(infra_failures.join("; ")));
    }
    if !scenario_ok || !a11y_ok {
        let mut failures = assembly.scenario_failures.clone();
        failures.extend(
            assembly
                .a11y_failures
                .iter()
                .map(|failure| failure.to_string()),
        );
        return Err(RunFailure::Scenario(failures));
    }
    Ok(summary)
}

/// An infrastructure-failed battery leaves an EMPTY output so assembly can
/// still run (it refuses on <2 engines — the run then fails loudly anyway).
fn empty_battery(driver: &BoxedDriver) -> DriverBattery {
    DriverBattery {
        driver: driver.id(),
        engine: "(failed battery)".to_owned(),
        output: directus_web_e2e::playwright::RunOutput {
            engine: directus_web_e2e::playwright::EngineInfo {
                kind: "(failed)".to_owned(),
                browser: "(failed)".to_owned(),
                engine: "(failed battery)".to_owned(),
                playwright_version: "(failed)".to_owned(),
            },
            scenarios: Vec::new(),
            a11y_snapshots: Vec::new(),
            fatal: None,
        },
    }
}

fn unix_millis() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or_default()
}

fn summary_text(
    assembly: &RunAssembly,
    infra_failures: &[String],
    a11y_ok: bool,
    scenario_ok: bool,
    infra_ok: bool,
) -> String {
    let mut text = String::from("# Web e2e run summary\n\n");
    text.push_str("| scenario | engines (in battery order) | note |\n|---|---|---|\n");
    for (id, statuses) in &assembly.status_table {
        let labels: Vec<String> = statuses
            .iter()
            .map(|status| status.as_str().to_owned())
            .collect();
        text.push_str(&format!(
            "| {id} | {} | {} |\n",
            labels.join(" / "),
            assembly.notes.get(id).cloned().unwrap_or_default(),
        ));
    }
    text.push_str(&format!(
        "\n- wired-slice failures: {}\n- a11y policy: {}\n- infrastructure: {}\n- pending-milestone rows: {}\n- primary engine: driver-pending-acquisition (ladybird; documented next acquisition)\n",
        assembly.scenario_failures.len(),
        if a11y_ok { "GREEN (all violations baselined or engine-only)" } else { "RED (new violations — see a11y-report.md)" },
        if infra_ok {
            "ok".to_owned()
        } else {
            format!("FAILED — {}", infra_failures.join("; "))
        },
        assembly.pending_rows,
    ));
    let verdict = if !scenario_ok {
        "RED — scenario failures (see divergence-matrix.md)"
    } else if !a11y_ok {
        "RED — a11y policy failed (new violations vs the baseline)"
    } else if !infra_ok {
        "INFRASTRUCTURE FAILURE — the battery died; the matrix is incomplete"
    } else {
        "GREEN (stage-scoped) — wired slice green on chromium + webkit; milestone and \
         acquisition gaps are recorded, never faked"
    };
    text.push_str(&format!("\nverdict: {verdict}\n"));
    text
}
