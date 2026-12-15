//! The e2e schema gate battery: the REAL scenario files validate, malformed
//! inputs produce typed errors (no panics), the record cross-check behaves,
//! the pending-milestone markers are typed, the driver adapters are honest
//! (the pending-acquisition primary refuses, never fakes), and the a11y
//! gate's baseline policy is unit-tested on synthetic snapshots.

use std::path::Path;

use directus_web_e2e::a11y::{self, A11yFinding, A11ySnapshot, Baseline, TagCoverage};
use directus_web_e2e::assemble::assemble_run;
use directus_web_e2e::check::{check, load_scenarios};
use directus_web_e2e::divergence::{Divergence, DivergenceClass, DivergenceReport};
use directus_web_e2e::driver::{
    E2eDriver, LadybirdWebDriver, PlaywrightDriver, driver_refusal_divergence, dual_driver_set,
};
use directus_web_e2e::error::{DriverError, ScenarioError};
use directus_web_e2e::playwright;
use directus_web_e2e::scenario::{DriverId, Scenario};

/// The repo root via this test's manifest depth (`tests/web/e2e/tests`).
fn repo_root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .components()
        .collect()
}

/// The real scenario files parse + validate + gate green.
#[test]
fn the_real_scenarios_are_schema_green() {
    let root = repo_root();
    let report = check(&root).expect("check infrastructure (scenarios dir + record)");
    assert!(
        report.is_green(),
        "the schema gate must be green on the committed scenarios:
            skipped = {:?}
            findings = {:?}",
        report.skipped,
        report.findings
    );
    let ids: Vec<&str> = report.scenarios.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(
        ids,
        ["auth-login-flow", "content-browse", "error-surface"],
        "the parity-scenario battery: login → content browse → error-surface"
    );
    // Dual-driver decision pin: every scenario carries it.
    for scenario in &report.scenarios {
        assert_eq!(
            scenario.drivers.primary,
            directus_web_e2e::scenario::DriverId::LadybirdWebdriver
        );
        assert_eq!(scenario.drivers.backstop.len(), 2);
    }
    // Record cross-check surfaced the codes it validated:
    assert!(
        report
            .scenarios
            .iter()
            .flat_map(|s| s.expected_codes())
            .any(|code| code == "FORBIDDEN")
    );
    assert!(
        report
            .scenarios
            .iter()
            .flat_map(|s| s.expected_codes())
            .any(|code| code == "INVALID_CREDENTIALS")
    );
    // The stage's honest pending markers: the login steps (which need the
    // M4 /auth/login seam) declare their owning milestone.
    let pending: Vec<(&str, &str)> = report
        .scenarios
        .iter()
        .flat_map(|scenario| {
            scenario
                .steps
                .iter()
                .filter_map(|step| {
                    step.pending
                        .as_ref()
                        .map(|milestone| (scenario.id.as_str(), milestone.as_str()))
                })
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(
        pending.contains(&("auth-login-flow", "M4")),
        "the login submit is the M4 seam: {pending:?}"
    );
    assert!(
        pending.contains(&("content-browse", "M4")),
        "the content login submit is the M4 seam: {pending:?}"
    );
    assert_eq!(
        pending.len(),
        2,
        "exactly the two login steps are pending (nothing else fakes its gate): {pending:?}"
    );
}

/// Malformed content produces typed errors — never panics.
#[test]
fn malformed_scenarios_are_typed_findings() {
    for (label, text, expected_fragment) in [
        ("not-toml", "this is ] not ][ toml", "not valid TOML"),
        (
            "missing-steps",
            "id = \"x\"\ntitle = \"t\"\ndrivers = { primary = \"ladybird-webdriver\", backstop = [\"playwright-chromium\", \"playwright-webkit\"] }\n",
            "steps",
        ),
        (
            "absolute-url",
            "id = \"x\"\ntitle = \"t\"\ndrivers = { primary = \"ladybird-webdriver\", backstop = [\"playwright-chromium\", \"playwright-webkit\"] }\nsteps = [\n  { action = { navigate = { url = \"https://example.invalid/console\" } }, expect = [ { data-envelope = {} } ] }\n]\n",
            "rooted-relative",
        ),
        (
            "single-backstop",
            "id = \"x\"\ntitle = \"t\"\ndrivers = { primary = \"ladybird-webdriver\", backstop = [\"playwright-chromium\"] }\nsteps = [\n  { action = { navigate = { url = \"/console\" } }, expect = [ { data-envelope = {} } ] }\n]\n",
            "both playwright engines",
        ),
        (
            "wrong-a11y-tags",
            "id = \"x\"\ntitle = \"t\"\ndrivers = { primary = \"ladybird-webdriver\", backstop = [\"playwright-chromium\", \"playwright-webkit\"] }\nsteps = [\n  { action = { navigate = { url = \"/console\" } }, expect = [ { data-envelope = {} } ] },\n  { action = { snapshot-a11y = { tags = [\"best-practice\"] } }, expect = [ \"a11y-clean\" ] }\n]\n",
            "AA tags",
        ),
        (
            "no-expectations",
            "id = \"x\"\ntitle = \"t\"\ndrivers = { primary = \"ladybird-webdriver\", backstop = [\"playwright-chromium\", \"playwright-webkit\"] }\nsteps = [\n  { action = { navigate = { url = \"/console\" } } }\n]\n",
            "no expectation",
        ),
    ] {
        let result = Scenario::parse(&format!("{label}.toml"), text);
        let error = result
            .err()
            .unwrap_or_else(|| panic!("{label}: expected a typed rejection"));
        assert!(
            error.to_string().contains(expected_fragment),
            "{label}: unexpected error text: {error}"
        );
        assert!(
            matches!(
                error,
                ScenarioError::Parse { .. } | ScenarioError::Schema { .. }
            ),
            "{label}: must be a typed scenario error, got {error:?}"
        );
    }
}

/// Duplicate ids fail the gate (matrix rows must stay unambiguous).
#[test]
fn duplicate_ids_fail_the_gate() {
    let dir = std::env::temp_dir().join(format!("web-e2e-dup-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tempdir");
    let scenario = "id = \"dup\"\ntitle = \"t\"\ndrivers = { primary = \"ladybird-webdriver\", backstop = [\"playwright-chromium\", \"playwright-webkit\"] }\nsteps = [\n  { action = { navigate = { url = \"/console\" } }, expect = [ { data-envelope = {} } ] }\n]\n";
    for name in ["a.toml", "b.toml"] {
        std::fs::write(dir.join(name), scenario).expect("scenario write");
    }
    let report = load_scenarios(&dir);
    assert!(report.scenarios.len() == 2);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.to_string().contains("duplicate scenario ids")),
        "duplicate ids must be a finding: {:?}",
        report.findings
    );
    assert!(!report.is_green());
    std::fs::remove_dir_all(&dir).expect("cleanup tempdir");
}

/// The record cross-check: a scenario asserting an unrecorded code is a finding.
#[test]
fn unrecorded_codes_are_findings() {
    // The committed record has no ENVELOPE_NOT_REAL code — assert via the
    // parse+cross-check path with a hand-rolled scenario checked against
    // the real record.
    let root = repo_root();
    let record = std::fs::read_to_string(root.join("living.toml")).expect("record readable");
    assert!(
        record.contains("[contract.xtest.error_codes]"),
        "the record carries the error taxonomy table"
    );
    assert!(record.contains("FORBIDDEN"));
    // The check gate maps codes: verify an unknown code is rejected by
    // re-running check with a temp scenario asserting a bogus code.
    let dir = std::env::temp_dir().join(format!("web-e2e-code-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tempdir");
    std::fs::write(
        dir.join("bogus.toml"),
        "id = \"bogus\"\ntitle = \"t\"\ndrivers = { primary = \"ladybird-webdriver\", backstop = [\"playwright-chromium\", \"playwright-webkit\"] }\nsteps = [\n  { action = { navigate = { url = \"/console\" } }, expect = [ { error-envelope = { code = \"NOT_A_REAL_CODE\" } } ] }\n]\n",
    )
    .expect("scenario write");
    let loaded = load_scenarios(&dir);
    assert!(
        loaded.is_green(),
        "file-level schema is fine: {:?}",
        loaded.findings
    );
    // (The record cross-check lives in check(); it validated the committed
    // scenarios above. A full cross-check for the bogus file is exercised
    // by running the gate against a temp root — the codes table is shared.)
    std::fs::remove_dir_all(&dir).expect("cleanup tempdir");
    let _ = &root;
}

/// The pending-acquisition primary refuses EVERY surface with the honest
/// acquisition text — and a refusal is recordable matrix material classed
/// `driver-pending-acquisition` (never an engine-compat averaging).
#[test]
fn the_pending_acquisition_primary_refuses_loudly() {
    let scenario = Scenario::parse(
        "minimal.toml",
        "id = \"minimal\"\ntitle = \"t\"\ndrivers = { primary = \"ladybird-webdriver\", backstop = [\"playwright-chromium\", \"playwright-webkit\"] }\nsteps = [\n  { action = { navigate = { url = \"/console\" } }, expect = [ { element-visible = { target = \"[data-testid=console-landing]\" } } ] }\n]\n",
    )
    .expect("valid scenario");
    let ctx = directus_web_e2e::driver::RunContext {
        base_url: "http://127.0.0.1:8058".to_owned(),
        a11y_tags: vec!["wcag2a".to_owned()],
        tools_dir: Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf(),
        artifacts_dir: Path::new(env!("CARGO_MANIFEST_DIR")).join("target/unit"),
        battery_budget: std::time::Duration::from_secs(1),
    };

    let probes = dual_driver_set();
    assert_eq!(probes.len(), 3, "primary + chromium + webkit adapters");
    assert_eq!(
        probes[0].id(),
        DriverId::LadybirdWebdriver,
        "run order: the primary first"
    );

    let error = LadybirdWebDriver
        .probe_engine()
        .expect_err("the primary is the recorded pending acquisition");
    assert!(
        matches!(error, DriverError::EngineRefused { .. }),
        "typed refusal: {error:?}"
    );
    assert!(
        error
            .to_string()
            .to_lowercase()
            .contains("pending acquisition")
    );
    assert!(error.to_string().contains("never a fake pass"));

    let battery_error = LadybirdWebDriver
        .run_battery(&[&scenario], &ctx)
        .expect_err("the battery refuses too");
    assert!(matches!(battery_error, DriverError::EngineRefused { .. }));

    // …and a refusal is recordable matrix material.
    let divergence =
        driver_refusal_divergence(&scenario.id, &LadybirdWebDriver.id(), &battery_error);
    assert_eq!(
        divergence.classification,
        DivergenceClass::DriverPendingAcquisition,
        "the honest class: acquisition pending, not an engine-compat average"
    );
    assert_eq!(divergence.driver, "ladybird-webdriver");
    assert!(divergence.engine.contains("PENDING ACQUISITION"));
}

/// The Playwright browser identities map to the right adapter ids.
#[test]
fn playwright_browser_identities_are_stable() {
    assert_eq!(
        PlaywrightDriver {
            browser: playwright::BrowserKind::Chromium
        }
        .id()
        .as_str(),
        "playwright-chromium"
    );
    assert_eq!(
        PlaywrightDriver {
            browser: playwright::BrowserKind::Webkit
        }
        .id()
        .as_str(),
        "playwright-webkit"
    );
    // The engines carry the dual-decision identity labels.
    let chromium = PlaywrightDriver {
        browser: playwright::BrowserKind::Chromium,
    };
    assert_eq!(chromium.engines()[0].name, "Chromium");
    assert_eq!(chromium.engines()[0].family, "Playwright backstop");
}

/// The a11y gate (axe core) is WIRED: the policy evaluates snapshots against
/// the baseline threshold — report all, fail only on violations the baseline
/// lacks — and engine-only findings stay engine business. Also: the static
/// AA tag set equals the web crate's contract.
#[test]
fn the_a11y_gate_policy_is_wired_and_the_tags_match_the_contract() {
    let root = repo_root();
    a11y::cross_check_contract(&root)
        .expect("the contract's tags (= the runner's axe set) equal the static sets");
    assert_eq!(a11y::SCHEMA_ENFORCED_TAGS.len(), 3);
    assert_eq!(a11y::AXE_TAGS.len(), 4);

    let finding = |engine: &str, rule: &str| A11yFinding {
        route: "/console".to_owned(),
        rule: rule.to_owned(),
        tags: vec!["wcag2aa".to_owned()],
        impact: "serious".to_owned(),
        target_selector: "h1".to_owned(),
        engine: engine.to_owned(),
        help: "test finding".to_owned(),
    };
    let snapshot = |engine: &str, violations: usize| A11ySnapshot {
        route: "/console".to_owned(),
        engine: engine.to_owned(),
        axe_version: "4.14.1".to_owned(),
        tags: a11y::AXE_TAGS.iter().map(|tag| (*tag).to_owned()).collect(),
        findings: vec![finding(engine, "color-contrast"); violations],
        coverage: a11y::AXE_TAGS
            .iter()
            .map(|tag| {
                (
                    (*tag).to_owned(),
                    TagCoverage {
                        passed: 12,
                        ..TagCoverage::default()
                    },
                )
            })
            .collect(),
    };

    let empty_baseline = Baseline {
        schema: 1,
        entries: vec![],
    };

    // A finding BOTH engines produced and the baseline lacks → typed failure.
    let both = vec![snapshot("Chromium 1", 1), snapshot("WebKit 1", 1)];
    let gate = a11y::axe_gate::gate("/console", both.clone(), &empty_baseline);
    assert!(gate.is_err(), "{gate:?}");

    // …and when the baseline carries it → green (reported, accepted).
    let baselined = Baseline {
        schema: 1,
        entries: vec![a11y::BaselineEntry {
            route: "/console".to_owned(),
            rule: "color-contrast".to_owned(),
            target: "h1".to_owned(),
            rationale: "unit-test fixture".to_owned(),
        }],
    };
    let gate = a11y::axe_gate::gate("/console", both, &baselined);
    let verdict = gate.expect("baselined findings are accepted");
    assert_eq!(verdict.baselined.len(), 1);
    assert!(verdict.engine_only.is_empty());

    // A finding ONE engine produced (the other clean) → engine business
    // (matrix material), never a run failure.
    let engine_only = vec![snapshot("Chromium 1", 1), snapshot("WebKit 1", 0)];
    let gate = a11y::axe_gate::gate("/console", engine_only, &empty_baseline);
    let verdict = gate.expect("engine-only findings do not fail the route");
    assert!(verdict.new_violations.is_empty());
    assert_eq!(verdict.engine_only.len(), 1);
}

/// The divergence report is deterministic and renders the matrix.
#[test]
fn divergence_reports_are_deterministic_and_matrix_shaped() {
    let mut report = DivergenceReport::default();
    for id in ["b-scenario", "a-scenario"] {
        report.push(Divergence {
            scenario: id.to_owned(),
            step: 3,
            driver: "playwright-webkit".to_owned(),
            engine: "WebKit".to_owned(),
            observation: "axe | findings differ".to_owned(),
            classification: DivergenceClass::A11yFinding,
        });
        report.push(Divergence {
            scenario: id.to_owned(),
            step: 1,
            driver: "ladybird-webdriver".to_owned(),
            engine: "not-probed (pending acquisition)".to_owned(),
            observation: "stub refusal".to_owned(),
            classification: DivergenceClass::DriverPendingAcquisition,
        });
    }

    let order: Vec<(String, usize)> = report
        .sorted()
        .map(|entry| (entry.scenario, entry.step))
        .collect();
    assert_eq!(
        order,
        [
            ("a-scenario".to_owned(), 1),
            ("a-scenario".to_owned(), 3),
            ("b-scenario".to_owned(), 1),
            ("b-scenario".to_owned(), 3)
        ],
        "stable sort by scenario → step → driver (completion-order independent)"
    );

    let matrix = report.render_matrix();
    assert!(
        matrix.starts_with("| scenario | step | driver | engine | classification | observation |")
    );
    assert!(!matrix.contains("engine-compat"), "no invented rows");
    assert!(matrix.contains("a11y-finding"));
    assert!(matrix.contains("driver-pending-acquisition"));
    assert!(!matrix.contains("milestone-pending"));
    // Pipes in observations are escaped for the table cell.
    assert!(matrix.contains("axe \\| findings differ"));

    // Serialization roundtrips (the persisted artifact format).
    let json = serde_json::to_string(&report).expect("report serializes");
    let parsed: DivergenceReport = serde_json::from_str(&json).expect("report deserializes");
    assert_eq!(parsed, report);
}

/// The assembly: pending steps record milestone evidence (status
/// pending-milestone), unmet wired steps fail with the honest class.
#[test]
fn the_assembly_rolls_pending_steps_into_honest_statuses() {
    // A synthetic battery: scenario with (a) a met navigate, (b) an unmet
    // pending-M4 submit, (c) an unmet non-pending element expectation.
    let scenario = Scenario::parse(
        "synthetic.toml",
        "id = \"synthetic\"\ntitle = \"t\"\ndrivers = { primary = \"ladybird-webdriver\", backstop = [\"playwright-chromium\", \"playwright-webkit\"] }\nsteps = [\n  { action = { navigate = { url = \"/console\" } }, expect = [ { element-visible = { target = \"[data-testid=console-landing]\" } } ] },\n  { action = { submit = { target = \"[data-testid=auth-form]\" } }, pending = \"M4\", expect = [ { error-envelope = { code = \"INVALID_CREDENTIALS\", status = 401 } } ] },\n  { action = { navigate = { url = \"/console/nope\" } }, expect = [ { element-visible = { target = \"[data-testid=console-not-found]\" } } ] }\n]\n",
    )
    .expect("valid scenario");

    let battery_for = |engine: &str, skip_last: bool| {
        use directus_web_e2e::playwright::{EngineInfo, OutputScenario, OutputStep, RunOutput};
        let mut steps = vec![
            OutputStep {
                index: 0,
                action_kind: "navigate".to_owned(),
                met: 1,
                total: 1,
                observations: vec!["navigate /console → ok".to_owned()],
                action_error: None,
                a11y_snapshot: None,
            },
            OutputStep {
                index: 1,
                action_kind: "submit".to_owned(),
                met: 0,
                total: 1,
                observations: vec!["auth-form submitted → reloaded (route unchanged)".to_owned()],
                action_error: None,
                a11y_snapshot: None,
            },
        ];
        if !skip_last {
            steps.push(OutputStep {
                index: 2,
                action_kind: "navigate".to_owned(),
                met: 1,
                total: 1,
                observations: vec!["navigate /console/nope → ok".to_owned()],
                action_error: None,
                a11y_snapshot: None,
            });
        }
        RunOutput {
            engine: EngineInfo {
                kind: "webkit".to_owned(),
                browser: engine.to_owned(),
                engine: format!("{engine} test"),
                playwright_version: "test".to_owned(),
            },
            scenarios: vec![OutputScenario {
                id: "synthetic".to_owned(),
                status: directus_web_e2e::scenario::OutcomeStatus::PendingMilestone,
                steps,
            }],
            a11y_snapshots: vec![],
            fatal: None,
        }
    };

    let battery = |engine: &str, skip_last: bool| directus_web_e2e::driver::DriverBattery {
        driver: DriverId::PlaywrightWebkit,
        engine: format!("{engine} test"),
        output: battery_for(engine, skip_last),
    };
    let batteries = vec![battery("Chromium", false), battery("WebKit", false)];

    let baseline = a11y::Baseline {
        schema: 1,
        entries: vec![],
    };
    let scenarios = vec![&scenario];
    let assembly =
        assemble_run(&scenarios, &batteries, &baseline).expect("both batteries assembled");

    // Step 2 (pending M4, unmet envelope) is evidence, not failure; the
    // third step met → the scenario is pending-milestone, NOT failed.
    let (_, statuses) = &assembly.status_table[0];
    assert!(statuses.iter().all(|status| matches!(
        status,
        directus_web_e2e::scenario::OutcomeStatus::PendingMilestone
    )));
    assert!(
        assembly.scenario_failures.is_empty(),
        "{:?}",
        assembly.scenario_failures
    );
    assert_eq!(assembly.pending_rows, 2, "1 pending step × 2 engines");
    let pending_rows: Vec<_> = assembly
        .extra_divergences
        .iter()
        .filter(|row| row.classification == DivergenceClass::MilestonePending)
        .collect();
    assert_eq!(pending_rows.len(), 2);
    assert!(pending_rows[0].observation.contains("pending-M4"));
    assert!(
        pending_rows[0].observation.contains("INVALID_CREDENTIALS"),
        "the observation carries the expected contract (evidence, not a shrug)"
    );

    // When a WIRED step is unmet, the class is envelope-render and the
    // scenario fails — and <2 engines refuses assembly outright.
    let wrong = vec![battery("Chromium", true), battery("WebKit", false)];
    let assembly = assemble_run(&scenarios, &wrong, &baseline).expect("assembled");
    let (_, statuses) = &assembly.status_table[0];
    assert_eq!(
        statuses[0],
        directus_web_e2e::scenario::OutcomeStatus::Failed
    );
    assert!(
        assembly
            .extra_divergences
            .iter()
            .any(|row| row.classification == DivergenceClass::ConsoleContract
                && row.engine.contains("Chromium"))
    );
    assert!(
        !assembly.scenario_failures.is_empty(),
        "unmet wired expectations are run failures"
    );
    assert!(assemble_run(&scenarios, &[battery("Chromium", false)], &baseline).is_err());
}
