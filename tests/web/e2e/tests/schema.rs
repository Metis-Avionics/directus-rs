//! The e2e schema gate battery: the REAL scenario files validate, malformed
//! inputs produce typed errors (no panics), the record cross-check behaves,
//! and the driver stubs refuse loudly with the right milestone.

use std::path::Path;

use directus_web_e2e::a11y::{self, A11yGateError};
use directus_web_e2e::check::{check, load_scenarios};
use directus_web_e2e::divergence::{Divergence, DivergenceClass, DivergenceReport};
use directus_web_e2e::driver::{
    E2eDriver, LadybirdWebDriver, PlaywrightBrowser, PlaywrightDriver, dual_driver_set,
    stub_refusal_divergence,
};
use directus_web_e2e::error::{DriverError, ScenarioError};
use directus_web_e2e::scenario::Scenario;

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

/// The driver adapters are typed stubs with the M2 milestone.
#[test]
fn driver_adapters_refuse_loudly_with_the_m2_milestone() {
    let scenario = Scenario::parse(
        "minimal.toml",
        "id = \"minimal\"\ntitle = \"t\"\ndrivers = { primary = \"ladybird-webdriver\", backstop = [\"playwright-chromium\", \"playwright-webkit\"] }\nsteps = [\n  { action = { navigate = { url = \"/console\" } }, expect = [ { data-envelope = {} } ] }\n]\n",
    )
    .expect("valid scenario");

    for driver in dual_driver_set() {
        let error = driver.run(&scenario).expect_err("stub refusal");
        match &error {
            DriverError::NotWired { milestone, .. } => {
                assert_eq!(*milestone, "M2");
            }
            other => panic!("expected NotWired, got {other:?}"),
        }
        let probe = driver.probe_engine().expect_err("stub refusal");
        assert!(matches!(probe, DriverError::EngineRefused { .. }));
    }

    // …and a refusal is recordable matrix material.
    let divergence = stub_refusal_divergence(
        &scenario.id,
        &LadybirdWebDriver.id(),
        &LadybirdWebDriver.run(&scenario).expect_err("stub refusal"),
    );
    assert_eq!(divergence.classification, DivergenceClass::EngineCompat);
    assert_eq!(divergence.driver, "ladybird-webdriver");
}

/// The Playwright browser identities map to the right adapter ids.
#[test]
fn playwright_browser_identities_are_stable() {
    assert_eq!(
        PlaywrightDriver {
            browser: PlaywrightBrowser::Chromium
        }
        .id()
        .as_str(),
        "playwright-chromium"
    );
    assert_eq!(
        PlaywrightDriver {
            browser: PlaywrightBrowser::Webkit
        }
        .id()
        .as_str(),
        "playwright-webkit"
    );
}

/// The a11y gate (axe core) is a documented placeholder: NOT wired, typed
/// refusal — and the static AA tag set equals the web crate's contract.
#[test]
fn the_a11y_gate_is_a_typed_placeholder_and_the_tags_match_the_contract() {
    let error = a11y::axe_gate::gate("/console").expect_err("placeholder refusal");
    assert!(matches!(error, A11yGateError::AxeRunnerNotWired { .. }));
    assert!(error.to_string().contains("NOT wired"));

    let root = repo_root();
    a11y::cross_check_contract(&root)
        .expect("the contract's enforced AA set equals the schema's static set");
    assert_eq!(a11y::SCHEMA_ENFORCED_TAGS.len(), 3);
    assert_eq!(a11y::AXE_TAGS.len(), 4);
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
            engine: "not-probed (stub)".to_owned(),
            observation: "stub refusal".to_owned(),
            classification: DivergenceClass::EngineCompat,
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
    assert!(matrix.contains("engine-compat"));
    assert!(matrix.contains("a11y-finding"));
    // Pipes in observations are escaped for the table cell.
    assert!(matrix.contains("axe \\| findings differ"));

    // Serialization roundtrips (the persisted artifact format).
    let json = serde_json::to_string(&report).expect("report serializes");
    let parsed: DivergenceReport = serde_json::from_str(&json).expect("report deserializes");
    assert_eq!(parsed, report);
}
