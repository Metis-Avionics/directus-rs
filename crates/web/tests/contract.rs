//! The Track C contract battery — machine checks over the embedded bytes.
//!
//! Mirrors the workspace's include_str! discipline (`crates/xtest` proves
//! living.toml against the tree; this crate proves `CONTRACT.toml` against
//! the REAL manifests and the program record):
//!
//! * **dioxus pin exactness** — the pin in `CONTRACT.toml`, the pin in the
//!   workspace `[workspace.dependencies]` table, and the direct edge from
//!   this crate's manifest must all be the exact same `=0.7.10`.
//! * **the consumer rule** — `[dependencies]` of this crate may not name any
//!   forbidden internal crate; the only internal dep is `directus-core`.
//! * **WCAG 2.2 AA as an enforced e2e contract** — the contract's tag set
//!   carries the AA core (wcag2a, wcag2aa, wcag22aa) and the e2e schema
//!   evidence exists on disk.
//! * **the M5 Studio-replacement parity gate** — declared with its OPEN
//!   definition pointer and the parity-scenario minimum.
//! * **record linkage** — every probe `expect_code` exists in living.toml
//!   `[contract.xtest.error_codes]`.
//! * **loud statuses** — the contract's status rows are in the policy
//!   vocabulary; no soft statuses.

use std::path::Path;

use directus_web::contract::{
    self, CONTRACT_TOML, CRATE_MANIFEST, LIVING_TOML, WORKSPACE_MANIFEST,
};
use serde_json::Value;
use toml::Table;

/// The smallest real source-file count of this crate — the scan below must
/// never silently scan an empty tree.
const MIN_SOURCE_FILES: usize = 6;

fn contract_table() -> (contract::TrackCContract, Table) {
    let parsed: Table = toml::from_str(CONTRACT_TOML).expect("CONTRACT.toml parses as TOML");
    let typed = contract::parse().expect("CONTRACT.toml parses into the typed shape");
    (typed, parsed)
}

fn workspace_value() -> Value {
    let parsed: Table = toml::from_str(WORKSPACE_MANIFEST).expect("workspace Cargo.toml parses");
    serde_json::to_value(parsed).expect("workspace manifest serializes")
}

fn crate_cargo_value() -> Value {
    let parsed: Table = toml::from_str(CRATE_MANIFEST).expect("crate Cargo.toml parses");
    serde_json::to_value(parsed).expect("crate manifest serializes")
}

fn living_value() -> Value {
    let parsed: Table = toml::from_str(LIVING_TOML).expect("living.toml parses");
    serde_json::to_value(parsed).expect("living record serializes")
}

/// dioxus pin exactness: one exact pin, three places, one value.
#[test]
fn dioxus_pin_is_exact_and_single_sourced() {
    let (contract, _) = contract_table();
    let pin = &contract.console.dioxus_pin;
    assert_eq!(
        pin, "=0.7.10",
        "the user-signed-off exact pin (CONTRACT.toml)"
    );

    let workspace = &workspace_value()["workspace"]["dependencies"]["dioxus"];
    assert_eq!(
        workspace["version"].as_str().expect("version string"),
        "=0.7.10",
        "[workspace.dependencies].dioxus carries the exact pin"
    );
    assert!(
        !workspace["default-features"].as_bool().expect("bool"),
        "default-features are off — exactly the features the sources use"
    );

    let edge = &crate_cargo_value()["dependencies"]["dioxus"];
    assert!(
        edge["workspace"]
            .as_bool()
            .expect("workspace edge is `workspace = true`"),
        "the crate edge points at the single-pinned workspace table"
    );

    let fullstack = &workspace_value()["workspace"]["dependencies"]["dioxus-fullstack"];
    assert_eq!(
        fullstack["version"].as_str().expect("version string"),
        "=0.7.10",
        "the runtime edge shares the pin"
    );
}

/// The consumer rule against the REAL manifest: no data plane crates.
#[test]
fn the_manifest_honors_the_consumer_rule() {
    let (contract, _) = contract_table();

    let manifest = crate_cargo_value();
    let dependencies = manifest["dependencies"]
        .as_object()
        .expect("[dependencies] is a table");

    // The only internal crate allowed: directus-core.
    let mut internal: Vec<String> = dependencies
        .keys()
        .filter(|name| name.starts_with("directus-"))
        .cloned()
        .collect();
    internal.sort();
    assert_eq!(
        internal,
        vec!["directus-core"],
        "internal deps: exactly [directus-core]"
    );

    // Nothing forbidden may appear (redundant-by-schema, loud-by-design).
    for forbidden in &contract.consumer.forbidden_internal_crates {
        assert!(
            !dependencies.contains_key(forbidden),
            "forbidden dep {forbidden}"
        );
    }
    // …and the scanner over the compiled sources agrees with the manifest.
    assert_no_forbidden_imports(&contract.consumer.forbidden_internal_crates);
}

/// Textual scan of the crate sources: no `use <forbidden-crate>` statements
/// (defense in depth on top of the manifest check — mirrors the hook's
/// quick-grep style, scoped to the consumer rule).
fn assert_no_forbidden_imports(forbidden: &[String]) {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let src = manifest_dir.join("src");
    let mut scanned = 0usize;
    let mut stack = vec![src];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("src tree read").flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = std::fs::read_to_string(&path).expect("source readable");
                for forbidden_crate in forbidden {
                    let underscore = forbidden_crate.replace('-', "_");
                    let needle = format!("use {underscore}");
                    let needle_path = format!("use {underscore}::");
                    assert!(
                        !text.contains(&needle),
                        "{} imports {forbidden_crate} (consumer rule)",
                        path.display()
                    );
                    assert!(
                        !text.contains(&needle_path),
                        "{} imports {forbidden_crate} (consumer rule)",
                        path.display()
                    );
                }
                scanned += 1;
            }
        }
    }
    assert!(
        scanned >= MIN_SOURCE_FILES,
        "expected the full source tree scan, saw {scanned} files"
    );
}

/// WCAG 2.2 AA e2e contract: the tag set, the status rows, the evidence.
#[test]
fn the_a11y_contract_is_wcag_2_2_aa_with_a_dual_driver_gate() {
    let (contract, _) = contract_table();
    let a11y = &contract.a11y;

    assert_eq!(
        a11y.standard, "WCAG 2.2 AA",
        "full AA scope (user decision)"
    );
    for tag in ["wcag2a", "wcag2aa", "wcag22aa"] {
        assert!(
            a11y.schema_enforced_tags.contains(&tag.to_owned()),
            "the enforced schema tag set carries {tag}"
        );
    }
    assert!(a11y.tags.contains(&"best-practice".to_owned()));

    // Loud statuses on the gate pieces (policy vocabulary).
    for (piece, status) in [
        ("scenario_schema", &a11y.status.scenario_schema),
        ("axe_wiring", &a11y.status.axe_wiring),
        ("ladybird_probe", &a11y.status.ladybird_probe),
    ] {
        assert!(
            contract::status_is_valid(status),
            "a11y status row {piece}={status:?} is loud"
        );
    }
    assert_eq!(a11y.status.scenario_schema, "enforced");
    // The schema-level enforcement has on-disk evidence TODAY.
    let scenarios = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/web/scenarios");
    assert!(
        scenarios.is_dir(),
        "the e2e schema evidence dir exists: {}",
        scenarios.display()
    );
    let scenario_file_count = std::fs::read_dir(&scenarios)
        .expect("scenarios dir readable")
        .count();
    assert!(
        scenario_file_count >= 3,
        "the parity-scenarios minimum is on disk"
    );
    // The axe gate is WIRED (M2 stage): the runner string names the wired
    // surface, the wiring status row is enforced, and the rule-bundle/tooling
    // pins mirror the real tooling manifest (tests/web/package.json).
    assert!(a11y.axe_runner.contains("playwright"));
    assert!(a11y.axe_runner.contains("chromium"));
    assert!(a11y.axe_runner.contains("webkit"));
    assert_eq!(
        a11y.status.axe_wiring, "enforced",
        "the axe gate is wired (M2 stage) — a planned/dead status here would lie"
    );
    assert!(
        !a11y.axe_runner.contains("NOT wired"),
        "the scaffold's declared placeholder is replaced by the wired runner"
    );
    assert_eq!(
        a11y.axe_core_pin,
        tooling_pins()["axe-core"],
        "the axe-core pin mirrors tests/web/package.json"
    );
    assert_eq!(
        a11y.playwright_pin,
        tooling_pins()["playwright"],
        "the playwright pin mirrors tests/web/package.json"
    );
    assert_eq!(
        a11y.status.ladybird_probe, "planned",
        "the Ladybird engine is the recorded pending acquisition, never faked"
    );
}

/// The tooling manifest pins (devDependencies of tests/web/package.json) —
/// the single npm surface the axe gate and the Playwright backstop resolve.
fn tooling_pins() -> std::collections::BTreeMap<String, String> {
    const TOOLING_MANIFEST: &str = include_str!("../../../tests/web/package.json");
    let value: Value =
        serde_json::from_str(TOOLING_MANIFEST).expect("tests/web/package.json parses");
    let dev = &value["devDependencies"];
    let mut pins = std::collections::BTreeMap::new();
    for key in ["axe-core", "playwright"] {
        pins.insert(
            key.to_owned(),
            dev[key]
                .as_str()
                .unwrap_or_else(|| panic!("tests/web/package.json devDependencies.{key}"))
                .to_owned(),
        );
    }
    pins
}

/// The M5 Studio-replacement gate is on the record with an OPEN definition.
#[test]
fn the_m5_studio_parity_gate_is_declared_open() {
    let (contract, _) = contract_table();
    let gate = &contract.m5.parity_gate;
    assert!(gate.goal.contains("replaces the Vue Studio"));
    assert!(
        gate.definition.contains("OPEN"),
        "the parity definition is an open user decision (docs/TRACK_C.md §Studio-parity)"
    );
    assert!(gate.parity_scenarios_min >= 3);
}

/// Record linkage: probe expectation codes exist in the record.
#[test]
fn every_probe_code_exists_in_the_living_record() {
    let (contract, _) = contract_table();

    let error_codes = &living_value()["contract"]["xtest"]["error_codes"];
    let codes = error_codes
        .as_object()
        .expect("living.toml [contract.xtest.error_codes] is a table");
    for probe in &contract.parity.probes {
        if let Some(code) = &probe.expect_code {
            assert!(
                codes.contains_key(code),
                "probe {} expects code {code} — must be a row of [contract.xtest.error_codes]",
                probe.id
            );
        }
        assert!(!probe.fork_note.is_empty(), "probes carry fork citations");
        assert!(probe.path.starts_with('/'));
        assert_eq!(probe.method, "GET", "the probe battery is a read battery");
    }
}

/// The contract speaks the same loud status vocabulary as the policy gate.
#[test]
fn status_vocabulary_matches_the_policy_gate() {
    let (contract, _) = contract_table();
    assert_eq!(contract.statuses.rows, contract::VALID_STATUSES.to_vec());
    assert_eq!(contract.statuses.schema, 1);
    assert!(contract.console.ssr_default, "SSR is the default target");
    assert!(
        contract
            .console
            .hydration_targets
            .iter()
            .all(|t| t.contains("M2")),
        "hydration targets are documented M2 seams"
    );
}

/// `CONTRACT.toml` is the run-time source of the console scope prefix.
#[test]
fn the_scope_prefix_is_rooted() {
    let (contract, _) = contract_table();
    assert_eq!(contract.console.scope_prefix, "/console");
}
