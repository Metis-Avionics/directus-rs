//! Contract tests — machine-checked rules about the harness itself, read from
//! the repo point of record (living.toml at the workspace root, resolved from
//! this file's location), theSix style.
//!
//! What is proven here (each rule named in living.toml's [contract.xtest]):
//! * the persisted fixture matrix is byte-identical to the code declaration
//!   (a fixture can never drift from matrix.rs without breaking this gate);
//! * the fixture directory holds exactly the declared matrix (no strays);
//! * every fixture's surface is in the TOML surfaces vocabulary;
//! * every committed golden matches golden schema 1, is listed for an existing
//!   fixture, only records declared headers, only fires declared normalization
//!   rules, and honors every fixture expectation (status always, error code
//!   when expected);
//! * the normalizer's declared coverage actually covers the recorded data
//!   (headers seen in goldens ⊆ captured_headers; rules fired ⊆ body_rules);
//! * [contract.xtask].required_gates equals the xtask ci steps, in order
//!   (eight gates since the docs wave; `doc` strict via the runner);
//! * the [program].program_record_hash pin (72de746) is present;
//! * [contract.githooks]: the git hooks invoke the declared gates verbatim —
//!   pre-commit the fast scope (`cargo xtask ci --fast`), pre-push the full
//!   gate (`cargo xtask ci`) — pinned at compile time via include_str!, so a
//!   hook script and its contract record cannot drift apart.

use serde_json::Value;
use std::path::{Path, PathBuf};

const LIVING_TOML: &str = include_str!("../../../living.toml");

/// The hook scripts, pinned at compile time: the [contract.githooks]
/// declarations below are proven against THESE bytes, not against a live
/// read (include_str! makes the tie-in a compile error if a file moves).
const PRE_COMMIT_HOOK: &str = include_str!("../../../.githooks/pre-commit");
const PRE_PUSH_HOOK: &str = include_str!("../../../.githooks/pre-push");

/// Repo root relative to this test file: crates/xtest/tests → ../../..
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/xtest lives in the repo")
        .to_path_buf()
}

fn fixtures_dir() -> PathBuf {
    repo_root().join("crates/xtest/fixtures")
}

fn goldens_dir() -> PathBuf {
    repo_root().join("crates/xtest/goldens")
}

fn contract_table(key: &str, sections: &[&str]) -> toml::Value {
    parsed_table_of(sections)
        .get(key)
        .cloned()
        .unwrap_or_else(|| panic!("contract key {key:?} missing in {sections:?}"))
}

/// Walk a path of nested tables from the living.toml root.
fn parsed_table_of(sections: &[&str]) -> toml::Table {
    let parsed: toml::Table = toml::from_str(LIVING_TOML).expect("living.toml parses as TOML");
    let mut table = parsed;
    for section in sections {
        table = table
            .get(*section)
            .and_then(toml::Value::as_table)
            .cloned()
            .unwrap_or_else(|| panic!("contract section [{section}] missing"));
    }
    table
}

/// The persisted fixture files must be exactly the declared matrix,
/// byte-for-byte (pretty JSON + newline — matrix::persist serialization).
#[test]
fn persisted_fixture_matrix_equals_the_code_declaration() {
    let expected: Vec<directus_xtest::fixture::Fixture> = directus_xtest::matrix::canonical();
    let mut on_disk: Vec<directus_xtest::fixture::Fixture> = Vec::new();
    let mut files = std::fs::read_dir(fixtures_dir())
        .expect("fixtures dir exists")
        .map(|entry| entry.expect("fixtures dir readable").path())
        .filter(|path| path.extension().is_some_and(|e| e == "json"))
        .collect::<Vec<_>>();
    files.sort();
    for path in files {
        let raw =
            std::fs::read(&path).unwrap_or_else(|error| panic!("cannot read {path:?}: {error}"));
        let fixture: directus_xtest::fixture::Fixture = serde_json::from_slice(&raw)
            .unwrap_or_else(|error| panic!("malformed fixture {path:?}: {error}"));
        on_disk.push(fixture);
    }
    assert_eq!(
        on_disk, expected,
        "fixtures/ diverged from matrix::canonical() — regenerate with `cargo xtest matrix --write`"
    );
}

#[test]
fn every_fixture_surface_is_in_the_toml_vocabulary() {
    let surfaces = contract_table("surfaces", &["contract", "xtest"]);
    for fixture in directus_xtest::matrix::canonical() {
        assert!(
            surfaces.get(&fixture.surface).is_some(),
            "surface {:?} of fixture {:?} not in living.toml [contract.xtest.surfaces]",
            fixture.surface,
            fixture.id
        );
    }
}

#[test]
fn every_declared_surface_is_covered_by_a_fixture() {
    let surfaces = contract_table("surfaces", &["contract", "xtest"]);
    let used: std::collections::HashSet<String> = directus_xtest::matrix::canonical()
        .iter()
        .map(|fixture| fixture.surface.clone())
        .collect();
    for (name, _) in surfaces.as_table().expect("surfaces is a table") {
        assert!(
            used.contains(name),
            "surface {name:?} declared in living.toml but no fixture covers it"
        );
    }
}

/// Golden schema + index + normalizer coverage + expectation cross-check.
#[test]
fn committed_goldens_match_the_contract() {
    let contract = parsed_table_of(&["contract", "xtest"]);
    let golden_schema = contract
        .get("golden_schema")
        .and_then(toml::Value::as_integer)
        .expect("[contract.xtest].golden_schema");
    let captured_headers: Vec<String> =
        contract_table("captured_headers", &["contract", "xtest", "normalizer"])
            .as_array()
            .expect("captured_headers is an array")
            .iter()
            .filter_map(toml::Value::as_str)
            .map(str::to_owned)
            .collect();
    let body_rules = contract_table("body_rules", &["contract", "xtest", "normalizer"]);
    let fixture_ids: std::collections::HashSet<String> = directus_xtest::matrix::canonical()
        .iter()
        .map(|fixture| fixture.id.clone())
        .collect();

    let mut golden_files: Vec<String> = std::fs::read_dir(goldens_dir())
        .expect("goldens dir exists (capture first)")
        .map(|entry| entry.expect("goldens dir readable").path())
        .filter(|path| path.extension().is_some_and(|e| e == "json"))
        .map(|path| {
            path.file_stem()
                .and_then(std::ffi::OsStr::to_str)
                .expect("utf8 stem")
                .to_owned()
        })
        .collect();
    golden_files.sort();

    for id in golden_files {
        let path = goldens_dir().join(format!("{id}.json"));
        let raw: Value = serde_json::from_str(
            &std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("read {path:?}: {error}")),
        )
        .unwrap_or_else(|error| panic!("malformed golden {id}: {error}"));

        assert_eq!(
            raw.get("schema").and_then(Value::as_i64),
            Some(golden_schema),
            "golden {id}: schema drift"
        );
        assert!(
            fixture_ids.contains(&id),
            "golden {id} has no matching fixture in the matrix"
        );

        // Normalizer coverage: headers ⊆ declared.
        let headers = raw
            .get("headers")
            .and_then(Value::as_object)
            .expect("golden headers object");
        for name in headers.keys() {
            assert!(
                captured_headers.contains(name),
                "golden {id}: header {name:?} recorded but not in [contract.xtest.normalizer].captured_headers"
            );
        }
        // ...and rules fired ⊆ declared.
        for rule in raw
            .get("normalizations")
            .and_then(Value::as_array)
            .expect("normalizations array")
        {
            let rule = rule.as_str().expect("rule name");
            assert!(
                body_rules.get(rule).is_some(),
                "golden {id}: rule {rule:?} fired but not declared in [contract.xtest.normalizer].body_rules"
            );
        }

        // Expectation cross-check (positive and negative fixtures both).
        let fixture = directus_xtest::matrix::canonical()
            .into_iter()
            .find(|fixture| fixture.id == id)
            .expect("fixture for golden");
        let status = raw.get("status").and_then(Value::as_i64).expect("status") as u16;
        if let Some(expect) = &fixture.expect {
            assert_eq!(
                expect.status, status,
                "golden {id}: fixture expect.status vs captured status"
            );
            if let Some(code) = &expect.code {
                let observed = raw
                    .get("body")
                    .and_then(Value::as_str)
                    .map(directus_xtest::capture::error_code);
                assert_eq!(
                    observed.flatten().as_deref(),
                    Some(code.as_str()),
                    "golden {id}: errors[0].extensions.code vs fixture expect.code"
                );
            }
        }
        // Every error golden must carry its code inside the body.
        if status >= 400 {
            let observed = raw
                .get("body")
                .and_then(Value::as_str)
                .map(directus_xtest::capture::error_code);
            assert!(
                observed.flatten().is_some(),
                "golden {id}: an error envelope without extensions.code is not replayable"
            );
        }
    }
}

#[test]
fn required_gates_list_equals_the_ci_steps() {
    let gates = contract_table("required_gates", &["contract", "xtask"]);
    let declared: Vec<&str> = gates
        .as_array()
        .expect("required_gates array")
        .iter()
        .filter_map(toml::Value::as_str)
        .collect();
    // Mirrors xtask/src/main.rs GATE_FULL — reorderings must update BOTH.
    // The machete slot (DRS-G1) joined as slot 6, immediately after deny: the
    // peer battery order (mitred's scripts/ci-battery.sh runs machete right
    // after its deny slot). The rayon boundary stays between contract and
    // policy: a source-rule gate closes the record before the record gate
    // itself runs (policy last).
    let ci_steps = [
        "fmt-check",
        "clippy",
        "test",
        "doc",
        "deny",
        "machete",
        "loom-compile",
        "contract",
        "lint-rayon",
        "policy",
    ];
    assert_eq!(
        declared, ci_steps,
        "[contract.xtask].required_gates must equal the ci steps in order"
    );
}

/// [contract.rayon_boundary] — theDAF-style contract cross-check: the
/// rayon/async rule, its enforcement slot, and its proven first consumer are
/// pinned against the record (the perf-domain mandate made machine-checkable).
#[test]
fn rayon_boundary_contract_rows_are_present_and_coherent() {
    let boundary = contract_table("rayon_boundary", &["contract"]);
    let rule = boundary
        .get("rule")
        .and_then(toml::Value::as_str)
        .expect("[contract.rayon_boundary].rule");
    assert!(
        rule.contains("spawn_blocking"),
        "the recorded rule names the blocking boundary: {rule:?}"
    );
    assert!(
        rule.contains("async fn"),
        "the recorded rule binds async fn bodies: {rule:?}"
    );

    let machine_check = boundary
        .get("machine_check")
        .and_then(toml::Value::as_str)
        .expect("[contract.rayon_boundary].machine_check");
    assert!(
        machine_check.contains("lint-rayon"),
        "the enforcement slot is the ci gate's lint-rayon: {machine_check:?}"
    );

    let consumer = boundary
        .get("first_legal_consumer")
        .and_then(toml::Value::as_str)
        .expect("[contract.rayon_boundary].first_legal_consumer");
    assert!(
        consumer.contains("crates/xtest/src/loadgen.rs"),
        "the first legal consumer is the one the lint blesses: {consumer:?}"
    );

    let required = contract_table("required_gates", &["contract", "xtask"]);
    let gates: Vec<&str> = required
        .as_array()
        .expect("required_gates array")
        .iter()
        .filter_map(toml::Value::as_str)
        .collect();
    assert!(
        gates.contains(&"lint-rayon"),
        "the boundary slot is IN the required gate list"
    );
}

#[test]
fn program_record_hash_pin_is_present() {
    let parsed: toml::Table = toml::from_str(LIVING_TOML).unwrap();
    let hash = parsed
        .get("program")
        .and_then(|program| program.get("program_record_hash"))
        .and_then(toml::Value::as_str)
        .expect("[program].program_record_hash");
    assert_eq!(hash, "72de746", "program record hash pin");
}

#[test]
fn soak_contract_matches_the_implementation() {
    let soak = contract_table("soak", &["contract", "xtest"]);
    assert_eq!(
        soak.get("default_off_in_ci").and_then(toml::Value::as_bool),
        Some(true),
        "soak stays off in ci by design"
    );
    assert_eq!(
        soak.get("env_gate").and_then(toml::Value::as_str),
        Some("XTEST_SOAK=1")
    );
    assert_eq!(
        soak.get("secs_default").and_then(toml::Value::as_integer),
        Some(10)
    );
}

#[test]
fn aggregate_parity_rule_records_the_resolved_directive() {
    let parity = contract_table("aggregate_parity", &["contract", "xtest"]);
    assert_eq!(
        parity.get("flag").and_then(toml::Value::as_str),
        Some("parity.crash_replication"),
        "the mode-flag name is part of the contract"
    );
    assert_eq!(
        parity.get("default").and_then(toml::Value::as_str),
        Some("on"),
        "default ON = fork crash bytes are the parity target"
    );
    let map_forms = parity
        .get("map_form_fixtures")
        .and_then(toml::Value::as_array)
        .expect("map_form_fixtures");
    for name in map_forms {
        let name = name.as_str().expect("fixture id");
        let fixture = directus_xtest::matrix::canonical()
            .into_iter()
            .find(|fixture| fixture.id == name)
            .unwrap_or_else(|| panic!("aggregate_parity names unknown fixture {name:?}"));
        let expect = fixture.expect.expect("aggregate map-form must declare 500");
        assert_eq!(expect.status, 500);
        assert_eq!(expect.code.as_deref(), Some("INTERNAL_SERVER_ERROR"));
    }
}

/// [contract.githooks] — the git hooks are the same gate at different scopes:
/// pre-commit invokes the fast scope (`cargo xtask ci --fast`), pre-push the
/// full gate (`cargo xtask ci`). The declarations below are proven against
/// the hook files compiled INTO this test — the invocation sites cannot drift
/// from the record without breaking this gate.
#[test]
fn githooks_invoke_the_declared_gate_scopes() {
    let hooks = contract_table("githooks", &["contract"]);
    let declared = |field: &str| -> String {
        hooks
            .get(field)
            .and_then(toml::Value::as_str)
            .unwrap_or_else(|| panic!("[contract.githooks].{field} must be a string"))
            .to_owned()
    };

    // The record declares exactly which gate each lane invokes.
    let pre_commit_invocation = declared("pre_commit");
    let pre_push_invocation = declared("pre_push");
    let ci_invocation = declared("ci");
    assert_eq!(pre_commit_invocation, "cargo xtask ci --fast");
    assert_eq!(pre_push_invocation, "cargo xtask ci");
    assert_eq!(ci_invocation, "cargo xtask ci");

    // The hook files carry those invocations verbatim.
    assert!(
        PRE_COMMIT_HOOK.contains(&pre_commit_invocation),
        "pre-commit must invoke the fast scope verbatim: {pre_commit_invocation:?}"
    );
    assert!(
        PRE_PUSH_HOOK.contains(&pre_push_invocation),
        "pre-push must invoke the full gate verbatim: {pre_push_invocation:?}"
    );
    assert!(
        !PRE_PUSH_HOOK.contains("--fast"),
        "pre-push runs the FULL eight-step gate; the fast scope is pre-commit's lane"
    );

    // The pre-commit tetanus quick-greps are additive (after the lane steps),
    // per the record: theDAF power_of_ten_rust.py 7/1 quick mirror.
    let addon = declared("pre_commit_addon");
    assert!(
        PRE_COMMIT_HOOK.contains("unwrap") && PRE_COMMIT_HOOK.contains("unsafe"),
        "pre-commit carries the tetanus quick-greps declared in {addon:?}"
    );

    // The bypass stays documented in the record — it is not a secret path.
    assert!(
        hooks
            .get("bypass")
            .and_then(toml::Value::as_str)
            .is_some_and(|bypass| bypass.contains("--no-verify")),
        "[contract.githooks].bypass must document the --no-verify emergency path"
    );
}
