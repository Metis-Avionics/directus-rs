//! The flows contract battery — machine checks over the embedded bytes (the
//! ext-host / crates/web pattern). Drift between CONTRACT.toml, the crate
//! manifest and the workspace manifests fails THE GATE, never a client.

use directus_flows::contract::{CONTRACT_TOML, CRATE_MANIFEST, WORKSPACE_MANIFEST};

fn contract() -> toml::Table {
    toml::from_str(CONTRACT_TOML).expect("CONTRACT.toml parses as TOML")
}

fn crate_manifest() -> toml::Table {
    toml::from_str(CRATE_MANIFEST).expect("crate Cargo.toml parses as TOML")
}

fn workspace_manifest() -> toml::Table {
    toml::from_str(WORKSPACE_MANIFEST).expect("workspace Cargo.toml parses as TOML")
}

/// rquickjs pin exactness: contract row, workspace table and crate edge
/// agree; `futures` is the only extra feature (promise-drain helpers), and
/// the fork-parity posture rides the workspace comment.
#[test]
fn rquickjs_pin_and_features_agree() {
    let contract = contract();
    let pin = contract["exec"]["rquickjs"]["crate_pin"]
        .as_str()
        .expect("engine pin");
    assert!(
        pin.contains("=0.15.0"),
        "pin row names the exact pin: {pin}"
    );
    assert!(
        pin.contains("max stable"),
        "the pin decision is the crates.io max-stable record"
    );

    let workspace = workspace_manifest();
    let engine = &workspace["workspace"]["dependencies"]["rquickjs"];
    assert_eq!(
        engine["version"].as_str().expect("version string"),
        "=0.15.0",
        "the workspace pin is '=' exact (AGENTS section 1)"
    );
    let features = engine["features"].as_array().expect("feature list");
    let names: Vec<&str> = features.iter().filter_map(|f| f.as_str()).collect();
    assert_eq!(
        names,
        vec!["futures"],
        "exactly the futures feature rides the edge (bindgen/parallel/loader deliberately off)"
    );

    let manifest = crate_manifest();
    let edge = &manifest["dependencies"]["rquickjs"];
    assert!(
        edge["workspace"].as_bool().expect("bool"),
        "the crate edge points at the workspace table"
    );
}

/// The divergence ledger is present and loud: every engine-native surface
/// diverging from the fork's isolated-vm/V8 bytes is a named row.
#[test]
fn divergence_ledger_rows_are_recorded() {
    let contract = contract();
    let rows = &contract["exec"]["divergences"];
    for row in [
        "script_timeout",
        "memory_limit",
        "syntax_bytes",
        "import_bytes",
        "export_not_callable",
        "stringify_native_errors",
        "depth_guard",
        "code_not_string",
    ] {
        let value = rows[row]
            .as_str()
            .unwrap_or_else(|| panic!("ledger row {row} missing"));
        assert!(
            value.contains("fork:") || value.contains("fork "),
            "row {row} names the fork-byte oracle: {value}"
        );
        assert!(
            value.contains("— ours:") || value.contains("— ours:"),
            "row {row} names our byte surface"
        );
    }
    // The parity rows that DID match must be recorded as parity, not silence.
    let reference = rows["reference_parity"].as_str().expect("row");
    assert!(
        reference.contains("BYTE-IDENTICAL"),
        "matched surfaces are recorded as parity records"
    );
}

/// Limits parity: the fork env knobs + defaults mirror the fork source; the
/// script-size cap is marked as OURS (fork-absent), never as parity.
#[test]
fn limits_rows_mirror_fork_sources() {
    let contract = contract();
    let limits = &contract["exec"]["limits"];
    let memory = limits["memory"].as_str().expect("row");
    assert!(memory.contains("FLOWS_RUN_SCRIPT_MAX_MEMORY"), "{memory}");
    assert!(memory.contains("default 32 MB"), "{memory}");
    assert!(
        memory.contains("`memoryLimit` must be a number"),
        "the ivm byte surface is the recorded oracle"
    );

    let timeout = limits["timeout"].as_str().expect("row");
    assert!(timeout.contains("FLOWS_RUN_SCRIPT_TIMEOUT"), "{timeout}");
    assert!(timeout.contains("default 10000 ms"), "{timeout}");
    assert!(
        timeout.contains("`timeout` must be a 32-bit number"),
        "{timeout}"
    );

    let size = limits["script_size"].as_str().expect("row");
    assert!(
        size.contains("the fork has NO script-size cap"),
        "ours-only guards are loud about being ours: {size}"
    );
}

/// The sandbox surface row: data in/out only, no require/import surface, no
/// FLOWS_RUN_SCRIPT_ALLOW_* envs in the fork.
#[test]
fn sandbox_surface_rows_match_fork_reality() {
    let contract = contract();
    let surface = &contract["exec"]["surface"];
    let sandbox = surface["sandbox"].as_str().expect("row");
    assert!(sandbox.contains("global"), "{sandbox}");
    assert!(sandbox.contains("process.env"), "{sandbox}");
    assert!(sandbox.contains("module.exports"), "{sandbox}");
    assert!(sandbox.contains("console"), "{sandbox}");
    assert!(
        sandbox.contains("NO require, NO import"),
        "the fork's no-module surface is the recorded posture"
    );

    let no_fs = surface["no_fs_no_net"].as_str().expect("row");
    assert!(
        no_fs.contains("no quickjs-libc") && no_fs.contains("no filesystem and no network"),
        "no fs/net row: {no_fs}"
    );
}

/// The chain seam rows: fork outcome semantics + the valve rule.
#[test]
fn chain_rows_carry_fork_semantics() {
    let contract = contract();
    let chain = &contract["flow_chain"];
    let outcomes = chain["outcomes"].as_str().expect("row");
    assert!(outcomes.contains("resolve"), "{outcomes}");
    assert!(outcomes.contains("reject"), "{outcomes}");
    assert!(outcomes.contains("unknown"), "{outcomes}");

    let valve = chain["valve"].as_str().expect("row");
    assert!(
        valve.contains("DirectusError::NotImplemented"),
        "the valve rides crates/core semantics: {valve}"
    );
    assert!(
        valve.contains("17"),
        "the fork op set size is pinned: {valve}"
    );
}

/// Cargo.toml exactness: every dependency edge is workspace-inherited (no
/// caret/tilde ranges anywhere in the crate manifest — AGENTS section 1).
#[test]
fn crate_manifest_dep_edges_are_exact() {
    let manifest = crate_manifest();
    for table in ["dependencies", "dev-dependencies"] {
        let Some(deps) = manifest[table].as_table() else {
            continue;
        };
        for (name, edge) in deps {
            assert!(
                edge["workspace"].as_bool() == Some(true),
                "{table}/{name} must inherit the workspace table — no local versions in the crate manifest (AGENTS section 1)"
            );
        }
    }
}

/// The 17 fork op ids pinned in code match the registry the engine builds.
#[test]
fn fork_op_set_is_pinned() {
    let engine = directus_flows::engine::BuiltinFlowEngine::fork_default();
    let mut registered: Vec<String> = engine.registered().map(str::to_string).collect();
    registered.sort();
    let mut expected: Vec<String> = directus_flows::ops::FORK_OPERATION_TYPES
        .iter()
        .map(|s| s.to_string())
        .collect();
    expected.sort();
    assert_eq!(registered, expected, "the registry IS the fork op set");
    assert_eq!(registered.len(), 17);
}
