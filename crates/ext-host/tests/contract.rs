//! The ext-host contract battery — machine checks over the embedded bytes
//! (the crates/web tests/contract.rs pattern). Drift between CONTRACT.toml,
//! the crate manifest and the workspace pin table fails THE GATE, never a
//! client.

use directus_ext_host::contract::{CONTRACT_TOML, CRATE_MANIFEST, WORKSPACE_MANIFEST};

/// Parse CONTRACT.toml as a plain table (typed parses would duplicate the
/// row set; the test asserts the rows that gate the invariants).
fn contract() -> toml::Table {
    toml::from_str(CONTRACT_TOML).expect("CONTRACT.toml parses as TOML")
}

fn crate_manifest() -> toml::Table {
    toml::from_str(CRATE_MANIFEST).expect("crate Cargo.toml parses as TOML")
}

fn workspace_manifest() -> toml::Table {
    toml::from_str(WORKSPACE_MANIFEST).expect("workspace Cargo.toml parses as TOML")
}

/// deno_core pin exactness: contract row, workspace table and crate edge
/// agree — the optional dep edge is real (`optional = true`), pinned exact.
#[test]
fn deno_core_pin_and_optional_edge_agree() {
    let contract = contract();
    let engine_pin = contract["engine"]["crate_pin"]
        .as_str()
        .expect("engine pin");
    assert!(
        engine_pin.contains("0.414.0"),
        "pin row names 0.414.0: {engine_pin}"
    );

    let workspace = workspace_manifest();
    let engine = &workspace["workspace"]["dependencies"]["deno_core"];
    assert_eq!(
        engine["version"].as_str().expect("version string"),
        "=0.414.0",
        "the workspace pin is '=' exact (AGENTS section 1)"
    );
    assert!(
        !engine["default-features"].as_bool().expect("bool"),
        "default features are off — the crate enables exactly what it uses"
    );

    let manifest = crate_manifest();
    let edge = &manifest["dependencies"]["deno_core"];
    assert!(
        edge["workspace"].as_bool().expect("bool"),
        "the crate edge points at the workspace table"
    );
    assert!(
        edge["optional"].as_bool().expect("bool"),
        "deno_core is optional — the `host` feature gates it (CONTRACT [engine])"
    );
}

/// daf-messaging: the git+rev dep with the exact pin and the recorded
/// post-publish flip (crates.io max stable 0.3.1 < theDAF line 0.3.4).
#[test]
fn daf_messaging_git_pin_and_flip_row() {
    let workspace = workspace_manifest();
    let messaging = &workspace["workspace"]["dependencies"]["daf-messaging"];
    assert_eq!(
        messaging["version"].as_str().expect("version"),
        "=0.3.4",
        "the exact pin rides the git dep (flip row: CONTRACT [platform])"
    );
    let git = messaging["git"].as_str().expect("git source");
    assert!(
        git.ends_with("Metis-Avionics/theDAF.git"),
        "the pinned platform source carries the org scope: {git}"
    );
    let rev = messaging["rev"].as_str().expect("rev");
    assert_eq!(
        rev.len(),
        40,
        "a full-commit pin (determinism over freshness, [watching]-style)"
    );

    let contract = contract();
    let platform = contract["platform"]["post_publish_flip"]
        .as_str()
        .expect("flip row");
    assert!(
        platform.contains("registry pin"),
        "the flip to registry pins is on the record: {platform}"
    );

    let crypto = &workspace["workspace"]["dependencies"]["daf-crypto"];
    assert_eq!(
        crypto["version"].as_str().expect("version"),
        "=0.3.4",
        "the keyring dep shares the publishing-line pin"
    );
}

/// async-trait: exact pin compatible with the theDAF "0.1" line (the worker
/// facade's object-safe Worker contract rides it).
#[test]
fn async_trait_pin_is_exact() {
    let workspace = workspace_manifest();
    let pin = workspace["workspace"]["dependencies"]["async-trait"]
        .as_str()
        .expect("the pin row (string-valued dep) is present");
    assert_eq!(
        pin, "=0.1.92",
        "exact pin (verified crates.io 2026-12-15 max stable 0.1.92)"
    );
    let edge = &crate_manifest()["dependencies"]["async-trait"];
    assert!(edge["workspace"].as_bool().expect("bool"), "single-sourced");
}

/// The dependency SHAPE: internal deps are exactly the platform-seam set
/// (core+agents+store) plus the flows registry (the ops:bridge allow-list's
/// ONE authority — the bridge mirrors nothing; doctrine Q7=B keeps exec in
/// the flows crate). No data-plane crate (db/query/schema/...) appears.
#[test]
fn internal_deps_are_exactly_the_seam_set() {
    let manifest = crate_manifest();
    let deps = manifest["dependencies"].as_table().expect("[dependencies]");
    let mut internal: Vec<String> = deps
        .keys()
        .filter(|name| name.starts_with("directus-"))
        .cloned()
        .collect();
    internal.sort();
    assert_eq!(
        internal,
        vec![
            "directus-agents",
            "directus-core",
            "directus-flows",
            "directus-store"
        ],
        "internal deps: exactly core + agents + flows + store (CONTRACT platform-sdk-no-db + capability.ops_bridge)"
    );
    for forbidden in [
        "directus-db",
        "directus-query",
        "directus-schema",
        "directus-permissions",
    ] {
        assert!(
            !deps.contains_key(forbidden),
            "forbidden data-plane dep {forbidden}"
        );
    }
}

/// Every invariant row is present (the invariants the module tests mount).
#[test]
fn the_invariant_rows_are_declared() {
    let contract = contract();
    let invariants = contract["invariants"]
        .as_array()
        .expect("[[invariants]] rows");
    let mut ids: Vec<String> = invariants
        .iter()
        .filter_map(|row| row.get("id").and_then(|id| id.as_str()))
        .map(str::to_string)
        .collect();
    ids.sort();
    assert_eq!(
        ids,
        vec![
            "bridge-executor-both-sides",
            "capability-default-deny",
            "capability-loader-composition",
            "durable-actions",
            "event-dispatch-planes",
            "event-ordering",
            "exact-pins",
            "loader-cache-identity",
            "loader-manifest-fail-closed",
            "loader-pins-and-bounds",
            "no-direct-node",
            "ops-bridge-allow-list",
            "platform-sdk-no-db",
            "policy-parse-fail-closed",
            "sandbox-scope-fail-closed",
            "sdk-surface-parity",
            "vendor-only-resolver",
        ],
        "the seventeen invariants: the W1 skeleton wave eight + the W2 capability seam three + the W3 loader-isolation five + the W4 bridge-adapter two"
    );
}

/// The SHA-2 pin for the loader's content hashes: exact, single-sourced,
/// on the digest 0.10 lock line (see the workspace sha2 row's comment).
#[test]
fn sha2_pin_is_exact_and_single_sourced() {
    let workspace = workspace_manifest();
    let sha2 = &workspace["workspace"]["dependencies"]["sha2"];
    assert_eq!(
        sha2.as_str()
            .or(sha2.get("version").and_then(|version| version.as_str())),
        Some("=0.10.9"),
        "the exact pin (verified crates.io 2026-12-15: 0.10.9 stable, NOT yanked; pins the digest 0.10 tree)"
    );
    let edge = &crate_manifest()["dependencies"]["sha2"];
    assert!(
        edge["workspace"].as_bool().expect("bool"),
        "the crate edge points at the workspace table (single-sourced)"
    );
    assert!(
        edge.get("optional").is_none(),
        "the loader compiles ALWAYS (the isolation logic is never feature-gated)"
    );
}

/// The loader-isolation contract rows: schema literal, spec file pin, and
/// the always-compile + host-gate split.
#[test]
fn the_loader_rows_name_the_manifest_format_and_the_spec_file() {
    let contract = contract();
    let loader = &contract["loader"];
    let manifest_row = loader["manifest"].as_str().expect("row");
    assert!(
        manifest_row.contains("ext-host.loader.v1"),
        "the manifest schema literal is the contract's row"
    );
    assert_eq!(
        directus_ext_host::loader::MANIFEST_SCHEMA,
        "ext-host.loader.v1",
        "the crate constant matches the contract row"
    );
    assert!(
        manifest_row.contains("MANIFEST_SPEC.md"),
        "the committed spec file is named by the contract"
    );
    // The default-deny row carries the loader's stated posture.
    let default_deny = loader["default_deny"].as_str().expect("row");
    assert!(
        default_deny.contains("loads NOTHING by default"),
        "the loader's default is the deny: {default_deny}"
    );
    let composition = loader["composition"].as_str().expect("row");
    assert!(
        composition.contains("INDEPENDENT"),
        "the two-plane composition rule is on the record: {composition}"
    );
}

/// SDK surface parity: the parity module exposes EXACTLY log/sleep/request
/// (fork sandbox/sdk/sdk.ts getSdk() rows) — the contract rule and the
/// constant agree.
#[test]
fn sdk_surface_is_exactly_the_fork_triple() {
    assert_eq!(
        directus_ext_host::parity::SDK_SURFACE,
        ["log", "sleep", "request"],
        "the SDK-surface-parity rule (CONTRACT invariants.sdk-surface-parity)"
    );
    assert_eq!(
        directus_ext_host::parity::MODULE_SPECIFIER,
        "directus:api",
        "one vendor namespace, one specifier"
    );
}

/// The loud status vocabulary: the engine probe row is a named status, not a
/// soft guess, and flips to compiled/blocked with byte evidence at wave close.
#[test]
fn engine_probe_row_is_a_loud_status() {
    let contract = contract();
    let status = contract["engine"]["probe"]["status"]
        .as_str()
        .expect("status");
    assert!(
        matches!(status, "in-progress" | "compiled" | "blocked"),
        "no soft statuses: {status} is one of in-progress|compiled|blocked"
    );
    let decision = contract["engine"]["feature_decision"]
        .as_str()
        .expect("decision");
    assert!(
        decision.contains("default-OFF"),
        "the feature decision is loud: {decision}"
    );
}

/// The consumer map row is filed: the durable-action lane is `flow.ext-action`
/// (grammar-checked constant in the workers seam) and the CONTRACT carries it.
#[test]
fn consumer_map_row_names_the_action_lane() {
    let contract = contract();
    let row = contract["platform"]["consumer_map_row"]
        .as_str()
        .expect("row");
    assert!(row.contains("flow.ext-action"), "the filed row: {row}");
    assert_eq!(
        directus_ext_host::platform::workers::LANE_EXT_ACTION,
        "ext-action",
        "the lane constant matches the filed row shape"
    );
    let topic = directus_ext_host::platform::workers::WorkersSdk::action_lane();
    assert!(topic.is_ok(), "the lane parses under the substrate grammar");
    assert!(
        topic.expect("grammar-checked").is_producible(),
        "the reserved dead-letter lane is never the action lane"
    );
}

/// Loom + sleep feature shapes: tokio rides behind `host` with the `time`
/// feature (sleep parity), loom behind `loom-tests` (compile gate row).
#[test]
fn feature_edges_match_the_contract() {
    let manifest = crate_manifest();
    let features = manifest["features"].as_table().expect("[features]");
    assert!(features.contains_key("host"), "host feature declared");
    assert!(
        features.contains_key("loom-tests"),
        "loom-tests feature declared"
    );
    let default = manifest["features"]["default"]
        .as_array()
        .expect("default = [] (pure logic compiles always; host is opt-in)");
    assert!(
        default.is_empty(),
        "default features are empty (the engine is opt-in)"
    );
    let tokio = &manifest["dependencies"]["tokio"];
    assert!(
        tokio["optional"].as_bool().expect("bool"),
        "tokio (sleep executor) rides behind `host`"
    );
    let contract = contract();
    let loom_gate = contract["loom"]["gate"].as_str().expect("loom gate row");
    assert!(
        loom_gate.contains("loom-tests"),
        "the loom gate names the feature: {loom_gate}"
    );
}

/// The tetanus posture: the POT false-positive note for forbid(unsafe) is on
/// the record WITH the no-unwrap/no-unsafe rule row; the attribute stays and
/// this crate is grep-clean (the quick-greps themselves re-prove it).
#[test]
fn tetanus_rows_carry_the_pot_false_positive_note() {
    let contract = contract();
    let tetanus = &contract["tetanus"];
    let pot = tetanus["pot_note"].as_str().expect("pot_note");
    assert!(
        pot.contains("false-positive"),
        "the POT false-positive class is named: {pot}"
    );
    assert!(
        pot.contains("attribute stays"),
        "the attribute stays on the record: {pot}"
    );
    let rule = tetanus["rule"].as_str().expect("rule");
    assert!(
        rule.contains("no unwrap()"),
        "the no-unwrap rule is the rule row: {rule}"
    );
    assert!(
        !directus_ext_host::contract::CRATE_MANIFEST.contains("unsafe_code = \"allow\""),
        "no forbid(unsafe) opt-out rides the manifest"
    );
}
