//! The crate's machine-checked rules: `CONTRACT.toml` pinned against the
//! code, the fork tool table pinned against the catalog, and the workspace
//! dependency pins mirrored. Tool-dispatch behavior (gates, DataAccess
//! path) is machine-checked in `src/handler.rs` unit tests where the
//! protocol types are crate-visible.

use directus_mcp::inventory::{Exposure, ReadRule};
use directus_mcp::inventory::{ROOT_TOOLS, TOOLS};

/// The parsed CONTRACT.toml (bytes embedded at compile time — a drift in a
/// pinned row fails loud right here).
const CONTRACT: &str = include_str!("../CONTRACT.toml");

/// The workspace manifest, for the dependency pin mirror.
const WORKSPACE: &str = include_str!("../../../Cargo.toml");

fn contract() -> toml::Value {
    toml::from_str(CONTRACT).expect("CONTRACT.toml parses as TOML")
}

#[test]
fn contract_pins_the_fork_tool_counts() {
    let contract = contract();
    let counts = &contract["routes"]["tool_count"];
    assert_eq!(counts["fork_legacy"].as_integer(), Some(TOOLS.len() as i64));
    assert_eq!(
        counts["scaffold_legacy"].as_integer(),
        Some(TOOLS.len() as i64)
    );
    assert_eq!(
        counts["fork_registry_root"].as_integer(),
        Some(ROOT_TOOLS.len() as i64 + 1),
        "search/execute + the exposure-root schema tool"
    );
}

#[test]
fn contract_carries_the_doctrine_and_the_data_invariant() {
    let contract = contract();
    assert_eq!(
        contract["doctrine"]["role"].as_str(),
        Some("parity-only-lane")
    );
    assert_eq!(
        contract["consumer"]["data_rule"].as_str(),
        Some("tools-call-DataAccess-only")
    );
    assert_eq!(
        contract["consumer"]["storage_clients"].as_str(),
        Some("none")
    );
}

#[test]
fn contract_pins_the_workspace_dependency_versions() {
    let contract = contract();
    let rmcp = &contract["pins"]["rmcp"];
    assert_eq!(rmcp["crate"].as_str(), Some("rmcp"));
    assert_eq!(rmcp["version"].as_str(), Some("=3.15.0"));
    // The workspace manifest is the single pin authority; the CONTRACT row
    // mirrors it and both sides are byte-checked here.
    assert!(
        WORKSPACE.contains("rmcp = { version = \"=3.15.0\""),
        "workspace pins rmcp =3.15.0 exactly"
    );
    let resilience = &contract["pins"]["daf-resilience"];
    assert_eq!(resilience["feature"].as_str(), Some("token-bucket"));
}

#[test]
fn contract_gate_messages_match_the_fork() {
    let contract = contract();
    assert_eq!(
        contract["gates"]["admin"]["message"].as_str(),
        Some("You must be an admin to access this tool")
    );
    assert_eq!(
        contract["gates"]["deletes"]["rule"].as_str(),
        Some("allowDeletes === false && args.action === 'delete' → loud refusal")
    );
    assert_eq!(
        contract["gates"]["prompts"]["rule"].as_str(),
        Some("A prompts collection must be set in settings")
    );
    assert_eq!(
        contract["gates"]["system_prompt"]["rule"].as_str(),
        Some(
            "systemPromptEnabled === false → the system-prompt tool does not exist in the toolset"
        )
    );
}

#[test]
fn catalog_order_and_gates_match_the_fork_all_tools() {
    let names: Vec<&str> = TOOLS.iter().map(|spec| spec.name).collect();
    assert_eq!(
        names,
        [
            "system-prompt",
            "items",
            "files",
            "folders",
            "assets",
            "flows",
            "trigger-flow",
            "operations",
            "schema",
            "collections",
            "fields",
            "relations"
        ]
    );
    // Admin set + delete-gated set ride the fork's declarations.
    for spec in TOOLS.iter() {
        let admin = matches!(
            spec.name,
            "flows" | "operations" | "collections" | "fields" | "relations"
        );
        assert_eq!(spec.admin_only, admin, "{} admin flag", spec.name);
        let action_gated = matches!(
            spec.name,
            "items"
                | "files"
                | "folders"
                | "flows"
                | "operations"
                | "collections"
                | "fields"
                | "relations"
        );
        assert_eq!(
            spec.deletes_gated, action_gated,
            "{} delete gate",
            spec.name
        );
    }
    let rules: Vec<ReadRule> = TOOLS.iter().map(|spec| spec.read_rule).collect();
    assert_eq!(
        rules,
        [
            ReadRule::Always,
            ReadRule::ActionRead,
            ReadRule::ActionRead,
            ReadRule::ActionRead,
            ReadRule::Always,
            ReadRule::ActionRead,
            ReadRule::Never,
            ReadRule::ActionRead,
            ReadRule::Always,
            ReadRule::ActionRead,
            ReadRule::ActionRead,
            ReadRule::ActionRead
        ]
    );
}

#[test]
fn annotations_match_the_fork_definitions() {
    use std::collections::HashMap;
    let mut titles = HashMap::new();
    for spec in TOOLS.iter().chain(ROOT_TOOLS.iter()) {
        if let Some(title) = spec.title {
            titles.insert(spec.name.to_owned(), title);
        }
    }
    assert_eq!(titles.get("items"), Some(&"Directus - Items"));
    assert_eq!(titles.get("assets"), Some(&"Directus - Assets"));
    assert_eq!(
        titles.get("system-prompt"),
        Some(&"Directus - System Prompt")
    );
    // Hints: assets (read-only), items (destructive), execute (open world),
    // search (read-only, derived).
    let assets = TOOLS.iter().find(|spec| spec.name == "assets").unwrap();
    assert_eq!(assets.read_only_hint, Some(true));
    let items = TOOLS.iter().find(|spec| spec.name == "items").unwrap();
    assert_eq!(items.destructive_hint, Some(true));
    let search = &ROOT_TOOLS[0];
    assert_eq!(search.read_only_hint, Some(true));
    let execute = &ROOT_TOOLS[1];
    assert_eq!(execute.open_world_hint, Some(true));
    assert_eq!(execute.destructive_hint, Some(true));
}

#[test]
fn exposure_rule_is_the_forks() {
    // Root exposure is `schema` only (tools/schema/index.ts:99).
    let roots: Vec<&str> = TOOLS
        .iter()
        .filter(|spec| spec.exposure == Exposure::Root)
        .map(|spec| spec.name)
        .collect();
    assert_eq!(roots, ["schema"]);
    // Registry root tools are exactly search + execute.
    assert_eq!(
        ROOT_TOOLS.iter().map(|spec| spec.name).collect::<Vec<_>>(),
        ["search", "execute"]
    );
}

#[test]
fn tool_mode_parse_matches_the_fork_query_rule() {
    use directus_mcp::handler::ToolMode;
    assert_eq!(ToolMode::from_query(None), ToolMode::Legacy);
    assert_eq!(ToolMode::from_query(Some("")), ToolMode::Legacy);
    assert_eq!(
        ToolMode::from_query(Some("tool_mode=registry")),
        ToolMode::Registry
    );
    assert_eq!(
        ToolMode::from_query(Some("other=1&tool_mode=registry")),
        ToolMode::Registry
    );
    assert_eq!(
        ToolMode::from_query(Some("tool_mode=legacy")),
        ToolMode::Legacy
    );
}

#[test]
fn mcp_access_scope_is_the_fork_constant() {
    assert_eq!(directus_mcp::inventory::MCP_ACCESS_SCOPE, "mcp:access");
    assert_eq!(directus_mcp::inventory::SERVER_NAME, "directus-mcp");
    // The server version the fork's SDK Server advertises.
    assert_eq!(directus_mcp::inventory::SERVER_VERSION, "0.1.0");
}
