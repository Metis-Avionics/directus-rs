//! The fork's MCP tool catalog, mirrored verbatim — names, order, and gates.
//!
//! Source of truth: `api/src/ai/tools/index.ts` (`ALL_TOOLS`, the legacy
//! surface the fork serves by default) and `toolMode === 'registry'` root
//! tools in `api/src/ai/tools/registry.ts` (`getRootTools`: `search`,
//! `execute`, plus the schema tool which declares `exposure: 'root'`).
//! Descriptions are copied verbatim from the fork's `defineTool` blocks so a
//! listing side-by-side needs no translation.
//!
//! Gate flags come from the fork's own declarations: `admin: true`,
//! `readOnly:` (constant or per-`action`), and the registry's delete gate
//! (`allowDeletes === false && args.action === 'delete'`) which applies to
//! every tool whose validated input carries an `action` union.
//!
//! Machine-checked by `tests/contract.rs` against `CONTRACT.toml` — a tool
//! list change in the fork is a contract review event here, never a silent
//! drift.

/// The per-action rule a tool declares for read-only classification (the
/// fork's `readOnly` field shape).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadRule {
    /// The fork declares `readOnly: true`.
    Always,
    /// The fork declares `readOnly: (input) => input.action === 'read'`.
    ActionRead,
    /// Neither: the tool is never read-only (e.g. `trigger-flow`).
    Never,
}

/// Registry-mode surface a fork tool belongs to (`exposure`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exposure {
    /// Legacy catalog tool (`ALL_TOOLS`) with no `exposure` override.
    Catalog,
    /// `exposure: 'root'` — also reachable as a registry-mode root tool.
    Root,
}

/// The annotation hints a fork tool declares (clippy-friendly grouping:
/// the `tool` constructor stays at 7 arguments).
#[derive(Debug, Clone, Copy)]
pub struct AnnHints {
    /// `annotations.title` (absent on the registry root tools).
    title: Option<&'static str>,
    /// `annotations.readOnlyHint`.
    read_only: Option<bool>,
    /// `annotations.destructiveHint`.
    destructive: Option<bool>,
    /// `annotations.openWorldHint` (registry `execute`).
    open_world: bool,
}

/// A catalog tool's hints (every catalog tool carries its `Directus - X` title).
const fn hints(title: &'static str, read_only: bool, destructive: bool) -> AnnHints {
    AnnHints {
        title: Some(title),
        read_only: if read_only { Some(true) } else { None },
        destructive: if destructive { Some(true) } else { None },
        open_world: false,
    }
}

/// A registry root tool's derived hints (no title; `getRootTools` mapping).
const fn root(read_only: bool, open_world: bool) -> AnnHints {
    AnnHints {
        title: None,
        read_only: Some(read_only),
        destructive: Some(!read_only),
        open_world,
    }
}

/// One fork MCP tool descriptor.
#[derive(Debug, Clone, Copy)]
pub struct McpToolSpec {
    /// The fork's `name`.
    pub name: &'static str,
    /// The fork's `description`, verbatim.
    pub description: &'static str,
    /// The fork's `annotations.title` (absent on the registry root tools).
    pub title: Option<&'static str>,
    /// The fork's `annotations.readOnlyHint` (registry `getRootTools` derives
    /// `readOnlyHint`/`destructiveHint` from the `readOnly` rule where a tool
    /// doesn't declare its own).
    pub read_only_hint: Option<bool>,
    /// The fork's `annotations.destructiveHint`.
    pub destructive_hint: Option<bool>,
    /// The fork's `annotations.openWorldHint` (registry `execute`).
    pub open_world_hint: Option<bool>,
    /// The fork's `admin: true` flag.
    pub admin_only: bool,
    /// The fork's `readOnly` declaration.
    pub read_rule: ReadRule,
    /// `true` when the validated input carries an `action` union, making the
    /// tool's `delete` action ride the registry's `allowDeletes` gate.
    pub deletes_gated: bool,
    /// Registry-mode exposure.
    pub exposure: Exposure,
}

impl McpToolSpec {
    /// Whether a call with `args["action"] == "delete"` is a read-only call.
    /// Registry mode derives `readOnlyHint`/`destructiveHint` annotations
    /// from exactly this classification (`getRootTools`).
    pub fn is_read_only(&self, action: Option<&str>) -> bool {
        match self.read_rule {
            ReadRule::Always => true,
            ReadRule::ActionRead => action == Some("read"),
            ReadRule::Never => false,
        }
    }
}

/// The fork's `ALL_TOOLS` — the 11 legacy tools, in fork order.
/// Directus 12.8.0 removed the `system-prompt` tool (and its two
/// settings); it is absent here unconditionally, not gated.
pub const TOOLS: [McpToolSpec; 11] = [
    tool(
        "items",
        "Reads and changes items in user collections. Use for content records like articles, products, pages, and other non-system collection data.",
        hints("Directus - Items", false, true),
        false,
        ReadRule::ActionRead,
        true,
        Exposure::Catalog,
    ),
    tool(
        "files",
        "Reads and changes Directus file metadata or imports remote files. Use for uploads, media metadata, folders, titles, and file records.",
        hints("Directus - Files", false, true),
        false,
        ReadRule::ActionRead,
        true,
        Exposure::Catalog,
    ),
    tool(
        "folders",
        "Reads and changes Directus folders. Use to organize files or Flows into folder hierarchies or inspect existing folder records.",
        hints("Directus - Folders", false, true),
        false,
        ReadRule::ActionRead,
        true,
        Exposure::Catalog,
    ),
    tool(
        "assets",
        "Retrieves image or audio file bytes for model inspection. Use after finding a Directus file id that needs visual or audio analysis.",
        hints("Directus - Assets", true, false),
        false,
        ReadRule::Always,
        false,
        Exposure::Catalog,
    ),
    tool(
        "flows",
        "Reads and changes Directus automation flows. Use for event, schedule, webhook, operation, or manual flow definitions.",
        hints("Directus - Flows", false, true),
        true,
        ReadRule::ActionRead,
        true,
        Exposure::Catalog,
    ),
    tool(
        "trigger-flow",
        "Runs an active manual Directus flow. Use when the user asks to trigger, execute, or test an existing manual flow.",
        hints("Directus - Trigger Flow", false, false),
        false,
        ReadRule::Never,
        false,
        Exposure::Catalog,
    ),
    tool(
        "operations",
        "Reads and changes Directus flow operations. Use to build or inspect operation chains inside automation flows.",
        hints("Directus - Operations", false, true),
        true,
        ReadRule::ActionRead,
        true,
        Exposure::Catalog,
    ),
    tool(
        "schema",
        "Reads a compact Directus schema overview. Use first to discover collections, fields, relationships, and field semantics before reading or changing data.",
        hints("Directus - Schema", true, false),
        false,
        ReadRule::Always,
        false,
        Exposure::Root,
    ),
    tool(
        "collections",
        "Reads and changes Directus collections. Use to create content models, folders, collection metadata, or inspect existing collections.",
        hints("Directus - Collections", false, true),
        true,
        ReadRule::ActionRead,
        true,
        Exposure::Catalog,
    ),
    tool(
        "fields",
        "Reads and changes Directus fields. Use to inspect, add, update, or delete fields on collections, including relational and alias fields.",
        hints("Directus - Fields", false, true),
        true,
        ReadRule::ActionRead,
        true,
        Exposure::Catalog,
    ),
    tool(
        "relations",
        "Reads and changes relationships between Directus collections. Use for many-to-one, one-to-many, many-to-many, and many-to-any relations.",
        hints("Directus - Relations", false, true),
        true,
        ReadRule::ActionRead,
        true,
        Exposure::Catalog,
    ),
];

/// The registry-mode root tools the fork serves under `?tool_mode=registry`
/// (`registry.ts getRootTools`, minus the exposure-root `schema` catalog
/// tool which already sits in [`TOOLS`]). Titles are absent (the fork's
/// root tools carry only the derived hint annotations).
pub const ROOT_TOOLS: [McpToolSpec; 2] = [
    tool(
        "search",
        "Searches available Directus tools. Use query for discovery. Use names to load full details for selected tools before execute. Batch all selected names in one names array. Never send both query and names.",
        root(true, false),
        false,
        ReadRule::Always,
        false,
        Exposure::Catalog,
    ),
    tool(
        "execute",
        "Executes a Directus tool after its details were loaded with search({ names }). The name must be an inner tool name like \"collections\", \"fields\", or \"relations\", never a root tool name like \"search\" or \"execute\".",
        root(false, true),
        false,
        ReadRule::Never,
        false,
        Exposure::Catalog,
    ),
];

const fn tool(
    name: &'static str,
    description: &'static str,
    ann: AnnHints,
    admin_only: bool,
    read_rule: ReadRule,
    deletes_gated: bool,
    exposure: Exposure,
) -> McpToolSpec {
    McpToolSpec {
        name,
        description,
        admin_only,
        title: ann.title,
        read_only_hint: ann.read_only,
        destructive_hint: ann.destructive,
        open_world_hint: if ann.open_world { Some(true) } else { None },
        read_rule,
        deletes_gated,
        exposure,
    }
}

/// Look up a catalog tool by name (legacy `ALL_TOOLS.find(…)` mirror).
pub fn find_spec(name: &str) -> Option<&'static McpToolSpec> {
    TOOLS.iter().find(|spec| spec.name == name)
}

/// The fork's server identity (`Server` constructor in `ai/mcp/server.ts`).
pub const SERVER_NAME: &str = "directus-mcp";

/// The server version the fork advertises.
pub const SERVER_VERSION: &str = "0.1.0";

/// The only OAuth scope for MCP access (`ai/mcp/utils.ts`).
pub const MCP_ACCESS_SCOPE: &str = "mcp:access";

#[cfg(test)]
mod tests {
    use super::*;

    /// The fork's admin set (`admin: true` in defineTool) is exactly these.
    #[test]
    fn admin_gated_tools_match_the_fork() {
        let admin: Vec<&str> = TOOLS
            .iter()
            .filter(|spec| spec.admin_only)
            .map(|spec| spec.name)
            .collect();
        assert_eq!(
            admin,
            ["flows", "operations", "collections", "fields", "relations"]
        );
    }

    /// 12.8.0: the `system-prompt` tool is removed, unconditionally.
    #[test]
    fn system_prompt_tool_is_absent_12_8() {
        assert!(TOOLS.iter().all(|spec| spec.name != "system-prompt"));
        assert!(find_spec("system-prompt").is_none());
        assert_eq!(TOOLS.len(), 11);
    }

    /// Legacy catalog has no root exposure except the schema tool
    /// (`exposure: 'root'` — tools/schema/index.ts:99).
    #[test]
    fn only_schema_declares_root_exposure() {
        let roots: Vec<&str> = TOOLS
            .iter()
            .filter(|spec| spec.exposure == Exposure::Root)
            .map(|spec| spec.name)
            .collect();
        assert_eq!(roots, ["schema"]);
    }

    /// The fork's search root tool is read-only and `execute` is not
    /// (`getRootTools` readOnlyHint/destructiveHint mapping).
    #[test]
    fn registry_root_tools_classify_read_only() {
        assert!(ROOT_TOOLS[0].is_read_only(None));
        assert!(!ROOT_TOOLS[1].is_read_only(None));
        // Action tools: reads are read-only, deletes are not.
        let items = &TOOLS[0];
        assert_eq!(items.name, "items");
        assert!(items.is_read_only(Some("read")));
        assert!(!items.is_read_only(Some("delete")));
    }
}
