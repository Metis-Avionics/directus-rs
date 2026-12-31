//! The protocol handler: [`DirectusMcpServer`] implements rmcp's
//! `ServerHandler` over the fork's tool catalog, carrying the fork's gate
//! stack and the DataAccess invariant.
//!
//! The fork's flow (`ai/mcp/server.ts handleRequest` + `ToolRegistry`),
//! mirrored:
//!
//! * `tools/list` — the catalog (legacy `ALL_TOOLS`, or registry root tools
//!   when the request rode `?tool_mode=registry`, read from the http parts
//!   extension rmcp injects);
//! * `tools/call` — tool gates in fork order (existing-tool → admin
//!   gate → `allowDeletes` delete gate), then the
//!   DataAccess call (never storage, never a raw db handle);
//! * `prompts/list` / `prompts/get` — the `mcp_prompts_collection` gate;
//! * every failure renders the fork's `toExecutionError` shape: `isError`
//!   content carrying the JSON array `[{ error, code? }]`, so the caller's
//!   agent sees the fork's taxonomy, not ad-hoc strings.

use std::sync::Arc;

use directus_core::error::DirectusError;
use directus_permissions::Accountability;
use directus_store::store_identity::Caller;
use directus_store::{DataAccess, RecordRef};
use rmcp::RoleServer;
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorCode, ErrorData,
    Extensions, GetPromptRequestParams, GetPromptResponse, JsonObject, ListPromptsResult,
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    ToolAnnotations,
};
use rmcp::service::RequestContext;
use serde_json::Value;

use crate::gates::McpSettings;
use crate::inventory::{Exposure, McpToolSpec, ROOT_TOOLS, TOOLS};

/// The MCP server the api's `/mcp` route serves. Clones cheaply: settings
/// snapshot + [`DataAccess`] handle, nothing else.
#[derive(Clone)]
pub struct DirectusMcpServer {
    settings: McpSettings,
    /// The single data seam tools may touch; the permission gate lives
    /// behind the trait (crates/store doctrine).
    access: Arc<dyn DataAccess + Send + Sync>,
}

impl DirectusMcpServer {
    /// Construct with a settings snapshot and the runtime's [`DataAccess`].
    pub fn new(settings: McpSettings, access: Arc<dyn DataAccess + Send + Sync>) -> Self {
        Self { settings, access }
    }

    /// The accountability resolved by the transport's auth middleware (the
    /// fork's `req.accountability`). Falls back to the public identity when
    /// middleware did not run (direct factory use in tests).
    fn accountability(context: &RequestContext<RoleServer>) -> Accountability {
        context
            .extensions
            .get::<Accountability>()
            .cloned()
            .unwrap_or_else(|| Accountability::public(""))
    }

    /// The caller identity the DataAccess gate resolves (opaque json
    /// snapshot — the M1 permission principal becomes the minted type).
    /// Hand-rendered: `Accountability` is not a wire type (no Serialize).
    fn caller(accountability: &Accountability) -> Caller {
        Caller {
            accountability_json: serde_json::json!({
                "user": accountability.user,
                "role": accountability.role,
                "roles": accountability.roles,
                "admin": accountability.admin,
                "app": accountability.app,
                "ip": accountability.ip,
                "session": accountability.session,
            })
            .to_string(),
        }
    }
}

/// The registry-mode switch (`?tool_mode=registry` on the request object;
/// read from the http parts query string rmcp injects).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolMode {
    /// The fork's default (`legacy`): the full catalog.
    Legacy,
    /// `?tool_mode=registry`: `search`/`execute` (+ `schema`) root tools.
    Registry,
}

impl ToolMode {
    /// Parse the fork's query (`req.query?.['tool_mode'] === 'registry'`).
    pub fn from_query(query: Option<&str>) -> Self {
        // Harden6b S3: registry only on exactly one `tool_mode=registry`
        // occurrence. Duplicates are ambiguous (fork qs parses them to
        // an array, `=== 'registry'` false) and resolve to legacy —
        // ambiguity never widens the tool surface.
        let mut seen = 0usize;
        let mut registry = false;
        if let Some(query) = query {
            for pair in query.split('&') {
                let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                if key == "tool_mode" {
                    seen += 1;
                    registry = value == "registry";
                }
            }
        }
        if seen == 1 && registry {
            ToolMode::Registry
        } else {
            ToolMode::Legacy
        }
    }
}

/// `ServerHandler` — the protocol surface over the catalog. Tool-execution
/// failures are tool-level `isError` results in the fork's error-array
/// shape (the caller sees them); only unroutable requests render as
/// JSON-RPC protocol errors.
impl ServerHandler for DirectusMcpServer {
    /// The fork's capabilities (`tools: {}, prompts: {}`) and its server
    /// identity (`directus-mcp`, `0.1.0`).
    fn get_info(&self) -> ServerConfig {
        let mut config = ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_prompts()
                .build(),
        );
        config.server_info.name = crate::inventory::SERVER_NAME.into();
        config.server_info.version = crate::inventory::SERVER_VERSION.into();
        config
    }

    /// `tools/list` — the fork's catalog in fork order. Legacy descriptions
    /// ride the fork's `description` (the `instructions` prompt.md
    /// rendering is a recorded M4 deviation; CONTRACT.toml `[deviations]`).
    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let mut result = ListToolsResult::default();
        if tool_mode_of(&context.extensions) == ToolMode::Registry {
            result.tools = render_tools(
                ROOT_TOOLS
                    .iter()
                    .chain(TOOLS.iter().filter(|spec| spec.exposure == Exposure::Root)),
            );
        } else {
            result.tools = render_tools(TOOLS.iter());
        }
        Ok(result)
    }

    /// `tools/call` — the fork's gate stack, then the DataAccess dispatch.
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        if tool_mode_of(&context.extensions) == ToolMode::Registry {
            return registry_root_call(
                self,
                request.name.as_ref(),
                request.arguments,
                &DirectusMcpServer::accountability(&context),
            );
        }
        dispatch_tool(
            self,
            request.name.as_ref(),
            request.arguments,
            &DirectusMcpServer::accountability(&context),
        )
    }

    /// `prompts/list` — the fork requires a configured prompts collection
    /// and refuses loudly without one (`McpError(1001)`, custom code).
    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, ErrorData> {
        Err(prompts_collection_error())
    }

    /// `prompts/get` — one prompt record by name through the store seam
    /// (the M4 prompts-collection read lands the body; the gate is live).
    async fn get_prompt(
        &self,
        _request: GetPromptRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, ErrorData> {
        Err(prompts_collection_error())
    }
}

/// A rendered DataAccess outcome, pre-shaping the tool result.
pub struct DataOutcome {
    /// The projection bytes (read); `None` for write outcomes.
    pub body: Option<Vec<u8>>,
}

/// The legacy `tools/call` gate stack + DataAccess dispatch, in fork order.
/// Split from the protocol method so tests drive it without a transport
/// context; `call_tool` is the thin extraction around it.
pub(crate) fn dispatch_tool(
    server: &DirectusMcpServer,
    name: &str,
    arguments: Option<JsonObject>,
    accountability: &Accountability,
) -> Result<CallToolResponse, ErrorData> {
    // Fork lookup: unknown tools refuse ("doesn't exist in the toolset").
    let spec = match crate::inventory::find_spec(name) {
        Some(spec) => spec,
        None => return unknown_tool_result(name),
    };

    // 12.8.0: no system-prompt gate — the tool itself is removed from
    // the catalog, so the lookup above already refuses it as unknown.

    // Fork gate: the admin tool gate (`accountability.admin`).
    if !accountability.admin && spec.admin_only {
        return forbidden_admin_result();
    }

    // Fork gate 3: the registry's `allowDeletes` delete gate.
    let action = arguments
        .as_ref()
        .and_then(|args| args.get("action"))
        .and_then(Value::as_str);
    if !server.settings.allow_deletes && spec.deletes_gated && action == Some("delete") {
        return delete_disabled_result();
    }

    // Fail-closed action vocabulary (2026-12-19 sweep): an action-carrying
    // tool accepts exactly the fork's zod union. Previously any other
    // action string ("DELETE", "destroy", garbage, non-string) fell
    // through the delete gate into the WRITE dispatch — a delete-gate
    // bypass shape the moment the store seam wires a real DataAccess.
    if spec.deletes_gated && !matches!(action, Some("read" | "create" | "update" | "delete")) {
        return execution_error_result([(
            "Invalid action: expected one of read, create, update, delete",
            Some("INVALID_PAYLOAD"),
        )]);
    }

    // The invariant: the tool reaches data only through DataAccess.
    match call_data_access(server, spec, accountability, arguments) {
        Ok(outcome) => data_outcome_result(outcome),
        Err(error) => {
            let message = error.message();
            let code = error.code();
            execution_error_result([(message.as_str(), Some(code))])
        }
    }
}

/// The DataAccess dispatch — one record ref per tool call, built from the
/// minimal scaffold arg surface (`collection`/`id`). Read actions project,
/// write actions persist; both report the M0 store valve (`NotImplemented`)
/// honestly until the store wiring lands.
fn call_data_access(
    server: &DirectusMcpServer,
    spec: &McpToolSpec,
    accountability: &Accountability,
    arguments: Option<JsonObject>,
) -> Result<DataOutcome, DirectusError> {
    let collection = arguments
        .as_ref()
        .and_then(|args| args.get("collection"))
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_argument("collection"))?
        .to_owned();
    let id = id_argument(arguments.as_ref()).unwrap_or_default();
    let record = RecordRef::new(collection, id);
    let caller = DirectusMcpServer::caller(accountability);

    let action = arguments
        .as_ref()
        .and_then(|args| args.get("action"))
        .and_then(Value::as_str);
    if spec.is_read_only(action) {
        server
            .access
            .fetch_projection(&caller, &record)
            .map(|bytes| DataOutcome { body: bytes })
    } else {
        let payload = arguments
            .as_ref()
            .and_then(|args| args.get("data"))
            .map(|data| data.to_string())
            .unwrap_or_default();
        server
            .access
            .persist(&caller, &record, payload.as_bytes())
            .map(|_digest| DataOutcome { body: None })
    }
}

/// The `id` argument surface: the first entry of `keys` (single-record
/// form); batch forms are the M4 schema-surface row.
fn id_argument(args: Option<&JsonObject>) -> Option<String> {
    let args = args?;
    let keys = args.get("keys")?.as_array()?;
    keys.first()
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            keys.first()
                .and_then(Value::as_i64)
                .map(|value| value.to_string())
        })
}

fn invalid_argument(name: &str) -> DirectusError {
    DirectusError::InvalidPayload {
        reason: format!("`{name}` is required"),
    }
}

/// Registry-mode root dispatch (`executeRoot`): `search` is a catalog-only
/// readonly metadata service; `execute` re-dispatches inner tools through
/// the gate stack, admitting only exposure-root catalog tools the way
/// `executeRoot` does.
fn registry_root_call(
    server: &DirectusMcpServer,
    name: &str,
    arguments: Option<JsonObject>,
    accountability: &Accountability,
) -> Result<CallToolResponse, ErrorData> {
    match name {
        "search" => search_result(),
        "execute" => {
            let inner = arguments
                .as_ref()
                .and_then(|args| args.get("name"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            if crate::inventory::ROOT_TOOLS
                .iter()
                .any(|spec| spec.name == inner)
            {
                return Err(inner_meta_tool_error(inner));
            }
            let Some(spec) = crate::inventory::find_spec(inner) else {
                return Err(inner_meta_tool_error(inner));
            };
            if spec.exposure != Exposure::Root {
                return Err(root_toolset_error(inner));
            }
            let inner_args = arguments
                .as_ref()
                .and_then(|args| args.get("input"))
                .and_then(|input| input.as_object().cloned());
            // Dogfood 2026-12-18: registry `execute` rides the SAME gate
            // stack and caller accountability as legacy dispatch. It
            // previously called DataAccess directly as a fabricated
            // public loopback identity, skipping the admin/delete/
            // system-prompt gates — contained only while the sole
            // root-exposure tool is read-only and DataAccess valves.
            let _ = spec;
            dispatch_tool(server, inner, inner_args, accountability)
        }
        _ => Err(unknown_tool_protocol_error(name)),
    }
}

/// The fork's `search` root tool response for the scaffold: catalog names
/// with descriptions (full detail payloads are the registry M4 row).
fn search_result() -> Result<CallToolResponse, ErrorData> {
    let names: Vec<Value> = TOOLS
        .iter()
        .chain(crate::inventory::ROOT_TOOLS.iter())
        .map(|spec| serde_json::json!({ "name": spec.name, "description": spec.description }))
        .collect();
    let text = serde_json::to_string(&serde_json::json!({ "results": names }))
        .map_err(|error| ErrorData::internal_error(error.to_string(), None))?;
    Ok(CallToolResponse::from(CallToolResult::success(vec![
        ContentBlock::text(text),
    ])))
}

fn root_toolset_error(name: &str) -> ErrorData {
    ErrorData::new(
        ErrorCode::INVALID_PARAMS,
        format!("\"{name}\" doesn't exist in the root toolset"),
        None,
    )
}

fn inner_meta_tool_error(name: &str) -> ErrorData {
    root_toolset_error(name)
}

/// Render the catalog into rmcp `Tool`s with the fork's annotations.
fn render_tools<'a>(specs: impl Iterator<Item = &'a McpToolSpec>) -> Vec<Tool> {
    specs.map(tool_to_rmcp).collect()
}

fn tool_to_rmcp(spec: &McpToolSpec) -> Tool {
    let mut schema = JsonObject::new();
    schema.insert("type".to_owned(), Value::String("object".to_owned()));
    let mut tool = Tool::new(spec.name, spec.description, schema);
    tool.annotations = Some(annotations_of(spec));
    tool.title = spec.title.map(str::to_owned);
    tool
}

/// The fork's annotations, declared hints only (legacy renders the tool's
/// own annotations as-is; registry-mode derivation rides `getRootTools` and
/// is the M4 row).
fn annotations_of(spec: &McpToolSpec) -> ToolAnnotations {
    ToolAnnotations::from_raw(
        spec.title.map(str::to_owned),
        spec.read_only_hint,
        spec.destructive_hint,
        None,
        spec.open_world_hint,
    )
}

/// The fork's unknown-tool refusal (legacy branch).
fn unknown_tool_result(name: &str) -> Result<CallToolResponse, ErrorData> {
    let message = format!("\"{name}\" doesn't exist in the toolset");
    execution_error_result([(message.as_str(), Some("INVALID_PAYLOAD"))])
}

fn unknown_tool_protocol_error(name: &str) -> ErrorData {
    ErrorData::invalid_params(format!("\"{name}\" doesn't exist in the toolset"), None)
}

/// The fork's admin gate refusal.
fn forbidden_admin_result() -> Result<CallToolResponse, ErrorData> {
    execution_error_result([(
        "You must be an admin to access this tool",
        Some("FORBIDDEN"),
    )])
}

/// The registry's `allowDeletes` delete-gate refusal.
fn delete_disabled_result() -> Result<CallToolResponse, ErrorData> {
    execution_error_result([("Delete actions are disabled", Some("INVALID_PAYLOAD"))])
}

/// The fork's `McpError(1001, …)` prompts collection gate (custom code).
fn prompts_collection_error() -> ErrorData {
    ErrorData::new(
        ErrorCode(1001),
        "A prompts collection must be set in settings",
        None,
    )
}

/// The fork's `toExecutionError` rendering: `isError` content carrying the
/// JSON array of `{ error, code? }` entries.
fn execution_error_result<'e>(
    errors: impl IntoIterator<Item = (&'e str, Option<&'e str>)>,
) -> Result<CallToolResponse, ErrorData> {
    let entries: Vec<Value> = errors
        .into_iter()
        .map(|(error, code)| match code {
            Some(code) => serde_json::json!({ "error": error, "code": code }),
            None => serde_json::json!({ "error": error }),
        })
        .collect();
    let text = serde_json::to_string(&entries)
        .map_err(|error| ErrorData::internal_error(error.to_string(), None))?;
    Ok(CallToolResponse::from(CallToolResult::error(vec![
        ContentBlock::text(text),
    ])))
}

/// Read-side outcome content (the fork embeds the projection as the text
/// data body). The stub wraps bytes as strings; structured transport is the
/// M4 row.
fn data_outcome_result(outcome: DataOutcome) -> Result<CallToolResponse, ErrorData> {
    let text = match outcome.body {
        Some(bytes) => String::from_utf8(bytes).unwrap_or_default(),
        None => "null".to_owned(),
    };
    let data = serde_json::to_string(&serde_json::json!({ "raw": text }))
        .map_err(|error| ErrorData::internal_error(error.to_string(), None))?;
    Ok(CallToolResponse::from(CallToolResult::success(vec![
        ContentBlock::text(data),
    ])))
}

/// Read the fork's tool-mode query out of the injected http parts.
fn tool_mode_of(extensions: &Extensions) -> ToolMode {
    let Some(parts) = extensions.get::<http::request::Parts>() else {
        return ToolMode::Legacy;
    };
    ToolMode::from_query(parts.uri.query())
}

#[cfg(test)]
mod tests {
    use super::*;
    use directus_store::Digest;
    use serde_json::json;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    /// A recording DataAccess handle: it observes every call and replays a
    /// scripted projection. This is the machine check that tools NEVER
    /// touch storage directly — the only data path the dispatch can take is
    /// `DataAccess::fetch_projection` / `DataAccess::persist`.
    #[derive(Debug, Clone)]
    struct RecordingAccess {
        calls: Arc<Mutex<VecDeque<String>>>,
        projections: Arc<Mutex<VecDeque<Option<Vec<u8>>>>>,
    }

    impl RecordingAccess {
        fn new() -> Self {
            Self {
                calls: Arc::new(Mutex::new(VecDeque::new())),
                projections: Arc::new(Mutex::new(VecDeque::new())),
            }
        }

        fn log(&self, entry: String) {
            self.calls.lock().expect("recording lock").push_back(entry);
        }

        fn drained(&self) -> Vec<String> {
            self.calls
                .lock()
                .expect("recording lock")
                .drain(..)
                .collect()
        }
    }

    impl DataAccess for RecordingAccess {
        fn fetch_projection(
            &self,
            caller: &Caller,
            record: &RecordRef,
        ) -> directus_core::DirectusResult<Option<Vec<u8>>> {
            self.log(format!(
                "fetch_projection {}:{} caller={}",
                record.collection, record.id, caller.accountability_json
            ));
            Ok(self
                .projections
                .lock()
                .expect("projection lock")
                .pop_front()
                .flatten())
        }

        fn persist(
            &self,
            caller: &Caller,
            record: &RecordRef,
            payload: &[u8],
        ) -> directus_core::DirectusResult<Digest> {
            self.log(format!(
                "persist {}:{} bytes={} caller={}",
                record.collection,
                record.id,
                payload.len(),
                caller.accountability_json
            ));
            Err(DirectusError::NotImplemented)
        }
    }

    fn settings(enabled: bool) -> McpSettings {
        McpSettings {
            mcp_enabled: enabled,
            mcp_oauth_enabled: true,
            mcp_oauth_cimd_enabled: true,
            mcp_oauth_dcr_enabled: false,
            allow_deletes: false,
            prompts_collection: None,
            public_url: String::new(),
        }
    }

    fn server(access: Arc<dyn DataAccess + Send + Sync>) -> DirectusMcpServer {
        DirectusMcpServer::new(settings(true), access)
    }

    fn admin() -> Accountability {
        Accountability::from_identity(
            Some("u1".to_owned()),
            None,
            Vec::new(),
            true,
            true,
            None,
            None,
            "127.0.0.1",
        )
    }

    fn args(value: Value) -> Option<JsonObject> {
        value.as_object().cloned()
    }

    fn error_array(response: CallToolResponse) -> Value {
        let CallToolResponse::Complete(result) = response else {
            panic!("unexpected protocol response");
        };
        assert_eq!(result.is_error, Some(true), "isError must be set");
        let ContentBlock::Text(text) = result.content[0].clone() else {
            panic!("text content expected");
        };
        serde_json::from_str(&text.text).expect("fork error array")
    }

    /// The fork's server identity rides get_info (`directus-mcp`, `0.1.0`)
    /// with tools+prompts capabilities.
    #[test]
    fn get_info_carries_the_fork_identity_and_capabilities() {
        let handler = server(Arc::new(RecordingAccess::new()));
        let info = ServerHandler::get_info(&handler);
        assert_eq!(info.server_info.name, "directus-mcp");
        assert_eq!(info.server_info.version, "0.1.0");
        assert!(info.capabilities.tools.is_some());
        assert!(info.capabilities.prompts.is_some());
    }

    /// Reads ride DataAccess and render the projection as the fork's text
    /// data body.
    #[test]
    fn reads_ride_data_access_and_render_the_projection() {
        let access = RecordingAccess::new();
        let access_for_handler = access.clone();
        access
            .projections
            .lock()
            .expect("projection lock")
            .push_back(Some(b"{\"title\": \"parity article\"}".to_vec()));
        let calls = access.calls.clone();
        let handler = server(Arc::new(access_for_handler));

        let outcome = dispatch_tool(
            &handler,
            "items",
            args(json!({ "action": "read", "collection": "articles", "keys": ["42"] })),
            &admin(),
        )
        .expect("read dispatch runs");
        let CallToolResponse::Complete(result) = outcome else {
            panic!("unexpected protocol response");
        };
        let ContentBlock::Text(text) = result.content[0].clone() else {
            panic!("text content expected");
        };
        assert!(text.text.contains("\"raw\""));

        let log = access.drained();
        let _ = calls;
        assert_eq!(log.len(), 1, "{log:?}");
        assert!(
            log[0].starts_with("fetch_projection articles:42"),
            "{log:?}"
        );
        assert!(log[0].contains("\"admin\":true"), "{log:?}");
    }

    /// Writes persist through DataAccess and the M0 store valve renders in
    /// the fork's error array shape with its taxonomy code.
    #[test]
    fn writes_persist_through_data_access_and_report_the_m0_valve() {
        let access = RecordingAccess::new();
        let handler = server(Arc::new(access.clone()));

        let response = dispatch_tool(
            &handler,
            "items",
            args(json!({ "action": "create", "collection": "articles", "data": { "title": "x" } })),
            &admin(),
        )
        .expect("valves are values, not panics");
        let errors = error_array(response);
        assert_eq!(errors[0]["code"], "NOT_IMPLEMENTED");

        let log = access.drained();
        assert_eq!(log.len(), 1);
        assert!(log[0].starts_with("persist articles:"), "{log:?}");
    }

    /// The admin gate refuses non-admin accountability with the fork
    /// message + FORBIDDEN code.
    #[test]
    fn admin_gate_refuses_non_admin_with_the_fork_message() {
        let handler = server(Arc::new(RecordingAccess::new()));
        let nobody = Accountability::from_identity(
            Some("u9".to_owned()),
            Some("r1".to_owned()),
            Vec::new(),
            false,
            true,
            None,
            None,
            "127.0.0.1",
        );
        let response = dispatch_tool(
            &handler,
            "flows",
            args(json!({ "action": "read" })),
            &nobody,
        )
        .expect("refusal is a value");
        let errors = error_array(response);
        assert_eq!(
            errors[0]["error"],
            "You must be an admin to access this tool"
        );
        assert_eq!(errors[0]["code"], "FORBIDDEN");
    }

    /// The delete gate (`allowDeletes` off) refuses with the fork message.
    #[test]
    fn delete_gate_refuses_when_allow_deletes_is_false() {
        let handler = server(Arc::new(RecordingAccess::new()));
        let response = dispatch_tool(
            &handler,
            "items",
            args(json!({ "action": "delete", "collection": "articles", "keys": ["1"] })),
            &admin(),
        )
        .expect("refusal is a value");
        let errors = error_array(response);
        assert_eq!(errors[0]["error"], "Delete actions are disabled");
        assert_eq!(errors[0]["code"], "INVALID_PAYLOAD");
    }

    /// Fail-open sweep 2026-12-19: action spellings outside the fork union
    /// ("DELETE", garbage, missing) refuse and never reach DataAccess —
    /// previously they bypassed the delete gate into the write dispatch.
    #[test]
    fn unknown_action_spellings_refuse_before_data_access() {
        let access = RecordingAccess::new();
        let handler = server(Arc::new(access.clone()));
        for action in ["DELETE", "destroy", "Read", ""] {
            let response = dispatch_tool(
                &handler,
                "items",
                args(json!({ "action": action, "collection": "articles", "keys": ["1"] })),
                &admin(),
            )
            .expect("refusal is a value");
            let errors = error_array(response);
            assert_eq!(errors[0]["code"], "INVALID_PAYLOAD", "action {action:?}");
        }
        let response = dispatch_tool(
            &handler,
            "items",
            args(json!({ "collection": "articles" })),
            &admin(),
        )
        .expect("refusal is a value");
        assert_eq!(error_array(response)[0]["code"], "INVALID_PAYLOAD");
        assert!(access.drained().is_empty(), "no DataAccess call may ride");
    }

    /// `systemPromptEnabled` off removes the system-prompt tool (unknown
    /// toolset member, exactly as the fork's legacy branch renders).
    #[test]
    fn unknown_action_spellings_refuse_before_data_access() {
        let access = RecordingAccess::new();
        let handler = server(Arc::new(access.clone()));
        for action in ["DELETE", "destroy", "Read", ""] {
            let response = dispatch_tool(
                &handler,
                "items",
                args(json!({ "action": action, "collection": "articles", "keys": ["1"] })),
                &admin(),
            )
            .expect("refusal is a value");
            let errors = error_array(response);
            assert_eq!(errors[0]["code"], "INVALID_PAYLOAD", "action {action:?}");
        }
        let response = dispatch_tool(
            &handler,
            "items",
            args(json!({ "collection": "articles" })),
            &admin(),
        )
        .expect("refusal is a value");
        assert_eq!(error_array(response)[0]["code"], "INVALID_PAYLOAD");
        assert!(access.drained().is_empty(), "no DataAccess call may ride");
    }

    /// 12.8.0: the `system-prompt` tool is removed — unknown toolset
    /// member for every caller, admin included, with no setting that
    /// resurrects it.
    #[test]
    fn system_prompt_tool_absent_12_8() {
        let handler = DirectusMcpServer::new(settings(true), Arc::new(RecordingAccess::new()));
        let response =
            dispatch_tool(&handler, "system-prompt", None, &admin()).expect("refusal is a value");
        let errors = error_array(response);
        assert_eq!(
            errors[0]["error"],
            "\"system-prompt\" doesn't exist in the toolset"
        );
        assert_eq!(errors[0]["code"], "INVALID_PAYLOAD");
    }

    /// Unknown tools render the fork refusal; unknown registry tools render
    /// the root-toolset variant.
    #[test]
    fn unknown_tools_render_the_fork_refusal() {
        let handler = server(Arc::new(RecordingAccess::new()));
        let response =
            dispatch_tool(&handler, "not-a-fork-tool", None, &admin()).expect("refusal is a value");
        let errors = error_array(response);
        assert_eq!(
            errors[0]["error"],
            "\"not-a-fork-tool\" doesn't exist in the toolset"
        );
    }

    /// Registry root execution admits only exposure-root catalog tools
    /// (`executeRoot`): `schema` passes to DataAccess, anything else is the
    /// root-toolset refusal.
    #[test]
    fn registry_execute_admits_only_root_exposure() {
        let access = RecordingAccess::new();
        let handler = server(Arc::new(access));
        let error = registry_root_call(
            &handler,
            "execute",
            Some(
                json!({ "name": "items", "input": {} })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
            &admin(),
        )
        .expect_err("execute of a non-root catalog tool refuses");
        assert!(
            error.message.contains("doesn't exist in the root toolset"),
            "{}",
            error.message
        );
    }

    /// Dogfood 2026-12-18: registry `execute` threads the caller's
    /// accountability into DataAccess (no fabricated public identity).
    #[test]
    fn registry_execute_threads_caller_accountability() {
        let access = RecordingAccess::new();
        let handler = server(Arc::new(access.clone()));
        let response = registry_root_call(
            &handler,
            "execute",
            Some(
                json!({ "name": "schema", "input": { "collection": "articles" } })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
            &admin(),
        )
        .expect("execute runs");
        let _ = response;
        let log = access.drained();
        assert_eq!(log.len(), 1, "{log:?}");
        assert!(log[0].contains("\"admin\":true"), "{log:?}");
    }

    /// `search` is catalog-only metadata (readonly; no DataAccess call).
    #[test]
    fn search_is_catalog_metadata_without_data_access() {
        let access = RecordingAccess::new();
        let handler = server(Arc::new(access.clone()));
        let response = registry_root_call(&handler, "search", None, &admin()).expect("search runs");
        let CallToolResponse::Complete(result) = response else {
            panic!("unexpected protocol response");
        };
        let ContentBlock::Text(text) = result.content[0].clone() else {
            panic!("text content expected");
        };
        let payload: Value = serde_json::from_str(&text.text).expect("search payload");
        let names: Vec<&str> = payload["results"]
            .as_array()
            .expect("results array")
            .iter()
            .map(|entry| entry["name"].as_str().expect("tool name"))
            .collect();
        assert!(names.contains(&"schema"));
        assert!(names.contains(&"search"));
        // No DataAccess traffic: search is catalog metadata.
        assert!(access.drained().is_empty());
    }

    /// The prompts gate is the fork's custom-code error (McpError(1001)).
    #[tokio::test]
    async fn prompts_gate_error_carries_the_fork_custom_code() {
        let error = prompts_collection_error();
        assert_eq!(error.code, ErrorCode(1001));
        assert_eq!(
            error.message,
            "A prompts collection must be set in settings"
        );
    }

    /// The catalog renders as rmcp Tools with the fork annotations and a
    /// plain object input schema scaffold stub.
    #[test]
    fn catalog_renders_with_fork_annotations() {
        let tools = render_tools(TOOLS.iter());
        assert_eq!(tools.len(), TOOLS.len());
        let items = tools
            .iter()
            .find(|tool| tool.name.as_ref() == "items")
            .unwrap();
        let annotations = items.annotations.as_ref().unwrap();
        assert_eq!(annotations.title.as_deref(), Some("Directus - Items"));
        assert_eq!(annotations.destructive_hint, Some(true));
        assert!(
            items.input_schema.contains_key("type"),
            "object-schema stub present"
        );
        let search = render_tools(crate::inventory::ROOT_TOOLS.iter());
        let search = search.first().unwrap();
        // Root tools carry no title the way catalog tools do.
        assert!(search.annotations.as_ref().unwrap().title.is_none());
    }

    /// Missing `collection` args fail loud INVALID_PAYLOAD, never silently
    /// dispatch with a fabricated record.
    #[test]
    fn missing_collection_argument_is_loud_invalid_payload() {
        let handler = server(Arc::new(RecordingAccess::new()));
        let response = dispatch_tool(
            &handler,
            "items",
            args(json!({ "action": "read" })),
            &admin(),
        )
        .expect("valves are values");
        let errors = error_array(response);
        assert_eq!(errors[0]["code"], "INVALID_PAYLOAD");
    }

    /// Harden6b S3: duplicate/conflicting `tool_mode` params resolve to
    /// the LESS permissive mode (fork: duplicate query keys parse to an
    /// array, `=== 'registry'` is false). Ambiguity never widens.
    #[test]
    fn harden6b_duplicate_tool_mode_never_widens_to_registry() {
        assert_eq!(
            ToolMode::from_query(Some("tool_mode=registry")),
            ToolMode::Registry
        );
        for query in [
            "tool_mode=legacy&tool_mode=registry",
            "tool_mode=registry&tool_mode=legacy",
            "tool_mode=registry&tool_mode=registry",
            "tool_mode=Registry",
            "tool_mode=registry%00",
            "tool_mode[]=registry",
        ] {
            assert_eq!(
                ToolMode::from_query(Some(query)),
                ToolMode::Legacy,
                "{query:?} must stay legacy"
            );
        }
    }
}
