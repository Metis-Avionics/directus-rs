//! `directus-agents` — the agent runtime seam (comes alive at M4).
//!
//! ## Invariant (do not weaken it)
//!
//! **Tools access data ONLY via `directus-store`'s DataAccess repositories,
//! behind the permission gate.** An agent tool never touches a database
//! client, never receives raw repository handles, and never broadens its
//! caller's accountability. The permission gate is part of the store — see
//! crates/store module docs — so a tool that can call `DataAccess` is already
//! gated.
//!
//! ## Framework
//!
//! Tool/agent traits build on **rig** (`rig-core = 0.48.0-rc.2`, pinned in
//! the workspace; verified present on crates.io with rust-version 1.97.1 —
//! see README.md and docs/PLATFORM_INTEGRATION.md). [`tool::AgentTool`] is
//! the migration-owned trait every native tool implements; its output type is
//! rig's `tool::ToolOutput`, so tools are rig-dispatchable as-is.
//!
//! [`NoopAgent`] demonstrates the valve posture every unimplemented feature
//! takes during the migration: report
//! [`directus_core::error::DirectusError::NotImplemented`] so
//! the router falls through to the next rung (native → proxy → node) instead
//! of faking behavior.
//!
//! ## Scaffold disposition (2026-12-19 audit: built, discarded, or valved)
//!
//! [`NoopAgent`] — **fail-closed valve, kept.** A "minimal real" agent needs
//! a provider/model/credential decision that is Leo's to make (M4), and a
//! fake agent that echoes or fabricates completions would be fail-open: it
//! would let ext-host `directus:ai` callers believe a model answered. The
//! valve keeps every AI invocation loudly unimplemented until the rig
//! provider binding lands; the [`tool::AgentTool`] surface it will dispatch
//! through is already real and tested.

/// The migration-owned tool surface, bridged to rig's tool module.
pub mod tool;

pub use tool::{AgentTool, ToolOutput};

/// Something that can carry a conversation/plan. The rig-backed agent
/// implementation (completion loop, provider bindings) lands at M4.
pub trait Agent {
    /// The stable tool name the agent layer dispatches on.
    fn name(&self) -> &str;

    /// One step of the agent loop. Returning
    /// [`directus_core::error::DirectusError::NotImplemented`] is the *expected* M0 behavior: it is
    /// the fallback-to-Node valve, not an error to swallow.
    fn step(&mut self, input: &str) -> directus_core::DirectusResult<String>;
}

/// The M0 agent: deliberately inert, reports the valve on every step.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopAgent;

impl Agent for NoopAgent {
    fn name(&self) -> &str {
        "noop"
    }

    fn step(&mut self, _input: &str) -> directus_core::DirectusResult<String> {
        Err(directus_core::error::DirectusError::NotImplemented)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use directus_core::error::DirectusError;
    use rig_core::tool::ToolOutput as RigToolOutput;

    /// A tool that exists for tests: proves the trait surface produces rig
    /// tool outputs.
    struct EchoTool;

    impl AgentTool for EchoTool {
        fn name(&self) -> &str {
            "echo"
        }

        fn description(&self) -> &str {
            "Echoes its arguments back as JSON."
        }

        fn invoke(&self, args: &serde_json::Value) -> directus_core::DirectusResult<ToolOutput> {
            Ok(ToolOutput::json(serde_json::json!({ "echo": args })))
        }
    }

    #[test]
    fn noop_agent_reports_the_migration_valve() {
        let mut agent = NoopAgent;
        assert_eq!(agent.name(), "noop");
        let error = agent.step("do anything").expect_err("M0 agents are valves");
        assert_eq!(error, DirectusError::NotImplemented);
        assert!(error.is_not_implemented());
    }

    #[test]
    fn tools_render_outputs_as_rig_tool_output() {
        let output = EchoTool
            .invoke(&serde_json::json!({ "ping": "pong" }))
            .unwrap();
        // ToolOutput is exactly rig's type — assert via its own accessor,
        // mirroring the rig doctest surface.
        let as_json = RigToolOutput::json(serde_json::json!({ "echo": { "ping": "pong" } }));
        assert!(as_json.as_json().is_some());
        assert!(output.as_json().is_some());
    }

    #[test]
    fn tool_metadata_is_stable_stringly_typed() {
        assert_eq!(EchoTool.name(), "echo");
        assert!(!EchoTool.description().is_empty());
    }
}
