//! The migration-owned tool trait, bridged to **rig**.
//!
//! Every native tool implements [`AgentTool`]; rig supplies the provider
//! plumbing and (with the `derive` feature it ships by default) the
//! `#[rig_tool]` derive macro for schema generation. Output types are rig's
//! `tool::ToolOutput`, so migration tools drop straight into rig's dispatch.
//!
//! Again, the invariant: an [`AgentTool`] may reach data **only** through
//! `directus-store`'s DataAccess repositories behind the permission gate.

/// Re-export of the pinned agent framework so the version contract is
/// enforced in one place (workspace pins `rig-core = 0.48.0-rc.2`).
pub use rig_core as rig;

/// Rig's canonical tool-output value; migration tools emit these directly.
pub use rig_core::tool::ToolOutput;

use serde_json::Value;

/// A model-invocable tool the migration owns end to end.
pub trait AgentTool {
    /// Unique, stable tool name the model addresses the tool by.
    fn name(&self) -> &str;

    /// One-line description the model sees.
    fn description(&self) -> &str;

    /// Run the tool. Failures must be values of
    /// [`directus_core::error::DirectusError`] so the wire
    /// error surface stays uniform (`INVALID_PAYLOAD`-style codes, no ad-hoc
    /// strings).
    fn invoke(&self, args: &Value) -> directus_core::DirectusResult<ToolOutput>;
}
