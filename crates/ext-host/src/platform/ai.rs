//! `directus:ai` — the agent-side provider entry. The v1 path is the
//! **NoopAgent valve** (crates/agents): every invocation reports
//! [`directus_core::error::DirectusError::NotImplemented`] so the router
//! falls to the next rung rather than faking model behavior (the valve
//! posture is crates/agents' documented contract).
//!
//! The rig provider entry (`rig-core = 0.48.0-rc.2`, pinned in the workspace
//! and enforced through crates/agents' `tool::rig` re-export) lands at M4 on
//! the daf-agents line — this seam is the typed placement: extension
//! `directus:ai` op execution routes through [`AiSdk::invoke`], which drives
//! the migration-owned [`Agent`] surface (framework = rig, see
//! docs/PLATFORM_INTEGRATION.md).

use directus_agents::Agent;

/// The `directus:ai` SDK seam — entry + invoke, bound to the crates/agents
/// contract (tools ride DataAccess only; no agent ever sees a DB client).
#[derive(Debug, Clone, Copy, Default)]
pub struct AiSdk;

impl AiSdk {
    /// The v1 agent-side entry — the NoopAgent valve path (the rig provider
    /// loop lands at M4; until then agents remain typed non-implementations).
    pub fn entry(&self) -> Box<dyn Agent> {
        Box::new(directus_agents::NoopAgent)
    }

    /// One provider step over a caller-constructed agent. The migration
    /// valve travels verbatim — a NotImplemented step is EXPECTED M0/M4-w1
    /// behavior, not an error to mask.
    ///
    /// # Errors
    /// The agent's own typed errors —
    /// [`directus_core::error::DirectusError::NotImplemented`] for the v1
    /// valve path.
    pub fn invoke(
        &self,
        agent: &mut dyn Agent,
        prompt: &str,
    ) -> directus_core::DirectusResult<String> {
        agent.step(prompt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use directus_core::error::DirectusError;

    #[test]
    fn entry_is_the_noop_valve_step() {
        let mut agent = AiSdk.entry();
        let error = AiSdk
            .invoke(agent.as_mut(), "anything")
            .expect_err("v1 agents are typed valves");
        assert_eq!(error, DirectusError::NotImplemented);
        assert!(error.is_not_implemented());
    }
}
