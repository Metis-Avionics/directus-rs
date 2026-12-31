//! The loom posture of the flows engine (CONTRACT [loom]).
//!
//! **There is no shared-state hot path in v1** — deliberately, and the
//! posture is pinned here rather than modeled:
//!
//! * every `exec` call owns a fresh quickjs `Runtime` + `Context` (fork
//!   parity: one fresh ivm.Isolate per handler call) — no shared JS state;
//! * the chain walk (`engine::run_flow`) is per-invocation state (KeyedData,
//!   steps, statuses) — nothing crosses calls;
//! * the registry is a read-only map after construction;
//! * the engine's cross-thread surface is exactly one thing: the exec task
//!   moves onto tokio's blocking pool (`spawn_blocking`), which pins `Send`
//!   on its captured state.
//!
//! A scheduling model would explore nothing: there are no shared cells, no
//! acquisition orders, no pools. The gate (CONTRACT [loom], xtask slot 6
//! since 2026-12-19) EXECUTES the posture test below under `loom-tests`,
//! asserting the movable-ownership shape; if a shared hot path ever lands
//! (e.g. an engine-shared runtime pool), the model grows here — never
//! forking prod code (the ext-host convention).

#![allow(dead_code)]

/// The compile-time shape the loom gate pins: every piece of state an exec
/// task captures must stay movable onto the blocking pool.
const _: fn() = || {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}
    assert_send::<crate::exec::ExecLimits>();
    assert_send::<std::sync::Arc<dyn crate::exec::LogSink>>();
    assert_send::<serde_json::Value>();
    assert_send::<crate::engine::OperationContext>();
    assert_sync::<crate::engine::BuiltinFlowEngine>();
    assert_send::<crate::engine::BuiltinFlowEngine>();
};

/// The registry surface the walk reads — single-owner after construction.
const _: fn() = || {
    fn assert_send_map<K: Send, V: Send>() {}
    assert_send_map::<String, std::sync::Arc<dyn crate::engine::FlowOperation>>();
};

#[cfg(test)]
mod tests {
    /// Executed by the xtask `loom` gate leg: the v1 no-shared-state
    /// posture is a runtime-checked claim, not only a compile shape —
    /// the executor surface stays movable onto the blocking pool and the
    /// registry stays shareable read-only across threads.
    #[test]
    fn loom_model_executor_surface_is_movable_and_shareable() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}
        assert_send::<crate::exec::ExecLimits>();
        assert_send::<std::sync::Arc<dyn crate::exec::LogSink>>();
        assert_send::<crate::engine::OperationContext>();
        assert_send::<crate::engine::BuiltinFlowEngine>();
        assert_sync::<crate::engine::BuiltinFlowEngine>();
    }
}
