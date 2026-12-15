//! Task sub-modules — composite tasks that run more than one process.
//!
//! [`scan_target`] boots the throwaway seeded target for the scanners;
//! [`emit_interchange`] reads that same seeded database directly (no api
//! boot) and emits the `mitred.interchange.v1` attack-surface hypergraph.
//! Adding a task beyond these is a separate ownership decision (see
//! AGENTS.md and living.toml).

pub mod emit_interchange;
pub mod pages;
pub mod scan_target;
