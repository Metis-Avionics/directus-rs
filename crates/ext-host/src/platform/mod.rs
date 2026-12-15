//! The platform SDK seams — what a sandboxed extension can reach BEYOND the
//! parity module ([`crate::parity`]). Each is a **typed seam, wired thin**:
//! compile-green, documented, and backed by the platform crate it names — no
//! direct DB client anywhere (the agents invariant: data access rides
//! `directus-store` [`directus_store::DataAccess`] repositories behind the
//! permission gate — CONTRACT invariant `platform-sdk-no-db`).
//!
//! | Module            | SDK namespace        | Backing authority (v1) |
//! |-------------------|----------------------|--------------------------|
//! | [`workers`]       | `directus:workers`   | daf-messaging worker substrate (sealed envelopes, DedupeKey) |
//! | [`ai`]            | `directus:ai`        | rig provider entry via crates/agents (NoopAgent valve path) |
//! | [`evidence`]      | `directus:evidence`  | directus-store DataAccess (GRC/ontology record surface) |
//!
//! The worker-substrate consumer map row this crate FILES (living.toml note
//! via the session-file handoff — the map itself is orchestrator-owned):
//!
//! | extension-host surface              | lane                  | substrate surface |
//! |-------------------------------------|-----------------------|-------------------|
//! | action events (durable, Q4=A)       | `flow.ext-action`     | one action worker over [workers::LANE_EXT_ACTION] |
//! | extension-manifest schedules        | `schedule.<name>`     | per-schedule workers (the `NODE_SCHEDULE_SURFACES` shape) |
//! | extension flow-operations (async)   | `flow.<operation>`    | per-operation workers |
//!
//! — the same taxonomy the daf-messaging worker facade pins ("daf-messaging
//! should be used for workers where Node workers would ALSO have been used").
pub mod ai;
pub mod evidence;
pub mod workers;
