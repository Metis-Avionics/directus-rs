#![forbid(unsafe_code)]

//! `directus-flows` — the M4 flows-operation engine.
//!
//! The fork's FlowManager (`/home/mint/directus/api/src/flows.ts`) walks an op
//! chain: every operation runs with keyed data (`$trigger`, `$last`,
//! `$accountability`, `$env`), returns `resolve`/`reject`/`unknown` outcomes,
//! and appends activity/revision rows. This crate ports that engine, and ships
//! the **first** natively-implemented flow operation: `exec` — the fork's only
//! JS operation, re-hosted on an **embedded rquickjs** engine per doctrine
//! **Q7=B** (`/home/mint/metis-program/evidence/extension-host-doctrine.md`).
//!
//! ## Modules
//!
//! * [`exec`] — the rquickjs script runner: fork-shaped globals
//!   (`global` / `process.env` / `module.exports` / `console`), the fork's
//!   limits (`FLOWS_RUN_SCRIPT_MAX_MEMORY`, `FLOWS_RUN_SCRIPT_TIMEOUT`, plus
//!   our own script-size cap), and outcome mapping (returned value → resolve
//!   data, thrown value → reject data).
//! * [`engine`] — the [`engine::FlowEngine`] seam (+ [`engine::BuiltinFlowEngine`])
//!   and the chain walk (`run_flow`): keyed data, successors, statuses,
//!   activity/revision audit hooks, `error_on_reject` and `return:` semantics.
//! * [`ops`] — the fork's 17 operation types; FOURTEEN ported natively (exec
//!   on rquickjs, plus log/sleep/transform/throw-error/condition/request/
//!   mail/notification/trigger and the four item ops over their seams),
//!   the remaining 3 as typed `NotImplemented` valves
//!   ([`ops::ValveOperation`]) — the rung-ladder semantics from
//!   `crates/core`, routes loud, never fakes a chain reject.
//! * [`audit`] — the flow-run activity/revision rows (fork flows.ts:490-531)
//!   through DataAccess + the `redactObject` port (FLOW_SECRET_KEYS +
//!   env-value substring redaction).
//! * [`audit`] — the flow-run audit rows + the fork's redactObject port.
//! * [`marshal`] — the JS ↔ JSON boundary with the fork's deepMap semantics
//!   (undefined → null; the stringify validation runs in-context first, exactly
//!   like the fork, so circular/bigint rejects carry native engine bytes).
//! * [`options`] — the `applyOptionsData` port (`{{ path }}` templating).
//! * [`error`] — typed fault rows. Doctrine rule: **divergence is
//!   ledgered, never faked** — engine-native surfaces carry real quickjs bytes
//!   (`CONTRACT.toml [exec.divergences]`); surfaces we own emit fork bytes as
//!   marked BYTE-PARITY rows.
//!
//! ## Sandbox posture
//!
//! The exec context is bare by construction: no `require`, no import surface
//! (loader/dyn-load features off, no quickjs-libc), no fs/net callbacks. The
//! full surface table and every divergence row lives in
//! `CONTRACT.toml [exec.surface]` / `[exec.divergences]`, machine-checked by
//! `tests/contract.rs`.
//!
//! ## Loud degradation
//!
//! Unported operations report the migration valve
//! (`directus_core::error::DirectusError::NotImplemented`) — the caller routes
//! to the next rung. Unknown operation types keep the fork's `unknown`
//! chain outcome. Neither is ever folded into a success.

pub mod audit;
pub mod contract;
pub mod engine;
pub mod error;
pub mod exec;
pub mod marshal;
pub mod ops;
pub mod options;

#[cfg(feature = "loom-tests")]
pub mod loom_model;

/// Result alias for the flows engine. The chain-level taxonomy is
/// [`error::OperationError`]; rung-ladder failures ride
/// `directus_core::error::DirectusError`.
pub type FlowsResult<T> = Result<T, error::OperationError>;
