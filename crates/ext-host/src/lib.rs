#![forbid(unsafe_code)]

//! `directus-ext-host` — the M4 extension host (deno_core-embedded sandbox
//! class), W1 skeleton + W2 capability seam + W3 loader isolation + W4 the
//! flows-engine bridge adapter & the event-bridge JS dispatch loop. Version
//! planning: workspace **0.1.1** (unpublished crate; the pure-logic seams compile
//! ALWAYS, engine glue behind the default-off `host` feature — the W4
//! adapter compiles ALWAYS too: the flows crate is not a V8 build). No
//! in-repo changelog is kept; this heading is the version-planning record.
//!
//! What W2 lands (the capability/permission seam):
//! * [`capability`] — the [`capability::CapabilitySet`]: allow/deny/ask per
//!   capability (`network:fetch`, `fs:scoped`, `env:read`, `time`,
//!   `ops:bridge`), DEFAULT-DENY with loud, typed refusals
//!   ([`capability::CapabilityRefusal`]); `ask` is fail-closed headless.
//! * [`policy_file`] — the policy file format + deterministic fail-closed
//!   parser (TOML, `ext-host.policy.v1`; spec committed at
//!   `crates/ext-host/POLICY_SPEC.md`).
//! * [`bridge`] — the ops:bridge: allow-listed to EXACTLY the 17 registry
//!   operations the flows engine exposes (`crate::bridge::FLOW_OP_IDS`,
//!   riding the flows crate's own registry table), typed payloads per op
//!   (fork `type Options` shapes, bridge-owned allow-list of declared
//!   fields).
//! * `engine` gains the capability layer: policy denials gate the ops
//!   FIRST, the fork-parity scope rides after (deployment policy above SDK
//!   bytes), plus the `directus:ops` bridge module (import-gated by an
//!   `ops:bridge` grant).
//!
//! Pure logic (`capability`, `policy_file`, `bridge`, `bound_executor`,
//! and the rest below) compiles ALWAYS so CI gates it without a V8 build;
//! the W4 adapter compiles ALWAYS too — the flows crate is not a V8
//! build. The engine glue (`engine`, behind `host`) carries the W4 event
//! machinery.
//!
//! What W4 lands (the flows-engine adapter + the JS dispatch loop):
//! * [`bound_executor`] — the [`bound_executor::BoundBridgeExecutor`]:
//!   the ops:bridge's approved calls bind to the REAL flows engine
//!   (`directus_flows`'s fork-parity 17-op registry, `exec` real on
//!   rquickjs, doctrine Q7=B): the W2 gate order RE-asserts at the engine
//!   boundary per call (the both-sides check), the call's data seeds the
//!   fork's keyed data, the engine templates the options (flows.ts:590),
//!   resolve returns the op's own result (flows.ts:612), and
//!   rejects/drift/valves surface loud (the NotImplemented valve rides
//!   OUT for the rung ladder, AGENTS §5).
//! * the engine's event machinery (behind `host`): `directus:events`
//!   (`filter`/`action` — the fork's register shapes, TypeError texts
//!   byte-exact) registers handlers as v8 function handles; the dispatch
//!   loop executes the W1 `FilterChannel` contract FOR REAL (sequential,
//!   payload-replacing, promise-aware under the per-handler budget, the
//!   zero-listener fast path); actions ride the durable Q4=A lane (the
//!   injected `ActionDispatcher`, unbound = typed loud
//!   `LaneUnavailable`); the loop is capability-plane INDEPENDENT and
//!   the loader plane bounds registration — the composition matrix
//!   extension (tests/engine_events.rs pins the flagship: a
//!   loader-admitted module with an ops grant calls a real op through
//!   the bridge from inside a handler; without the grant the same call
//!   refuses).
//!
//! ## Doctrine (binding)
//!
//! `/home/mint/metis-program/evidence/extension-host-doctrine.md` — the
//! adopted composite: **no Node dependency ships, ever (Q1=C)**; the
//! sandbox-class re-host is deno_core-scheduled NOW (Q8=B); the fork binary
//! is reference-only (Q5=A absorbed: packaging = embedded engines); filter
//! failures resolve through the per-collection admin matrix (Q2=C, GRC-gov-
//! erned — the matrix TYPES live in [`event`], application lands with the
//! GRC port); actions are durable by default (Q4=A → [`event`]'s action
//! lane submits sealed envelopes to the worker substrate). The
//! rquickjs exec op (Q7=B) lives in the flows engine; W4's
//! [`bound_executor`] binds it through the ops:bridge (exec real on
//! rquickjs, pinned by tests/bridge_executor.rs) — ext-host ships no
//! second engine. Session handover: docs/SESSION_NOTES.md
//! "ext-host W1–W4 integration (2026-12-18)".
//!
//! ## The vendor-only import posture (the boundary this crate exists for)
//!
//! The fork's sandboxed extensions run behind a copy boundary with imports
//! restricted to exactly `directus:api` (`manager.ts:610-668`, sandbox
//! register/sdk sources). This crate ports that boundary:
//!
//! * [`policy`] — the resolver: `directus:api` / relative / vendored paths
//!   pass; npm specifiers and bare node built-ins are **typed-rejected**
//!   ([`policy::ImportPolicyError`]) — loud, never silent.
//! * [`scope`] — the sandbox scope (`request` urls+methods, `log`, `sleep`)
//!   mirroring the fork's `ExtensionSandboxRequestedScopes` zod schema
//!   (packages/types/src/extensions/app-extension-config.ts), fail-closed.
//! * [`parity`] — the `directus:api` SDK surface: **exactly** `log`,
//!   `sleep`, `request` with fork-shaped signatures/behaviors
//!   (sandbox/sdk/sdk.ts — the SDK-surface-parity rule, CONTRACT.toml).
//! * [`event`] — the filter/action event bridge: sequential dispatch in
//!   registration order, payload replacement, zero-listener fast path
//!   (fork api/src/emitter.ts:34-60), durable actions (Q4=A).
//! * [`platform`] — the platform SDK seams, typed and wired thin:
//!   `directus:workers` (sealed envelopes over daf-messaging),
//!   `directus:ai` (rig provider entry, NoopAgent valve), `directus:evidence`
//!   (writes ride directus-store `DataAccess` only — the no-direct-DB
//!   invariant holds by construction).
//! * `engine` (behind `host`) — the deno_core glue: module loader backed by
//!   [`policy`] + the W3 manifest loader, OpState carrying
//!   [`scope::SandboxScope`] + [`scope::ResourceCaps`], parity ops re-asserting
//!   scope Rust-side.
//!
//! What W3 lands (the loader-isolation seam):
//! * [`loader`] — the sandboxed module loader's allow-list manifest
//!   (`ext-host.loader.v1`; spec committed at
//!   `crates/ext-host/MANIFEST_SPEC.md`): loads NOTHING by default —
//!   every served module is an explicit, SHA-256-pinned row; path
//!   traversal/protocol smuggling (`file://` with a remote authority, remote
//!   schemes, percent/NUL/backslash/colon shapes) and oversized/hash-drifted
//!   modules are typed, loud refusals ([`loader::LoaderError`]); bounded
//!   reads + bounded content-pinned module cache ([`loader::CacheBudget`]);
//!   the pure tables compile ALWAYS (no `host` needed).
//! * the engine's module loader now serves ONLY manifest-pinned extension
//!   sources (the entry module included) — the W1 in-memory source map is
//!   gone; capability × loader composition is cross-checked
//!   (tests/loader_capability.rs: a grant never loosens a loading decision,
//!   a listing never grants a capability).
//!
//! ## Loud-degradation posture (AGENTS §5)
//!
//! Unimplemented surfaces report the migration valve
//! (`directus_core::error::DirectusError::NotImplemented`), never fake
//! success. Scope violations and import-policy denials are typed rejections
//! carrying the offending specifier/URL — dead silence is forbidden.
//!
//! ## Machine posture
//!
//! The V8 static build is machine-heavy; `host` is DEFAULT OFF so sibling
//! agents' gates pay zero engine cost. The decision + bounded probe record
//! is `CONTRACT.toml [engine]`, machine-checked by `tests/contract.rs`.

pub mod bound_executor;
pub mod bridge;
pub mod capability;
pub mod contract;
pub mod event;
pub mod loader;
pub mod parity;
pub mod platform;
pub mod policy;
pub mod policy_file;
pub mod scope;

#[cfg(feature = "host")]
pub mod engine;

#[cfg(feature = "loom-tests")]
pub mod loom_model;
