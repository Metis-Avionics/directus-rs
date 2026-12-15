#![forbid(unsafe_code)]

//! `directus-ext-host` — the M4 extension host (deno_core-embedded sandbox
//! class), W1 skeleton. Version planning: **0.1.0** (unpublished crate; 0.1.0
//! = this skeleton wave — scope/policy/parity/event/platform seams com-
//! pilable always, engine glue behind the default-off `host` feature). No
//! in-repo changelog is kept; this heading is the version-planning record.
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
//! rquickjs exec op (Q7=B) is a separate wave, not this crate.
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
//!   [`policy`], OpState carrying [`scope::SandboxScope`] +
//!   [`scope::ResourceCaps`], parity ops re-asserting scope Rust-side.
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

pub mod contract;
pub mod event;
pub mod parity;
pub mod platform;
pub mod policy;
pub mod scope;

#[cfg(feature = "host")]
pub mod engine;

#[cfg(feature = "loom-tests")]
pub mod loom_model;
