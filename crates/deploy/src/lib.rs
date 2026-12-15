//! Deployment driver parity lane — the Node fork's deployment subsystem
//! (`api/src/deployment/`, `packages/types/src/deployment.ts`) mirrored as
//! `directus-deploy`.
//!
//! # Role (mirror the fork, never invent on it)
//!
//! The fork's subsystem is a provider Git-integration remote control: it
//! enumerates provider projects (Netlify sites / Vercel projects), triggers
//! new builds on already-configured Git sources, reads status and logs,
//! cancels in-flight deployments, and (un)registers status webhooks. It does
//! NOT push site material and does NOT manage provider env/redirect/CDN
//! configuration — see `docs/deploy-port-surface.md` §2 for the inventory
//! behind that statement.
//!
//! The parity surface (all fork citations in the surface table):
//!
//! * [`types`] — the fork's shared driver-surface types, snake_case wire keys,
//!   integral millisecond timestamps ([`types::Ms`]).
//! * [`driver`] — the abstract [`driver::DeployDriver`]: the fork's 13 abstract
//!   methods verbatim, plus the mission seams ([`plan::DeployPlan`] /
//!   [`receipt::ExecutionReceipt`]): `plan` is pure (zero transport calls);
//!   `execute` is dry-run by default ([`receipt::ExecuteMode::DryRun`]); only
//!   webhook registrations are reversible and `rollback` refuses anything else
//!   loudly.
//! * [`registry`] — the fork's driver registry with the verbatim
//!   unsupported-provider message, plus the [`runtime`] injection point the
//!   api lane will wire a live TLS transport into.
//! * [`vercel`] / [`netlify`] — the two adapters, behavior-parity where the
//!   fork's own vitest batteries pin behavior (reused as golden JSON under
//!   `tests/golden/`).
//! * [`mod@env`] — the auth contract: provider credentials come from the
//!   environment only (`DEPLOY_*` names); no secrets in code.
//!
//! # Loud degradation (AGENTS.md §5)
//!
//! [`error::DeployError`] is exhaustive and named; the fork's implicit
//! behaviors that cannot be mirrored without guessing are documented
//! deviations (deviations ledger, `docs/deploy-port-surface.md` §5 and
//! `CONTRACT.toml`), not silent gaps. The live-socket log reader is the one
//! seam deliberately not stubbed: [`netlify`] returns
//! [`error::DeployError::LogsRequireLiveSocket`] rather than faking logs.
//!
//! # Power-of-Ten
//!
//! No `unwrap` outside tests, bounded inputs ([`driver`] bounds constants),
//! explicit error enums, `unsafe_code = "forbid"` (workspace lints).

pub mod driver;
pub mod env;
pub mod error;
pub mod netlify;
pub mod plan;
pub mod receipt;
pub mod registry;
pub mod runtime;
pub mod transport;
pub mod types;
pub mod vercel;

/// Webhook verification helpers shared by both adapters.
pub mod webhooks;
