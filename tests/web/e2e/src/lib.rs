//! `directus-web-e2e` — Track C's web e2e harness skeleton: the scenario
//! schema, the dual-driver adapter seams, and the schema gate.
//!
//! # Runner-agnostic by construction
//!
//! The behavioral contract of the console lives in **TOML scenario
//! definitions** (`tests/web/scenarios/`) — driver-agnostic steps and typed
//! expectations (`login → content browse → error-surface` plus a11y
//! snapshots). Nothing in this crate links the api crate or a live server:
//! the runner is the M2 wiring seam, and until then every driver adapter is
//! a **typed, loud stub** (`DriverError::NotWired`) — the loud-degradation
//! discipline, applied to tooling.
//!
//! # The dual-driver decision (user record)
//!
//! * **Primary:** Ladybird WebDriver.
//! * **Backstop:** Playwright (chromium + webkit) — also where axe-core
//!   (WCAG 2.2 AA) executes; the `axerc`/axe gate is *documented, not
//!   wired* (`driver::a11y` — see [`a11y`]).
//!
//! Both engines are wired through the same [`driver::E2eDriver`] trait so
//! the engine-compat divergence report
//! ([`divergence`]) can compare primary-vs-backstop observations step by
//! step — the matrix format lives in `docs/TRACK_C.md §engine-compat`.
//!
//! # `--check` — the schema gate (wired TODAY)
//!
//! `cargo run -p directus-web-e2e -- --check` validates every scenario
//! file: parse as TOML, schema-validate ([`scenario::Scenario::validate`]
//! — steps, expectations, relative URLs, dual-driver backstop, the AA tag
//! set on a11y steps), and cross-check every `error-envelope` code against
//! living.toml `[contract.xtest.error_codes]`. Typed errors only ([`error`]);
//! the mode cannot panic on scenario content. Exit 1 on any finding.

pub mod a11y;
pub mod check;
pub mod divergence;
pub mod driver;
pub mod error;
pub mod scenario;
