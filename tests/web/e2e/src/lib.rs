//! `directus-web-e2e` — Track C's web e2e harness: the scenario schema, the
//! dual-driver adapters (WIRED at the M2 stage), the schema gate, the live
//! stack boot, the axe a11y gate under the baseline threshold policy, and
//! the engine-compat divergence reports.
//!
//! # Runner-agnostic scenario contract
//!
//! The behavioral contract of the console lives in **TOML scenario
//! definitions** (`tests/web/scenarios/`) — driver-agnostic steps and typed
//! expectations (`login → content browse → error-surface` plus a11y
//! snapshots). Steps whose behavior a LATER milestone owns carry
//! `pending = "M4"` (etc.): they execute for real against the live stack and
//! record honest evidence in the divergence matrix instead of faking green.
//!
//! # The dual-driver decision (user record)
//!
//! * **Primary:** Ladybird WebDriver — NOT obtainable on the provisioning
//!   machine (checked PATH / `WEB_E2E_LADYBIRD_WEBDRIVER` / packages); the
//!   column is marked `driver-pending-acquisition`, and the engine is the
//!   documented next acquisition (docs/TRACK_C.md §M2-stage). Never faked.
//! * **Backstop:** Playwright (chromium + webkit) — **wired**: real
//!   launches through the official playwright pin
//!   ([`playwright`]), also where axe-core (WCAG 2.2 AA) executes
//!   ([`a11y`]).
//!
//! # `--run` — the live runner (M2 stage)
//!
//! Boots a REAL localhost stack ([`boot`] — the fixture identity scan-target
//! uses: throwaway seeded sqlite + the known-fixture session token), mounts
//! the console shell assets (`DIOXUS_PUBLIC_PATH` → `crates/web/public`),
//! drives the scenarios on chromium + webkit SEQUENTIALLY, evaluates every
//! expectation against the live DOM, runs the axe gate under the baseline
//! threshold policy, and writes the divergence matrix + a11y report to
//! `target/web-e2e/`.
//!
//! # `--check` — the schema gate (wired TODAY)
//!
//! `web-e2e --check` validates every scenario file: parse as TOML,
//! schema-validate ([`scenario::Scenario::validate`]), and cross-check every
//! `error-envelope` code against living.toml `[contract.xtest.error_codes]`
//! and the a11y tag/pin contract. Typed errors only ([`error`]); the mode
//! cannot panic on scenario content. Exit 1 on any finding.

pub mod a11y;
pub mod assemble;
pub mod boot;
pub mod check;
pub mod divergence;
pub mod driver;
pub mod error;
pub mod playwright;
pub mod report;
pub mod scenario;
