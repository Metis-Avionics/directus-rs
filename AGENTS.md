# AGENTS.md — directus-rs conventions

Operating contract for any agent or human working in this repository. Habits follow
theDAF working style (contract files, loud degradation, session handover notes).

## 1. Version and build discipline

* **Exact pins only.** Every dependency is specified as `=X.Y.Z` in
  `[workspace.dependencies]` — no caret/tilde ranges, ever. New deps go through the
  workspace table so the whole tree resolves against one version.
* **Toolchain is pinned** in `rust-toolchain.toml` (`1.99.0`, edition `2024`,
  `rust-version = "1.99"`). Bumping it is a workspace-level decision, not a drive-by.
* `deny.toml` is a live contract: `cargo deny check` must stay green; `bans.multiple-versions`
  is `warn` today and tightens to `deny` at the M1 cut.
* Dependency-addition guardrails: no SQL engine dependency (sqlx or a knex port) until
  the M1 implementation lands in `crates/db`; platform deps arrive **after** the platform
  wave as path deps (see `docs/PLATFORM_INTEGRATION.md`).

## 2. The one gate

* `cargo xtask ci` (defined in `xtask/`, alias in `.cargo/config.toml`) is the *only*
  acceptance gate: `cargo fmt --all -- --check` → `cargo clippy --workspace
  --all-targets -- -D warnings` → `cargo test --workspace`. If it is not green, the
  commit does not happen. CI mirrors it exactly.
* Conventional commits (`feat:`, `fix:`, `docs:`, `chore:`, `refactor:`, `test:`, `ci:`),
  local `main` branch only — never push anywhere from a session.

## 3. Contract files (they move with the code)

* `docs/CONFORMANCE.md` — what "correct" means (blackbox suite, shadow-diff, golden
  capture). Any wire-shape change must update this file in the same commit.
* `docs/PLATFORM_INTEGRATION.md` — platform dependency contracts and pins. Update
  versions/contracts **only from upstream artifacts**, never guess.
* `docs/MIGRATION_PHASES.md` — M1..M5 scope. Phase status changes go here.
* `docs/SESSION_NOTES.md` — the handover habit: at session end, append a short
  *done / next / risks entry* (the theDAF practice). A session that ends without
  handover notes is an unfinished session.

## 4. Fork as the only oracle

* Behavioral parity is judged **only** against the Node fork at `/home/mint/directus`
  (reference commit recorded in `docs/CONFORMANCE.md`). Cite `path/to/file.ts` when a
  conformance decision is made. Upstream directus/directus differences are out of band.
* The taxonomy in `crates/core/src/error.rs` is fork-mirrored (each variant documents
  its upstream class, code, status, message source). Do not change messages, codes, or
  statuses without a fork citation, except `NotImplemented`, which is explicitly ours.

## 5. Loud degradation

* The migration valve (`directus_core::error::DirectusError::NotImplemented`) means
  *fall through to the next rung* — native → proxy → node (crates/router). It must
  never serialize to clients while the Node rung is reachable; ladder exhaustion
  degrades loudly to `SERVICE_UNAVAILABLE` (503).
* Every silent fallback path is a defect. Fallbacks log at `warn` (per route, per hit),
  tier seal failures at `error`. Services surface `ServiceUnavailableError`/503 to
  clients instead of swallowing dependency failures.
* No `TODO` soup: unfinished work is either (a) a documented seam with a named
  milestone in its module docs, or (b) an issue on the phase contract. Markers for
  verification-pending fork behavior are recorded in `docs/CONFORMANCE.md`'s capture
  checklist, referenced from the code.

## 6. Crate hygiene

* Each crate stays minimal but *real*: compile-green, focused unit tests, module docs
  that state the intended seam. No speculative abstractions; no half-written traits.
* `testkit` is a dev-dependency-only crate — it never ships inside the API binary.
* Unsafe code is forbidden (`[workspace.lints.rust] unsafe_code = "forbid"`).
* The agents invariant is hard: **tools access data ONLY via `directus-store`
  DataAccess repositories behind the permission gate.**
