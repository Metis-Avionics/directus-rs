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
* `cargo xtask ci --fast` is the gate's **fast scope** — the compilation prefix of
  the same GATE_FULL declaration (fmt-check + clippy verbatim, then the test slot
  in its compilation-only form: `cargo check --workspace --all-targets`). It is the
  pre-commit lane; it is derived from the same `GATE_FULL` declaration in
  `xtask/src/main.rs`, not a second step list.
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

## 7. Git hooks — the gate that never leaves a commit behind

Hooks live in `.githooks/` and are the same `cargo xtask ci` gate at different
scopes; the gate is declared once (`GATE_FULL` in `xtask/src/main.rs`) and every
scope is a projection of it — that is what makes "mirror CI" structural, not a
promise. `cargo xtask ci` and the contract gate both machine-check the hook
scripts' exact invocations.

* **Wire (one-time per clone):** `git config core.hooksPath .githooks` — git
  config is not tracked, so a fresh clone has no hooks until this is run.
* **`.githooks/pre-commit`** — `cargo xtask ci --fast`: CI's first two steps
  verbatim (rustfmt via fmt-check, clippy `-D warnings`) plus the compilation
  gate (`cargo check --workspace --all-targets`) — rustfmt, clippy, and
  compilation are verified before every commit, mirroring CI. THEN, additively,
  the tetanus quick-greps on staged ADDED lines (theDAF power_of_ten_rust.py
  rules 7/1 quick mirror): no `.unwrap()` added in `crates/` outside tests/ffi
  paths, no `unsafe {` added outside `crates/*ffi*` paths — denied with
  file:line, exit 1. (Full rules battery: `python scripts/power_of_ten_rust.py`
  — theDAF.)
* **`.githooks/commit-msg`** — the authorship gate: rejects any message line
  whose pre-colon key normalizes (lowercase; `-`, `_`, whitespace removed) to
  `coauthoredby` (theSix trailer-key ban), any `generated with`/`generated by`
  trailer, and any 🤖 robot marker. Banned values are never echoed.
* **`.githooks/pre-push`** — the full (ten-step: fmt-check → clippy → test →
  doc → deny → machete → loom-compile → contract → lint-rayon → policy)
  `cargo xtask ci`. Pushing runs
  the program gate, period; this is also what remote CI runs, so local and
  remote cannot differ. On --force pushes (there should be none) it runs the
  same gate unchanged.
* **Emergency bypass:** `git commit --no-verify` / `git push --no-verify`
  skips the hooks entirely. It is an emergency exit, not an option: a bypassed
  push is escalated to the user, and the gate will run on the next verifiable
  surface anyway.
* Hook scripts are machine-checked by the contract gate (include_str! of the
  hook files in `crates/xtest/tests/contract.rs`) and the xtask tests — edit
  the hook and the record together.

## 8. Security scanning — the DAST wave

* **What runs when** (`.github/workflows/security.yml`, policy record
  living.toml `[scanning]`, prose contract `docs/SECURITY_SCANNING.md`): SQLMap
  + Nuclei + OWASP ZAP (baseline passive on PR, full active weekly) against
  the **throwaway scan target** — `cargo xtask scan-target` boots
  `directus_api` on `127.0.0.1:8057` against a fixture-seeded sqlite (the
  selftest fixture shape, seeded via the same fixture APIs the conformance
  selftest uses — never via network mutation), waits for `/server/ping`, and
  owns cleanup (child kill + tmpdir removal) on every exit path. A FINDINGS
  job (always) validates + aggregates everything into
  `mitred.findings/v1`.
* **Findings go to the ontology contract, not a consumer**: every scanner
  output is normalized to `.scanning/findings-schema.json`
  (`mitred.findings/v1`; per-tool CWE/CAPEC/ATT&CK mappings documented in the
  schema itself). mitred-scanners/mitred-ingest consume later — that is their
  side of the contract. `scripts/security/validate_findings.py` runs on EVERY
  emitted findings file in CI (exit 1 on violation).
* **How to run locally** (no docker required; loud skips, never fake
  successes): `bash scripts/security/run-scans.sh --pr|--weekly [tool…]`
  (podman-based ZAP + local nuclei/sqlmap), `bash
  scripts/security/selftest.sh` (the pipeline machine-checks without any
  scan), and `cargo xtask scan-target --secs 20` to exercise the bootstrap.
  Machine-load rule: never point scans at the LIVE podman stack targets —
  the throwaway 8057 target is the only in-scope surface, locally as in CI.
* **ZAP strict gate**: the weekly full scan fails on NEW high-risk alerts vs
  the committed baseline `.zap/baseline-full.json` — extend that file by
  reviewed PR only, never delete silently. Auth decision record:
  `.zap/README.md` (no login route yet → known fixture token minted per boot).
* **Pins are data**: nuclei engine sha256, nuclei-templates commit, ZAP image
  digest, sqlmap version — pinned in security.yml + living.toml `[scanning]`
  and updated in ONE commit (cadence notes in docs/SECURITY_SCANNING.md §6).
