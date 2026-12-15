# SESSION_NOTES.md — handover habit (theDAF practice)

One entry per session, newest last. Format: **done / next / risks**. A session that
ends without an entry here is unfinished.

---

## Session M0-scaffold-1 (2026-12-15)

**done**
- Workspace scaffolded at `/home/mint/directus-rs`: 13 members (11 crates + xtask +
  testkit), resolver 3, edition 2024, rust-version 1.99, toolchain pinned 1.99.0.
- Exception taxonomy fork-mirrored end to end (41 upstream classes; every code,
  status, and message taken from `/home/mint/directus/packages/errors/src`, commit
  `68857f7`), wire envelopes with `code`-last key order (`preserve_order`),
  batch-status fallback, `Allow` header on 405, `ms()` humanization, ISO `reset`
  rendering. Unit-tested per class.
- `NotImplemented` valve modeled explicitly (501, `NOT_IMPLEMENTED`), and the router
  converts ladder exhaustion into a loud `SERVICE_UNAVAILABLE`.
- `/server/ping` + `/server/info` (fork wire shapes), explicit middleware wiring
  point, error wire contract in the api binary.
- Seams documented where the platform wave will land (cache/store/agents/router);
  no platform path deps taken. rig-core pinned `=0.48.0-rc.2` (verified on crates.io —
  newest version, rust_version 1.97.1; no deviation).
- CI workflow, deny.toml, justfile, `cargo xtask ci`, AGENTS.md, README.md, contract
  docs (CONFORMANCE / PLATFORM_INTEGRATION / MIGRATION_PHASES).

**next** (suggested for the next session)
- Resolve any compile/test fallout from this scaffold run (gate output below in the
  closing report), then commit in the conventional-commits series.
- M1 prep: pin golden capture batches 0–2 checklist; wire postgres engine decision
  into `crates/db` once the platform wave lands daf-six.
- Shadow-diff harness skeleton in `testkit` (needs fault vocabulary only — present).

**risks**
- `rig-core 0.48.0-rc.2` is an RC; if it yanks, fall back to `0.47.2` (last stable)
  and record the deviation in README/PLATFORM_INTEGRATION.
- `ms()` humanization edge cases vs the fork's pinned `ms` library version — capture
  checklist in docs/CONFORMANCE.md must verify before M1 golden batch 2.
- `/server/info` values are placeholders until the settings service (M1); golden
  capture will pin exact bytes.

---

## Session W2-xtest-harness (2026-12-15)

**done**
- `crates/xtest` conformance harness: fixture matrix (36 fixtures / 15 surfaces)
  derived from the fork grammar + quirk ledger, persisted `fixtures/<id>.json`
  and byte-frozen against the code declaration; golden capture (36 goldens,
  schema 1) against a live fork boot (:8060, fresh sqlite + bootstrap + seed —
  runbook ordering proven: bootstrap BEFORE dev, delete BEFORE bootstrap);
  shadow-diff (first divergence + offset bytes; self-vs-self verified equal);
  negative suite 8/8 byte-parity vs goldens (403×4, 404, 400, 500, 401);
  soak driver + boot helper (kill-on-drop).
- Normalization rules finalized + machine-checked: header subset
  (content-type/x-powered-by/cache-control/vary/allow, alphabetical), and
  `stack_dev_redaction` only (dev-stack key removal preserves fork key order —
  `code` stays last). Documented in CONFORMANCE §6.2 and living.toml contract.
- `cargo xtask ci` extended to 7 steps: fmt-check, clippy, test, **deny**,
  **loom-compile** (xtest `loom-tests` feature, compile-only default), **contract**
  (living.toml machine-checked rules via include_str!), **policy** (Rust port of
  the program's xtask_validate.py — loud statuses, enforced⇒resolvable evidence,
  schema, 72de746 program-record pin). New `cargo xtask soak --secs N` (default
  off in ci) and `cargo xtest` alias.
- xtest battery: proptest (differ purity/reflexivity/symmetry, normalizer
  robustness+idempotence, scoped stack-redaction, fixture-mutation), negative
  harness tests (malformed fixtures/dirs/garbage responses/non-UTF8/missing
  candidate — all typed, no panics), contract tests (matrix==files, surfaces
  vocabulary both directions, golden schema+coverage vs normalizer table,
  gates list, 72de746 pin, aggregate_parity rule), loom model
  (completion-order independence + no-lost-entries under the register — model
  runs in <0.1s), env-gated soak (loud skip, never fake pass).
- living.toml (repo root): program identity pinned to program record 72de746;
  10 domain rows + 2 framework registries, statuses loud; [contract.xtest]
  carries the harness rules incl. the aggregate mode rule.
- Folded program directives: (1) aggregate parity resolved BOTH/mode-flagged
  (`parity.crash_replication`, default ON) — fixture docs + contract rule + a
  contract test pin it; (2) SEAL EVERY TIER resolution recorded in
  living.toml/platform domain + handover (cache seam doc wording is the NEXT
  cache-touching wave's job — crates/cache is not this wave's ownership);
  (4) Dioxus-console Studio note (handover item 5 below).
- Reference instance left running on :8060 (db /tmp/opencode/directus-dev-8060.db,
  logs /tmp/opencode/xtest-{boot,bootstrap}-8060.log). NOT killed: :8055 belongs
  to the program/shared DB.

**next**
- Engine wave (engine/m1-items): when the read engine serves an HTTP surface,
  run `cargo xtest shadow --rust-url <base>` + `cargo xtest negative --rust-url
  <base>` + `cargo xtask soak --secs 30` — judging recipe in CONFORMANCE §6.4.
- Re-verify golden no-drift across a second fresh capture (evidence for the
  reproducibility claim in living.toml [domains.conformance.boot]).
- Cache-touching wave: fold SEAL EVERY TIER wording into crates/cache seam docs
  (sealing is NOT optional; bench battery carries the cost once daf-six lands).
- CI workflow mirror (.github/workflows/ci.yml) still enumerates M0-era steps
  explicitly (fmt/clippy/test/deny) instead of invoking `cargo xtask ci` —
  ESCALATION: it needs to swap to the alias (or add contract/policy/loom-compile
  jobs) so CI mirrors the local 7-step gate exactly; ci.yml is outside the xtest
  wave's file ownership, left untouched deliberately.

**risks**
- The goldens were captured with `NODE_ENV=development`; any reference upgrade
  that changes error-shape bytes (not just stack content) will trip the negative
  runner loudly — that is the point, but triage takes a manual compare.
- Fork boot is `pnpm dev` (tsx watch); `ChildGuard` SIGKILLs only the pnpm root,
  so a killed tree leaves tsx watch alive-but-childless (no listener). Port
  reuse handles it; a stray `tsx` can be found via `pgrep -af tsx` filtered by
  `DB_FILENAME`.
- Shared machine load: loom full run + soak stay OFF by default in ci
  (`--loom` opt-in; soak is a separate subcommand). Full loom model measures
  <0.1s if ever enabled by default.
