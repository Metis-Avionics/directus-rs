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
