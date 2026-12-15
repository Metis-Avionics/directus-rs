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

## Session M1-items-read-engine (2026-12-15, agent: ITEMS-READ-ENGINE, worktree engine/m1-items)

**done**
- S1 `crates/db`: sqlx `=0.9.1` adopted (crates.io-verified: max stable, rust_version
  1.94 ≤ toolchain 1.99, not yanked; features runtime-tokio,tls-none,postgres,sqlite
  ONLY). `Db` pool wrapper (postgres+sqlite), single-request transaction scopes
  mirroring knex.transaction (rollback on error/uncommitted drop), `Sql` fragment
  builder with per-dialect placeholder resolution, fork helper ports
  (`helpers/*`: capabilities, json paths both dialects, parse-function with
  fork-exact reasons + `MAX_JSON_QUERY_DEPTH=10`), sqlx 0.9 `SqlSafeStr` audit gate
  satisfied at ONE audited chokepoint; `CONTRACT.toml` machine-checked
  (include_str!) with the 11-quirk ledger mirroring PARITY_HARNESS.md §3.
- S2 `crates/schema`: get-schema port — per-dialect introspection (sqlite PRAGMA +
  postgres information_schema), primary-key/space-name drops, directus_*
  collections/fields/relations readers (same DB, no re-derivation), fork
  get-local-type map + special precedence, get-default-value cast subset,
  @directus/system-data port (33 static system collection rows, directus_settings
  the only singleton), SchemaRegistry with generation rebind on invalidate
  (theSix/daf-six seam documented for wave 3 — NOT implemented).
- S3 `crates/auth`: get-accountability-for-token port (session/static resolution
  with fork taxonomy errors), HS256 verify via hand-implemented SHA-256 (FIPS
  vectors) + HMAC (RFC 4231) + unpadded base64url, fetchRolesTree (parent walk,
  cycle detection), fetchGlobalAccess (access ⋈ policies additive merge + ip
  restriction; CIDR deviation documented — exact-literal match subset for M1).
  **CROSS-BOOT PROOF EXECUTED**: a live Node-issued access token (:8061 reference)
  verified green in Rust (procedural test: RS_NODE_TOKEN into tests/cross_boot.rs).
- S4 `crates/permissions`: fetchPolicies/fetchRawPermissions/processPermissions
  ports (policy-ordered rows, `$CURRENT_USER`/`$CURRENT_ROLE`/`$CURRENT_ROLES`
  substitution, true/false/null deepMap coercion), FieldMap port with the fork's
  flat-dotted-key + relation-hop semantics (captured `tags.tag` quirk reproduced
  byte-exact), gate processAst subset with the captured Forbidden reason bytes,
  `AggregateParity` mode enum (ReplicateForkBytes default | CorrectAggregate).
- S5 `crates/query`: express-qs port subset, sanitize-query/validate-query port
  with fork byte-exact InvalidQuery reasons (meta allowlist, limit/offset, filter
  JSON), parseFilter port (deepMap + toArray list coercion), parse-fields /
  convert-wildcards port with capture-verified expansion order ('*' → field order +
  aliases; `*.*` → RELATIONAL FIRST; alias outputs reorder last), SQL lowering
  (operator families with fork null/empty precedence + captured numeric-cast error
  bytes, empty `_in` 1=0 / `_nin` 1=1 short-circuits, `_json` via db dialect
  helpers, search LIKE-lower + numeric/uuid terms, knex alias `op->field` +
  deep-map-response nesting), engine readByQuery/readOne/meta/miniCreate (m2o
  children per-parent with pk inject/strip + deep `_filter/_fields/_sort`).
  Engine fixture tests byte-match the capture matrix. Proptests at qs/filter
  trust boundaries (512 cases, no-panic + typed-error invariants).
- S6 `crates/api`: fork middleware order (extract-token → authenticate → handler:
  sanitize → exists → active → system-controller gate → processAst gate → engine
  → meta), respond envelope with meta-first key order, `POST /items/:c/query`
  + `POST /items/:c/:id` render ROUTE_NOT_FOUND fork bytes (express fall-through),
  valve → loud 503, `/server/health` quirk gating.
  **SHADOW SELFTEST GREEN**: crates/api/tests/shadow_selftest.rs replays the
  canonical matrix built from PARITY_HARNESS.md (56 captures from the live :8061
  reference) against the fixture DB — 56/56 status+body byte-match with the single
  harness normalization (dev-mode `extensions.stack` stripped); aggregate parity in
  BOTH modes; RS_SOAK=1 soak battery (25 passes, identical hashes); RS_WRITE_GOLDENS
  re-records crates/api/tests/goldens/matrix.json.
- Gate status: `cargo check --workspace --all-targets` green, clippy `-D warnings`
  clean (0 warnings), `cargo test --workspace` green (118 deterministic tests;
  +7 loom-gated engine/selftest/fixture tests incl. soak).
- Reference boot: port 8061 + own sqlite file per runbook (no collision with
  8055/8056/8060); fixture seed via scripts/parity-seed.py; captures in
  /tmp/opencode/goldens.json.

**next** (merge actions for the harness)
- xtest gains the same matrix (crates/xtest/fixtures/*.json) with the per-fixture
  mode selector; divergence reports MUST name the diffed mode.
- living.toml rule to add (harness-owned; machine-checked rule text, not prose):
  ```toml
  [[quirks.aggregate_parity]]
  id = "get_aggregate_crash"
  modes = ["crash-bytes", "correct-aggregate"]
  crash_bytes = { status = 500, code = "INTERNAL_SERVER_ERROR", admin_message = "fields is not iterable", non_admin_message = "An unexpected error occurred." }
  flag = "parity.crash_replication"   # true(default)=crash-bytes, false=correct-aggregate
  evidence = "crates/api/tests/shadow_selftest.rs:request_matrix_matches_fork_goldens|aggregate_correct_mode_serves_fork_shape|aggregate_crash_bytes_match_the_captured_fork_bytes"
  ```
- Push/merge: local-only commits on engine/m1-items (S1..S6 conventional commits);
  orchestrator pushes after merge review (per directive 2026-12-15).
- Known deviations for review: (1) ip_access CIDR ranges not parsed (exact literal
  match; fixture/capture use literals) — typed seam in crates/auth + crates/
  permissions; (2) `assertCollectionActive` non-admin access-check branch
  collapses to the Forbidden reason (fixture collections all active); (3) function
  fields (`count(...)`/`json(...)`) and o2m/m2m nested children raise the
  NotImplemented valve (falls to the Node rung in production / loud 503 in this
  binary) — the M1 fixture shapes never exercise them natively; (4) dev-mode
  `extensions.stack` never emitted (production envelope posture; harness
  normalizer strips it both sides).

**risks**
- sqlite-only engine tests; postgres lowered through the same Statement assembly
  but NOT capture-diffed (dialect ladder starts postgres — pg capture batch is the
  next harness rung, PARITY_HARNESS.md §5).
- `single_read_meta` byte shape: readOne's controller path never attaches meta in
  the fork (`?meta=total_count` renders `{"data":{…}}`) — port matches the capture;
  verify no harness contradiction.
- aggregate `count` ops beyond the fixture (`countDistinct` etc.) implemented per
  fork aggregate.ts but only the captured shapes exercised.
- sqlx 0.9 `SqlSafeStr` audit gate: every dynamic statement passes the audited
  chokepoint (AssertSqlSafe) — future engines must route through it (CONTRACT).
