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

---

## Session W3-ci-repair-hooks (2026-12-15)

**done**
- CI failure (GitHub run 49545412705) root-caused:
  `policy::tests::accepts_the_well_formed_record` (xtask/src/policy.rs:371)
  built its synthetic record with the record's dev-host absolute repos paths
  (`/home/mint/directus-rs`); a CI host cannot resolve them, the policy report
  flagged `repos.*: path does not exist`, and the assert panicked. A dev-host
  literal in a test, not a logic bug.
- Policy gate made **host-aware** (port of the program's xtask_validate.py
  semantics kept identical otherwise; no gate-step reordering): declared
  absolute paths (repos paths, enforced evidence) that do not exist on this
  host now degrade LOUDLY-TYPED to the note class
  `path-unresolvable-nonhost` (`PATH_UNRESOLVABLE_NONHOST`) — still listed in
  gate output (`POLICY NOTE:`), never failing CI. Where the absolute path
  exists (its own host) it still resolves and links exactly as before, with
  no note. Relative paths keep loud semantics on every host (missing relative
  path = failure), so both sides are testable portably. The one host literal
  the port carried (`directus/…` cross-repo evidence under the dev home)
  now resolves from `$HOME` at runtime. Tests rebuilt on tempdir synthetic
  records (`TempRecord`, serial-numbered, drop-cleaned): zero `/home/mint`
  literals anywhere under xtask/.
- xtask gate reshaped for the mirror mandate: `GATE_FULL` declared ONCE
  (seven steps, unchanged order — `gate_order_is_seven_steps` now derives from
  it); `cargo xtask ci --fast` is the gate's compilation prefix derived from
  the same declaration (slots 1–2 verbatim: fmt-check, clippy; slot 3 in its
  compilation-only form: `cargo check --workspace --all-targets`). Unit tests
  pin: fast-prefix-of-full, and the exact invocations in
  hooks/ci.yml/living.toml `[contract.githooks]` — one gate, three invocation
  sites, no drifting copies. New standalone `cargo xtask check` exposes the
  compile slot.
- `.githooks/{pre-commit,commit-msg,pre-push}` created (`chmod +x`) and wired
  with `git config core.hooksPath .githooks`:
  * **pre-commit** — `cargo xtask ci --fast` (rustfmt, clippy `-D warnings`,
    workspace compile — CI's semantics at fast scope), THEN additive tetanus
    quick-greps on staged ADDED lines (theDAF power_of_ten_rust.py 7/1 quick
    mirror): no added `.unwrap()` in `crates/` outside tests/ffi paths, no
    added `unsafe {` outside `crates/*ffi*`; deny with file:line, exit 1.
  * **commit-msg** — authorship gate (theSix `[verification.attribution]`
    trailer-key parity): rejects lines whose pre-colon key normalizes
    (lowercase, `-`/`_`/whitespace removed) to `coauthoredby`, any
    `generated with/by` trailer, any 🤖 (U+1F916) marker; banned VALUES are
    never echoed. The sims caught an awk defect before it shipped (default FS
    kept the colon glued to the key, so the ban never fired) — fixed with
    `-F:` and re-verified across six spellings.
  * **pre-push** — full `cargo xtask ci` (the seven-step gate, same as CI).
- Machine-checked hook contract: living.toml `[contract.githooks]` (exact
  invocations, lane model, bypass warning) is proven by
  crates/xtest/tests/contract.rs with include_str!-pinned hook files AND by
  the xtask invocation test; AGENTS.md §7 + §2 document the lanes, the
  structural mirror, and the `--no-verify` emergency (bypassed pushes are
  escalated to the user). ci.yml untouched (already invokes `cargo xtask ci`).
- Verification battery: `bash -n` on all hooks; pre-commit sims (baseline
  pass; staged `.unwrap()` → fast lane green then tetanus deny file:line;
  staged `unsafe {` in a non-ffi path → rule 1 deny file:line; staged
  `.unwrap()` in an ffi path → exempt, pass); commit-msg sims (clean pass,
  six trailer spellings reject, robot marker rejects, `Generated with/by`
  reject, value redaction verified, trailer-less textual mentions pass);
  end-to-end `git commit` with a banned trailer rejected (HEAD unchanged) and
  a clean commit accepted through the fast lane (reset away after the probe).

**next**
- Orchestrator pushes; watch the CI run: `POLICY NOTE:` lines for the four
  dev-host repos paths are EXPECTED (listed, non-fatal — the point of the
  nonhost class).
- Consider a history-scanning authorship gate inside xtask for pre-existing
  commits (commit-msg covers only new messages).
- If the record ever wants strict CI parity, relative repos paths would make
  every path resolvable everywhere — a future wave's decision.

**risks**
- pre-commit runs clippy + workspace check on every commit (mirror mandate:
  no skip logic); first runs after cache eviction pay compile cost.
- commit-msg bans only NEW messages; history scanning is future work.
- The nonhost note class is a deliberate softening for absolute paths only;
  relative path checks stay loud — keep tests relative or tempdir-anchored.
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

## Session W3.5-tetanus-zero-debt (2026-12-15, agent: TETANUS-DEBT)

- Merge-time hook scan reported tetanus rule 7 (`.unwrap()` on added `crates/`
  lines outside tests/ffi paths) against 25 lines in the M1 engine code; the
  hook's line numbers had drifted from the post-merge file state, so the live
  set was re-enumerated by grep instead: 25 `.unwrap()` lines across
  crates/{auth,db,query} src (4 jwt.rs, 1 verify.rs, 7 db/helpers.rs, 2 lower.rs,
  11 lower_selection.rs).
- Disposition (zero debt, honestly labeled):
  * 22 test-mod fixture invariants (jwt.rs ×4, helpers.rs ×7,
    lower_selection.rs ×11): converted to `expect("reason")` — the sanctioned
    assertion vocabulary; reasons name the invariant (static fixture serializes,
    fork-valid shape parses, fixture registry holds the collection).
  * lower.rs `_ieq`/`_nieq` arms (application code): match-guard `is_some()`
    + body `.unwrap()` double-call replaced by `if let Some(cmp)` guard
    binding — the unwrap is eliminated, not asserted away.
  * verify.rs role-recursion loop (application code): `is_some() &&
    contains(as_ref().unwrap())` restructured to
    `as_ref().is_some_and(|p| roles.contains(p))` — same semantics, no panic path.
- Rule 5 assertion density: no regression — unwrap→expect swaps keep the
  assertion call per line; the two application-code restructures touched no
  assertion sites.
- Gates after the fixes (CARGO_BUILD_JOBS=4): `cargo fmt --check` clean;
  `cargo clippy --workspace --all-targets -D warnings` clean; `cargo test
  -q --workspace` green (180 passed / 0 failed over 40 suites — the
  deterministic battery incl. the M1 engine suites).
- Staged only, no commit: files crates/{auth/src/jwt.rs,auth/src/verify.rs,
  db/src/helpers.rs,query/src/lower.rs,query/src/lower_selection.rs} plus this
  ledger. Staged-diff check: zero `.unwrap()` adds in `src/` paths; the only
  remaining unwrap adds are under `tests/` paths (the hook's path exemption).
  The orchestrator completes the merge commit.

## Session PG-RUNG-postgres-conformance (2026-12-15, agent: POSTGRES-RUNG)

First rung of the dialect ladder (PARITY_HARNESS.md §5): the merged M1 engine
(HEAD 08fed7e) proved byte-conformance against **real Postgres 18** (runbook
stack, `directus_dev_pg` @ 127.0.0.1:5100) with the fork as the only oracle.

- **Headline: 56/56 byte-match** — engine bytes vs live fork bytes on pg,
  normalized by dev-mode `extensions.stack` strip ONLY (`diff.py`:
  stack-strip + compact re-serialize, nothing else). Evidence chain:
  1. `crates/api/tests/goldens/pg/matrix.json` — Node-pg capture (live fork
     :8056, raw bytes, same wire encoding as the sqlite goldens).
  2. `crates/api/tests/pg_replay.rs` (`DIRECTUS_PG_TEST=1` + `RS_NODE_TOKEN`)
     — in-process router replays the committed goldens against the SAME pg;
     green live (also proven via the capture diff before goldens were frozen).
  3. `crates/auth/tests/cross_boot.rs` pg variant — the fork-issued token
     resolves its FULL identity against the fork's uuid-bearing pg schema
     (roles tree ⋈ policies), live-green.
- **Dialect delta (sqlite vs pg), 12/56, two byte families** — documented with
  the per-fixture table in `crates/api/tests/goldens/pg/DIALECT_DELTA.md`:
  (1) boolean typing 1/0 → true/false (8 fixtures); (2) int8-as-string
  aggregates (3 fixtures); `post_create` id 6→7 is a capture artifact.
- **Engine gaps pg exposed — all fixed inside crates (no normalization beyond
  stack-strip), per-crate:**
  * `crates/db` (engine.rs): pg cell decode now mirrors node-pg — uuid →
    canonical text, **int8 → string** (node-pg keeps text; meta counts alone
    re-number per fork `meta.ts` Number()), int4/int2 → numbers, NUMERIC →
    `numeric_out` canonical text decoded from the binary wire format (avg →
    `"30.0000000000000000"`, wire decoder unit-tested), json/jsonb → parsed
    values, float4/float8 → numbers. sqlx features `uuid`+`json` enabled (both
    already in the lock via rig-core); `uuid =1.29.3` pinned workspace-wide.
  * `crates/db` (fragment.rs): `cast_suffix(dialect, column_type)` — knex/pg
    sends **untyped** params (server infers), sqlx declares TEXT (`uuid =
    text` is a type error) → uuid-family comparisons append `::uuid` etc.
    server-side, sqlite stays bare.
  * `crates/auth` (verify.rs): uuid casts on roles-tree/access binds; session
    `expires >= now()` on pg (fork binds `new Date()`; same request-time
    semantics), sqlite keeps the unix-ms bind.
  * `crates/permissions` (policy.rs): uuid casts on access.role/user and
    permissions.policy binds.
  * `crates/query` (engine.rs): `filter_count` folds the int8-as-text count
    back to a number (fork meta.ts port).
- **Escalations (sqlite-only behaviors pg exposed — engine gaps that would
  have been silent forever otherwise):**
  * typed-bind vs untyped-bind: THE systemic sqlx/knex divergence; surfaced
    as `operator does not exist: uuid = text` (the `at line N` in sqlx error
    strings is pg's *server source* line — never a client-visible byte).
  * node-pg hands int8 as strings: any Rust path assuming Number on bigint
    silently 0-folds (`as_i64` on "5" → None) unless the meta boundary
    re-numbers like the fork does.
  * pg `information_schema` introspection + registry reads already worked —
    but `SELECT *` decode would have garbled jsonb (`translations`) without
    the Json decode branch (node-pg parses json/jsonb automatically).
  * pg prepared statements reject multi-command text (42601) where sqlite exec
    allows it — `tidy_fixture` documents the split-statement pattern.
- **Contract**: `crates/db/CONTRACT.toml` gained the `[rung.pg]` row
  (captured-at, parity, dialect_delta, engine_pg_surface, known_gaps).
- Live-stack notes: fork token TTL is 15 min (cross-boot tests need a fresh
  login per battery); node aggregate int8 bytes are strings (`{"count":"5"}`),
  the `aggregate[avg][views]=…` bracket shape crashes the fork identically on
  pg (same 500 bytes as the sqlite capture).

## 2026-12-15 — hypergraph emitter wave (data_movement.Hypergraph, engine half)

- **Done**: `crates/schema` emits `mitred.interchange.v1` hypergraph
  interchanges (`src/interchange.rs`):
  * `emit_hypergraph(&SchemaOverview, &GovernanceMetadata, generated_by,
    ContractLimits) -> Result<String, InterchangeError>` — pure,
    deterministic, canonical-order (input Vec order never leaks); edges
    deduped + sorted; id scheme `col:/fld:/rel:/pol:/perm:/agent:` per the
    mitred contract fixture; alias-typed fields surface via their relation
    nodes only.
  * `validate_hypergraph` mirrors the mitred validator rules locally
    (ids/references/tactic-cwe formats/fan bounds/bounded-parse caps);
    `ContractLimits` defaults mirror mitred.toml `[contracts.interchange]`
    (12 in / 10 out); over-coupled graphs fail the emitter run — typed
    error, never a document a consumer would reject.
  * `parse_hypergraph` re-ingests emitted bytes (contract-string pinned).
  * **No-secrets envelope**: governance inputs are id-only
    (PolicyNode/PermissionNode/AgentNode); the emitted key set is pinned
    by a key-envelope walk + sentinel-absence test over a
    sensitive-shape snapshot (meta/note/default_value/ip_access material
    never serializes).
- **Tests**: byte golden of the shadow_selftest fixture registry shape
  (`tests/goldens/interchange/fixture-schema.v1.json`, 21 nodes / 19
  edges — `RS_WRITE_GOLDENS=1` re-records); proptest 256 cases (arbitrary
  shape mutations → always contract-valid or typed refusal); flag-gated
  round trip `MITRED_VALIDATOR_BIN=<mitred binary> cargo test -p
  directus-schema --test interchange -- --nocapture` — mitred
  `report attack-surface` consumes the emitted graph fail-closed
  (hermetic default: local pre-checks, loud skip).
- **Contract**: `crates/schema/CONTRACT.toml` (5 invariants: version pin
  v1, determinism, no-secrets, fan-bounds fail-closed, round-trip gate) +
  `[mitred_feedback]` row recording the interchange gaps fed back.
- **Next**: mitred-feed wiring (who calls emit_hypergraph + where the doc
  lands — api-side policy/permission rows from live directus_* tables),
  exposure-analysis tactics/cwes provenance (registry cannot self-rate
  yet — recorded in [mitred_feedback]), agent registry source (M4 seam).
- **Risks**: interchange v1 has no terminal arrays beyond edge from/to —
  multi-terminal hyperedges (junctions) decompose pairwise; mitred owners
  should confirm that representation before the report tiers depend on
  junction fan-in counts.

## Session MYSQL-RUNG-mysql-conformance (2026-12-15, agent: MYSQL-RUNG)

Second rung of the dialect ladder (PARITY_HARNESS.md §5): the merged engine
(HEAD 82c8677 base, post Track-C + hypergraph-emitter) proved byte-conformance
against **real MySQL 9.7.4** (runbook stack, `directus_dev_mysql` @
127.0.0.1:5101, fork booted `DB_CLIENT=mysql` on :8062 per the dialect-stack
runbook) with the fork as the only oracle. Exact methodology of the postgres
rung.

- **Headline: 56/56 byte-match** — engine bytes vs live fork bytes on mysql,
  normalized by dev-mode `extensions.stack` strip ONLY. Evidence chain:
  1. `crates/api/tests/goldens/mysql/matrix.json` — Node-mysql capture (live
     fork :8062, raw bytes, same wire encoding).
  2. `crates/api/tests/mysql_replay.rs` (`DIRECTUS_MYSQL_TEST=1` +
     `RS_NODE_TOKEN`) — in-process router replays the committed goldens
     against the SAME mysql; green live AND rerun-stable on a drifted db (the
     TRUNCATE counter rebuild self-heals; two consecutive runs byte-stable).
  3. `crates/auth/tests/cross_boot.rs` mysql variant — the fork-issued token
     resolves its FULL identity against the fork's char(36)-bearing mysql
     schema (roles tree ⋈ policies, `now()` session expiry), live-green.
- **Dialect delta (sqlite vs mysql), 10/56, two byte families** — documented
  with the per-fixture table in `crates/api/tests/goldens/mysql/DIALECT_DELTA.md`:
  (1) alphabetical field order (8 fixtures — MySQL 9.7's data dictionary
  hands the fork's inspector alphabetical columns where sqlite/pg ride DDL
  order); (2) decimal-as-string (2 fixtures — SUM(int) rides DECIMAL, mysql2
  keeps NEWDECIMAL as text via decimalNumbers-off). Pg families do NOT
  apply: TINYINT(1) booleans stay `1/0`, bigint stays a JS number — mysql
  matches sqlite on both.
- **Engine gaps mysql exposed — all fixed inside crates, per-crate:**
  * `crates/db` (engine.rs): `Db::MySql` variant; `decode_cell_mysql` mirrors
    the mysql2 text-parser casting table — TINY(1) → 0/1 numbers, LONGLONG →
    numbers, NEWDECIMAL → text (via sqlx `rust_decimal`, since sqlx keeps
    mysql raw bytes crate-private — Display preserves server scale:
    sum `"150"`, avg `"41.5000"`), JSON auto-parse, char(36)/varchar strings,
    `int unsigned` via the u64 arm. DATE/DATETIME decode to null (no chrono;
    no matrix/registry surface carries dates — recorded as a known gap).
  * `crates/schema` (introspect.rs): mysql data-dictionary reader mirrors
    the fork's mysql `overview()` (TABLES-join BASE TABLE rows, single
    `COLUMN_KEY='PRI'` primary, `COLUMN_TYPE` size-suffix strip with the
    tinyint(1)→boolean override, `AUTO_INCREMENT` sentinel default) with an
    explicit `ORDER BY COLUMN_NAME` — verified equal to the fork's observed
    alphabetical order; the DD's no-ORDER-BY plan order flips on churn
    (TRUNCATE/rebuild cycle), so the explicit sort is load-bearing. meta.rs:
    `directus_*` reads quote identifiers per dialect (mysql parses pg-style
    double quotes as string literals).
  * `crates/auth` (verify.rs): same dialect-aware quoting on
    token/session/roles reads; session expiry rides `now()` on mysql like pg
    (fork binds `new Date()`); char(36) uuid columns bind bare (`cast_suffix`
    empty).
  * `crates/query` (engine.rs): group-by injects the fork's
    `get-allowed-sort.ts` `sort = group[0]` ordering — MySQL 8.0.13+ removed
    implicit GROUP BY sort, so the InnoDB scan order leaked to the wire (the
    pg rung matched only by hash-order coincidence — noted as a latent pg
    fragility). Create read-back selects the registry field order explicitly
    (raw `SELECT *` rides table DDL order, not the schema order the fork's
    readByQuery re-serves).
  * `crates/api` (state.rs): `DB_CLIENT=mysql` env arm.
- **Escalations (sqlite/pg-invisible mysql realities — the valuable list):**
  * `ALTER TABLE … AUTO_INCREMENT` cannot lower an advanced InnoDB counter
    (verified live); deletion never resets, restart never resets on 8+
    (persisted counter), TRUNCATE re-derives the dictionary to 1, and
    `information_schema.AUTO_INCREMENT` is a dynamic estimate that LAGS
    (DDL probe said 6 while the estimate read 8 → false panic; `SHOW CREATE
    TABLE` is the exact display). pg's `RESTART WITH` has no mysql analog —
    the replay tidy rebuilds via TRUNCATE + explicit ids 1..5 in one
    FOREIGN_KEY_CHECKS=0 scope (session-scoped SET ⇒ one connection), and
    `parity-seed.py` does NOT help either (row reinsert inherits the
    counter).
  * `FOREIGN_KEY_CHECKS` is session-scoped, not global — multi-connection
    tidies silently re-enable checks mid-rebuild.
  * MySQL identifiers must lower to backticks: the fork's mysql2 driver
    backquotes; pg-style `"token"` raw SQL parses as a *string literal* on
    mysql (caught by the live cross-boot run, not by compile).
  * the fork's registry-typing and the wire disagree on booleans: the mysql
    field type IS `boolean` (fork's tinyint(1)→boolean override) while reads
    hand back `0/1` numbers — any Rust path casting by field type diverges.
  * MySQL 8/9 DD no-ORDER-BY plans are churn-sensitive — introspection order
    must be pinned (ORDER BY) to be a contract, not inherited by luck.
  * MariaDB 12.3 (rides the fork's mysql client): 48/56 vs fork-on-mysql —
    the order family flips to DDL-ordinal (maria's DD serves definition
    order); engine-on-maria tracks fork-on-maria identically (48/56, same 8
    fixtures). A future mariadb rung needs ONLY its own introspection
    ordering. `ALTER TABLE … AUTO_INCREMENT` lowers freely on maria (no
    persisted-counter quirk) and the fork's /server/info carries NO
    database-version block in this build.
- **Contract**: `crates/db/CONTRACT.toml` gained the `[rung.mysql]` row
  (captured-at, parity, dialect_delta, engine_mysql_surface, known_gaps) +
  feature-set wording (+mysql +rust_decimal on the rung).
- Live-stack notes: fork token TTL 15 min (re-login per battery); the fork's
  mysql port is 5101 per the compose service (DB_PORT env), MariaDB probes
  ride 5102 with the same `DB_CLIENT=mysql`; capture-evidence JSONs live in
  /tmp/opencode/mysql-rung (node-mysql/node-maria/rust-*/diff-*); the mysql
  fork on :8062 left running for the next consumer (pg fork still on :8056).
## Session MSSQL-RUNG (2026-12-15, agent: MSSQL-RUNG)
Third rung of the dialect ladder (PARITY_HARNESS.md §5), first heavy-dialect
rung: the merged engine (HEAD cfac99c base, rung/mssql worktree
`/home/mint/directus-rs-mssql`) proved byte-conformance against **real
mssql/server:2025** (runbook stack, `directus_dev_mssq` @ 127.0.0.1:5103, fork
booted `DB_CLIENT=mssql` on :8066, engine on :8067) with the fork as the only
oracle. Exact methodology of the pg/mysql rungs.
- **Headline: 56/56 byte-match** — engine bytes vs live fork bytes on mssql,
  normalized by dev-mode `extensions.stack` strip ONLY. Evidence chain:
  1. `crates/api/tests/goldens/mssql/matrix.json` — Node-mssql capture (live
     fork :8066, raw bytes, same wire encoding; quirk_health_admin carries
     `status_only` like the pg/mysql matrices).
  2. `crates/api/tests/mssql_replay.rs` (`DIRECTUS_MSSQL_TEST=1` +
     cargo `--features mssql`) — in-process router replays the committed
     goldens against the SAME mssql over the TDS bridge; green live AND
     rerun-stable (two consecutive runs byte-stable; the cascade-safe DELETE
     + unconditional `DBCC CHECKIDENT RESEED` tidy self-heals counters).
  3. `crates/auth/tests/cross_boot.rs` mssql variant — the fork-issued token
     resolves its FULL identity against the fork's uniqueidentifier-bearing
     mssql schema (roles tree ⋈ policies, `GETDATE()` session expiry), all 4
     dialect variants green together; the shadow run itself is also HTTP-level
     cross-boot (every admin fixture was served while holding a live fork
     token).
- **Fork-on-mssql boot reality: FULL PASS** — `pnpm cli bootstrap` → dev
  :8066 → ping pong → parity-seed OK (authors 1-4, posts 1-5) → all ~90
  migrations + admin on mssql 2025 EXIT=0 (no fork_boot_gap row). One fork
  migration is mssql-conditional (20261005A skips mssql). The fork's knex
  mssql client merges `useUTC:false` (api/src/database/index.ts).
- **Driver verdict (the wave's gate, settled by evidence)**: sqlx =0.9.1
  ships NO mssql database (docs.rs feature list — postgres/sqlite/mysql
  only). Viable pure-Rust options mapped: tiberius 0.13 + Microsoft's
  official mssql-rs/mssql-tds 0.5 are Tiberius-style (wrapping either into an
  sqlx Database = its own wave); the only sqlx-shaped bridge is
  **sqlx-mssql-rs 0.1.3** (sqlx-core ^0.9.0 → unifies with the workspace pin)
  over Microsoft's mssql-tds 0.3, which hard-pins OpenSSL TLS on Linux (no
  rustls option) → `openssl =0.10.82 vendored` source-build (parity box has
  no libssl-dev; perl/make/gcc present). Feasibility spike
  (/tmp/opencode/mssql-feas) verified the live TDS surface BEFORE any engine
  work: connect, `?`→`@Pn` rewrite, bit→bool, intn aggregates, decimal/money
  → exact text, uniqueidentifier, OFFSET/FETCH + TOP, OUTPUT INSERTED,
  SCOPE_IDENTITY(), transactions, ping. Recorded in workspace Cargo.toml +
  CONTRACT.toml; the bridge is alpha-grade (small download base) — recorded,
  not hidden; opt-in behind the workspace `mssql` cargo feature so the
  hermetic default battery never compiles third-party glue or OpenSSL.
- **Dialect delta (sqlite vs mssql), 10/56, one byte family + one capture
  artifact** — per-fixture table in
  `crates/api/tests/goldens/mssql/DIALECT_DELTA.md`:
  (1) bit-as-boolean — the fork's mssql DDL spells booleans `bit` and tedious
  decodes BIT → JS booleans (`published: true`, 9 fixtures — unlike mysql
  0/1 or sqlite 0/1); (2) client-label health check (`mssql:responseTime`
  vs `sqlite3:responseTime`, status_only). The mysql families do NOT apply:
  field order rides DDL/ordinal (sys.* catalog scan `ORDER BY t.name,
  c.column_id` = definition order), integer aggregates stay JS numbers
  (T-SQL SUM/AVG over INT is INT), avg crashes identically (canonical
  `fields is not iterable` bytes).
- **Engine gaps mssql exposed — all fixed inside crates, per-crate:**
  * `crates/db` (engine.rs/lib.rs): `Db::MsSql` variant (feature-gated):
    pool connect (`mssql://` URL + trust_certificate), fetch_rows arm (the
    fragment `?` convention rides the bridge's literal-aware `?`→`@P1…`
    rewrite — the fork's knex `positionBindings` behavior), transaction
    arms, `decode_cell_mssql` (bit→bool; tinyint/int/bigint/intn→i64;
    decimal/money→exact-text; float/real→f64; uniqueidentifier→canonical
    text; nvarchar(+MAX)/varchar→string; varbinary→bytes; datetime2 family
    → null recorded-gap), `SqlDialect::placeholder` mssql truth fix
    (`@p{n}` — knex mssql index.js:202; was `@n` vocab guess, now the
    fork's real wire spell).
  * `crates/schema` (introspect.rs): `introspect_mssql` mirrors the fork's
    mssql `overview()` sys* walk verbatim (columns ⋈ tables ⋈ types, single-
    column PRIMARY projection, `is_identity` → AUTO_INCREMENT sentinel,
    default from `dc.definition`, ordered `t.name, c.column_id`); meta.rs
    already rode dialect quoting.
  * `crates/auth` (verify.rs): mssql expiry rides `GETDATE()` (fork's
    useUTC:false posture); `fetch_global_access` lowers identifiers per
    dialect — `USER` is a reserved T-SQL keyword even qualified
    (`directus_access.user` → "Incorrect syntax near the keyword 'user'",
    error 156; pg parses it as a qualified column — the live-catch family:
    caught by shadow, invisible to compile).
  * `crates/permissions` (policy.rs): same per-dialect identifier lowering
    on `fetch_policies` (three probes incl. `[user] IS NULL`).
  * `crates/query` (lower.rs/engine.rs): the knex-mssql pagination duality —
    limit-only renders `SELECT TOP (?)` in the prefix (bind order =
    marker order), offset renders `ORDER BY … OFFSET ? ROWS [FETCH NEXT ?
    ROWS ONLY]` (the `ROWS` suffix is mandatory even for bound params —
    caught live), TOP suppressed when offset present; create read-back
    lowers `SELECT TOP (1) … ORDER BY [id] DESC`.
- **Escalations (mysql/pg-invisible mssql realities — the valuable list):**
  * sqlx ships no mssql database — the whole rung hinges on the third-party
    bridge verdict (above); official mssql-rs has no rustls option on Linux
    (TLS-in-TDS needs OpenSSL or schannel-direct-on-Windows).
  * `USER` is reserved in T-SQL even qualified — pg-style raw identifier
    SQL compiles in Rust and fails only at the wire (shadow-catch; the same
    discipline as the mysql backtick catch, new dialect bracket family).
  * `OFFSET ? ROWS` — the ROWS suffix cannot bind-wrap; T-SQL grammar
    requires it even for bound values (caught live: "Incorrect syntax near
    the keyword 'FETCH'").
  * `DBCC CHECKIDENT (…, RESEED, n)` lowers freely and unconditionally (the
    anti-mysql: no persisted-counter quirk) — tidy deletes created rows
    junction-FIRST (FKs enforced, no FOREIGN_KEY_CHECKS knob on mssql) then
    reseeds; `IDENT_CURRENT('blog_posts')` (`numeric(18,0)` → exact-text
    "5") is the exact display probe.
  * `USER`/identity columns: fork mssql DDL spells system uuid columns as
    native `uniqueidentifier` (like pg, unlike mysql char(36)) — NVARCHAR
    binds compare through T-SQL's implicit varchar→uniqueidentifier
    conversion (cross-boot live-green).
  * T-SQL `AVG(int)` truncates to INT — correct-mode fork avg over views
    10..50+99 is `41` (41.5 truncated), vs mysql `"41.5000"` (DECIMAL text)
    and pg's 16-digit numeric text — three dialects, three agg-correctness
    families on one fixture.
- **Contract**: `crates/db/CONTRACT.toml` gained the `[rung.mssql]` row
  (captured-at, evidence, parity, dialect_delta, engine_mssql_surface,
  known_gaps) + engine_dependency wording (TDS bridge verdict + the
  feature-gated posture).
- Live-stack notes: fork token TTL 15 min (re-login per battery); mssql port
  5103 per the compose service; the mssql container is torn down after the
  capture wave (ephemeral — compose declares no volumes); evidence files
  live in /tmp/opencode (mssq-capture.py, mssq-shadow.py, shadow-run5.txt,
  rust-mssq-matrix.json, mssql-feas spike, mssq-bootstrap/mssq-dev logs).
  Ports: fork :8066, engine :8067 (port-map extension per the cockroach
  convention).

## Session DENO-W3-loader-isolation (2026-12-15/16, agent: DENO-W3, worktree /tmp/opencode/dr-ext-host3)

- **Done**: the extension-host's loader-isolation seam (W3 of the train,
  built ON the W2 branch `ext-host/w2-capabilities` — the train's base):
  `src/loader.rs` (pure, compiles ALWAYS — no `host` feature): the
  `ext-host.loader.v1` module-loader manifest + `MANIFEST_SPEC.md`
  (include_str!-pinned closed loop), DETERMINISTIC fail-closed parse
  (limits/cache REQUIRED, no default budgets; unknown keys, undeclared
  roots, duplicate keys, traversal/absolute/backslash/colon/percent/NUL/
  URL-unsafe path shapes, budget contradictions all LOUD typed refusals);
  the loader loads NOTHING by default — ONLY manifest-pinned modules
  (hash+size verified per load, bounded reads at max+1, symlink-escape
  re-assert on the canonical path); content-pinned module cache
  ((key, pin) identity — a pin drift changes the identity; warm caches
  serve only verified bytes; subsume-ruled budgets, loud typed walls);
  the engine's `VendorModuleLoader` now resolves imports through
  `import_key` (referrer-relative, re-asserting the W1 policy) and serves
  vendored material ONLY through `LoaderTables::serve` (entry included;
  the W1 in-memory source map is gone); typed `HostError::Loader`.
- **Composition (the cross-check)**: `tests/loader_capability.rs` — the
  loader NEVER consults capabilities; capabilities NEVER consult the
  loader (the manifest grammar has no capability fields — smuggling is a
  loud UnknownKey); matrix rows: load-not-privilege, grant-not-network-
  reachability, row-only grants, fs-widening/ask independence,
  deny-rows-not-loader-coupling, vocabulary separation. Engine battery
  (`tests/loader_engine.rs`, host): pinned entry evaluates + both
  identities cached; unlisted entry/imports refuse typed; hash-drift
  refuses pre-evaluation; remote import smokes at the W1 boundary;
  `directus:ops` import gate rides the CAPABILITY plane (not the
  manifest) — with the grant it resolves and the call refuses on the
  unbound executor seam.
- **Numbers**: sha2 pinned =0.10.9 (crates.io 2026-12-15, rides the
  digest 0.10.7 lock line — zero new trees); ext-host batteries: 133
  tests with host on (68 lib + 7 engine + 10 tables + 7 capability
  composition + 12 contract + the W1/W2 suites unchanged); full `cargo
  xtask ci` green in-worktree + `--fast` + host-feature clippy 0
  warnings.
- **Train note**: W2 was UNLANDED at slot time (no merge on main, branch
  unpushed) but the seam EXISTED on the branch (0b4bb40 — the mission's
  proceed clause) → built the train on it. To give the W3 PR a clean
  base, W2's branch was pushed AS-IS (exact 0b4bb40, no work on it) per
  the branch-push/PR train order — flagging that push here.
- **Next**: the flows-engine BoundBridgeExecutor adapter (the W2
  "next" row rides forward: ApprovedBridgeCall → directus_flows::ops),
  the event-bridge JS dispatch loop behind `host`, then the rquickjs
  exec-op wave (Q7=B).
- **Risks**: the prebuilt-V8 artifact path is the machine-heavy host
  compile (bounded -j and default-off, per CONTRACT [engine]); sibling
  lanes pay zero engine cost by default. W2 landing may rebase the train
  (W3's branch carries W2's commit as its base).

## Session DENO-W4-bridge-engine (2026-12-16, agent: DENO-W4, worktree /tmp/opencode/dr-ext-host4)

- **Done**: per CONTRACT [version_planning].next — the flows-engine bridge
  adapter + the event-bridge JS dispatch loop. (1) `crates/ext-host/src/bound_executor.rs`
  (NEW, compiles ALWAYS — the flows crate is not a V8 build):
  `BoundBridgeExecutor` binds `BridgeExecutor` over the REAL flows engine
  (`dyn FlowEngine`, the fork-parity 17-op registry, `exec` real through
  rquickjs) riding the typed seam `ApprovedBridgeCall`; the both-sides
  check RE-asserts the full W2 gate order at the engine boundary per call;
  the call's data seeds the fork's keyed data ($trigger/$last/$accountability/$env),
  the ENGINE templates the options (flows.ts:590 — fork-parity templating
  rode `apply_options_data` through `execute_operation_with_options`),
  resolve returns the op's own result (flows.ts:612), reject surfaces its
  bytes loud, `unknown` = loud registry-drift, `NotImplemented` valves
  ride OUT (AGENTS §5). The `BridgeExecutor` trait moved to the PURE
  module (`bridge.rs`) and re-exports from `engine` for path stability.
  (2) The engine event machinery (behind `host`): `directus:events`
  (`filter`/`action`) with the fork register shapes' byte-exact
  TypeErrors ('{Filter|Action} event has to be of type string' /
  '{Filter|Action} handler has to be of type function' — register/*.ts);
  handlers register as v8 function handles (OpState `EventDispatchSlot`
  over the W1 `HandlerMap`); the ASYNC dispatch loop (the W1
  `FilterChannel` contract executed for real) — sequential registration
  order (exact then wildcard tier), only the payload crosses the copy
  boundary, undefined-keep/value-replace, promise handlers ride
  `call_with_args` + `with_event_loop_promise` (the promise-aware call
  future; a never-settling promise rides to the deadline then
  HandlerTimeout — the fork's sandbox-kill posture), per-handler budget
  (DispatchBudget = EXTENSIONS_SANDBOX_TIMEOUT 1000ms), typed failures
  naming the handler, the zero-listener fast path; actions ride the
  DURABLE lane (the injected `ActionDispatcher`, unbound = loud
  `LaneUnavailable` — Q4=A). `HostRuntime::new` takes a typed slot group
  (`HostBindings { transport, bridge, actions }` — the
  too_many_arguments posture stays typed, no allow). (3) The composition
  matrix extension: the flagship row — a loader-admitted module with an
  ops grant CALLS A REAL op through the bridge from inside a handler
  (exec computes, the promise replaces the payload); without the grant
  the same composition refuses at the W2 import gate and nothing
  registers/dispatches; deny-all capabilities NEVER change a dispatch
  (planes stay independent). CONTRACT.toml: [bridge_executor] +
  [engine.events] sections, the W2 ops_bridge row updated, + invariants
  `bridge-executor-both-sides` and `event-dispatch-planes` (the pinned
  vec grew to 17 in tests/contract.rs). Batteries: tests/bridge_executor.rs
  (14) + tests/engine_events.rs (12, behind `host`) + 8 new
  src/bound_executor.rs unit rows.
- **Next** (per [version_planning]): the rquickjs exec-op wave (Q7=B,
  separate crate/line); then the api-rung wiring — FlowEngine event
  triggers → the FilterChannel, the failure-matrix application with the
  GRC port (Q2=C), the substrate worker opening the durable action
  envelopes. PR note for the orchestrator: the branch is STACKED on
  `ext-host/w2-capabilities` @ 198d50f (the W2+W3 train head), because
  origin/main does NOT carry W2/W3 yet — PR #4 (W2→main) is OPEN and
  CONFLICTING; the merge order is PR #4 first, then this car (base the
  PR on `ext-host/w2-capabilities` like PR #3 did).
- **Risks**: the prebuilt-V8 artifact rides the host-featured battery
  (bounded jobs, default-off — sibling lanes pay zero engine cost); the
  loop's loop-drive shape (`call_with_args` + `with_event_loop_promise`)
  is the deno_core 0.414 promise-aware call pattern (their own
  runtime/tests/misc.rs battery pins the same shape); the shared
  `/tmp/opencode/ext-host-target` pool was reused (stale >30h, no
  concurrent user; ~14G free at wave start (the pool reused, no fresh target dir)).
