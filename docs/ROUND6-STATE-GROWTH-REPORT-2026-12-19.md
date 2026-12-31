# Round six lane A — state growth / DDL / WAL: diagnosis, fix, measurement (2026-12-19)

Branch `harden6/state-growth-2026-12-19`, base `18560c8`, pre-registration
`6f47495` committed before measurement
(`docs/ROUND6-STATE-GROWTH-PREREGISTRATION-2026-12-19.md`). Debug build,
loopback port 8063, fresh `xtask scan-target` fixture per run, per-boot
random credentials. Seeding: sequential API `createMany` batches of 100
(registry-truthful, per pre-registration). Raw:
`hypergraph-scratch/stress-round6-{pre1,post1,pre2,post2}.json`, harness
`stress6.py` + `run-round6.sh` (same scratch dir). Port/processes cleaned
after every run. `synchronous=NORMAL` untouched (Leo tradeoff).

Worker note: the first worker on this lane errored on a restart drain after
implementing the fix; its uncommitted diff was preserved and is the fix
below, unchanged. This report's measurement is a fresh same-session
pre/post pair plus a replication pair (pre1→post1, pre2→post2), because
the preserved diff carried no raw measurement artifacts. Pre-fix binary =
HEAD `6f47495` tree; post-fix = the preserved diff; both built this
session, verified distinct (`begin_read_scope` symbols absent/present).

Contention, named: parallel hardening lanes compiled throughout; 1-min
loadavg at plateaus ranged 0.3–10.9 (pre-registration threshold 8 =
contended, replication decides). Both pairs are reported; no run is
hidden.

## Plain English first

Every collection create changes the database schema, and sqlite makes
every pooled connection re-read the *entire* schema (all ~6,000 tables)
the next time it is used — measured ~140–490 ms per connection at 6,000
collections, versus 0.09 ms for the same query warm. The old code paid
that toll repeatedly per create: a fresh pool checkout for each read and
write in the create, three more concurrent checkouts for the registry
refresh, and a 10-connection pool multiplying the total reparse work
behind every DDL, all landing on whichever request checked a stale
connection out next — including readers. At ~6,000 collections a single
create took p50 ~2.5–3.1 s, and in the mixed 64-creators + 64-readers arm
readers got 2.7–3.2 rps at p95 10.9–15.2 s (zero errors — starvation,
not collapse; the round-five gate/WAL work held).

The fix stops paying the toll more than once: one transaction scope per
create (the connection that ran the DDL already holds the new schema),
one pinned read-scope connection for the three registry-refresh slices,
sqlite pool 10→4, create gate 8→4 aligned with the pool. Result,
replicated: create p95 at ~6,000 falls to 0.33×/0.37× of pre-fix, mixed
reader throughput rises 4.0×/2.75×, zero errors in every arm of every
run, WAL bounded at ~4.4 MB throughout. What still hurts: a create at
6,000 collections still costs ~0.8–1.3 s p50 (residual reparse on the
remaining pooled connections + refresh/readback checkouts), and most
concurrent creators still shed typed 429. That residual is a design
decision for Leo (dedicated writer/refresh connection), named below —
not silently redesigned.

## Diagnosis (mechanism, with evidence)

Offline probes on a file copy of the ~6,000-collection fixture (db+wal+shm
copied while the server was idle; never the live fixture), all four runs:

- **Schema reparse is the cost.** First query on a connection after a DDL
  bump from another connection: median 141–491 ms across runs (load
  dependent; ~198 ms in the cleanest run). Same query warm: 0.09 ms;
  second query after the bump: 0.02–0.06 ms. The scoped-refresh queries
  themselves are sub-ms warm — the toll is the schema-cookie reparse,
  O(tables), per pooled connection per DDL.
- **Indexes are not the problem.** `directus_collections WHERE collection
  IN (?)` and the existing-check SEARCH via the PK autoindex;
  `directus_fields WHERE collection IN (?)` SCANs (no index on
  `collection`; 6,047 field rows at top plateau) but warm cost is inside
  the 0.09 ms above. No index added: no measured need at this scale;
  revisit if field rows per collection grow (real schemas, not
  empty-meta fixtures).
- **WAL was never unbounded.** WAL file 1.40 MB at ~100 collections,
  4.34–4.61 MB from ~1,000 on, identical before/after both mixed arms in
  all four runs (sqlite default `wal_autocheckpoint` 1000 pages; the
  server does not override it). `wal_checkpoint(TRUNCATE)` on the copy
  reclaimed 4.4–4.6 MB → 0 in 0.03–0.21 s. Checkpoint pressure is
  refuted as a mechanism at this scale; no checkpoint knob changed.
  (Pragma values read via the probe connection: `journal_mode=wal` is
  persistent state; `synchronous`/`cache_size`/`wal_autocheckpoint` are
  per-connection defaults, reported as such, not as server settings.)
- Curve shape pre-fix: sequential-create p50 87–111 ms (~100) →
  302–550 ms (~1,000) → 1,298–1,406 ms (~3,000) → 2,503–3,072 ms
  (~6,000). Pairwise reads flat (~72–106 ms p50 at every plateau,
  pre and post — the read door does not degrade with state when creators
  are absent; it starves only under concurrent DDL).
- Seeding (createMany ×100 sequential) also degrades: the 3,000→6,000 leg
  took 146–156 s pre-fix (~20 collections/s) vs 87–108 s post-fix.

## Fix (smallest owning layers; provenance below)

1. `crates/api/src/collections.rs`: single create rides ONE transaction
   scope like createMany (and the fork's createOne
   `transaction(this.knex, …)`); the pool scope that checked out a fresh
   connection per read/execute is deleted. Atomicity now matches the
   fork exactly (existing-check + DDL + meta in one scope). Create gate
   8→4 permits, aligned with the pool; excess still sheds typed 429.
2. `crates/db/src/engine.rs`: sqlite pool 10→4
   (`SQLITE_POOL_MAX_CONNECTIONS`); new `Db::begin_read_scope` — deferred
   `BEGIN` pinned to one pooled connection, no RESERVED lock, writers
   not blocked (non-sqlite dialects reuse the plain transaction scope).
3. `crates/schema/src/{registry,introspect,meta}.rs`: the three
   scoped-refresh slices (catalog join, collections meta, fields meta)
   run sequentially inside one read scope instead of three concurrent
   pool checkouts; non-sqlite still falls back to full rebuild, never a
   partial guess. Same SQL, same merge — only the connection posture
   changed.

Provenance (Leo ruling — trace to owning layer): the pool, DDL path and
schema registry are all local directus-rs (`crates/db`, `crates/schema`,
`crates/api`); no daf-*/thesix dependency exists in any of the three
crates' manifests or in the touched files, so there is no theDAF/theSix
wiring to patch upstream — wiring absent, recorded as closure. No
upstream worktree touched. Mitred capability note: this is the second
state-growth mechanism (after round five) that structural analysis
predicted and load measurement settled; the hypergraph candidate
bookkeeping is unchanged by this lane (no new candidate claimed).

## Criteria vs outcome (pre-registered, both pairs)

| # | criterion | outcome | verdict |
|---|---|---|---|
| 1 | zero 5xx/transport errors, every plateau + mixed arm, pre and post | 0 errors in all 4 runs, all arms (429 shed counted separately) | **pass** |
| 2 | seq-create p95 at ~6,000 post ≤0.5× pre | 1,287/3,908 = 0.33×; 1,619/4,401 = 0.37× | **pass, replicated** |
| 3 | mixed reader p95 at ~6,000 ≤0.5×, or reader rps ≥2× | p95 ratio 0.51×/0.52× (just misses); reader rps 2.7→10.8 (4.0×) and 3.2→8.8 (2.75×) | **pass via rps arm, replicated** (p95 arm named as missed) |
| 4 | no small-state regression: create + pairwise p95 at ~100 post ≤1.5× pre | create 0.97×/0.70×; pairwise 1.84× in pair 1 (p50s 88.7 vs 83.3 ms — tail noise, n=30), 1.09× in pair 2 | **pass on replication**; pair-1 pairwise tail named, not hidden |
| 5 | WAL after ~6,000 mixed ≤2× pre-mixed; checkpoint reclaims (offline) | WAL byte-identical before/after mixed in all 4 runs (~4.4–4.6 MB); TRUNCATE on copy → 0 in 0.03–0.21 s | **pass** |
| 6 | correctness: immediate visibility; scoped refresh = full rebuild; named tests; clippy touched; scope labelled | created collection immediately readable via `GET /items/<name>` 200 at every plateau, pre and post (`GET /collections/<name>` 404 in both — pre-existing, not a regression, named); differential + named tests pass (below); clippy below | **pass** |

Curve (sequential-create p50/p95 ms; mixed = 64 creators + 64 readers, 10 s
window, elapsed longer while in-flight requests drain):

| plateau | pre1 | post1 | pre2 | post2 |
|---|---|---|---|---|
| ~100 create | 111/190 | 98/184 | 87/151 | 85/105 |
| ~1,000 create | 550/826 | 220/305 | 302/533 | 219/358 |
| ~1,000 mixed readers | 15.4 rps, p95 4,898 | 15.5 rps, p95 3,874 | 22.4 rps, p95 2,712 | 16.8 rps, p95 3,870 |
| ~3,000 create | 1,298/1,880 | 506/818 | 1,406/2,069 | 505/816 |
| ~6,000 create | 2,503/3,908 | 810/1,287 | 3,072/4,401 | 1,282/1,619 |
| ~6,000 mixed readers | 2.7 rps, p95 10,904 | 10.8 rps, p95 5,501 | 3.2 rps, p95 15,210 | 8.8 rps, p95 7,895 |
| ~6,000 mixed creators ok | 1.0 rps, 145 shed | 2.0 rps, 219 shed | 0.8 rps, 106 shed | 1.3 rps, 169 shed |

Loadavg (1-min) at the ~6,000 plateau: pre1 10.8 (contended), post1 0.3,
pre2 1.3, post2 6.7 — the pre2/post2 pair is the conservative read and it
still passes criteria 2–3. Mixed-arm elapsed 12.4–23.5 s for a 10 s
window (in-flight drain; rps computed on elapsed, same definition pre
and post).

## Tests (scope labelled)

- `directus-db` + `directus-schema` crate scope: 38+22+3+5 passed,
  0 failed — including new
  `sqlite_pool_is_capped_at_four_for_schema_reparse` and
  `read_scope_pins_snapshot_without_blocking_writers`, and the existing
  differential `scoped_refresh_matches_full_rebuild_entry_for_entry` +
  `concurrent_scoped_invalidates_all_cover_their_writes`.
- `directus_api --test schema_apply --test grc2_apply_path`: 15+10
  passed, 0 failed (createMany scope/rollback, apply path).
- Clippy on touched crates (`directus-db`, `directus-schema`,
  `directus_api`, `--all-targets -D warnings`): clean. One pre-existing
  clippy error in `crates/api/tests/shadow_selftest.rs` (needless
  borrow, introduced in base `18560c8`, not this lane's diff) fixed in
  passing so the touched-crate gate is actually green; behaviour
  identical. `cargo fmt --all -- --check`: clean.
- Full workspace suite **not** run this lane (scoped verification only;
  `cargo xtask ci` remains the merge-time gate).

## Closures

- Residual create cost at thousands of collections (~0.8–1.3 s p50 at
  ~6,000 post-fix) and creator shed under concurrency: named, not
  fixed. Next lever is a design decision Leo owns — dedicated
  writer/refresh connection (one connection absorbs every reparse;
  readers never check out a stale one) or pool reshape — measured
  against this curve if wanted. The inherent sqlite schema-cookie
  reparse O(tables) per connection per DDL cannot be tuned away.
- `directus_fields.collection` has no index (SCAN in the scoped
  refresh); warm cost sub-ms at 6k field rows, so no index added
  without a measured need. Real schemas with many fields per collection
  are unmeasured — empty-meta fixture only.
- `GET /collections/<name>` answers 404 pre- and post-fix in this
  fixture (visibility proven via `/items/<name>`); whether that route
  should exist is a parity question outside this lane.
- Release profile, Postgres/MySQL: unmeasured (sqlite debug fixture
  only, per pre-registration). Gate + single-scope create are
  dialect-generic by construction; pool cap and read scope are
  sqlite-posture changes (read scope falls back to the plain
  transaction scope elsewhere).
- Node-oracle state-growth comparison: not this lane; no Node number
  claimed.
- `synchronous=NORMAL` durability tradeoff: unchanged, still Leo's eye
  before merge.
- Nothing pushed/merged/published/bundled. Local commits only.
