# Round five lane A — collections-create collapse: diagnosis, fix, post-fix stress (2026-12-19)

Branch `round5/collections-fix-2026-12-19` from `24f972b`, worktree
`directus-round5`. Pre-registration `183a6ae` committed before fix
measurement (`docs/ROUND5-COLLECTIONS-PREREGISTRATION-2026-12-19.md`).
Raw: `hypergraph-scratch/stress-round5-*.log/json`, harness
`stress5.py` + `run-round5.sh`. Debug build throughout (round-four
comparability), loopback, fresh scan-target fixtures, per-boot random
credentials, ports cleaned after every run.

## Plain English first

Creating a collection was doing three expensive things in a row, every
time, for every caller: a database commit that fsynced repeatedly, a
complete re-read of the entire database schema (one query per table),
and no limit on how many callers could pile in at once. One create took
~180 ms; sixty-four at once queued past every timeout and the backlog
never drained. The fix makes the commit cheap (WAL), the schema re-read
scoped to just the new collection and shared between concurrent
callers, and excess callers get a typed "too many requests" instead of
a timeout. Result: zero errors up to 512 simultaneous creators (was
100% errors at 64), seeding 11× faster, and the read door got faster
too. What still breaks: at very high concurrency most creators are
shed with 429 rather than served, success throughput falls as the
collection count grows into the thousands, and reads slow down while
creates hammer — all named below with numbers.

Node oracle (separate lane, report landed during this lane):
real Node Directus 11.17.4 breaks identically — onset 64, 100% errors,
no recovery, replicated. The weakness is inherited design, not a port
artefact. Post-fix, this port no longer breaks where the fork does;
the 429 shed is our divergence, typed in the fork's own error taxonomy.

Round-three anomaly dissolved: `stress3.py`'s arm name `"hypergraph"`
never matched its `"hypergraph-r3"` spec, so that arm hammered
`GET /server/info`. The 577 rps was never collections-create.

## Diagnosis (mechanism, with evidence)

Sequential phase decomposition, fresh fixture, pre-fix binary
(p50, 30 samples each): invalid payload 8 ms, duplicate-name 7 ms
(neither writes), meta-only create 293 ms, full create 380 ms,
pairwise read 75 ms. Instrumented timings: write transaction commit
92–150 ms; schema invalidate 25–103 ms (introspection 19–60 ms at
42–47 tables, ~1 ms/table); readback ~1 ms.

Mechanism, in order of cost:

1. **fsync-heavy commit** (`crates/db/src/engine.rs`, sqlite connect):
   sqlx leaves journal/synchronous unset → sqlite defaults DELETE
   journal + synchronous FULL → multiple fsyncs per commit while
   holding the single-writer lock. Measured fsync on this filesystem:
   p50 18 ms, p95 72 ms. Readers block behind the writer in DELETE
   mode.
2. **Full schema re-seal per create** (`collections.rs` →
   `SchemaRegistry::invalidate` → `build_schema`): one
   `PRAGMA table_info` per table, sequentially, plus three
   `SELECT *` meta reads — O(tables) pool checkouts per create,
   growing without bound (post-seed-500 baseline p50 707 ms pre-fix).
   N concurrent creates = N full rebuilds competing for a 10-connection
   pool.
3. **Unbounded admission + lock-upgrade failures**: writers queue on
   the sqlite write lock (busy_timeout 5 s default → SQLITE_BUSY
   500s), pool acquire waits 30 s, client timeout 10 s; server-side
   backlog outlives clients → no recovery. Deferred transactions that
   read-then-write (batch createMany) fail instantly with
   SQLITE_BUSY_SNAPSHOT under any concurrent writer (98% 500s at
   concurrency 4, found in the hunt).
4. Full-scan existing-check (`SELECT collection FROM
   directus_collections`) per create — minor, same shape.

Not CPU-parallelisable work: Rayon would not help; the serial chain is
fsync + lock + round trips. No Rayon added.

Pre-fix same-session denominators (fresh fixture, loadavg ~5):
baseline p95 184 ms; conc 1 and 16 both 5.7 ok rps (perfectly
serial); onset 64 (98.4% errors, ok 0.1 rps), 100% at 128/256, no
recovery in 20 s. Seeding 500 at conc 32: 4.3 creates/s, 35 errors.
Pairwise zero errors throughout (136 rps at 256).

## Fix (smallest correct layers, each tied to a mechanism)

1. `crates/db/src/engine.rs`: sqlite `journal_mode=WAL`,
   `synchronous=NORMAL`, `busy_timeout=30s`. **Durability tradeoff,
   named**: NORMAL+WAL syncs at checkpoint/close, not per commit —
   durable against process crash; OS crash/power loss may roll back
   the last commits. This is the standard WAL production posture; it
   is a decision Leo should eyeball.
2. `crates/db/src/engine.rs`: write scopes `BEGIN IMMEDIATE` — writers
   queue under busy_timeout instead of dying on lock upgrade
   (SQLITE_BUSY_SNAPSHOT).
3. `crates/schema/src/introspect.rs`: one catalog query
   (`pragma_table_info` join) instead of per-table PRAGMAs; scoped
   variant for named tables.
4. `crates/schema/src/registry.rs`: single-flight coalesced
   invalidate with dirty/built sequence numbers (concurrent creators
   share one rebuild wave; each returns only once the snapshot covers
   its write; failure restores owed work, fail-closed);
   `invalidate_created` scoped refresh — identical merge over scoped
   inputs, entries lifted into the sealed snapshot (Arc-shared
   entries, map clone is pointer bumps); unscoped invalidate or
   non-sqlite dialect upgrades to full rebuild. Meta reads scoped
   (`meta.rs`), build reads concurrent (`tokio::join!`).
5. `crates/api/src/collections.rs`: bounded create gate (8 permits,
   1 s queue, then typed `HitRateLimitError` 429
   `REQUESTS_EXCEEDED`); targeted existing-check
   (`WHERE collection = ?`); concurrent-duplicate loser renders the
   typed already-exists 400 instead of 500; meta-only create readback
   serves the meta row (was success-then-403).

## Criteria vs outcome (pre-registered)

| # | criterion | outcome | verdict |
|---|---|---|---|
| 1 | onset >256 or none to 512 | no onset through 512, 0 errors, two fresh fixtures + confirmation | **pass, replicated** |
| 2 | ok rps at 64 ≥5× pre-fix (0.1); err <5% at 256 | 28.1 / 28.8 ok rps at 64 (shed 44%/43% as typed 429); err 0% at 256 (shed 90%/92%) | **pass** (shed is the cost, named) |
| 3 | recovery ≤2 s to ≤1.5× baseline p95 | **not met as defined**: baseline p95 fell to 9–12 ms, so threshold is ~14–17 ms; a single create after ~1,500 collections were created during the ramp takes tens of ms (post-seed-500 p50 32 ms). No backlog, no errors — probes succeed immediately in absolute terms; the definition conflates state growth with wedging | **fail (definition), behaviour recovered** |
| 4 | baseline p95 ≤⅓ pre-fix (≤61 ms) | 9–12 ms | **pass** |
| 5 | seeding ≥5× (≥21.5/s), errors <1% | 48.4 creates/s (11×), 0 errors, 0 shed | **pass** |
| 6 | correctness: immediate visibility, typed duplicate, no wire change, tests | differential scoped-vs-full test + concurrent-invalidate test pass; duplicate storm 1×200/63×400/0×5xx; meta-only now 200 | **pass** |
| 7 | pairwise zero errors to 256, p95 ≤2× pre-fix | zero errors; 294–312 rps at 256 (pre-fix 136), p95 1193 ms vs pre-fix 2209 ms | **pass** |

Ramp detail (final1, loadavg ~2.5): hypergraph ok rps conc
1→81.6, 16→36.1, 64→28.1, 128→18.1, 256→13.0, 384→12.3, 512→11.1;
shed 0%→44%→80%→90%→92%→94%; errors 0 at every step. Replication
(final2) near-identical. Concurrency makes success throughput *worse*
than serial (81.6 at conc 1) — sqlite DDL schema-cookie churn across
the pool plus writer serialization; the gate bounds the damage to
typed sheds instead of collapse.

## Post-fix breakage surface (hunt, fresh fixture)

- **Duplicate storm 64**: 1×200, 63×400 typed, zero 5xx. Fixed.
- **Meta-only create at 128**: 200s at 265 rps (was 403s). Fixed.
- **Batch createMany ×100 at conc 4**: 4.2 batches/s (~420
  collections/s), zero errors (was 98% 500). Fixed.
- **Mixed 64 creators + 64 readers** (after hunt state reached
  ~5,800 collections): creators 36 ok / 310 shed 429 / 1 timeout;
  readers 26.7 rps, p95 2.7 s, zero errors. **Still breaks down**:
  reads starve and most creates shed once collection count is in the
  thousands. Mechanism: per-DDL schema reparse on pooled connections
  + WAL checkpoint pressure at that state size.
- **Pairwise at 512**: 262 rps, zero errors, p95 1.9 s.
- **State growth**: post-seed-500 single-create p50 32 ms (pre-fix
  707 ms); still grows with collection count, ~20× slower growth.
- Success throughput at 512 creators is 11 ok rps with 94% shed —
  survivable and typed, not fast. A client that retries 429s with
  backoff gets through; a client that doesn't, mostly doesn't.

## Tests (scope labelled)

- `directus-schema` + `directus-db` crate scope: 36+22+3+5 passed,
  0 failed — including new
  `scoped_refresh_matches_full_rebuild_entry_for_entry` and
  `concurrent_scoped_invalidates_all_cover_their_writes`.
- `directus-query` crate scope: 14+5 passed (Arc entry adjustment).
- `directus_api --test schema_apply`: 10 passed.
- `cargo clippy --workspace --all-targets -- -D warnings`: clean.
  `cargo fmt --all -- --check`: clean.
- Full workspace test suite **not** run this lane (scoped
  verification only; the one gate `cargo xtask ci` remains for merge
  time).

## Closures

- Release-profile numbers unmeasured (debug only, by pre-registration).
- Postgres/MySQL unmeasured; scoped refresh falls back to full
  rebuild there by construction, WAL/busy-timeout/BEGIN IMMEDIATE are
  sqlite-only. Gate + coalescing are dialect-generic.
- Mixed-arm starvation at thousands of collections: named, not fixed.
  Next lever if wanted: pool sizing / dedicated writer connection /
  checkpoint tuning, measured against the Node oracle's behaviour at
  the same state size.
- `synchronous=NORMAL` durability tradeoff needs Leo's explicit eye
  before merge.
- Nothing pushed/merged/published. Local commits only.
