# Round six lane A — state growth / DDL / WAL checkpoint: pre-registration (2026-12-19)

Committed BEFORE any round-six measurement. Base `18560c8` (fail-open
sweep tip, includes round-five collections fix `70a29a8`: WAL,
`synchronous=NORMAL` — Leo tradeoff, NOT changed this lane — scoped
coalesced schema refresh, bounded create gate 8 permits / typed 429).

Round-five post-fix breakages being chased (report:
`docs/ROUND5-COLLECTIONS-REPORT-2026-12-19.md`): success throughput
falls as collection count grows into the thousands; mixed 64 creators +
64 readers at ~5,800 collections gave readers 26.7 rps, p95 2.7 s, most
creates shed, zero errors; named mechanism candidates were per-DDL
schema reparse on pooled connections + WAL checkpoint pressure.

## Protocol (fixed in advance)

- Fresh `xtask scan-target` fixture, loopback only (port 8063),
  per-boot random credentials, **debug build** (round-four/five
  comparability; absolute numbers understate production).
- Seeding method: API `createMany` batches of 100, sequential batches
  (round five measured ~420 collections/s, zero errors at conc 4;
  sequential avoids gate shed). Direct-sqlite seeding is NOT the
  primary method because it bypasses the schema registry, so the
  measured server would serve a stale snapshot — the curve must
  reflect a truthful registry. Direct sqlite access is used only
  read-only for state accounting (collection count, file sizes,
  `EXPLAIN QUERY PLAN`, pragma values) and on a backup copy for
  offline mechanism timing.
- Curve plateaus (cumulative user collections, actual count read back
  from sqlite and reported, measurement creates included in the
  accounting): ~100 / ~1,000 / ~3,000 / ~6,000.
- At each plateau, in order:
  1. 30 sequential single creates (`POST /collections`, unique name,
     `{"meta":{},"schema":{}}`) — p50/p95, statuses.
  2. 30 sequential pairwise reads (filtered/sorted
     `GET /items/blog_posts`, the round-four/five baseline arm) —
     p50/p95, statuses.
  3. DB + WAL file sizes, collection/table counts (read-only sqlite).
  4. Mixed arm 64 creators + 64 readers, 10 s, at the ~1,000 and
     ~6,000 plateaus only (it creates state; count re-read after).
- Error = HTTP ≥500 or transport failure. Typed 429 = shed, counted
  separately (round-five definition). Error onset = first plateau/arm
  with error rate ≥5%.
- loadavg recorded per plateau; if 1-min loadavg >8, the run is
  labelled contended and a replication decides. A parallel hardening
  lane runs elsewhere this round, so contention is expected to be
  named, not hidden.
- Offline mechanism probes (on a sqlite backup copy at the top
  plateau, never the live fixture): `EXPLAIN QUERY PLAN` for the
  scoped-refresh queries (`directus_collections`/`directus_fields`
  `WHERE collection IN (?)`, scoped `pragma_table_info` join,
  existing-check, readback); indexes present on `directus_*` meta
  tables; `wal_autocheckpoint` / `cache_size` / `page_size` values;
  timed first-query schema reparse on a fresh connection after a DDL
  bump vs warm connection; timed `wal_checkpoint(TRUNCATE)` at
  plateau WAL size.

## Diagnosis rule

A fix is only attempted at the smallest layer a measured mechanism
indicts (checkpoint tuning, scoped-refresh cost, missing index, gate
tuning, pool/connection posture, page-cache sizing). No speculative
tuning: every changed knob needs a before/after number at the same
plateau, same protocol, same session where possible. If the dominant
cost is inherent (e.g. sqlite schema-cookie reparse O(tables) per
pooled connection per DDL) and the remedy is a design decision
(dedicated writer connection, pool reshape, durability posture), that
is a typed closure for Leo with the numbers, not a silent redesign.
`synchronous=NORMAL` is not revisited.

## Success criteria for any fix (vs same-session pre-fix curve)

1. **No errors**: zero 5xx/transport errors at every plateau and in
   both mixed arms, pre- and post-fix. Any error onset is reported
   as the headline, fix or not.
2. **Create latency at scale**: sequential-create p95 at ~6,000
   post-fix ≤ 0.5× pre-fix p95 at ~6,000.
3. **Reader protection**: mixed-arm reader p95 at ~6,000 post-fix
   ≤ 0.5× pre-fix, or reader rps ≥ 2× pre-fix (either, named).
4. **No small-state regression**: sequential-create and pairwise p95
   at ~100 post-fix ≤ 1.5× pre-fix at ~100.
5. **WAL bounded**: WAL file size after the ~6,000 mixed arm does not
   exceed 2× its pre-mixed size at that plateau, and a checkpoint
   demonstrably reclaims it (offline probe) — unbounded WAL growth
   under sustained creates is a failure even at zero errors.
6. **Correctness**: created collection immediately visible; scoped
   refresh still matches full rebuild (existing differential test);
   named regression test(s) for the changed layer pass; clippy clean
   on touched crates; scope of every test number labelled.

If criteria 2–3 cannot be met by a smallest-layer fix, the outcome is
a typed closure: curve + mechanism + the design decision Leo owns,
with criteria 1/4/5/6 still required to hold for anything that does
land.

## Closures declared in advance

- Release profile, Postgres/MySQL dialects: unmeasured (sqlite debug
  fixture only, as rounds four/five). Dialect-generic-by-construction
  changes labelled as such.
- Node-oracle state-growth comparison: not this lane; no Node number
  claimed.
- Local only: nothing pushed/merged/published/bundled.
