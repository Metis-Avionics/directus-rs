# Round six lane C — mixed readers/writers + throughput-fall: pre-registration (2026-12-19)

Committed BEFORE any lane-C measurement. Branch
`harden6/mixed-load-2026-12-19` from `18560c8`
(`failopen/directus-2026-12-19`), worktree `directus-harden6c`.
Leo directed 2026-12-19 11:05 GMT: keep rounds till completely hardened.
`synchronous=NORMAL` is Leo's tradeoff — this lane does not touch it.

## Facts being addressed (round five, `docs/ROUND5-COLLECTIONS-REPORT-2026-12-19.md`)

- Collections-create survives 512 concurrent, zero errors, excess shed
  as typed 429 `REQUESTS_EXCEEDED` (gate: 8 permits, 1 s queue).
- Success throughput *falls* with concurrency: 81.6 ok rps serial →
  36.1 @16 → 28.1 @64 → 11.1 @512 (94% shed). Concurrency makes the
  served rate worse than serial, not just flat.
- Mixed 64 creators + 64 readers at ~5,800 collections: readers
  26.7 rps, p95 2.7 s, zero errors; creators 36 ok / 310 shed / 1 timeout.
  Reads starve while creates hammer; mechanism hypothesised (not yet
  proven): per-DDL schema reparse on pooled connections + WAL checkpoint
  pressure at that state size.
- State growth: single-create p50 32 ms after seeding 500 (pre-fix
  707 ms) — still grows with collection count.

## Questions this lane must answer with evidence

1. **Reader starvation mechanism.** Which layer makes reads slow under
   create load: (a) pool contention — 8 gate permits against a
   10-connection pool, creators holding connections through
   existing-check + DDL transaction + schema-refresh reads + readback,
   readers queueing on pool acquire; (b) WAL checkpoint pressure;
   (c) schema-snapshot clone per refresh wave (BTreeMap key clones +
   relations vec at thousands of collections); (d) sqlite schema-cookie
   reparse on pooled connections after each DDL; (e) CPU (debug build,
   4 cores, other lanes running — loadavg recorded, contended runs
   labelled, replication decides).
2. **Gate permit ordering.** The permit is acquired before payload
   validation and held across commit + schema refresh + readback.
   Does permit scope/ordering (validate-before-gate, release-after-
   commit vs after-refresh, permit count vs pool size) explain reader
   starvation or the throughput fall? Any change must preserve:
   created collection immediately visible, typed 429 shed only,
   fail-closed refresh (no stale snapshot served as success).
3. **Throughput-fall.** Is the fall writer-lock queueing inside the
   gate (8 admitted creators serialising on the sqlite writer while
   holding pool connections), refresh-wave serialisation, or DDL
   schema-cookie churn? The fix target is the smallest correct layer;
   if the fall is inherent to sqlite single-writer DDL at this state
   size, that becomes a typed, measured closure — not a tuning guess.

## Protocol (fixed in advance)

- Fresh `xtask scan-target` fixture per run (per-boot random
  credentials, loopback only, synthetic fixture), debug build —
  round-five comparability. Ports cleaned after every run; leftover
  listeners killed by port and verified clean.
- Arms:
  - **reader**: pairwise `GET /items/blog_posts` (filtered/sorted,
    relational fields — the round-five reader).
  - **creator**: `POST /collections`, unique name per request,
    `{"meta":{},"schema":{}}`.
  - **item-writer**: `POST /items/blog_posts`
    `{"title":…,"views":…}` — a data-plane write that takes the sqlite
    writer lock without DDL or schema refresh, isolating writer-lock
    queueing from DDL/refresh effects.
- Baselines first on every fixture: 30 sequential samples per arm;
  preflight disqualifies the run if any arm is not 2xx at baseline.
- Mixed ramps (10 s per step, 10 s client timeout), each arm's
  statuses/latencies recorded separately:
  - M1: readers+creators at (32+32), (64+64), (128+128).
  - M2: readers+item-writers at (64+64), (128+128).
  - M3: readers+creators+item-writers at (64+32+32), (128+64+64).
  - Creator-only control ramp 1/8/16/64/256 (throughput-fall curve,
    same session, same fixture lineage) and reader-only control
    64/128 — denominators for fairness ratios.
- State-size axis: M1 (64+64) repeated after seeding ~500 and, if
  seeding time permits, ~2,000 collections, to separate state growth
  from concurrency. Seeding via the creator arm at concurrency 32,
  shed counted, no retries (round-five shape).
- Error = HTTP ≥500 or transport failure (status 0). Typed 429 counted
  separately as *shed*, never as success. Recovery = seconds after a
  mixed step until 3 sequential reader probes return p95 ≤ 1.5× the
  fixture's reader baseline p95 (20 s cap); if baseline p95 is so low
  the bound is inside state-growth noise (round-five criterion-3
  lesson), report absolute probe latencies alongside and judge
  recovery on no-backlog/no-error + absolute latency, naming the
  definition failure rather than hiding it.
- Replication: headline mixed step (M1 64+64 fresh fixture) runs on
  two independent fresh fixtures before and after any fix.
- loadavg recorded at every step; 1-min loadavg > 8 ⇒ run labelled
  contended, replication decides. Other hardening lanes share this
  machine; that is recorded, not wished away.

## Fairness / starvation criteria (fixed in advance)

1. **Zero 5xx / transport errors** in every arm at every mixed step,
   fresh fixture and seeded states. Any 5xx is a failure regardless
   of throughput.
2. **Writer shed is typed only**: creators may shed as 429
   `REQUESTS_EXCEEDED`; item-writers must not shed at all (no gate on
   the data plane today — if they error or time out, that is the
   finding). No silent drops, no 503-as-shed.
3. **Reader p95 bound**: at M1 (64+64) fresh fixture, reader p95
   ≤ 4× reader-only p95 at 64 same session, and reader ok rps
   ≥ 50% of reader-only ok rps at 64. (Round five at ~5,800
   collections: 26.7 rps / p95 2.7 s — the seeded-state repeat is
   judged against the same ratios with its own reader-only control.)
4. **Creator fairness**: creator ok rps at M1 (64+64) ≥ 50% of
   creator-only ok rps at 64 same session — readers must not starve
   writers either.
5. **Throughput-fall**: post-fix creator-only ok rps at 64 and 256
   each ≥ same-session pre-fix; success throughput at 256 no worse
   than 50% of serial (round five: 13.0 vs 81.6 ≈ 16%). If this
   cannot be met at the smallest correct layer, the closure must
   name the measured mechanism and the exact bound that holds.
6. **Recovery**: ≤ 2 s by the definition above (absolute probe
   latencies reported regardless).
7. **Correctness**: created collection immediately visible; duplicate
   still typed 4xx; item-writer rows readable after the step; no
   wire-shape change; named tests pass with scope labelled; clippy
   clean on touched crates if time permits (labelled either way).

## Fix discipline

- Diagnose before fixing: phase decomposition / arm isolation
  (item-writer vs creator separates writer-lock from DDL+refresh;
  reader-only control separates pool queueing from CPU) precedes any
  code change. A fix without a named mechanism is not landed.
- Smallest correct layer, fail-closed: pool sizing, gate permit
  count/scope/ordering, refresh-wave cost, checkpoint tuning are
  candidate layers — each is a hypothesis to measure, not a knob to
  twiddle until numbers look better. One change at a time, re-measure
  the headline step between changes.
- No `synchronous` change. No new dependency without the
  build-vs-adopt record. No Rayon for serial lock/IO chains.
- If no fix is justified by evidence, deliver a typed closure:
  mechanism, measured bound, what would have to change (e.g. dialect
  or architecture) for the bound to move.

## Closures declared in advance

- Release-profile numbers out of scope; debug only.
- Postgres/MySQL unmeasured; sqlite fixture only. Dialect-generic
  construction labelled as such, not measured.
- Node-oracle mixed-load comparison is another lane's surface; no
  Node number claimed here.
- Local only: nothing pushed, merged, published, or bundled.
