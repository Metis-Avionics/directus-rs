# Round five lane A — collections-create collapse: pre-registration (2026-12-19)

Committed BEFORE any fix measurement. Diagnosis/reproduction of the
round-four result on the unmodified tip (`24f972b`) is permitted before
the fix; the criteria below are fixed before the fixed binary is measured.

Round-four facts being addressed (report:
`mitred-hypergraph/docs/hypergraph-coupling-stress-round4-report.md`):
`POST /collections` failure onset at concurrency 64, 100% errors, no
recovery within 20 s, replicated on two fresh fixtures; baselines
p95 608–1201 ms, ~3 rps under pressure, seeding <7 creates/s. All other
arms zero errors.

## Protocol (fixed in advance)

- Fresh `xtask scan-target` fixture per run (per-boot random
  credentials, loopback only, synthetic fixture), debug build — the
  round-four build profile, so numbers stay comparable.
- Arms: hypergraph (`POST /collections`, unique name per request,
  `{"meta":{},"schema":{}}`) and pairwise (the best round-four baseline,
  filtered/sorted `GET /items/blog_posts`).
- Ramp: concurrency 1, 16, 64, 128, 256, 5 s per step, 10 s client
  timeout, round-four harness shape (`stress4.py` lineage). If the
  hypergraph arm survives 256 (error rate < 5%), extend to 384 and 512
  to find the post-fix breakage surface.
- Error = HTTP ≥500 or transport failure (status 0). A typed 429
  (deliberate backpressure, if the fix introduces it) is counted
  separately as *shed*, not collapse — but only if success throughput
  and recovery criteria still hold; a 503 counts as an error.
- Failure onset = first step with error rate ≥ 5% (429 excluded).
- Recovery = seconds after the ceiling step until 3 sequential probes
  return p95 ≤ 1.5× baseline p95 (20 s cap, as round four).
- Seeding rate: 500 unique creates at concurrency 32 on a fresh
  fixture, wall-clock creates/s and error count, no retries.
- Replication: the full ramp runs on two independent fresh fixtures;
  both must meet criteria 1–3 for the fix to be called replicated.
- Same-session pre-fix numbers (unmodified `24f972b` binary, same
  protocol) are the denominator for ratio criteria — round-four numbers
  are context, not the denominator, because loadavg differs.
- loadavg recorded at every step; if 1-min loadavg > 8 during a run,
  the run is labelled contended and the replication run decides.

## Success criteria for the fix

1. **Onset**: hypergraph failure onset > 256 (≥4× the round-four 64),
   or no onset through 512.
2. **Throughput under pressure**: at concurrency 64, hypergraph
   success rps ≥ 5× the same-session pre-fix success rps at 64; at
   256, error rate < 5%.
3. **Recovery**: ≤ 2 s after the ceiling step (round four: none in
   20 s).
4. **Baseline latency**: concurrency-1 p95 ≤ ⅓ of same-session pre-fix
   baseline p95.
5. **Seeding**: ≥ 5× same-session pre-fix seeding rate, errors < 1%
   (429 shed counted and reported separately).
6. **Correctness**: a created collection is immediately visible to
   subsequent reads (schema registry reflects it without restart);
   duplicate-name create still returns the fork's typed
   `InvalidPayload` reason; no wire-shape change; named tests pass
   with scope labelled; clippy/fmt clean on touched crates.
7. **No collateral**: pairwise arm still zero errors through 256 and
   its p95 at 256 no worse than 2× same-session pre-fix.

## Post-fix breakage hunt (whatever breaks is reported, not hidden)

- Ramp extension to 384/512 (above).
- Mixed arm: creates + pairwise reads concurrently at 128.
- Duplicate-name storm: 64 concurrent creates of the SAME name —
  exactly one may succeed; the rest must be typed 4xx, zero 5xx.
- Batch arm: `createMany` array body of 100 collections, repeated.
- Meta-only create (`{"meta":{}}`, no schema) at 128.
- State growth: after seeding 500, re-measure baseline p95 (does
  per-create cost still grow with table count?).

## Closures declared in advance

- Node-oracle comparison runs in a separate lane; its verdict is
  unknown to this lane unless a report file appears. No Node number
  is claimed here.
- Release-profile numbers are out of scope; debug only, for
  round-four comparability. Absolute rps will understate production.
- Postgres/MySQL dialects unmeasured; sqlite fixture only. A fix that
  is dialect-generic by construction is labelled as such, not measured.
