# Round six lane C — mixed readers/writers + throughput-fall (2026-12-19)

Branch `harden6/mixed-load-2026-12-19` from `18560c8`, worktree
`directus-harden6c`. Pre-registration `a662ddc` committed before
measurement (`docs/ROUND6-MIXED-LOAD-PREREGISTRATION-2026-12-19.md`).
Raw: `../hypergraph-scratch/stress-round6c-*.log/json`, harness
`../hypergraph-scratch/stress6.py` + `run-round6c.sh` (sibling of
this worktree, not committed). Debug build, loopback, fresh
scan-target fixtures, per-boot credentials, ports verified clean
after every run. `synchronous=NORMAL` untouched (Leo's tradeoff).

## Plain English first

When readers and collection-creators hammered at once, most creators
were being turned away with "too many requests" after waiting one
second — and each turned-away creator immediately retried, paying the
full login-check cost (several database queries) again. Most of the
machine's work was churn serving nobody, and readers paid for it.
Letting creators queue quietly in-process for up to five seconds
instead (queueing costs no database work) raised served creators by
about half, nearly eliminated the turn-aways at 64+64, and readers
got faster too. The trade: a queued creator waits seconds instead of
failing fast — bounded, and still a typed 429 past the bound.
Separately, invalid/non-admin creates now get their typed 403/400
before queueing at all (fork order), instead of occupying the queue.
What still breaks: item-writers (data-plane writes, no gate) can
still starve readers into client timeouts at 128+128 — named as a
closure below with the levers that would move it.

**Environment honesty**: this session's machine was heavily shared
(other hardening lanes building/measuring; 1-min loadavg 0.3–21
across runs, recorded per step). Absolute rps are far below round
five's (sequential reader p50 ~80 ms vs round-five ~5 ms; minimum
latencies match round five, medians are scheduling noise; the
round-five tip binary measured the same today, so this is
environment, not a tip regression). All verdicts below use
same-session ratios, per the pre-registration. Several runs are
labelled contended (loadavg > 8); the headline result replicated
across two fresh fixtures under different load.

## Diagnosis (mechanism, with evidence)

Arm isolation (diag + mixedfirst runs, fresh fixtures):

- Reader-only 64: 21–38 ok rps. Creator-only 64: 13–23 ok rps,
  ~65–75% shed at the 1 s gate wait. Mixed 64+64: reader 10–16,
  creator 4.3–7.8 ok rps (creator ratio vs creator-only 0.29–0.49).
- Readers + *invalid* creators (fail validation, no DDL, no refresh)
  hurt readers as much as readers + full creators (9.2 vs 10.3 rps)
  — the damage is not DDL or schema refresh per se; it is request
  churn through the shared path. Every request pays auth first
  (session + roles-tree + global-access queries, sequential pool
  checkouts in `crates/auth/src/verify.rs`), then handler queries
  (reader: engine main + relational child; creator: existing-check,
  DDL transaction, scoped refresh reads, readback).
- Shed creators retry immediately (closed-loop clients), each retry
  re-paying auth. At 64 creators the gate admitted 8, shed ~25/s;
  served creators were a minority of creator-side work.
- Raw-sqlite control (python sqlite3, WAL, 350 tables, 32 readers +
  8 DDL writers): readers ~1,400 rps — sqlite/WAL/schema-reparse is
  not the ceiling at this state size; the app request path is.
- State growth is real but second-order here: within one run, mixed
  64+64 fell from reader 16.8/creator 7.3 (fresh) to 9.6/3.6 after
  ~240 more collections; after seeding ~500, creator-only 64 fell
  to 6.8 ok rps and mixed readers took 3 client timeouts. Sequential
  latencies stay flat vs state (probe to ~400 collections), so the
  growth cost is concurrency-side (refresh waves, schema-cookie
  reparse across pooled connections), not per-request O(state) CPU
  found in the read path.
- Experiments that did **not** help, measured and reverted:
  gate permits 8→2 (readers up 16.0, creators strangled to 2.3 —
  admitted creators wait on the pool behind readers while holding
  the permit); sqlite pool 10→32 (solo arms up, mixed unchanged
  10.6/4.1; A/B mixedfirst pool10 16.1/7.8 vs pool32 16.8/7.3 —
  inside noise). Pool sizing and permit count are not the lever;
  queue *duration* is, because it removes churn.

## Fix (smallest correct layer: gate ordering + queue bound)

`crates/api/src/collections.rs` only:

1. `CREATE_GATE_WAIT` 1 s → 5 s, tradeoff named in code: queued
   creators wait seconds at saturation (p50 ~5 s debug fixture)
   instead of failing fast; bounded, typed 429 past the bound.
2. Gate ordering: admin check + pure payload-shape validation
   (`validate_create_shape`, extracted from `create_payload`, which
   re-validates inside the gate) run **before** queueing for a
   permit — non-admin/invalid creates refuse typed 403/400
   immediately, never occupy the queue or shed as 429. This closes
   the fail-open sweep's "permit-before-admin-check" item. Array
   bodies pre-check admin only, preserving fork batch error
   precedence. Named tests:
   `create_gate_queues_burst_then_admits_on_release`,
   `validate_create_shape_refuses_non_admin_and_invalid_before_gate`.

Provenance (Leo ruling 2026-12-19 11:07): the mixed-load hot path
(api collections/items → db pool, schema registry, auth verify) is
entirely local directus-rs crates. theDAF/theSix dependencies
(daf-messaging/daf-crypto/daf-resilience/thesix via the cache crate)
are **not wired into this path** — no `daf_*`/`thesix` reference in
api/db/schema/query/auth hot-path code, and `AppState` carries no
cache tier. Wiring absent = gap closure stated: there is no upstream
layer to patch for this finding; if the thesix cache tier is wired
into auth/schema later, auth-query churn is the first thing it
should absorb.

## Criteria vs outcome (pre-registered)

Headline = mixedfirst protocol (mixed before controls, fresh
fixture), pre-fix pool10/permits8/wait1s vs post-fix wait5s,
replicated ×2 post-fix:

| # | criterion | pre-fix | post-fix (rep1 / rep2) | verdict |
|---|---|---|---|---|
| 1 | zero 5xx/transport, every mixed step | timeouts at 128 mixed (63–126/step) | 64+64 and M1 128+128 zero errors; M2/M3 reader timeouts remain (below) | **partial** |
| 2 | writer shed typed only; item-writers never shed | creator shed 429 only; item-writer 0 shed/errors | same; creator shed at 64+64 fell 276 → 5 / 7 | **pass** |
| 3 | reader p95 ≤4× reader-only; reader rps ≥50% | p95 ratio ~1.6–2.3; rps ratio 0.39–0.60 | p95 ratio 1.28 / 1.24; rps ratio 0.71 / 0.54 | **pass** |
| 4 | creator mixed rps ≥50% of creator-only | 0.29–0.49 | 0.65 / 0.60 | **pass** |
| 5 | throughput-fall: creator 256 ≥50% of serial; 64/256 ≥ pre-fix | 256: 5.3 vs serial 13.0 (0.41) | 256: 9.9 vs serial 10.4 (0.95); 64: 13.0 zero-shed (pre 12.6, 68% shed) | **pass** |
| 6 | recovery ≤2 s | 0.28–9.9 s (noisy definition) | 1.29 / 0.31 s headline; 0.29 s after M1 64+64 in full | **pass** (absolute probes in raw logs) |
| 7 | correctness: visibility, typed duplicate, no wire change, named tests | — | no wire-shape change (429 still typed past bound; 403/400 now precede queueing = fork order); named tests pass (scope below) | **pass** |

Full-protocol post-fix vs pre-fix (same step order, state grows
within fixture — later steps are state-loaded, named as such):
creator ramp 1→10.4, 8→24.2, 16→21.8, 64→13.0 (0 shed),
256→9.9 ok rps; M1 128+128 reader 15.1 rps zero errors (pre:
7.8 rps, 63 timeouts); M2 64+64 reader 11.4/item-writer 51.5 zero
errors; M2 128+128 reader 121 timeouts (pre: 121 — unchanged);
M3 reader timeouts remain at state-loaded steps.

## Closures (typed, measured)

- **Item-writer starvation of readers (M2/M3 128)**: data-plane
  writes have no admission gate; 128 item-writers at ~42 ok rps
  starve 128 readers into 10 s client timeouts while writers never
  error or shed. Reader cost also grows with `blog_posts` size
  (filter+sort scan, no index in fixture schema). Levers, each a
  product/fork-parity call, not landed here: an items-write gate
  (429 on the data plane is a wire divergence), auth-query
  reduction/caching (session+roles+access per request — the thesix
  cache tier is the natural home once wired), or index creation
  (schema divergence). Bound that holds today: 64+64 mixed
  reader/item-writer zero errors; 128+128 readers time out.
- **Seeded-state mixed** (~500 collections): creator-only 64 fell
  to 6.8 ok rps, mixed readers took timeouts (pool32 run; gate-wait
  fix not re-measured at seed500 — state axis post-fix unmeasured,
  named). Round-five's ~5,800-collection mixed arm remains the
  extreme-state reference.
- **Creator latency tradeoff**: p50 ~5 s for queued creators at
  saturation (debug build, contended machine). Clients with short
  timeouts will still fail — now by timeout instead of typed 429.
  If Leo prefers fail-fast, the knob is one constant; evidence here
  favours queueing for served throughput and reader fairness.
- Release-profile, Postgres/MySQL, Node-oracle mixed numbers
  unmeasured (pre-registered closures). Gate is dialect-generic by
  construction; sqlite numbers only.
- Nothing pushed/merged/published/bundled. Local commits only.

Measurement scope note: the replicated headline/full numbers above
were measured on the gate-wait (1 s → 5 s) change. The pre-gate
admin/shape ordering landed after those runs; it is a correctness/
ordering change (pure validation, no DB work) verified by the named
unit tests below, not by a separate throughput measurement — no
throughput claim is made for it. Final-binary mixedfirst rerun at
lane close (fresh fixture, loadavg 4.6 at the mixed step, raw
`stress-round6c-final-mixedfirst1.*`): M1 64+64 reader 19.0 ok rps
(ratio 0.70 vs reader-only 27.1; p95 ratio 1.23), creator 12.5 ok
rps, **zero shed, zero errors**, recovery 0.29 s — shipped code
shape behaves as measured.

## Tests (scope labelled)

- `cargo test -p directus_api --lib create_gate` (directus_api lib
  unit-test scope): 2 passed / 0 failed (25 filtered out) —
  `create_gate_queues_burst_then_admits_on_release`,
  `validate_create_shape_refuses_non_admin_and_invalid_before_gate`.
- `cargo test -p directus_api --lib` (directus_api lib scope):
  27 passed / 0 failed. Full workspace suite **not** run this lane;
  the one gate `cargo xtask ci` remains for merge time.
- `cargo fmt --all -- --check` (workspace scope): clean.
- `cargo clippy -p directus_api --all-targets -- -D warnings`
  (directus_api all-targets scope): clean, after fixing one
  pre-existing `needless_borrows_for_generic_args` lint in
  `crates/api/tests/shadow_selftest.rs` (from `18560c8`, not this
  lane's change). Not a workspace clippy claim.
