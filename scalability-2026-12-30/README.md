# Scalability — Lane B: mitred + directus-rs (2026-12-30)

Scope-labelled throughout. **Measured** = run in this session on this sandbox
(shared VM, ~1.5 vCPU class / 4 CPUs visible, 8 GB RAM, other lanes running in
parallel — numbers are a floor, not a ceiling). **Committed** = recorded
artifacts already in the repos, measured earlier on an 8-core dev workstation.
**Modelled** = arithmetic from measured inputs, labelled as such. **OWED** =
not run; exact command given. No load numbers were fabricated: k6 is absent
from this sandbox (`which k6` empty, nothing in `/usr/local/bin`), so the k6
runs are OWED and production-quality scripts are delivered instead.

Repos as found:
- mitred: `~/workspace/metis/mitred`, tip `d439eea`, **dirty worktree (17
  modified files, dashboard/docs) — not modified, not cleaned by this lane.**
  All mitred builds used an external `CARGO_TARGET_DIR`.
- directus-rs: `~/workspace/metis/finish/directus-rs`, branch
  `finish/tempo-2026-12-18`, tip `0ae9b29` ("fix(security): close adversarial
  dogfood findings"). The brief's union tip `a4db087` and branch
  `fix/directus-next-2026-12-29 @ 654fbf1` are **not present in this clone**
  (checked `git log --all` + `git branch -a`) — results below are for
  `0ae9b29`, not the union tip.

---

## 1. Inventory — benches, fuzz, hot paths

### mitred
- **Criterion benches: none.** No `[[bench]]`, no criterion dependency, no
  `benches/` directory, **no fuzz targets / fuzz crate** anywhere in the repo.
- Only bench vehicle: `crates/mitred-quantify/examples/bench_parallel.rs`
  (serial vs parallel FAIR Monte Carlo, run below).
- Hot paths by design: `mitred-graph` (single-file lib, 1,574 lines:
  `build_graph`/`build_graph_in`, Oxigraph write, Helix mirror, component
  annotation — the hypergraph centre), `mitred-quantify` (456 lines: Monte
  Carlo sampler, serial + rayon parallel), `mitred-evidence` (Merkle root +
  signing seam), report rendering (deterministic, byte-identical).
- **Gap:** the hypergraph build/traversal path — mitred's stated centre — has
  **no bench at all**. OWED: a criterion bench over `build_graph` on the
  largest committed fixture graph (see §5).

### directus-rs
- Criterion (0.8.2, pinned): `crates/query/benches/stages.rs` (read-pipeline
  stages), `crates/ext-host/benches/bridge_hop.rs`.
- Custom load harness (harness=false): `crates/api/benches/e2e.rs` +
  `loadgen.rs` (raw-hyper 56-shape matrix, in-process router, SQLite),
  `boot.rs`, `rss_capture.rs`, plus standalone `crates/api/benches-sealed/`
  (per-payload PQC sealing cost). Committed artifacts in
  `crates/api/benches/data/` (`e2e-plain.json`, `sealed-ceiling-v1.json`,
  RSS baselines) — quoted in §3 as **Committed**.
- No fuzz crate/targets found in this clone either.

Evidence: `evidence/inventory-mitred.txt`, `evidence/inventory-directus.txt`.

---

## 2. mitred — measured

### Monte Carlo quantification (the escalation path)
`cargo run -p mitred-quantify --example bench_parallel --release`,
1,000,000 paths, seed 42, median of 3 — `evidence/mitred-bench_parallel-1M.log`:

| Mode | Time for 1M paths | Paths/s |
|---|---|---|
| serial | 1.001 s | ≈ 999k |
| parallel jobs=1 | 797 ms | ≈ 1.25M |
| parallel jobs=2 | **598 ms** | **≈ 1.67M** |
| parallel jobs=4 | 675 ms | ≈ 1.48M |

Parallel output verified byte-identical to serial (`identical: true`).
jobs=4 is *slower* than jobs=2 on this box — thread oversubscription on a
~1.5-vCPU shared VM; on Leo's 8-core workstation the crossover will differ.
This is the "million-path Monte Carlo" escalation cost: **≈0.6–1.0 s per
finding-quantity per 1M paths (Measured, this sandbox)** — i.e. a 100-finding
report fully escalated ≈ 60–100 s serial-equivalent compute, embarrassingly
parallel across findings.

### Capacity statement — mitred (batch pipeline, not a served API)
- Workload shape: per-engagement batch (enumerate → assess → pentest →
  report). "Concurrent users" = concurrent pipeline runs / dashboard readers,
  not request traffic.
- **Breaking point (Modelled):** CPU saturation in quantify + graph build.
  At 1.67M paths/s (Measured), one core-class of this VM sustains ~1.7
  full 1M-path escalations/s; runs queue linearly beyond available cores —
  no cliff, graceful queueing, because the pipeline is job-based
  (Tokio + Apalis per standing architecture).
- **Concurrent-user ceiling (Modelled arithmetic):** dashboard is read-mostly
  over precomputed report state; the binding constraint is concurrent
  *pipeline runs*: `ceil(cores / cores-per-run)`. With jobs=2 optimal here,
  this VM supports ~2 concurrent heavy runs before latency doubles; a
  8-core/16 GB production box ≈ 4–8 concurrent runs (extrapolation, not
  measured).
- **Vertical first:** single binary, in-process graph + sampler; scale by
  cores/RAM until graph size exceeds RAM (Oxigraph store is disk-backed,
  HelixDB/Postgres are adapters). Vertical wall = single-graph working set
  in RAM for traversal.
- **Horizontal trigger:** >1 engagement running continuously, or graph
  working set > RAM. **First horizontal failure (predicted, unmeasured):**
  the shared graph/evidence state — pipeline stages share one graph and one
  Merkle evidence root per engagement, so naive multi-node sharding breaks
  determinism (byte-identical render is a hard requirement); sharding must
  be *per-engagement*, never within one.

---

## 3. directus-rs — measured + committed

### Query-engine stages (criterion, this session)
`cargo bench -p directus-query --bench stages -- --quick`, tip `0ae9b29`,
this sandbox — `evidence/directus-query-stages-quick.log`. Times are per
full fixture-matrix iteration (criterion point estimates):

| Stage | Time | Note |
|---|---|---|
| qs/parse (matrix) | 99.6 µs | 382 Kelem/s |
| qs/parse deep-`_or` stress | 54.8 µs | |
| params/sanitize_query | 93.9 µs | |
| params/flatten_filter deep-`_or` | 90.8 µs | |
| selection/parse_selection | 374 µs | |
| selection/apply_deep_selection | 398 µs | |
| lower → PG SQL | 898 µs | wide CI (494–1000 µs), contention noise |
| lower → SQLite SQL | 716 µs | |
| lower, permission-merged → PG | 992 µs | |
| lower, permission-merged → SQLite | 801 µs | |
| rowshape 5 / 100 / 1000 rows | 36.8 µs / 754 µs / 18.7 ms | ≈ linear, ~19 µs/row at 1000 |
| **gate/process_ast admin** | **65.8 µs** | |
| **gate/process_ast non-admin** | **45.8 ms** | **≈700× the admin path** |

**Finding (Measured):** the non-admin permission gate is the read
pipeline's dominant CPU cost by two-plus orders of magnitude — 87 elem/s
vs 60.8 Kelem/s for admin. Per-request, an authenticated non-admin read
pays ~46 ms of gate evaluation per matrix-equivalent workload where every
other stage combined is ~3 ms. Optimisation and capacity work should start
at `directus_permissions::gate::process_ast`, not at parsing or lowering.

### E2E served load (repo-native loadgen, this session)
**Attempted, not completed in-session:** `cargo bench -p directus_api
--bench e2e` was run three times; the bench-profile build (fat LTO over
the full api dependency graph incl. dioxus) did not finish linking within
the lane's time budget on this throttled shared VM (two 1,700 s timeouts
consumed by compilation, zero by load). The served-load numbers below are
therefore the repo's **Committed** artifacts, and re-running the e2e bench
on an uncontended machine is OWED (§5) with the exact command. No
in-session e2e number is claimed.

### Committed artifacts (8-core dev workstation, earlier perf wave)
From `crates/api/benches/data/sealed-ceiling-v1.json` + `e2e-plain.json`
(posture: in-process axum, SQLite in-memory, 56 shapes, concurrency 8, 12 s):

| Posture | req/s | p50 | p95 | p99 |
|---|---|---|---|---|
| plain (bench profile) | 4,565 | 1.01 ms | 1.82 ms | 2.49 ms |
| plain (control) | 4,316 | 1.08 ms | 1.92 ms | 2.51 ms |
| + theSix tier seal per payload (ML-KEM-1024+AEAD) | 1,702 | 2.12 ms | 7.61 ms | 11.86 ms |
| + daf-messaging fabric (ML-DSA-87 sign/verify) | 712 | 6.28 ms | 12.68 ms | 18.02 ms |
| release, external driver, 45 s | 26,185 | 0.15 ms | 0.37 ms | 0.75 ms |

RSS under identical 45 s load: Rust API median **13.6 MB** vs Node fork
283.7 MB (Committed). The 4.5k vs 26k req/s spread is posture, not
contradiction: in-process bench-profile harness vs release binary driven
externally — never quote either without its posture.

### Capacity statement — directus-rs
- **Breaking point:** not reached at concurrency 8 in any committed run
  (error onset unmeasured — OWED via the k6 ramp in `k6/directus-items.js`
  or a loadgen concurrency sweep; see §5). First saturated resource in the
  SQLite posture is predictably the **single-writer SQLite lock**
  (`synchronous=FULL` is Leo's chosen default): reads scale, writes
  serialise. On Postgres the wall moves to connection count / writer gate.
- **Concurrent-user ceiling (Modelled, from Committed plain numbers):**
  Little's law, `users = req/s × think-time`. At 4,316 req/s (concurrency-8
  in-process posture) and a typical CMS workload of 1 req / 5 s think time
  per active user → ≈ 21,000 active users per instance for read-heavy
  traffic; at the release posture (26,185 req/s) → ≈ 130,000. These are
  *modelled ceilings from single-posture measurements*, not load-tested
  breaking points. Write-heavy traffic collapses the SQLite ceiling to
  the writer's serial rate — unmeasured, OWED.
- **Vertical first:** 13.6 MB RSS and sub-ms p50 mean one small VM carries
  far more than the DB does; scale the instance until SQLite writer
  serialisation or PG pool saturation binds.
- **Horizontal trigger:** write concurrency beyond one SQLite writer, or
  multi-instance cache/session coherence needs. **First horizontal failure
  (predicted):** SQLite itself — file-local, single-writer; horizontal
  scale *requires* the Postgres posture, and the bounded item-writer gate /
  JWT-recheck short cache (Leo's 2026-12-25 decisions) then define the
  revocation/coherence window across instances.

---

## 4. Load testing (k6)

- k6: **absent** in this sandbox (checked). No service was k6-tested.
- Delivered, production-quality, ready to run:
  - `k6/directus-items.js` — ramp 0→200 VU over 6 min, 90/10 read/write on
    `/items/:collection`, thresholds p95<500 ms, errors<1%. Boot + run
    commands in the file header (scan-target on `127.0.0.1:8057`).
  - `k6/mitred-dashboard.js` — read-path ramp for the dashboard web binary.
- The repo-native directus loadgen (§3) was attempted in-session but its
  bench build did not finish on this throttled VM; served-load evidence
  rests on the repo's Committed artifacts until either the loadgen or the
  k6 ramp is run on an uncontended machine — both **OWED**, not substituted.

## 5. OWED (exact commands)

```bash
# k6 directus ramp-to-break (needs k6 >= 0.49 on the runner)
cd ~/workspace/metis/finish/directus-rs && cargo xtask scan-target --secs 3600
BASE_URL=http://127.0.0.1:8057 TOKEN=<fixture-token> k6 run k6/directus-items.js

# k6 mitred dashboard
cd ~/workspace/metis/mitred && cargo run -p mitred-dashboard --bin mitred-dashboard-web --release
BASE_URL=http://127.0.0.1:<port> k6 run k6/mitred-dashboard.js

# directus e2e served load, in-session re-run (build on uncontended machine first)
cargo bench -p directus_api --bench e2e -- --secs 10 --concurrency 8  --out benches/data/e2e-c8.json
cargo bench -p directus_api --bench e2e -- --secs 10 --concurrency 32 --out benches/data/e2e-c32.json
# directus write-path breaking point (SQLite writer serialisation)
cargo bench -p directus_api --bench e2e -- --secs 12 --concurrency 64 --out benches/data/e2e-c64.json
# (plus a write-only shape matrix — loadgen's 56-shape matrix is read-dominated)

# mitred hypergraph bench — does not exist yet; build a criterion bench over
# mitred-graph::build_graph on the largest committed fixture, then:
cargo bench -p mitred-graph
```

## 6. PQC

- mitred **inherits** theSix (=0.5.0) / theDAF (daf-core/daf-application
  =0.3.1) crypto; per-primitive PQC costs are **Lane A's** measurements —
  not duplicated here.
- mitred-local ML-DSA: **there is nothing to bench.** `mitred-evidence`
  root signing is a trait seam (`signing.rs`): the only signer is
  `NoSigner`, which *refuses* ("ML-DSA-65 signing needs daf-crypto, which
  does not exist yet"); `mitred-dashboard`'s `verify_ml_dsa_signature`
  likewise always refuses. mitred's `Cargo.lock` contains **no** ml-dsa /
  ml-kem crate. Current local PQC cost = 0, because the feature is
  fail-closed, not implemented. (Evidence: `evidence/pqc-inventory.txt`.)
- The priced proxy for what it will cost when wired is directus-rs's
  committed sealed-fabric run (daf-messaging 0.3.4, ML-DSA-87 sign +
  verify-before-open per payload): **6.06× throughput cost** vs plain
  (712 vs 4,316 req/s) — per-payload signing is the expensive posture;
  per-report-root signing (mitred's design: one signature per Merkle root)
  amortises to negligible per-request cost. That distinction is the design
  working as intended.
- directus-rs itself carries ml-dsa 0.1.2 / ml-kem 0.3.4 via daf-crypto
  =0.3.5 / daf-messaging =0.3.4 and thesix =0.6.2 — primitive costs again
  Lane A; the served-path integration cost is the sealed-ceiling table in §3.

## 7. Honest limitations

- All in-session numbers come from a shared ~1.5-vCPU-class VM with other
  lanes running concurrently; treat them as floors with contention noise,
  not hardware characterisation.
- First directus bench attempt died on `/tmp` being a 512 MB tmpfs
  ("No space left on device"); target dir was moved to disk and rerun —
  recorded in `evidence/directus-query-stages-quick.log` history.
- No fuzz targets exist in either repo to run — that absence is a finding,
  not an omission of this lane.
- No k6 numbers exist. Anyone quoting k6 results for these repos from this
  date is quoting the OWED scripts' *future* runs, not this pack.
- directus results are for tip `0ae9b29` on `finish/tempo-2026-12-18`, not
  the brief's union tip `a4db087` / fix branch `654fbf1` (absent locally).
- mitred's hypergraph path, dashboard served load, directus write-path and
  error-onset/breaking points are all unmeasured — listed OWED, not modelled
  into fake precision.
