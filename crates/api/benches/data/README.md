# benches/data — perf-wave artifacts (committed evidence, never regenerated silently)

Every file here is a COMMITTED RUN ARTIFACT: numbers recorded by the perf-wave
bench harnesses with the exact posture recorded in the JSON itself
(`mode`, `concurrency`, `duration_secs`, `matrix`). They are re-recorded by
re-running the named bench (the run commands are in living.toml
[[domains.performance]] `enforcement` rows + this file's per-artifact notes) —
a stale artifact paired with a changed engine is a review failure, not a fact.

## Per-artifact posture

### e2e-plain.json
`cargo bench -p directus_api --bench e2e -- --secs 12 --concurrency 8 --out
benches/data/e2e-plain.json` (cargo runs harness=false bench binaries with the
PACKAGE dir as cwd — paths in --out are relative to crates/api) — the plain, shipped router served
in-process (default features, console ON) on an ephemeral socket, driven by the
raw-hyper 56-shape load driver (`../benches/loadgen.rs`). sqlite in-memory,
shadow-selftest seed. This is the HEADLINE req/s figure for the read rung.

### e2e-sealed.json (+ e2e-sealed-fabric.json when recorded)
`cargo run --release -- --mode sealed --secs 12 --concurrency 8 --out
../data/e2e-sealed.json` from `crates/api/benches-sealed/`. IDENTICAL shapes,
concurrency, duration, boot module, and load driver as the plain run — the
ONLY difference is the sealing middleware: every response payload takes the
theSealedEntry round-trip ON the serve path.
* `--mode sealed` — thesix 0.6.1 tier posture: `Keyring::seal_self` (ML-KEM-1024
  → KDF → AEAD) → `Keyring::open` (authenticate-then-decrypt) = the cache-tier
  seal/verify-before-serve step the SEAL EVERY TIER record row names.
* `--mode sealed-fabric` — daf-messaging 0.3.4 fabric posture ON TOP:
  `SecureMessaging::send` (seal + ML-DSA-87 signature over the sealed canonical
  bytes) → `receive` (verify-before-open → open). This is the strict upper
  bound: ML-DSA-87 sign/verify dominates the delta.
The plain-vs-sealed DELTA in these paired runs IS the all-tiers sealing cost
made real — read it without spin.

### node-rss-baseline.json / rust-rss-baseline.json
`cargo bench -p directus_api --bench rss_capture -- --port 8066 --secs 45
--label node --token <fork-issued admin token> --out crates/api/benches/data/
node-rss-baseline.json` (same shape for the Rust release process on :8067,
`--label rust`). Target-agnostic sampler over `/proc/<pid>/status` (VmRSS,
VmHWM, Threads) at fixed intervals while the SAME 56-shape driver runs at the
same bounded concurrency. Node boot per the reference clone's
docs/PARITY_HARNESS.md runbook (fork /home/mint/directus, sqlite profile,
PORT=8066 — :8055 program + :8060 capture instances are owned elsewhere);
Rust side boots the release build against the same seeded sqlite clone.

### sealed-ceiling-v1.json
The comparison rollup the perf domain reports from: plain vs sealed req/s +
latency percentiles (p50/p95/p99/max) under identical shapes, plus the RSS
comparison table (Node vs Rust under identical load). Assembled by hand from
the committed run artifacts above — the component JSONs stay the source of
truth.

## Machine notes

Stage battery (criterion) numbers live in criterion's own target output
(`cargo bench -p directus-query --bench stages`); this directory holds the
E2E/RSS artifacts whose COMPARISON is the record. The stage battery's numbers
are quoted in docs/SESSION_NOTES.md with the build profile they were measured
under.
