# Unhappy-path audit — directus-rs (2026-12-19)

Programme rule (Leo, 2026-12-19): always walk the unhappy path — loom,
negative, fuzz, proptest, soak, contract. Audit standard: a discipline
counts only where a **named test exists AND executes in a gate**
(`cargo xtask ci` full scope unless named otherwise). Unexecuted =
gap, however good the test. Honest zeros below.

Base: `outstanding/ops-bridge-d-2026-12-18` (`bac809d`). Branch:
`unhappy-path/directus-rs-2026-12-19`. Local only; nothing pushed,
merged, or published.

## Matrix — before / after

| Discipline | Before (evidence) | Gap | After |
|---|---|---|---|
| Loom | xtest model compile-only in `xtask ci` (slot `loom-compile` = `cargo check -p directus-xtest`); ran only via `ci --loom`/GH CI second full-gate run. ext-host `loom_model` + flows `loom_model`: crate-local compile rows, **never executed, not even compiled by the gate**. Flows model had no test at all (compile assertions only). | 2 of 3 models unexecuted anywhere; 1 compile-only locally | Gate slot 6 renamed `loom`, **executes all three models** (`xtask LOOM_MODELS`, pinned by `loom_leg_executes_every_workspace_model`): xtest `shadow_report_order_is_completion_order_independent` + `concurrent_register_access_never_yields_lost_entries`, ext-host `registration_is_total_and_unique_under_contention`, flows new `loom_model_executor_surface_is_movable_and_shareable`. `--loom` = compatibility no-op; GH CI second full-gate run removed. |
| Negative / fail-closed | Strong and executed: ext-host default-DENY (`every_capability_is_refused_without_a_grant`, `the_default_deny_set_refuses_every_op`), `ops:bridge` sub-scopes (`tests/bridge_subscopes.rs`, recommendation D), capability seams (`fs_candidate_traversal_refuses_under_any_pattern`, loader hash/traversal refusals), `ip_access` (`ip_access_enforced_against_real_peer_not_headers`, `unknown_peer_and_bad_entries_fail_closed`), MCP auth/gates, permissions gate fixture. **But** `auth_login` battery (32 tests: tampered/expired tokens, refresh-after-logout, TFA/provider closures, empty-SECRET refusal) sat behind `loom-tests` — compiled empty by the gate, executed nowhere in CI (CONFORMANCE §5c.1). | auth negative battery unexecuted in gate | See closures: auth_login remains feature-scoped (heavy argon2/sqlite battery; ungating is a gate-cost decision for Leo) — named exact command below. JWT/ip boundaries gained executed fuzz properties (next rows) so the gate now carries auth-boundary unhappy evidence on every run. |
| Fuzz (bounded) | Zero coverage-guided fuzz targets (no cargo-fuzz/libfuzzer — honest zero, see adopt-vs-build). Fuzz-lite proptest existed for ext-host policy/resolver/loader + flows template/exec. **Zero** for JWT parsing, glob matcher, `ip_access`; qs/filter proptest existed but **gated behind `loom-tests`, unexecuted in gate**. | JWT, glob, ip, qs/filter | New executed batteries: `crates/auth/tests/jwt_fuzz.rs` (arbitrary text, 3-segment soup, wrong-secret, exhaustive signature mutation incl. trailing-bit malleability, alg confusion), `crates/ext-host/tests/glob_fuzz.rs` (naive-oracle agreement, literal-only-itself, unicode totality, pathological stars at scale), `crates/core/tests/ip_fuzz.rs` (unknown-peer, literal, CIDR mask arithmetic, overlong prefix/cross-family). `query_props` **ungated** + sort totality/idempotence + over-deep bracket collapse. Template parsing already executed (`flows/tests/option_proptest.rs: rendering_is_total`). |
| Proptest | Executed: ext-host policy/resolver/loader, flows exec/option, schema interchange mutation, xtest property. Unexecuted: query qs/filter (above). | query | Query battery now executes in `cargo test --workspace`; auth/core/glob properties added (above). |
| Soak | Live-reference soak (`xtest/tests/soak.rs`, `cargo xtask soak`) env-gated, default OFF — **zero soak evidence in any gate run**; only a pure-logic floor assertion executed. | in-gate soak = 0 | `in_gate_soak_replays_normalize_and_diff_without_drift`: 500 hermetic replays of normalize+diff on every gate run. Live soak unchanged (still env-gated, still the real drift check against a reference). |
| Contract / golden | Strong and executed: xtest contract (living.toml machine-check, goldens vs matrix), ext-host/flows/mcp/web/schema CONTRACT.toml batteries, 51 golden JSON files, GRC pack snapshot byte-freeze, schema interchange golden. Dialect replay goldens (pg/mysql/mssql/cockroach/oracle) feature-gated — need live DBs, correctly out of the hermetic gate. | none in hermetic scope | Gate list in living.toml/xtest contract updated to the renamed `loom` slot so the contract pins the new wiring. |

## Defect found by the new battery

JWT base64url **trailing-bit malleability**: the decoder accepted
non-canonical final-character spellings that decode to the same
signature bytes (the padding arm was closed 2026-12-18; trailing bits
were not). `every_signature_mutation_refuses_including_trailing_bits`
failed pre-fix; decoder now requires canonical form (re-encode ==
input). Fail-closed divergence from Node `jsonwebtoken` (which accepts
malleable spellings), same posture as the padding closure: fork-minted
tokens are canonical, so no legitimate token is refused.

## Adopt-vs-build (new dev-deps)

- `proptest` added as dev-dep to `directus-auth` and `directus-core`:
  **adopt existing** — already workspace-pinned `=1.12.0` and used by
  five crates; no new version enters the tree (lockfile gains only the
  two dev-dep edges).
- Coverage-guided fuzzing (cargo-fuzz/libfuzzer/bolero): **not adopted**.
  Nightly toolchain + new deps + corpus infrastructure for parsers whose
  grammars are small enough for bounded proptest properties with exact
  oracles (glob) / impossibility invariants (JWT HMAC). Revisit if a
  parser grows a stateful grammar (e.g. a full SQL/filter compiler).
- Loom/soak: existing harnesses wired in, nothing new built.

## Closures / remaining gaps (named, not papered)

1. `auth_login` (32) + `shadow_selftest` + `cross_boot` + dialect
   replays remain `loom-tests`-gated, executed only by named commands,
   e.g. `cargo test -p directus-api --features loom-tests --test
   auth_login`. Ungating = gate-cost decision (argon2 + sqlite per
   test); Leo's call. CONFORMANCE §5c.1 stands for these.
2. Coverage-guided fuzz: zero, by recorded decision above.
3. Live-reference soak: zero in gate by design (shared machine load);
   in-gate floor is a determinism check, not a substitute.
4. Flows loom: no shared-state hot path exists in v1, so the executed
   test pins movable-ownership posture, not a scheduling model. A real
   model is owed the day a shared pool lands (module docs say so).

## Verification (scoped, exact commands)

- `cargo test -p directus-auth --test jwt_fuzz` — 5 passed (crate-test
  scope). Pre-fix: `every_signature_mutation_refuses_including_trailing_bits`
  FAILED (`A->B` final-char mutation verified); post-fix 5/5.
- `cargo test -p directus-core --test ip_fuzz` — 5 passed.
- `cargo test -p directus-query --test query_props` — 5 passed (now
  ungated; ungating also exposed 4 pre-existing clippy lints in the file,
  fixed — the battery had never been clippy-checked either).
- `cargo test -p directus-ext-host --test glob_fuzz` — 4 passed.
- `cargo test -p xtask` — 53 passed (incl. `loom_leg_executes_every_workspace_model`).
- `cargo xtask loom` — xtest 2/2, ext-host 1/1, flows 1/1 executed.
- `cargo xtask ci` (full nine-step gate) — fmt-check ✓, clippy
  `--workspace --all-targets -D warnings` ✓, test slot
  `cargo test --workspace` **707 passed / 0 failed / 2 ignored**
  (workspace scope; 686 at base `bac809d`, +21 = jwt 5 + ip 5 + glob 4 +
  query 5 + soak 1 + xtask loom-pin 1), doc ✓ (one pre-existing private
  intra-doc link at base fixed), deny ✗ **online only**: advisory-DB
  fetch unreachable from this sandbox (same failure recorded
  2026-12-18); `cargo deny check --disable-fetch all` ✓ against the
  local DB (advisories/bans/licenses/sources ok). Remaining slots run
  individually because deny fail-fasts the gate: loom ✓ (above),
  contract 10/10 ✓, lint-rayon ✓, policy ✓. So: every gate slot green
  except deny's network fetch, which is environmental, not a finding.
