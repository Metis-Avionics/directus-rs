# Adversarial dogfood register — 2026-12-18 (worker B)

Scope: this local clone only (`finish/tempo-2026-12-18` @ `1ba2c33`),
hermetic in-process fixtures, proof-not-harm. No production, third-party,
or live-oracle contact; the fork checkout is absent in this environment,
so fork-parity claims below are labelled as such and never upgraded.
Candidate ≠ verified: a row is **verified** only where a regression test
failed against the pre-fix code and passes after the fix. The GRC
apply-path register (`crates/api/tests/goldens/grc/findings-apply-path.json`,
10 rows / 7 fixed / 3 residuals) is unchanged by this wave; this register
is its adversarial companion. Machine-readable twin:
`crates/api/tests/goldens/grc/findings-adversarial-dogfood.json`.

## Verified, fixed

### dogfood-ip-access-hardcoded-loopback (high, CWE-291 / CAPEC-151)
The api auth layer hardcoded the client ip to `127.0.0.1` (binary binds
`0.0.0.0`), login context likewise, MCP trusted `x-forwarded-for`
unconditionally, and an empty ip bypassed `ip_access` in both
`fetch_global_access` and `fetch_policies`. A loopback-restricted admin
policy therefore applied to remote callers. Evidence: pre-fix
`ip_access_enforced_against_real_peer_not_headers` got 200 creating a
collection from a remote peer with a spoofed `x-forwarded-for: 127.0.0.1`.
Fix: socket peer via `ConnectInfo` (binary serves with connect info),
unknown peer = empty ip, empty/invalid ip fails closed against restricted
policies, forwarded headers never trusted (no trusted-proxy config in
this rung), shared literal+CIDR matcher in `directus-core::ip` (CIDR
previously failed closed for legitimate callers — now matches the fork's
`ipInNetworks` shape). MCP rate-limit key and auth ip ride the same peer
rule. Regression: `crates/api/tests/adversarial_dogfood.rs`,
`crates/core/src/ip.rs` tests.

### dogfood-search-field-oracle (medium, CWE-862)
`search` OR-matched every searchable schema field, ignoring the caller's
field allowlist: a reader granted `id,title` could substring-oracle an
ungranted `secret` column by row presence. Pre-fix evidence:
`search=post-needle-secret` returned the row. Fix: non-admin search
intersects searchable fields with the permission rows' field union
(admin / `*` / inherit-all rows unrestricted). Fork parity unverified
(no oracle) — this is a deliberate fail-closed divergence if the fork
searches ungranted fields. Regression: adversarial_dogfood
`search_does_not_oracle_ungranted_fields` (granted-field control still
matches).

### dogfood-deep-filter-sort-oracle (medium, CWE-862)
`deep[field][_filter]` / `[_sort]` named child fields outside the field
gate: a reader granted `authors.id,name` could oracle `authors.secret`
via the nested object's presence (pre-fix: 200 with the author present
for the exact secret value). Fix: deep `_filter`, `_sort`, and `_fields`
paths ride `gate_field_map_query` prefixed by the relation field.
Regression: adversarial_dogfood `deep_filter_and_sort_ride_the_field_gate`
(granted deep filter control still serves).

### dogfood-mcp-registry-execute-gate-bypass (medium, CWE-862)
Registry-mode `execute` called DataAccess directly as a fabricated
public loopback identity, skipping the admin/delete/system-prompt gate
stack. Contained today (sole root-exposure tool `schema` is read-only,
DataAccess valves `NotImplemented`) but a live gate-composition flaw the
moment root exposure expands. Fix: caller accountability threaded
through; inner execution rides the same `dispatch_tool` gate stack.
Regression: mcp handler `registry_execute_threads_caller_accountability`.

### dogfood-mcp-token-extraction (low, CWE-287)
MCP `token_of` returned the raw `Authorization` header (Bearer prefix
included, so Bearer auth never verified), did not percent-decode the
query token, and had no RFC 6750 multi-method refusal. Fix: same
semantics as the api auth layer. Fail-closed before; correctness +
ambiguity fix.

### dogfood-ext-host-fs-candidate-traversal (medium, CWE-22)
`check_fs_read` glob-matched the candidate path only: pattern `acme/**`
matched `acme/../../etc/passwd`. No production fs consumer exists yet —
library-boundary flaw. Fix: candidate must be namespace-relative (no
absolute/backslash/NUL/empty/`.`/`..` segments) before glob matching;
write rides the same check. Regression: capability
`fs_candidate_traversal_refuses_under_any_pattern`.

### dogfood-ext-host-glob-exponential (low, CWE-1333)
Recursive split-trying glob matcher was exponential on `*a*a*…b` against
long non-matching candidates (extension-controlled on either side).
Fix: iterative greedy-star matcher, O(pattern × candidate).
Regression: scope `glob_matcher_is_not_exponential`.

### dogfood-bridge-env-seed-bypass (medium, CWE-862)
`BoundBridgeExecutor` seeded `$env` from the injected context wholesale:
an extension granted only `transform` could template `{{ $env.KEY }}`
and read env it was never granted via `env:read`. Fix: `$env` filtered
through the extension's `env:read` grant + key rows before seeding (no
grant = empty env). Regression: bound_executor
`bridge_env_seed_rides_the_env_read_grant` (granted-key control reads,
ungranted key does not).

### dogfood-bridge-request-egress-composition (medium, CWE-918)
Bridge `request` op row alone granted network egress with no
`network:fetch` url/method scope. Fix: `request` additionally rides
`check_network_fetch` against the **templated** options, so
`{{ $trigger.url }}` cannot smuggle an out-of-scope URL. Regression:
bound_executor `bridge_request_rides_network_fetch`.
**Superseded/closed 2026-12-18 by recommendation D** (Leo's decision,
deny-by-default sub-scopes per effect class, branch
`outstanding/ops-bridge-d-2026-12-18`): bare `network:fetch` now
grants no destination (rows mandatory); `mail` recipient/template/
fromName/replyTo/rate rows, `trigger` target rows, `notification`
recipient + permissions pinning, `sleep`→`time` conjunction, valved
op rows refused at parse and at the gate, overlay bare rows clear
defaults refinements. Regression: `tests/bridge_subscopes.rs`
abuse-case battery. Closures: redirect-hop re-assertion is the
(unbound) transport contract's duty; bridge `log` parity conjunction
applies when the binder supplies the sandbox scope (api rung must
bind it).

### dogfood-qs-bracket-depth (low, CWE-674)
`parse_qs` recursed per bracket segment with no cap — stack-exhaustion
shape via `a[a][a]…`. Fix: 32-segment cap; over-deep keys collapse to a
literal top-level key no parameter reader recognises. Regression: qs
`over_deep_bracket_nesting_collapses_to_a_literal_key` +
legitimate-shape control.

### dogfood-jwt-padding-malleability (low, CWE-347)
Base64url decode broke on the first `=`, so `<token>=garbage` verified —
same claims/signature, many spellings. Fix: canonical unpadded
base64url only. Regression: jwt `padding_malleability_is_invalid_token`.

## Refuted on current code

- **Privilege-escalation GRC candidate** (`grc2-create-gate-read-action-403-parity`):
  read-only principal POSTing itself a create permission row → 403, no
  row lands (adversarial_dogfood
  `read_only_principal_cannot_mint_itself_a_permission_row`, plus CO-E/CO-G
  and the paired capture). Historical pre-fix claim stays
  **Inconclusive (MissingCapture{Port})** — unchanged.
- Wildcard/alias field-gate bypass, root filter/sort/aggregate/group
  gate bypass, system-collection items access: gate-checked on
  inspection + existing batteries; no bypass found.
- Delegated create-on-`directus_permissions` self-grant and batch
  chaining: authority-equivalent delegation, not a bypass (the grant
  itself is the authority). Batch partial persistence on later-row
  failure is real but integrity-only — residual below.
- ext-host loader traversal/symlink escape, capability default-deny,
  `ask` headless, manifest pinning: sound on inspection + existing
  batteries.
- Auth: empty-secret, alg confusion, tampered payload, expiry/nbf,
  static-token status gate, TFA fail-closed: sound / already gated.

## Residuals and closures (not fixed here)

- **ext-host resource caps unenforced**: `ResourceCaps` (100 MB /
  1000 ms) is stored, not wired to V8 heap limits or a watchdog
  termination; a synchronous JS loop cannot be preempted by the Tokio
  timeout. Host feature is default-off and ext-host is not mounted in
  the api binary. Closure: do not mount for untrusted extensions until
  caps are enforced and proven. (deno_core not vendored in this
  environment, so no blind engine change was made.)
- **Permissions/policies batch atomicity**: rows insert sequentially;
  a later-row failure leaves earlier rows persisted (collections batch
  is transactional). Integrity residual; pre-gating + single-transaction
  refactor is the named fix shape.
- **Refresh rotation race**: concurrent refreshes with one token can
  both mint; only one successor persists. Attacker needs the token
  first. Fork-parity unverified.
- **JWT identity staleness**: non-session access JWTs trust signed
  role claims until `exp` (documented in auth module; short TTL is the
  bound). Static tokens do check status.
- **`$accountability` bridge visibility**: seeded keyed data includes
  caller accountability by fork design; retained and named here rather
  than silently stripped.
- **MCP placeholder DataAccess / agents NoopAgent valve**: no live
  data surface to attack; gate fixes above are pre-wiring hardening.
- **Live fork oracle**: absent; no fork-parity byte claims made for
  any fix above. Search/deep/ip fixes are fail-closed divergences if
  the fork behaves otherwise — Leo's call to reconcile against the
  fork when it is reachable.

## Dependency advisory closure — lru / chrono / paste (worker E)

Intel: `lru 0.16.4` RUSTSEC-2026-0253 (unsound, `LruCache::pop()` not
panic-safe: a stored key whose `Drop` panics during `pop()` skips
`detach()`, leaving dangling list pointers a later eviction dereferences —
CWE-416/415; fixed `lru >= 0.18.2`), plus unmaintained `chrono 0.4.46`
(RUSTSEC-2026-0543) and `paste 1.0.15` (RUSTSEC-2024-0436).
`cargo audit --no-yanked` over the lock (712 crates): exactly these three
warnings, no vulnerabilities. `cargo deny check advisories` failed on all
three before this closure.

### Reachability verdict: linked by default, never driven

- **Link path (default build)**: `directus_api` default features
  `["console", "mcp"]` → `directus-web` → `dioxus =0.7.10`
  (`server`+`fullstack` features) → `dioxus-server 0.7.10` → `lru 0.16.4`
  and `chrono 0.4.46`, both non-optional deps of dioxus-server (no feature
  gates them). `cargo tree -i lru@0.16.4` / `-i chrono@0.4.46` confirm the
  single chain. API-only posture `--no-default-features` removes dioxus,
  lru and chrono from the tree entirely (verified by `cargo tree`).
- **The only `LruCache` in the tree** is dioxus-server's ISRG
  `InMemoryCache` (`src/isrg/memory_cache.rs`):
  `LruCache<String, (DateTime<Utc>, Vec<u8>), BuildHasherDefault<FxHasher>>`.
  Its `pop()` sites are `invalidate(route)` and the expiry pop in
  `try_get_or_insert`. It is constructed only via
  `IncrementalRendererConfig::build()`, reached only when
  `ServeConfig.incremental` is `Some`.
- **Our sole config construction** is `ServeConfig::new()` in
  `crates/web/src/router.rs::router()` (both the
  `serve_dioxus_application` and `serve_api_application` branches), which
  sets `incremental: None`. No `.incremental(` call or
  `IncrementalRendererConfig` exists anywhere in this repo, so
  `SsrRendererPool` holds `incremental_cache: None` and the cache —
  including both `pop()` sites — is never constructed or driven, on any
  route, authenticated or not. The console merge itself is unauthenticated
  (`/console` nest), but there is no request shape that enables ISRG; it
  is a compile-time config choice, not input.
- **Precondition impossible even if ISRG were enabled**: the advisory
  needs a key type whose `Drop` can panic, plus `catch_unwind` reuse of
  the poisoned cache. The instantiation's key is `String` (value
  `(DateTime<Utc>, Vec<u8>)`) — drops are deallocation/trivial and cannot
  panic; route strings influence key *contents*, never the key *type*.
  No `catch_unwind` exists in this repo or in dioxus-server.
- **chrono** is used only inside dioxus-server's ISRG modules
  (`freshness`/`fs_cache`/`memory_cache`/`mod`) — the same disabled path;
  this workspace has no direct chrono use. **paste** is a proc-macro via
  `v8 → deno_core` behind ext-host's default-off `host` feature (not
  mounted in the api binary): build-time only, absent from the shipped
  binary at runtime. Both are unmaintained with no fixed upgrade.

### Why no dependency fix (evidence, not churn)

- dioxus-server 0.7.10 requires `lru = "0.16.0"` (`>=0.16.0, <0.17.0`);
  the lock already resolves 0.16.4 and the fixed `>=0.18.2` is outside
  the requirement — `cargo update -p lru` cannot cross it.
- dioxus 0.7.11 is a CLI-only patch (the rest of Dioxus stays 0.7.10);
  the 0.8 line is alpha and deliberately deferred by the signed-off
  `=0.7.10` pin. No compatible dioxus update removes the advisory.
- `[patch.crates-io] lru = "=0.18.5"` was probed in a scratch crate:
  cargo rejects it ("patch … points to the same source"). A git/path
  patch would mean vendoring/forking lru, violating `deny.toml` sources
  (`unknown-git = "deny"`, Metis-org only) — disproportionate for
  unreachable code. A direct `lru =0.18.x` dep would not replace the
  transitive 0.16.4.
- Feature surgery: lru/chrono are non-optional in dioxus-server;
  dropping dioxus `server`/`fullstack` deletes the console. Flipping
  `console` default-off is a posture change (Leo's call) that breaks the
  dev-posture contract for zero reachable-risk reduction.

### Closure and mitigation (landed)

- `deny.toml` `[advisories] ignore`: the three IDs, each with the
  reachability reason and its removal condition (dioxus pin move /
  ISRG enablement / deno_core-v8 move). Gate goes green by documented
  decision, not by silence; a *new* advisory still fails it.
- Guardrail test `incremental_renderer_stays_disabled_rustsec_2026_0253`
  (`crates/web/src/router.rs`): production half of the module must keep
  `ServeConfig::new()` and contain no ISRG enablement — enabling the
  cache now requires deleting a named test and re-auditing.
- Production mitigations already available, unchanged: API-only builds
  (`--no-default-features`) exclude the whole chain; serving the console
  from a separate host (docs/TRACK_C.md §9) keeps it out of the API
  process. Revisit trigger: any dioxus pin change re-runs
  `cargo audit` + `cargo deny check advisories` and drops stale ignores.
