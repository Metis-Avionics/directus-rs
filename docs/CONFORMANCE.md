# CONFORMANCE.md — what "correct" means in directus-rs

Status: living contract (M0 scaffold + M1 items-read + M4 auth-login evidence; §5a synced to source 2026-12-18, lane C) · Oracle: Node fork `/home/mint/directus` · Fork reference commit:
`68857f7` ("Exclude deleted fields from export field defaults (#28601)")

Behavioral parity is judged **only** against the Node fork. Upstream `directus/directus`
differences are out of band. Any conformance decision cites the fork file it mirrors.

## 1. Already pinned at M0 (unit-tested)

| Wire contract | Source (fork) | Rust |
|---|---|---|
| Exception taxonomy: 41 classes → `{code, status, message}` | `packages/errors/src/codes.ts` + `errors/*.ts` | `crates/core/src/error.rs` (table-tested) |
| Failure envelope `{ errors: [{ message, extensions: { …, code } }] }` with `code` inserted **last** | `api/src/middleware/errors/error-handler.ts` | `crates/core/src/envelope.rs` (`serde_json` `preserve_order`) |
| Batch status rule: first status wins, disagreement → 500 | `error-handler.ts` | `DirectusError::response_status` |
| `MethodNotAllowedError` → `Allow: "GET, POST"` header | `error-handler.ts` | `crates/api/src/http.rs` |
| `/server/ping` → body `pong`, `Content-Type: text/html; charset=utf-8` | `api/src/app.ts` | `crates/api/src/server.rs` (oneshot-test) |
| `/server/info` → `{ data: { project: … } }` + `Cache-Control: no-cache`, `Vary: Origin, Cache-Control` | `api/src/controllers/server.ts`, `api/src/middleware/respond.ts` | `crates/api/src/server.rs` (oneshot-test) |
| Unknown route → 404 `ROUTE_NOT_FOUND` `Route {path} doesn't exist.` | `error-handler.ts` + fallback | `crates/api/src/server.rs` |
| `ms()` humanized durations (short + long forms) | `packages/errors/src/errors/hit-rate-limit.ts`, `timeout.ts` | `crates/core/src/error.rs` (`fmt_ms_short/long`) |
| `Date.toJSON` ISO rendering (`reset` extension) | Node `Date.toJSON` | `crates/core/src/error.rs` (`iso8601_from_unix_ms`) |

**NotImplemented is NOT on this list.** It is the migration valve (501, `NOT_IMPLEMENTED`)
and must never reach clients while the Node rung is reachable — the router degrades
ladder exhaustion to `SERVICE_UNAVAILABLE`. See `crates/router` module docs.

## 2. Blackbox suite (design)

The fork is driven as an oracle over HTTP. The suite (built on `testkit`):

1. **Fixture provisioning** — start the fork against a seeded schema (fixed fixture:
   two collections with relations, a public role, one admin user; seed SQL kept in
   `testkit/fixtures/` from M1).
2. **Request replay** — for each golden request, issue the same request to the fork
   **and** to the Rust candidate; compare status, response headers, and body bytes.
3. **Decision rule** — byte-exact bodies are the target. Accepted normalizations
   (recorded per golden capture, never guessed): timestamps measured at request time.
4. **Failure report** — a diff artifact (request, expected, actual) per violation,
   checked into `/goldens/scratch` during triage, promoted to fixtures when fixed.

`testkit::FaultInjector` is the fault vocabulary for driving the fork/candidate into
unavailable/slow/corrupt states so the error paths (503, 408, envelope decode failures)
are covered, not just the happy paths.

## 3. Shadow-diff harness (M1/M2 runtime design)

In production-shaped environments the two rungs run **in parallel**:

```
client → router ──┬─ native rung (candidate)
                  └─ node rung (oracle), sampled
```

* A sampling policy (percentage per route, always-on for new routes) forks the request:
  the canonical response goes back from the deciding rung; the shadow copy's response
  is recorded, never served.
* Diff record: request identity (method, path, normalized query, accountability id),
  status delta, header set delta, canonicalized body delta.
* Violations increment the route's nonconformance counter — the Governor uses it to
  demote a route (native → proxy) until the suite is green again.
* Body canonicalization for logging only: JSON key order is *not* normalized —
  key order is part of the parity we hold byte-exact (hence `preserve_order`).

## 4. Golden capture plan

| Batch | Endpoints | Notes |
|---|---|---|
| 0 (M0, done in-repo as unit tests) | `/server/ping`, `/server/info`, unknown-route 404, taxonomy wire matrix | `crates/*` unit tests |
| 1 (M1) | `/items/{collection}` GET with query matrix: fields (plain/alias/nested), filter operators, sort, limit/offset/page, aggregate counts | per-dialect (pg first), fork as oracle |
| 2 (M1) | Errors matrix: fire all 41 taxonomy classes + valve exhaustion → 503 | golden byte captures |
| 3 (M2) | Cache-header behaviors, invalidation windows | generation rebind vs fork's delete-invalidate |
| 4 (M4) | `/auth/*`, writes, assets, websocket frames, GraphQL | sequential with milestone code; websocket/subscription frames differential-captured 2026-12-25 (donkey wave A pack) |

Capture checklist (fork-verify before M1 implementation):
- [ ] `ms()` rounding edge cases (exact fork `ms` library version pinned in
      `package.json`) vs `fmt_ms_short/long`
- [ ] `/server/info` value defaults (settings table seeds) for golden capture
- [x] sort direction/null-placement suffix spellings: fork `apply-sort` accepts
      plain `-field` strings only in the M1 captured shapes; `:asc/:desc`
      suffixes NOT exercised by the capture matrix (verify at their feature)
- [ ] mssql/oracle placeholder rendering in captured generated SQL (M2+ rungs)
- [x] filter operator set captured live against the fork: the full scalar family
      (_eq/_neq/_gt/_gte/_lt/_lte/_in/_nin/_between/_nbetween/_null/_nnull/
      _empty/_nempty/_contains/_ncontains/_icontains/_starts_with/…), plus the
      relational m2o path filter — all byte-matched by the shadow selftest

## 5. M1 items-read self-evidence (shadow_selftest)

`crates/api/tests/shadow_selftest.rs` replays the canonical request matrix
(56 captures from the live fork on :8061, fixture parity-seed.py shape) against
the Rust api in-process: status+body byte-match with ONE normalization —
dev-mode `extensions.stack` stripped (the fork captures run `pnpm dev`; the Rust
binary emits the production envelope both sides). Goldens:
`crates/api/tests/goldens/matrix.json` (re-record with `RS_WRITE_GOLDENS=1`).
The aggregate crash quirk is MODE-FLAGGED per the 2026-12-15 orchestrator
directive: `ReplicateForkBytes` (default) vs `CorrectAggregate` behind
`parity.crash_replication`; both asserted per fixture with the mode named
(`expect: crash-bytes | correct-aggregate`). Soak: `RS_SOAK=1` battery asserts
identical output hashes across 25 passes.

## 5a. M4 auth-login self-evidence (auth_login battery + crates/auth login)

`POST /auth/login` · `/auth/refresh` · `/auth/logout` landed natively
(crates/api/src/auth + crates/auth/src/login, 2026-12-15; fail-closed slice
2026-12-18). Wire shapes pinned by the battery
(`crates/api/tests/auth_login.rs`, **32 tests** at the 2026-12-18 sync —
hermetic sqlite bootstrapped from the selftest fixture identity + the REAL
reference-DB argon2 hash) and fork citations live in the module docs.
**Scope warning (exact):** the battery is `#![cfg(feature = "loom-tests")]`
— it runs only under
`cargo test -p directus_api --features loom-tests --test auth_login`.
The `cargo xtask ci` test slot is plain `cargo test --workspace` (no
features) and the loom slot executes only the loom models, so the
gate does **not** execute this battery (nor `shadow_selftest`, same gate);
see §5c. Any "auth green" claim must name the loom-gated command.

* login success: `{data: {expires, refresh_token, access_token}}` — fork
  key order (`local.ts:98-103`); `expires` = TTL ms (15m dev → 900000);
  JWT claim order `{id, role, app_access, admin_access, [, session], iat,
  exp, iss}` (jsonwebtoken@9.0.3 verified live); refresh token = `nanoid(64)`
  over nanoid@5.1.16's `useandom-…` alphabet; sessions row = integer-ms
  expires (reference dev DB `typeof='integer'`);
* wrong credentials / unknown email / inactive user → **401**
  `{"errors":[{"message":"Invalid user credentials.","extensions":{"code":"INVALID_CREDENTIALS"}}]}`
  — fork `packages/errors invalid-credentials.ts` pins status **401** (the
  M4 task brief's "400" guess is not the fork source; the Track C e2e
  scenario pins 401 too);
* validation → 400 `Invalid payload. <joi reason>` with the `reason`
  extension BEFORE `code` (error-handler spread, `error-handler.ts:74-78`);
  joi messages captured live from the fork's joi@18.3.1 (the TLD-gated
  email semantics mean `e2e-runner@example.invalid` → INVALID_PAYLOAD on
  the fork too — Track C's scenario email needs `.com` to reach the
  INVALID_CREDENTIALS row);
* refresh: stateless token-swap + expiry bump; session mode rides
  `SESSION_REFRESH_GRACE_PERIOD` (10s default) with the
  `next_token` pointer + insert-copy walk (fork `updateStatefulSession`);
* logout: **204 EMPTY body** (fork respond 204 posture — the task brief's
  "returns the fork's `id` field if mode=json" does not match the fork
  source; `auth.ts:155-193` sets no payload), LOGOUT activity row, silent
  success on unknown tokens;
* cookies: `name=value; Max-Age=<sec>; Path=/; Expires=<RFC1123
  now+maxAge>; HttpOnly; SameSite=Lax` — live-captured from the fork's
  express@4 (v4 clearCookie KEEPS the options' Max-Age/Expires);
* limiter: `directus_settings.auth_login_attempts` (fork install default
  25) → in-process TokenBucket (the daf-resilience seam is documented in
  `LoginAttemptsLimiter`); the exhaustion semantics reproduce the fork's
  quirk — the suspending attempt CONTINUES (`provider.login` runs before
  any status re-check), so a correct password on that attempt still returns
  tokens, and the USER_SUSPENDED taxonomy rides refresh only;
  **superseded 2026-12-25 by the defensive auth rung** (below): the
  fork's attacker-triggerable account suspension is no longer
  reproduced — failures throttle per (ip, account) + per-ip,
  checked before Argon2, and the account is never suspended by
  login failures. This is a deliberate, recorded divergence from
  fork parity (lockout DoS), not a parity claim;

Fail-closed closures landed 2026-12-18 (source: `crates/api/src/auth/mod.rs`
module docs, `crates/auth/src/{login,jwt}.rs`; each with a named battery
test): empty `SECRET` refuses login/refresh with 503
`SERVICE_UNAVAILABLE` before any credential check or session-row mutation
(`empty_secret_refuses_login_and_refresh_without_side_effects` — no fork
bytes exist for this arm, the fork refuses to boot without `SECRET`); JWT
verify requires a numeric `exp` (`tampered_and_expired_access_tokens_refuse_on_items`
+ `crates/auth` jwt tests); `directus_auth::hash_password` mints fork-PHC
argon2id hashes for seeding (`hash_password_mints_the_fork_phc_shape_and_roundtrips`,
`crates/auth` login tests) and refuses empty passwords; OAuth/external
providers unrouted (`ROUTE_NOT_FOUND` fallback;
`non_default_provider_refuses_local_login`); logout deletes the session row
(refresh + session-claim JWT die immediately; a session-claim-less access
JWT stays valid until `exp`, fork-identical); refresh tokens rest verbatim
in `directus_sessions.token` (fork oracle shape — recorded residual, not a
claim of at-rest hashing); static user tokens do not expire (fork
semantics). Authenticated scanning now rides this login path — the
scan-target fixture token was replaced 2026-12-18 (docs/SECURITY_SCANNING.md §3).

Seams (loud, named): license-lock branch (unreachable until the
license milestone), revisions row on suspension (revisions
milestone), non-admin fallback message on malformed JSON
(500 `INTERNAL_SERVER_ERROR` bytes are fork-exact; the admin-branched
verbatim parser text is engine-native).

Defensive auth rung (2026-12-25, Leo-authorised, local; deliberate
fail-closed divergences from fork parity, each unit-tested in
`crates/auth` / `crates/api` lib scope): `enforce_tfa` honoured at
login/refresh/verify (unenrolled → `INVALID_OTP` refuse, static
tokens refuse outright, claim minted when enforced; TOTP verify is
real RFC 6238 with replay refusal — enrolment surface still
absent); login throttle per (ip, account) + per-ip with bounded
Argon2 concurrency and no suspension (above); password/email
change requires current-password proof (self-service) and revokes
session rows + pre-change access JWTs (in-process registry —
restart/multi-instance limit recorded) + static token;
share claims recheck the share row/date window every request and
never carry admin/app; identity-cache invalidation on every
identity-affecting write; weak `SECRET` (empty/<32 chars/known
default/low diversity) refuses boot in `AppState::from_env`;
static tokens stored SHA-256-hashed with a labelled
legacy-plaintext migration-compat read that upgrades on first
use. Refresh tokens still rest verbatim (residual above).

## 5b. Environment

Golden captures run with the fork pinned at its reference commit, a single postgres
13 container, and `TZ=UTC`. Capture artifacts are committed only after review
(`git add goldens/…`), never as scratch.

## 5c. Remaining docs/source disagreements (explicit, 2026-12-18 sync)

Recorded, not papered — each is either a gate-scope gap or an unverified
claim, with the exact surface that would close it:

1. **Gate does not run the loom-gated batteries.** `auth_login` (32),
   `shadow_selftest`, the dialect replay batteries and `crates/auth`
   `cross_boot` sit behind `loom-tests`; `cargo xtask ci`'s test slot
   (`cargo test --workspace`, no features) compiles them empty and no CI
   workflow enables the feature. Their evidence is real only when run by
   the named feature-scoped commands. Closing this means a gate change
   (feature-scoped test slot) with its contract pins — a program decision,
   not a docs edit.
2. **§1 table scope.** The M0-pinned rows are unit-tested as stated, but
   the table does not cover the M1/M4 surfaces (§5/§5a carry those); do
   not read §1 as the whole pinned surface.
3. **Capture checklist (§4) open items stay open**: `ms()` rounding edges,
   `/server/info` seed defaults, mssql/oracle placeholder rendering —
   unchecked means unverified against the fork, not assumed.
4. **Fork reference commit** `68857f7` (header) vs later capture waves
   citing other fork heads in SESSION_NOTES (e.g. GRC-2 `4302fe6ea`):
   captures are pinned to the head that produced them; this file's header
   is the M0/M1 reference, not a claim every golden came from it.
5. **§2/§3 are design, §6 is landed.** The blackbox/shadow-diff prose
   predates the xtest harness; where they differ, §6 + the harness source
   are the truth and §2/§3 are the intent they were built from.

## 6. Conformance harness (`crates/xtest`, W2)

The harness that proves everything in §2–§4 lives in `crates/xtest` and is
driven by the extended `cargo xtask ci` gate. The fork is the only oracle;
nothing here touches `testkit` (the fault-injection stub — complementary, not
overlapping).

### 6.1 Architecture

| Module | Role |
|---|---|
| `src/matrix.rs` | Fixture matrix **declaration**: one canonical request per query-engine surface, derived from `api/src/controllers/items.ts` + `api/src/utils/sanitize-query.ts` + the REBORN quirk ledger (`directus/docs/PARITY_HARNESS.md` §3). Persisted to `fixtures/<id>.json` by `cargo xtest matrix --write`; `tests/contract.rs` proves files == declaration byte-for-byte. |
| `src/boot.rs` | Boots the fork per the runbook: fresh sqlite file, `pnpm cli bootstrap` **before** `pnpm dev` (the dev server refuses an uninstalled database) and **after** the file delete (an existing file makes bootstrap skip admin creation), env-only flags (`ADMIN_EMAIL`/`ADMIN_PASSWORD` are env-only on the fork), kill-on-drop guard, then login + seed via `scripts/parity-seed.py`. |
| `src/http.rs` | Minimal blocking HTTP/1.1 client, `Connection: close`, byte-exact bodies; loud typed errors for bad response garbage and non-UTF-8 bodies. |
| `src/normalize.rs` | The NODE_ENV-stability normalizer — the exact rules of crate docs (`lib.rs`), mirrored in the repo `living.toml` `[contract.xtest.normalizer]` and machine-checked by `tests/contract.rs`. |
| `src/capture.rs` | Golden capture: fixture → live reference → `goldens/<id>.json` (schema 1: status + selected headers + normalized body + rules fired + provenance). |
| `src/shadow.rs` | Shadow-diff: identical dispatch to Node and Rust; first-divergence per route with offending bytes; report merged sorted by fixture id (completion-order independent — modeled in `tests/loom.rs`). |
| `src/negative.rs` | Negative matrix: 403/404/400/500/401 envelope byte-parity (replay-drift vs goldens + parity vs Rust when configured). |
| `src/soak.rs` | Duration-bounded capture+diff loops; drift = loud failure. Default OFF in ci. |

### 6.2 Normalization rules (exact)

1. **Header selection** — only `content-type`, `x-powered-by`, `cache-control`,
   `vary`, `allow` are recorded/compared (alphabetical stored order — wire
   order is not parity surface). Everything else excluded by construction.
2. **`stack_dev_redaction`** — with `NODE_ENV=development` error envelopes carry
   `extensions.stack` (absolute host paths); the key is REMOVED from every
   `errors[i].extensions` object on BOTH sides before any comparison; JSON key
   order preserved (`preserve_order`), so `code` stays last as the fork emits it.
3. **Nothing else** — success bodies byte-exact; non-JSON bodies compared
   verbatim; non-UTF-8 refused loudly.

### 6.3 The aggregate mode rule (user resolution, program directive)

Aggregate endpoints are **BOTH, mode-flagged** (recorded in
`[contract.xtest.aggregate_parity]`): the engine implements correct aggregate
behavior as its primary path AND reproduces the fork's 500
`"fields is not iterable"` crash bytes behind `parity.crash_replication`
(**default ON** — the golden `aggregate_sum_field_form` is the parity target;
the list-form aggregates (`aggregate_count_string_form`,
`aggregate_json_string_form`) are valid on the fork and 200 in both modes).
With the flag OFF only the map-form fixture legitimately diverges; both modes
carry named proof tests in the engine crate.

Aggregate authorization (2026-12-25 C1 fix): every aggregate form,
including `aggregate[count]=*`, requires the same collection read
permission as a plain items read; anonymous/ungranted callers get the
collection Forbidden envelope, never existence/cardinality. Regression:
`crates/api/tests/migration_gaps_2026_12_25.rs`.

### 6.4 How M1 engine conformance is judged

A state of the world where the M1 items read engine **passes** conformance:

```bash
cargo run -p directus-xtest -- capture    # fresh boot + seed, goldens committed
cargo xtest shadow --rust-url http://127.0.0.1:8057   # full matrix, 36/36 equal
cargo xtest negative --rust-url http://127.0.0.1:8057 # 8/8 byte-parity envelopes
cargo xtask soak --secs 30                # ≥2 iterations, 0 drift
```

* **Shadow-diff gate**: every fixture equal on status + selected headers +
  normalized body. Divergence report names the exact field and bytes.
* **Golden gate**: captured once against a fresh, seeded reference; committed;
  the negative runner proves the reference still replays them byte-identically
  (drift = loud failure — catches fork upgrades changing shapes silently).
* **Negative gate**: the quirk-ledger envelopes (FORBIDDEN×4, ROUTE_NOT_FOUND,
  the removed-route 404 shape, INVALID_QUERY meta restriction, the mode-flagged
  aggregate 500, INVALID_CREDENTIALS 401) byte-parity.
* **Soak floor**: ≥2 full-matrix iterations inside the budget with zero drift;
  this is what separates "works once" from "the engine is deterministic".

### 6.5 Harness discipline (the mandate applied to itself)

`cargo xtask ci` (9 steps: fmt-check → clippy → test → doc → deny →
loom → contract → lint-rayon → policy; `GATE_FULL` in
`xtask/src/main.rs`, pinned by `gate_order_is_nine_steps`) runs the xtest battery: proptest at the normalizer/differ
trust boundaries (`tests/property.rs`), the negative suite for malformed
fixtures/servers/garbage responses (`tests/negative.rs`), the machine-checked
living.toml contract (`tests/contract.rs`, `include_str!` — fixtures = matrix
declaration, goldens schema+coverage, gates list, 72de746 pin), the cfg-gated
loom models (xtest `tests/loom.rs`, ext-host/flows `loom_model.rs` —
EXECUTED in gate slot 6 since 2026-12-19; before that compile-only /
crate-local, an unexecuted-model gap closed by the unhappy-path audit,
docs/UNHAPPY-PATH-2026-12-19.md), and the env-gated soak (`XTEST_SOAK=1`,
else loud skip — never a fake pass).

## 7. Adversarial dogfood campaign (2026-12-18)

The campaign register is `docs/ADVERSARIAL-DOGFOOD-2026-12-18.md` with JSON
twin `crates/api/tests/goldens/grc/findings-adversarial-dogfood.json`.
Eleven issues were verified by pre-fix failing regression tests and fixed:
peer-IP `ip_access`, search/deep field oracles, MCP gate/token handling,
ext-host traversal/glob/env/request composition, query bracket depth and JWT
padding malleability. The historical GRC privilege candidate remains
Inconclusive without a pre-fix port capture; current code refutes the attack.
Search/deep/IP changes are fail-closed security divergences if the absent
Node fork behaves otherwise; fork reconciliation remains Leo's call. The
`lru` RUSTSEC-2026-0253 path is linked but never constructed, guarded by a
named test and documented deny ignores.

## Recorded divergences — Leo decisions 2026-12-25

Intentional, fail-closed, not fork parity: collection names over
63 bytes refuse `INVALID_PAYLOAD` (fork accepts; Postgres would
truncate); empty-array `POST /collections` refuses typed (no
schema-rebuild side effect); bounded item-writer gate sheds typed
429 under writer saturation; SQLite `synchronous=FULL` default
(NORMAL opt-in only); Secure cookie/HSTS only when TLS-terminated
behind `TRUSTED_PROXIES` (posture asserted whenever trusted
proxies are configured, so proxy drift cannot silently drop it);
disk-full surfaces typed 503; identity cache bounded; CORS exact-origin allowlist via
`CORS_ORIGIN` (deny-by-absence otherwise); JWT identity recheck
cached ≤5 s on reads, fresh on mutations.

## Schema + identity read rungs (2026-12-25)

`GET /collections[/{c}]`, `/fields[/{c}[/{f}]]`,
`/relations[/{c}[/{f}]]`, `/users[/me|/{id}]`, `/roles[/{id}]`,
`/policies[/{id}]`, `/permissions`, `/access` wired in the binary
(`crates/api/src/reads.rs`). Privilege matrix vs Node 11.17.4
loopback oracle: admin full; app-access filtered subsets (12 app
system collections, own user/role, policies key omitted on roles);
plain/anon typed 403 with fork reason bytes; `/users/me` plain
`{id}`, app 19-field subset, anon 401. Differential 80 cells:
status 80/80, normalized body 72/80 (SQLite scope). Recorded
divergences: system-data synthesis incomplete (collections count,
system fields, system relations stored-only, directus_users meta
icon/template/archive), custom permission-row widening beyond
app-access defaults not honoured (fail-closed). Postgres 16.16:
reads 12/12 admin 200; rs login on PG 503s on session-insert uuid
cast (pre-existing, corpus SI-06). Full `cargo xtask ci` owed.

## Item update/delete rung (2026-12-25)

`PATCH/DELETE /items/{collection}[/{id}]` wired in the binary,
batch array / `{keys,data}` / `{query:{filter},data}` forms.
Oracle Node 11.17.4 loopback (59 cells): admin missing-row
PATCH/DELETE silent 204, batch missing skipped, empty batch
PATCH 200 `{data:[]}` / DELETE 204, unknown admin fields dropped,
write-only PATCH 204 (read-back masked to read-granted fields),
mixed granted+ungranted batch 403 all-or-nothing. Differential
22 cells: status 22/22, normalized body 22/22 (SQLite scope).
Postgres 16.16: write matrix on Node-seeded DB incl. writer
row-filter and ungranted-field 403s. Intentional divergence:
bounded item-writer gate typed 429 (Leo decision, not fork
parity). Nested relational payload writes (m2o object upsert/link/update,
o2m array + {create,update,delete} structure, omitted-child
unlink, one transaction, per-collection gates) landed
2026-12-25; intentional divergence: malformed m2o array refuses
typed where Node creates an empty related row. Not yet parity:
m2m junction payloads (valve), presets, activity/revisions
side effects, singleton handling.
Full `cargo xtask ci` owed.

## Schema snapshot/diff/apply rung (2026-12-25)

`GET /schema/snapshot`, `POST /schema/diff`, `POST /schema/apply`
wired (`crates/api/src/schema_diff.rs`), admin-only generic
FORBIDDEN. Oracle Node 11.17.4: identical diff 204, version [1],
vendor match unless `force=true`, deep-diff N/D/E entries, apply
`{hash,diff}` 204. Differential 24 ops: status 24/24, body 19/24
(hash value, field-schema subset, wrong-hash/stale reason bytes).
Intentional fail-closed divergences: apply verifies `hash`
against the current snapshot (oracle requires presence only —
wrong hash and tampered diff reached execution in probes) and
cross-checks every entry before DDL; `directus_` apply refuses;
field schema-shape and systemFields changes refuse typed
(meta-only updates apply); sqlite relation delete refuses
(FK rebuild removal unbuilt). PG 16.16 proof: apply 204,
diff-after-apply 204, applied field usable.
## THC-01..04 static defensive fix (2026-12-25)

Intentional fail-closed divergences pending permission-gate
integration: GraphQL roots admin-only (no full-table app read);
flows/operations/revisions/dashboards reads admin-only with
secret-key redaction in flow/operation options; presets,
notifications, activity, shares and files app reads owner/row
scoped; user token and share password masked; file replace/assets
owner-or-admin, replace preserves uploaded_by. Static/unit scope
only; no live verification claimed. Full `cargo xtask ci` owed.

## GraphQL permission-aware rung (2026-12-25)

Replaces the THC-01 admin-only GraphQL stopgap (base `7b011cf` +
injection fix `4b4b682`, cherry-picked `cab9507` with the stricter
admin-only shares/activity/notifications read union kept).
Non-admin GraphQL reads are governed by `read` permission rows:
field projection and row filters evaluated per row (a field from a
policy that does not admit the row nulls). No permission row:
app-access callers get a scoped system fallback (own user/file
rows, own policies/permissions, roles/collections meta; flows
refuse), plain callers refuse. Selection/aliases, `filter`
(Directus operators, `_and`/`_or`/`_not`), `sort`, `limit`/
`offset`/`page` and variables honoured; unknown roots/fields/
args/filter fields/operators, fragments, directives, nested
selections and mutations refuse `GRAPHQL_VALIDATION` — never
ignored. Filtering/sorting on an ungranted field refuses (no
oracle). Token/password/tfa/auth_data masked always, every table
and caller, aliases included. Limits: no nested/relational
selections, fragments, directives, mutations, search/aggregate
args, or anonymous/public-policy GraphQL; rows fetched then
gated in-process (no SQL pushdown). Static/unit scope only; no
live/oracle verification claimed. Full `cargo xtask ci` owed.
Corpus: `reports/graphql-permission-aware-corpus-2026-12-25.jsonl`.

## Directus 12.8.0 delta (2026-12-25, black-box from release notes)

Sourced from the upstream 12.8.0 release notes (web), NOT the fork
oracle — no oracle clone was present for this lane, and no upstream
expression was copied. Implemented bounded slices: `_ieq`/`_nieq`/
`_nicontains` string filter operators (REST SQL lowering + validation
already carried them; GraphQL evaluator and `_json` inner operators
added here, non-string compares refuse typed 400); MCP OAuth+CIMD on
by default with MCP opt-in, DCR off, OAuth kept off without a full
`PUBLIC_URL`, discovery metadata + fail-closed authorize/token/
register valves (full OAuth remains M4), `system-prompt` tool and
settings removed (11-tool catalog); `inactive-license` collection
status refuses item access like `inactive`/`archived`; settings
writes reject `license_key`/`license_token`; admin-only
`GET /license/status` reports directus-rs's OWN licence state
(fail-closed `unknown`, divergence-labelled, never a Monospace key
check). Not implemented: licence-violation resolution/restoration
tooling, CIMD document fetching (SSRF rung), MCP 2026-07-28 protocol
response format, `_some`/`_none` full sub-filter application (still
the NotImplemented valve in SQL lowering).
## Extensions/flows execution + Studio shell slice (2026-12-25)

`GET|POST /flows/trigger/{id}` executes manual/webhook flows through
the flows engine behind an operation allowlist (`log`/`transform`/
`condition`/`throw-error`/`sleep` capped, run time-boxed);
`exec`/`request`/`mail`/`notification`/`trigger`/valved/unknown ops
refuse typed pre-flight (valve → 503, unknown → 400). Semantics
black-box differential-verified vs Node 11.17.4 (SQLite + Postgres,
loopback, admin/app/plain/anon): manual = admin/app + payload
collection in `options.collections`, success 204; webhook method
must match `options.method` (mismatch generic FORBIDDEN, default
GET), sync success is the raw return value unenveloped,
`async:true` answers 204 (executed synchronously first — ledgered),
`error_on_reject` throw-error surfaces status/code/message. Webhook
privilege = admin/app or configured `options.secret` via
`x-flow-secret`; DIVERGENCE stricter than Node (anonymous webhooks):
unconfigured webhook is not anonymous-callable. `GET /extensions`
admin-only read-only builtin registry (17 ops + ext-host
`not-mounted`); DIVERGENCE: oracle lists installed extensions (`[]`
when none), not marketplace. `GET /studio[/{*path}]` +
`/studio/modules.json` serve an original auth-gated static shell +
module manifest (collections/users/files/settings/flows/extensions),
labelled shell-not-parity; DIVERGENCE: oracle serves its shell at
`/admin` unauthenticated. No Node Studio code/assets copied. Probes:
`crates/api/tests/extensions_studio.rs` plus lane differential pack.
Event/schedule/operation triggers, async queue, audit rows,
extension loading: absent/valved. Full `cargo xtask ci` owed.

## Tus metadata resolved + storage valves + flows cap seam (2026-12-26)

Tus metadata shape resolved black-box vs Node 11.17.4 (fresh
fixture, loopback): `Upload-Metadata` pairs joined by `,` with no
following space (comma-tab accepted); `, ` refuses 400 JSON
`INVALID_METADATA`; `filename_download` required (missing →
400 plain-text). Canonical metadata `{filename_download, type}`.
Location `//files/tus/<32-hex>`, wrong-offset 409
`Upload-Offset conflict`, unknown PATCH/DELETE 404
`The file for this url was not found`, HEAD-after-complete 404,
title = capitalised `filename_download` whole. Intentional
divergences: `id`/`replace_id` never replaces a row (fresh row
always; 11.17.4 replace path advisory), non-local/unconfigured
`storage` metadata valves typed (oracle accepts creation).

Storage drivers are typed valves (`crates/api/src/storage.rs`):
`STORAGE_LOCATIONS` + `STORAGE_<LOCATION>_DRIVER/ROOT` parsed;
only `local` servable; non-local/unknown default refuses boot
naming location+driver (no credential values); uploads naming a
non-local/unconfigured location refuse typed instead of silently
landing on local disk. S3/GCS/Azure/Cloudinary/Supabase drivers
remain unimplemented valves, not parity.

Flows cap decision: enforce labelled, opt-in only.
`ENTITLEMENT_FLOWS_LIMIT=5` reproduces the captured 12.8.0 Core
posture (6th create → 403 `LIMIT_EXCEEDED`, "flows limit
exceeded."); unset = no cap (11.17.4 parity, recorded divergence
from 12.8 Core). Counts across oracles never merged.

## OAuth/extensions/Studio/storage/versions (2026-12-26 lane)

Oracle-captured (Node 11.17.4, SQLite loopback, mock IdP):
`GET /auth` → `{"data":[{"name","driver"}],"disableDefault":bool}`;
unknown provider 404 ROUTE_NOT_FOUND; SSO success 302 `/`,
collision/no-email 302 `?reason=INVALID_PROVIDER`, unknown user
refused until `AUTH_<NAME>_ALLOW_PUBLIC_REGISTRATION=true`;
`AUTH_DISABLE_DEFAULT=true` → `POST /auth/login` 404.
Reset/invite-accept/verify-email bad token 403 INVALID_TOKEN;
invite missing role 400 `"role" is required` before permission;
TFA enable bad OTP 400 `"otp" is invalid`; TFA disable
not-enrolled 400; admin TFA-disable other 204, app 403.
`GET /extensions` admin 200 `{"data":[]}`, others collection
FORBIDDEN; Studio shell at `/admin` anon 200 HTML, `/studio` 404.
Versions: POST shape `{id,key,name,collection,item,hash,delta}`,
delta PATCH 400 `"delta" is not allowed`, promote without
mainHash 400, empty delta 422 `No changes to promote`,
versioning-disabled collection 422. Observed fork applying
`?version=` item writes to main (delta null) — our delta
isolation is a deliberate divergence, not parity.

Divergences (stricter/ours, ledgered): callback typed JSON
errors vs fork reason redirects; TFA enable requires password
proof; admin TFA-disable revokes target JWTs; no email
auto-link by default; extensions meta.operations registry;
`/studio` gated shell; S3 driver ours (SigV4, mock-proven,
no AWS evidence); versions hash self-consistent only.
