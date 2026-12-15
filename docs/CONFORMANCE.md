# CONFORMANCE.md — what "correct" means in directus-rs

Status: scaffold (M0) · Oracle: Node fork `/home/mint/directus` · Fork reference commit:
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
| 4 (M4) | `/auth/*`, writes, assets, websocket frames, GraphQL | sequential with milestone code |

Capture checklist (fork-verify before M1 implementation):
- [ ] `ms()` rounding edge cases (exact fork `ms` library version pinned in
      `package.json`) vs `fmt_ms_short/long`
- [ ] `/server/info` value defaults (settings table seeds) for golden capture
- [x] sort direction/null-placement suffix spellings: fork `apply-sort` accepts
      plain `-field` strings only in the M1 captured shapes; `:asc/:desc`
      suffixes NOT exercised by the capture matrix (verify at their feature)
- [ ] mssql/oracle placeholder rendering in captured generated SQL (M2+ rungs)
- [x] filter operator set captured live against the fork: the full scalar family
      (_eq/_neq/_gt/_gte/_lt/_lte/_in/_nin/_between/_between/_null/_nnull/
      _empty/_nempty/_contains/_ncontains/_icontains/_starts_with/…), plus the
      relational m2o path filter — all byte-matched by the shadow selftest

## 6. M1 items-read self-evidence (shadow_selftest)

## 5. Environment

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
(crates/api/src/auth + crates/auth/src/login, 2026-12-15). Wire shapes pinned
by the battery (`crates/api/tests/auth_login.rs`, 25 hermetic-sqlite tests
bootstrapped from the selftest fixture identity + the REAL reference-DB
argon2 hash) and fork citations live in the module docs:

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

Seams (loud, named): TFA/TOTP verify (InvalidOtp refuse; TFA milestone),
license-lock branch (unreachable until the license milestone),
`enforce_tfa` claim (M4 policy-globals wave), revisions row on suspension
(revisions milestone), non-admin fallback message on malformed JSON
(500 `INTERNAL_SERVER_ERROR` bytes are fork-exact; the admin-branched
verbatim parser text is engine-native).

## 5. Environment

Golden captures run with the fork pinned at its reference commit, a single postgres
13 container, and `TZ=UTC`. Capture artifacts are committed only after review
(`git add goldens/…`), never as scratch.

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

`cargo xtask ci` (7 steps: fmt-check → clippy → test → deny → loom-compile →
contract → policy) runs the xtest battery: proptest at the normalizer/differ
trust boundaries (`tests/property.rs`), the negative suite for malformed
fixtures/servers/garbage responses (`tests/negative.rs`), the machine-checked
living.toml contract (`tests/contract.rs`, `include_str!` — fixtures = matrix
declaration, goldens schema+coverage, gates list, 72de746 pin), the cfg-gated
loom model (`tests/loom.rs`, compile-only by default — the harness has no
lock-free hot path, so exhaustiveness there would be a claimed-not-delivered
coverage; documented in the file), and the env-gated soak (`XTEST_SOAK=1`,
else loud skip — never a fake pass).
