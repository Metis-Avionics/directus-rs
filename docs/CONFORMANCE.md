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
- [ ] sort direction/null-placement suffix spellings (`:asc`, `:desc`, nulls-first/last)
      accepted by the fork's `apply-query`
- [ ] mssql/oracle placeholder rendering in captured generated SQL
- [ ] filter operator set as accepted by the fork (`packages/utils` `apply-query`)

## 5. Environment

Golden captures run with the fork pinned at its reference commit, a single postgres
13 container, and `TZ=UTC`. Capture artifacts are committed only after review
(`git add goldens/…`), never as scratch.
