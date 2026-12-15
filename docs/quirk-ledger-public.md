# Quirk ledger — public extract

The parity quirk ledger records the behavioral quirks of the REBORN fork of Directus
(Node/TypeScript) and of every database driver it supports, because byte-level conformance
to the fork means preserving fork quirks — including its bugs — unless a divergence is
ruled and ledgered (see [COMPATIBILITY.md](../COMPATIBILITY.md) §3 for the stance).

**Last updated:** 2026-12-15
**What this file is:** the downstream-facing extract. The source of truth is the reference-local
runbook ledger in the fork's documentation (`docs/PARITY_HARNESS.md` §3, fork working copy) plus
the machine-checked mirrors in this repository. Rows here carry only committed, in-repo evidence;
fork source locations are named relatively so they can be checked against any upstream copy.

## 1. Fork behavioral quirks — conformance rows (11)

Machine-checked mirror: `[quirk_ledger]` in [crates/db/CONTRACT.toml](../crates/db/CONTRACT.toml)
(count pinned; drift fails the crate's contract test).

| # | Quirk | Observed fork behavior | Fork reference location | Handling + evidence in this repository | Status |
|---|---|---|---|---|---|
| 1 | `server_health_gated` | `GET /server/health` → `403 FORBIDDEN` anonymously (upstream leaves health open) | permission middleware (REBORN policy layer) | gating + error shape replicated; byte-pinned in the negative matrix (`crates/xtest`, `[contract.xtest.error_codes]` in `living.toml`) | `enforced` |
| 2 | `server_ping_anonymous` | `GET /server/ping` → `pong`, 200, `text/html; charset=utf-8` | app root | byte-exact handler, oneshot-tested (`crates/api/src/server.rs`) | `enforced` |
| 3 | `meta_restricted` | `?meta=` restricted to `total_count`, `filter_count`; anything else → `400 INVALID_QUERY` | query-flag validation (`api/src/utils/validate-query.ts` family) | validation set encoded exactly; byte-pinned (`crates/xtest` negative matrix) | `enforced` |
| 4 | `post_items_query_removed` | `POST /items/:collection/query` → `404 ROUTE_NOT_FOUND` (upstream implements it) | router (fork removed the route) | route intentionally NOT implemented; the 404 envelope (with `extensions.path`) is byte-pinned | `enforced` |
| 5 | `get_aggregate_crash` | map-form aggregates crash with `500 INTERNAL_SERVER_ERROR` `"fields is not iterable"` | `api/src/permissions/modules/process-ast/utils/extract-paths-from-query.ts:61` | **mode-flagged**: crash bytes replicated by default (`parity.crash_replication = on`, default); correct aggregate behavior behind the flag-off mode; both modes carry named proof tests | `enforced` |
| 6 | `system_items_denied` | `directus_users` etc. via `/items/:collection` → `403 FORBIDDEN` even for admin tokens | `api/src/controllers/items.ts` read handler (system-collection gate) | permission gate parity; byte-pinned in the negative matrix | `enforced` |
| 7 | `bootstrap_env_only` | admin creation only during fresh-install bootstrap via env vars; CLI flags silently ignored | CLI bootstrap | recorded as reference-operational only (conforms to fork; no Rust CLI behavior claimed) | `verified` (harness-observed) |
| 8 | `duplicate_id_field` | `POST /collections` with an explicit `id` field → `500 duplicate column name: id` (fork auto-adds the integer PK) | schema apply path | fixture policy never defines `id` explicitly; recorded so schema users know the fork shape being matched | `verified` (harness-observed) |
| 9 | `m2m_through_filter_denied` | relational through-filters (`?filter[tags.tag][_in]=…`) → `403 FORBIDDEN` for admin | path-existence validation (`api/src/…/validate-path-existence.ts` family) | permission gate parity; byte-pinned | `enforced` |
| 10 | `m2o_nested_reads` | `?fields=title,author.name` resolves nested objects correctly (positive path) | field grammar (`apply-query` lowering) | exercised as the deep-read fixtures; byte-matched in the dialect matrices | `enforced` |
| 11 | `valve_exhaustion` | (engine convention, not a fork quirk) un-migrated mechanisms must never surface as client errors | — — | ladder exhaustion degrades **loudly** to `503 SERVICE_UNAVAILABLE`; `501 NOT_IMPLEMENTED` is internal ladder control flow only (`crates/router` dispatch contract) | `enforced` |

Runbook-only rows from the reference ledger (operational, not wire behavior): `mariadb` has no
`DB_CLIENT` mapping in the fork (it must ride the `mysql` client); the bind port comes from the
`PORT` env only; the error envelope carries `stack` only under `NODE_ENV=development` (the
capture normalizer strips it symmetrically; JSON key order is never normalized).

## 2. Dialect byte-family ledgers (56-fixture matrices)

Full per-fixture tables: [crates/api/tests/goldens/*/DIALECT_DELTA.md](../crates/api/tests/goldens/pg/DIALECT_DELTA.md);
machine-checked `[rung.*]` rows: [crates/db/CONTRACT.toml](../crates/db/CONTRACT.toml).

### Postgres — 12/56 diverge from the sqlite baseline (`verified`)

- **Family P1 — boolean typing** (8 fixtures): pg stores the field as `BOOLEAN` and the fork
  surfaces JSON `true/false`; sqlite emits `1/0`. The engine mirrors both per dialect.
- **Family P2 — int8-as-string** (3 fixtures): node-pg hands bigint back as text, so aggregate
  `count`/`sum` ride as JSON strings; `meta` counts alone are converted back.
- `post_create` id offset = capture-time sequence artifact, recorded, not a family.
- pg-only surface: `avg(int)` rides NUMERIC → `numeric_out` canonical text with full dscale
  zeros; sqlite rides bare float. The binary-wire decode reproduces the canonical string.
- pg prepared statements reject multi-command text where sqlite `exec` allows it — write paths
  split statements inside the transaction scope (ledgered as an engine requirement).

### MySQL 9.x — 10/56 diverge (`verified`)

- **Family M1 — alphabetical introspection order** (8 fixtures): the MySQL 9.x data dictionary
  hands the fork's inspector alphabetical column order, so `*`-expansion / single-read /
  create-read-back field order changes. The engine pins the fork's `ORDER BY COLUMN_NAME`.
- **Family M2 — decimal-as-string** (2 fixtures): `SUM(int)` rides DECIMAL and the driver keeps
  it as text.
- Recorded non-families (engine reproduces sqlite-equal shapes): `TINYINT(1)` booleans stay
  `1/0` numbers; bigint stays a JS number; `GROUP BY` ordering is fork-injected, not engine
  default; backtick identifiers are load-bearing on mysql.
- MariaDB rider: the fork-on-maria capture is 48/56 — family M1 flips to DDL-ordinal order.
  Ledgered; a dedicated mariadb rung needs only its own introspection ordering (`pending`).

### CockroachDB — two-way Node deltas (`verified`)

- The fork boots on cockroach only via `DB_CLIENT=cockroachdb`; the pg-wire route fails at
  connect AND at DDL (`knex` version-string parsing null-deref, then `DROP CONSTRAINT` vs
  `DROP INDEX CASCADE`). Ledgered as-is: we match the fork's `Client_CockroachDB`
  (extends `Client_PostgreSQL`) by driving the pg-wire pool under the cockroach client name.
- Node-vs-Node deltas: cockroach vs pg = 54/56 (health body client-label family + sequence
  artifact); cockroach vs sqlite = 43/56 (pg families P1/P2 reproduce, plus the above).
- Beyond-matrix family: `avg(int)` prints dscale 18 on cockroach vs 16 on pg — the numeric
  wire decode reproduces both with zero dialect branches.
- `DB_CLIENT` env resolution = knex's supported-clients ∪ aliases (engine matches; `pg`
  alias included, `mariadb` rejected per the fork).

### SQLite — hermetic baseline (`verified`)

The in-process replay baseline (no live server needed) and the family table's common root;
byte-matched 56/56 in the default harness.

## 3. Mode-flagged behaviors

| Behavior | Default mode | Alternate mode | Machine-check |
|---|---|---|---|
| Aggregate map-form crash (quirk 5) | fork crash bytes (`parity.crash_replication = ON`, default) | typed correct aggregates (flag OFF); the divergence is the flag's documented effect | named proof tests per mode; the shadow differ runs both and names the mode in reports |

## 4. Improvements ledgered as deliberate divergences

These are behavior *changes* versus the fork, ruled explicitly and ledgered here (provenance:
extension-host rulings, 2026-12-15, program record):

| Divergence | Fork behavior | Ours | Flag / policy | Status |
|---|---|---|---|---|
| Durable actions | fire-and-forget; lost on crash (at-most-once) | durable by default: at-least-once sealed-envelope dispatch, dedupe keys, dead-letter | `parity.actions_durable = on` (default) | `in-progress` |
| Hook transaction scope | filter hooks share the caller's live transaction | hooks run on their own connection; hook writes survive a caller rollback | doctrine Q3=B | `pending` (lands with the flows port, M4) |
| Catastrophic hook error | `process.abort()` takes the whole API down | no shared process exists to abort; per-collection rung matrix, fail-closed loud default | GRC-governed matrix | `pending` (M4) |

## 5. Sandbox engine divergence ledger

Sandbox-class extensions run on embedded Rust JS engines (deno_core-class host; rquickjs for
the flows `exec` op). Fork-parity pins recorded so far; **divergences append to this table as
they are measured — never silently**:

| Surface | Fork pin | Ours | Status |
|---|---|---|---|
| `directus:api` SDK scope | exactly `log` / `sleep` / `request`, fork-exact strings, case-sensitive method grants, raw-URL scope re-check per hop | identical (table-tested parity battery) | `enforced` |
| Import resolution | sandbox SDK imports restricted to `directus:api` | exactly `directus:api` (no subpaths) + relative vendored specifiers; npm specifiers, bare Node builtins, absolute paths and URL schemes typed-rejected | `enforced` |
| Dispatch budget | fork default timeout 1000 ms (`EXTENSIONS_SANDBOX_TIMEOUT`) | same default budget; divergences from VM limit semantics ledger here when measured | `in-progress` |
| Error bytes / stack shapes | isolated-VM error text | may differ; every concrete divergence is appended to this table with its fork byte capture before it ships | `in-progress` |

## 6. Ledger maintenance

- The `[quirk_ledger.quirks.*]` mirror is machine-checked (contract test asserts the rows and
  count); this public extract is docs and is updated in the same commit as the landing behavior.
- A monthly fork-sync watch diffs the reference; changes to fork behavior route through the
  ledger first and re-capture goldens second — silent byte drift is a loud harness failure.
- Rows may only move between sections (quirk ↔ deliberate divergence) in the same commit as
  the ruling that justifies them. Statuses are loud; no claim without a committed evidence link.
