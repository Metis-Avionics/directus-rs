# Oracle-rung goldens + dialect delta

`matrix.json` — the 56-fixture golden matrix **captured from the live fork**
(`pnpm dev` on :8068, `NODE_ENV=development`, `DB_CLIENT=oracledb`, seeded
parity fixtures) against the runbook Oracle Free 23 (`directus_oracle_1`,
`gvenzl/oracle-free:23-slim` — server `23.26.4.0.0`, 127.0.0.1:5104, service
`FREEPDB1`, schema owner `secretsysuser`, seeded parity fixtures 4/5/3/4,
2026-12-15). Captured with the same raw-bytes wire encoding the sqlite/pg/
mysql/cockroach/mssql matrices were captured with (spaces/braces/quotes
`%`-encoded).

- **Conformance target**: the engine replays these bytes in-process
  (`crates/api/tests/oracle_replay.rs`, flags `DIRECTUS_ORACLE_TEST=1` + cargo
  `--features oracle` — this rung's whole variant chain — fork-issued admin
  token as the cross-boot credential) — **56/56 byte-match** after the single
  harness normalization (dev-mode `extensions.stack` strip; pg/mysql/cockroach
  carry the same 15/56 dev-stack fixtures), verified byte-stable across reruns
  (cascade-safe DELETE + `ALTER SEQUENCE "blog_posts_seq" RESTART START WITH
  6` tidy) — plus the auth cross-boot proof (`crates/auth/tests/cross_boot.rs`
  oracle variant) resolving a fork-issued token against the quoted-lowercase
  fork schema (roles tree ⋈ policies, `SYSDATE` session expiry), all riding
  **Oracle's own pure-Rust TNS driver** (`oracledb` 26.0.0-beta.6 — see
  workspace `Cargo.toml` for the full driver verdict; sqlx 0.9.1 itself ships
  no oracle database) behind the workspace `oracle` cargo feature.
- **Capture hygiene**: raw response bytes, never re-serialized; capture script
  mirrors `tests/shadow_selftest.rs` `encode_uri_component`.

## Driver feasibility verdict (the rung's gate, recorded up front)

sqlx 0.9.1 ships **no oracle database** (docs.rs feature list:
postgres/sqlite/mysql only). The pure-Rust TNS/TTC landscape was checked
from crates.io and spiked **live** against the runbook stack:

1. **`oracle-rs` 0.1.7** (no-OCI pure Rust, 16k lines, 33k downloads) —
   connects and executes (auth, DDL, DML, commit/rollback), but
   **non-deterministically drops the session**: `ORA-00000: Server rejected
   the operation and closed the connection` on *identical* static DDL, 2 of
   3 runs against a freshly-restarted clean container, poisoning the held
   connection (`state=Closed`) after the flip. A transport-layer race —
   not fixable at the consumer. Also doc-drift: its README API differs from
   the published source, and NUMBER columns decode as exact-text strings
   (`String("1")`). **Rejected.**
2. **`oracledb` 26.0.0-beta.6** (github.com/oracle/rust-oracledb) — **Oracle's
   own** pure-Rust thin driver, the node-oracledb lineage the fork's knex
   client actually rides (no OCI/ODPI-C; the crate ships its own integration
   batteries). The feasibility spike verified **every matrix primitive**: connect
   + `version() = 23.26.4.0.0`, CREATE/DROP, name- and position-style binds,
   commit/rollback, aliased joins, exact-i64 NUMBER aggregates, LIKE, GROUP
   BY, bound OFFSET/FETCH, statement re-query — **3/3 stable runs**. **Adopted**
   as the rung's engine transport, opt-in behind `directus-db/oracle` (the
   driver is SYNCHRONOUS like node-oracledb; the engine wraps every call in
   `spawn_blocking`; pooled connections return to the pool on Drop). The
   `oracle` crate (`oracle-rs`… the kubo ODPI-C binding) and `odpic-sys` were
   ruled out on the no-OCI posture (heavy client libs) before spiking began;
   `sqlx-oracledb` on crates.io is a yanked 2020 placeholder ("for future use
   by the SQLx team").

## Fork-on-oracle boot status (the conformance data)

FULL PASS — the fork boots Oracle Free 23 completely:

1. Fresh schema boot: `DROP USER`/`CREATE USER SECRETSYSUSER` →
   `pnpm cli bootstrap` applies **all 112 fork migrations** EXIT=0
   ("Setting up first admin role…" + "Adding first admin user…" with
   `ADMIN_EMAIL`/`ADMIN_PASSWORD` env) — no oracle-conditional migration
   skips, no `DB_VERSION` knob needed (knex-oracle's
   `checkVersion` auto-detects from `oracleServerVersionString`, unlike the
   cockroach pg-wire hazard).
2. Full ladder: `pnpm dev` :8068 → `/server/ping` pong → login →
   `parity-seed.py` "OK" (authors [1,2,3,4], posts [1,2,3,4,5]) → anon
   `/server/health` 403.
3. Fork capture env: the fork **must** boot with a pinned `SECRET` env —
   without it `getSecret()` mints a random `nanoid(32)` at first use and the
   engine can never verify the fork-issued token (the earlier rungs booted
   the same posture; the harness `SECRET` const is the runbook pin).

## Dialect delta — sqlite goldens (`../matrix.json`) vs fork-oracle bytes

8 of 56 fixtures diverge; **all** oracle-specific divergence falls into one
byte family. Everything else — filters, deep reads, aliases, aggregates,
quirks, error shapes — is byte-identical across dialects (modulo the
sibling-capture dev-stack posture below). Notably the mysql/cockroach
families largely do **not** apply on oracle: booleans stay `1/0` numbers
(knex-oracle DDL spells boolean as `NUMBER(1)`; knex's oracledb client maps
JS bool → `1/0` in `prepBindings` — identical to sqlite's integer booleans,
unlike pg's driver-decode `true/false` or mssql's wire booleans), and
integer aggregates stay JS **numbers** — `NUMBER` decodes via node-oracledb's
NUMERIC → i64/f64, so `count`/`sum`/`min`/`max` ride `{"count":5}`,
`{"sum":{"views":150}}` (no int8-as-text pg family, no DECIMAL-as-text mysql
family); the map-form `aggregate_avg` crash serves the identical
`fields is not iterable` 500 bytes (canonical_body-normalized).

| Fixture | sqlite golden | fork-oracle | Family | Engine matched fork-oracle |
|---|---|---|---|---|
| `plain_get` | `…{"id":1,"title":"parity alpha","views":10,…}` | `…{"id":1,"views":10,"title":"parity alpha",…}` | (1) | ✅ 56/56 |
| `fields_wildcard` | DDL order `id,title,views,…` | dictionary plan order `id,views,title,…` | (1) | ✅ |
| `fields_deep_wildcard` | DDL order | plan order (nested author object too) | (1) | ✅ |
| `meta_total_count` | DDL order | plan order | (1) | ✅ |
| `meta_filter_count` | DDL order | plan order | (1) | ✅ |
| `meta_both` | DDL order | plan order | (1) | ✅ |
| `single_read_meta` | DDL order | plan order | (1) | ✅ |
| `post_create` | `{"id":6,"title":…,"views":99,…}` | `{"id":6,"views":99,"title":…,…}` (id 6 on both) | (1); id matches (restarted sequence) | ✅ |
| `quirk_health_admin` | `sqlite3:responseTime` | `oracledb:responseTime` | (2) client-label health check (status_only in replay) | ✅ |

**Family (1) — field order rides the fork's oracledb `overview()` plan order
(8 fixtures).** The fork's oracle inspector
(`packages/schema/src/dialects/oracledb.ts` overview()) walks
`USER_TAB_COLS` ⋈ a `MATERIALIZE`d `USER_CONSTRAINTS`/`USER_CONS_COLUMNS` CTE
under `OPTIMIZER_FEATURES_ENABLE('11.2.0.4')` with **no ORDER BY** — the rows
arrive in the plan's dictionary-scan order, which is *not* DDL order
(`id,views,title,published,author` for blog_posts) and *not* alphabetical
(mysql-family), and `*` expansion, single-read defaults and create read-backs
emit keys in exactly that order. The engine's `introspect_oracle` runs the
**same query text verbatim** and consumes rows in return order — byte-parity
of the order family comes from the mirror, not from a reordering
(mssql-rung discipline: the plan order IS the observable surface;
cockroach/mysql precedents in the goldens' doc).

**Family (2) — client-label health check (1 fixture).** `/server/health`
renders `oracledb:responseTime` (the fork's `getDatabaseClient()` spelling)
where sqlite renders `sqlite3:responseTime`, with timing numbers that are
inherently per-capture. The replay treats this fixture `status_only` (the
pg/mysql/cockroach matrices already do; the check's shape is
dialect-identical).

**Sibling-capture posture (15 fixtures)** — the dev-mode
`extensions.stack` attach on error responses rides in every fork-captured
matrix (pg/mysql/cockroach all carry exactly 15/56 stack fixtures; the
sqlite base carries 0). The replay's single normalization (stack strip)
absorbs it; **not** an oracle divergence.

## What oracle does NOT change (mysql/pg/cockroach-rung divergences that don't apply)

- **Booleans stay `1/0` numbers** — knex oracle boolean DDL is `NUMBER(1)`
  (the fork's `published` column rides NUMBER per the dictionary: column_id
  4, NUMBER, precision 22/scale 0) and filters bind `1/0` per knex's oracledb
  `prepBindings`. `filter_boolean_value` and the read fixtures are
  byte-identical to sqlite (the pg rung's `true/false` family is a driver
  decode artifact, not typing).
- **Integer aggregates stay numbers** — `COUNT(*)`, `SUM(int)`, `MIN`,
  `MAX`, `AVG` over NUMBER decode to JS numbers (node-oracledb NUMERIC
  posture) — `{"count":5}`, `{"sum":{"views":150}}`, min 10 / max 50; the
  correct-mode joint pin asserts `{"count":5,"sum":{"views":150},"min":
  {"views":10},"max":{"views":50}}` and correct-mode `avg` `30` on the seeded
  state (live-captured from the :8068 fork; the engine's i64/f64 decode
  reproduces it with zero casts).
- **`AVG` is exact, not truncated** — oracle `avg(NUMBER)` divides exactly
  (residued 6-row state served `41.5` live; the seeded state pins `30`),
  vs mssql's integer-division `41` and mysql's scale-4 text.
- **The create counter lands id 6** on a freshly restarted sequence (same as
  sqlite/mysql/pg/cockroach capture posture), and **`ALTER SEQUENCE …
  RESTART START WITH 6` lowers freely** — the mysql persisted-counter quirk's
  clean oracle analog (replay tidy restarts the `<table>_seq` sequence; the
  DDL rides sequences + BEFORE-INSERT triggers, no identity columns).
- **uuid identity columns are `char(36)` strings** (knex oracle `uuid` →
  `char(36)`; `useBinaryUuid` → `raw(16)` — the fork doesn't flip it) — text
  binds compare bare; `cast_suffix` stays empty (untyped params are the
  knex posture, same as mysql/cockroach).

## oracle-only engine realities surfaced by this rung (the escalation list)

- **Unquoted identifiers fold to UPPERCASE against the quoted-lowercase
  fork schema** — knex-oracle creates every table/column quoted-lowercase
  (`"blog_posts"`, `"title"`), so any raw-SQL surface with a bare
  identifier hits `ORA-00904` (the static-token branch's `SELECT id, role`,
  the roles-tree's `WHERE id`, `directus_access.user` — USER is a
  function-word hazard *and* case-folds — and every AS alias must be quoted
  or the RowMap keys land uppercase and the decode misses). The engine's
  raw-SQL sites (auth verify session/static/roles/global-access,
  permissions fetch_policies) now quote per dialect everywhere; the fork's
  own knex SQL carries the same quoted spelling (knex core
  `wrapIdentifier`).
- **Pagination is a ROWNUM duality, not LIMIT/OFFSET** — knex-oracle
  renders limit-only as `select * from (<inner>) where rownum <= ?` and
  offset (+limit) as `select * from (select row_.*, ROWNUM rownum_ from
  (<inner>) row_ where rownum <= ?) where rownum_ > ?` (endRow =
  offset+limit; an offset-only LIMIT rides the fork's `10000000000000`
  sentinel), with the wrap binds trailing the inner binds exactly where
  knex's `_getValueOrParameterFromAttribute` binds them. A zero offset is
  JS-falsy → limit-only shape. The create read-back lowers to the
  limit-only wrap over `ORDER BY [pk] DESC`.
- **Placeholders ride `:1..:N`** — knex's `positionBindings` rewrites `?` →
  `:N` in source order (lib/dialects/oracle/index.js — same duality mssql's
  `@pN` rides); the engine keeps the `?` fragment convention and
  `Sql::resolve` renders `:{i}`.
- **The sync driver rides `spawn_blocking`** — `oracledb`'s API is
  synchronous (node-oracledb lineage); the engine's connect/fetch/txn arms
  wrap every pool call in `tokio::task::spawn_blocking`, and the pooled
  connection returns to the pool via the driver's `Drop` (verified: the
  driver's `close` → `return_connection`). Transactions are the knex-oracle
  posture — no BEGIN statement; "hold one pooled connection with autocommit
  off, commit/rollback at the scope end" (verified live: uncommitted INSERT
  rolls back, the pool's session state survives across the scope).
- **`SYSDATE` is the session-expiry spell** — the fork's NLS
  `ALTER SESSION` merge (`api/src/database/index.ts` oracledb arm) only
  pins serialization formats; timestamp comparisons ride server-side
  `SYSDATE` (the mssql rung's `GETDATE()` posture, cross-boot verified).
- **Field order is plan-fragile by nature** — the plan order is
  deterministic for the captured schema state but is a function of the
  dictionary plan (the mysql rung documented the same fragility and chose
  explicit ordering because its DD *serves* the observable order; oracle's
  observable order comes from the fork's no-ORDER-BY plan shape, so the
  mirror runs the identical query text). If oracle's optimizer or schema
  churn shifts the plan, re-capture with the runbook §12 recipe.

Teardown: the oracle container (`directus_oracle_1`, ephemeral — compose
declares no volumes for the `oracle` service) is stopped/removed after
capture; re-boot recipe in
`metis-program/evidence/dialect-stack-runbook.md` §12 (including the fresh
schema boot + pinned-`SECRET` fork boot + capture recipe).
