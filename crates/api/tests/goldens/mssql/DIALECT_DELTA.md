# MSSQL-rung goldens + dialect delta

`matrix.json` — the 56-fixture golden matrix **captured from the live fork**
(`pnpm dev` on :8066, `NODE_ENV=development`, `DB_CLIENT=mssql`, seeded parity
fixtures) against the runbook MSSQL (`directus_mssql_1`,
`mcr.microsoft.com/mssql/server:2025-latest`, 127.0.0.1:5103, db
`directus_dev_mssq`, login `mssq_rung`, seeded parity fixtures 4/5/3/4,
2026-12-15). Captured with the same wire encoding the sqlite/pg/mysql matrices
were captured with (spaces/braces/quotes `%`-encoded).

- **Conformance target**: the engine replays these bytes in-process
  (`crates/api/tests/mssql_replay.rs`, flags `DIRECTUS_MSSQL_TEST=1` +
  cargo `--features mssql`, fork-issued admin token as the cross-boot
  credential) — **56/56 byte-match** after the single harness normalization
  (dev-mode `extensions.stack` strip), verified two ways: live HTTP shadow
  diff (engine on :8067 vs fork on :8066, rerun byte-stable after the
  IDENTITY-reseed tidy) and the flag-gated in-process replay (rerun-stable
  via the cascade-safe DELETE + unconditional `DBCC CHECKIDENT RESEED`
  tidy) — plus the auth cross-boot proof
  (`crates/auth/tests/cross_boot.rs` mssql variant) resolving a fork-issued
  token against the uniqueidentifier-bearing fork schema — all riding the
  TDS bridge (sqlx-mssql-rs 0.1.3 over Microsoft mssql-tds 0.3 — see
  workspace Cargo.toml for the full driver verdict; sqlx 0.9.1 itself ships
  no mssql database).
- **Capture hygiene**: raw response bytes, never re-serialized; capture script
  mirrors `tests/shadow_selftest.rs` `encode_uri_component`.

## Dialect delta — sqlite goldens (`../matrix.json`) vs fork-mssql bytes

10 of 56 fixtures diverge; **all** divergence falls into one byte family plus
one capture artifact. Everything else — filters, deep reads, aliases,
aggregates, quirks, error shapes — is byte-identical across dialects. Notably
the mysql families largely **do not** apply on mssql: the field order rides
**DDL/ordinal order** (pg/sqlite-shaped — mssql `INFORMATION_SCHEMA`/`sys.`
catalog scans serve definition order, no alphabetical-dictionary quirk), and
the integer aggregates stay JS **numbers** — `SUM(int)` is INT and
`AVG(int)` is INT in T-SQL, so there is no DECIMAL-as-text aggregate family
(none of the aggregate_* fixtures diverge from sqlite at all).

| Fixture | sqlite golden | fork-mssql | Family | Engine matched fork-mssql |
|---|---|---|---|---|
| `plain_get` | `published:1` | `published:true` | (1) bit-as-boolean | ✅ 56/56 |
| `fields_wildcard` | `published:1` | `published:true` | (1) | ✅ |
| `fields_deep_wildcard` | `published:1` | `published:true` | (1) | ✅ |
| `meta_total_count` | `published:1` | `published:true` | (1) | ✅ |
| `meta_filter_count` | `published:1` | `published:true` | (1) | ✅ |
| `meta_both` | `published:1` | `published:true` | (1) | ✅ |
| `group_by` | `published:0/1` | `published:false/true` | (1) | ✅ |
| `single_read_meta` | `published:1` | `published:true` | (1) | ✅ |
| `post_create` | `published:1` | `published:true` (id 6 on both) | (1); id matches (fresh counter) | ✅ |
| `quirk_health_admin` | `sqlite3:responseTime` | `mssql:responseTime` | (2) client-label health check (status_only in replay) | ✅ |

**Family (1) — bit-as-boolean (9 fixtures).** The fork's mssql DDL spells a
boolean field as `bit` (`sys.tables` introspection: `published bit NULL`),
and tedious decodes BIT payloads to JS **booleans** — `true`/`false` on the
wire, unlike mysql TINYINT(1)'s `0/1` numbers or sqlite's integer booleans.
pg matches sqlite's `1/0` here (a byte coincidence of its driver decode, not
of typing); mssql is the first rung where the wire carries real booleans on
this fixture set. The engine reproduces it directly in `decode_cell_mssql`:
`bit` → `Value::Bool` (TDS type map verified live in the driver spike:
`bit` → bool; `int/tinyint/bigint/intn` → i64; `decimal/money` → exact text;
`nvarchar` → string; `uniqueidentifier` → canonical uuid text).

**Family (2) — client-label health check (1 fixture).** `/server/health`
renders `mssql:responseTime` (the fork's `getDatabaseClient()` spelling) where
sqlite renders `sqlite3:responseTime`, with timing numbers that are
inherently per-capture. The replay treats this fixture `status_only` (the
pg/mysql matrices already do; the check's *shape* — status/componentType/
observedUnit/threshold keys — is dialect-identical).

## What mssql does NOT change (mysql-rung divergences that don't apply)

- **Field order stays DDL/ordinal** — the fork's mssql `overview()`
  (packages/schema/src/dialects/mssql.ts) reads `sys.columns` (types ⋈
  tables) ordered `t.name, c.column_id`, i.e. definition order: `*
  expansion`, single-read defaults and create read-backs emit
  `id,title,views,published,author` exactly like sqlite/pg. The mysql
  alphabetical-dictionary family is absent.
- **Integer aggregates stay numbers** — `COUNT/SUM/MIN/MAX` over INT are INT
  in T-SQL (`{"count":5}`, `{"sum":{"views":150}}`, `min 10 / max 50`); no
  numeric-as-text pg family and no DECIMAL-as-text mysql family, and the
  map-form `aggregate_avg` crashes with the identical
  `fields is not iterable` 500 bytes (canonical_body-normalized). All five
  aggregate_* fixtures are byte-identical to sqlite (`intn`/`decimal`
  aggregate type names verified in the spike).
- **`AVG(int)` truncates** — T-SQL integer division: the correct-mode fork
  bytes over views 10..50 + the created 99 row are `{"avg":{"views":41}}`
  (41.5 truncated), vs mysql's scale-4 `"41.5000"` and pg's 16-digit numeric
  text. The replay asserts the fork's exact 41 in correct mode.
- **The create counter lands id 6** on a fresh boot (same as sqlite/mysql/pg),
  and **`DBCC CHECKIDENT (…, RESEED, n)` lowers freely** — the mysql
  persisted-counter quirk has a clean mssql analog; the replay tidy deletes
  the created rows (junction-first: FKs are enforced deletes with no
  `FOREIGN_KEY_CHECKS` knob) and reseeds unconditionally to 5, probed via
  `IDENT_CURRENT('blog_posts')` (`numeric(18,0)` → exact-text decode).
- **uuid identity columns are native `uniqueidentifier`** (`directus_users`,
  `directus_sessions.user`) — like pg, unlike mysql's char(36). Comparisons
  bind NVARCHAR params and T-SQL's implicit varchar→uniqueidentifier
  comparison resolves them (cross-boot proof); `cast_suffix` stays empty
  (untyped params are the knex posture).

## mssql-only engine realities surfaced by this rung (the escalation list)

- **sqlx 0.9.1 has no mssql database** — docs.rs feature list is
  postgres/sqlite/mysql only. The rung rides `sqlx-mssql-rs 0.1.3` (an
  sqlx-core 0.9 `Database` over Microsoft's mssql-tds 0.3), opt-in behind
  the workspace `mssql` cargo feature because (a) the bridge is alpha-grade
  (small download base — recorded, not hidden), and (b) mssql-tds 0.3 pins
  OpenSSL TLS on Linux (no rustls option), so `openssl vendored` builds the
  native TLS from source on the parity box (no libssl-dev present). The
  official `mssql-rs`/`mssql-tds 0.5` line and tiberius 0.13 remain
  Tiberius-style (no sqlx Database) — wrapping one would be the next step
  if the bridge must be retired.
- **Parameters ride `@P1…`** — the bridge rewrites SQLx `?` markers in
  source order (literal-aware scan) before execution; knex's mssql client
  performs the same rewrite (`?` → `@p${n}` in its `positionBindings`). The
  `SqlDialect::placeholder` vocabulary now documents `@p{n}` per the fork's
  real wire spell; the engine keeps the `?` fragment convention and lets the
  bridge rewrite.
- **Pagination is a duality, not a LIMIT** — knex-mssql renders limit-only
  as `SELECT TOP (?)` and offset (+limit) as `ORDER BY … OFFSET ? ROWS
  [FETCH NEXT ? ROWS ONLY]` (T-SQL requires the ORDER BY; every paginated
  fixture carries sort), with limit/offset as bound parameters exactly where
  knex's `_getValueOrParameterFromAttribute` binds them. `limit()` itself
  renders '' — there is no LIMIT syntax. The create read-back lowers to
  `SELECT TOP (1) … ORDER BY [id] DESC`.
- **`output inserted.` is the knex-mssql RETURNING spell** (the pg-RETURNING
  analog the runbook flagged); the engine keeps the shared second-fetch
  read-back shape (ORDER BY pk DESC + TOP (1)), which the live fork
  byte-verified — SCOPE_IDENTITY()/OUTPUT INSERTED were validated in the
  driver spike as available wire primitives.
- **DATE/DATETIME2/DATETIMEOFFSET decode to null** — the bridge (like sqlx
  without chrono on the mysql rung) exposes no public decode in this build
  and no matrix or system-meta surface carries date/time columns; the
  session-expiry filter rides server-side `GETDATE()` per the fork's
  `useUTC:false` merge (`api/src/database/index.ts` mssql arm) — recorded in
  `CONTRACT.toml [rung.mssql]` known_gaps.
- **BIT comparisons bind cleanly** (`filter[published][_eq]=true` → BIT
  param), `LIKE` on mssql rides the knex-mssql `collate
  SQL_Latin1_General_CP1_CS_AS` spelling (case-sensitive — the filter
  fixtures are ASCII and byte-identical cross-dialect), and mssql aggregates
  arrive under the bridge's nullable `intn` type spelling — all verified in
  the live spike against the runbook stack.

Teardown: the mssql container (`directus_mssql_1`, ephemeral — compose
declares no volumes) is stopped/removed after capture; re-boot recipe in
`metis-program/evidence/dialect-stack-runbook.md` §11.
