# Cockroach-rung goldens + dialect delta

`matrix.json` — the 56-fixture golden matrix **captured from the live fork**
(`pnpm dev` on **:8064**, `NODE_ENV=development`, seeded parity fixtures; port
map extension recorded in the dialect-stack-runbook §10) against the runbook
CockroachDB (`directus_cockroachdb_1`, 127.0.0.1:**5113**→26257, db
`directus_dev_crank`, user `crank`, insecure single-node v25.4.23, in-mem store
4GB, 2026-12-15). The fork booted **`DB_CLIENT=cockroachdb`** (knex
`Client_CockroachDB`) — see the fork-boot gap below for why the honest pg-wire
spelling cannot. Captured with the same raw-bytes wire encoding as the pg rung
(spaces/braces/quotes `%`-encoded).

- **Conformance target**: the engine replays these bytes in-process
  (`crates/api/tests/cockroach_replay.rs`, flag `DIRECTUS_CRANK_TEST=1`,
  fork-issued admin token as the cross-boot credential, engine boots the
  **postgres dialect over the cockroach wire**) — **56/56 byte-match** after
  the single harness normalization (dev-mode `extensions.stack` stripped).
  Flag-gated siblings in the same test file: the cross-boot identity read
  (roles tree ⋈ policies on the uuid-bearing cockroach schema) and the
  CorrectAggregate NUMERIC pin.
- **Capture hygiene**: raw response bytes, never re-serialized; capture script
  mirrors `tests/shadow_selftest.rs` `encode_uri_component`.
- `post_create` is sequence-normalized at replay: leftover `capture create`
  rows deleted, `blog_posts_id_seq` restarted to the capture-time value **6**
  (`ALTER SEQUENCE … RESTART WITH`, live-verified on cockroach), tidied after.

## Fork-on-cockroach boot status (the conformance data, per the quirk-ledger discipline)

1. **`DB_CLIENT=postgres` (the honest pg-wire question) FAILS — captured, not
   a blocker.** cockroach's `version()` returns `CockroachDB CCL v25.4.23 …`;
   knex 3.1.0's `Client_PG._parseVersion` runs
   `/^PostgreSQL (.*?)( |$)/.exec(version)[1]` → `exec` null →
   `TypeError: Cannot read properties of null (reading '1')` at
   `knex/lib/dialects/postgres/index.js:135` (raw log: `crank-bootstrap-pg`,
   boot attempt on a fresh `directus_dev_crank`). **Compatibility knob that
   bypasses the probe**: `DB_VERSION` env — knex config `version` pre-set skips
   `checkVersion` entirely (`acquireRawConnection`: `if (!client.version)`).
   The knob attempt was executed (fresh `directus_dev_pgwire`) and fails
   DEEPER, at migration DDL: knex pg's schema compiler emits
   `alter table "directus_users" drop constraint "directus_users_email_unique"`
   → cockroach `unimplemented: cannot drop UNIQUE constraint … using ALTER
   TABLE DROP CONSTRAINT, use DROP INDEX CASCADE instead`
   (`alter_table_drop_constraint.go`). The pg-wire fork-gap therefore holds at
   two layers (connect probe + pg-flavored schema DDL); only the fork's native
   cockroach client path (knex crdb query/table compilers) clears both.
2. **`DB_CLIENT=cockroachdb` BOOTS FULLY** — the fork's native path:
   `Client_CockroachDB._parseVersion` = `versionString.split(' ')[2]`; the
   fork's pool `afterCreate` sets the documented compat knobs per session:
   `SET serial_normalization = 'sql_sequence'` + `SET default_int_size = 4`.
   Every migration applied (warn: `Experimental alter column in use`,
   cockroachdb/cockroach#49329); bootstrap → ping → login → parity-seed
   `authors [1,2,3,4], posts [1,2,3,4,5]` → anon health 403.

## Dialect delta — Node-vs-Node (the two-way table)

`pg/matrix.json` (runbook Postgres 18) vs `cockroach/matrix.json` vs the sqlite
base `../matrix.json`. Stack-strip + compact re-serialize only, no other
normalization.

| Fixture | sqlite golden | cockroach | pg | Family |
|---|---|---|---|---|
| `plain_get` | `"published":1` | `true` | `true` | (1) boolean typing |
| `fields_wildcard` | `1` | `true` | `true` | (1) |
| `fields_deep_wildcard` | `1` | `true` | `true` | (1) |
| `meta_total_count` | `1` | `true` | `true` | (1) |
| `meta_filter_count` | `1` | `true` | `true` | (1) |
| `meta_both` | `1` | `true` | `true` | (1) |
| `group_by` | `false`/`true` (from `0`/`1`) | `false`/`true` | `false`/`true` | (1) |
| `single_read_meta` | `1` | `true` | `true` | (1) |
| `post_create` | `published:1`, id 6 | `published:true`, id 6 | `published:true`, id 7 | (1) + capture artifact (sequence position at capture time) |
| `aggregate_count` | `{"count":5}` | `{"count":"5"}` | `{"count":"5"}` | (2) int8-as-string |
| `aggregate_sum` | `{"sum":{"views":150}}` | `{"sum":{"views":"150"}}` | `{"sum":{"views":"150"}}` | (2) |
| `aggregate_sum_bracket_string` | `150` | `"150"` | `"150"` | (2) |
| `quirk_health_admin` | checks keyed `sqlite3:` | checks keyed **`cockroachdb:`** | checks keyed `postgres:` | (3) health data-store check keyed by the DB_CLIENT label (fixture is `status_only` in the harness — body excluded from byte parity) |

**Parity headlines**: cockroach vs pg = **54/56** (2 divergences: family (3) +
the `post_create` sequence artifact); cockroach vs sqlite = **43/56** (13:
family (1) 8, family (2) 3, family (3) 1, artifact 1 — the same two byte
families the pg rung reported, plus (3), which is client-label typing, not
data typing). Everything else — filters, deep reads, aliases, quirks, error
shapes, `min`/`max` int4-as-number — is byte-identical across the three.

## Beyond-matrix probe surfaces (pg ↔ cockroach divergence families)

Recorded from live probes against the same seeded db (cockroach v25.4.23; pg
18 facts from the pg rung's evidence):

- **NUMERIC text form — dscale family.** cockroach `avg(int)` DIVIDES in
  DECIMAL and prints **dscale 18**: fork-on-cockroach avg bytes
  `{"data":[{"avg":{"views":"30.000000000000000000"}}]}`; fork-on-pg
  `{"data":[{"avg":{"views":"30.0000000000000000"}}]}` (**dscale 16**,
  pg `numeric_out`). The engine's `numeric_wire_to_canonical_text` decode
  reproduces each server's exact text from the binary wire — the correct-mode
  pin in `cockroach_replay.rs` holds the cockroach bytes; zero dialect
  branches needed.
- **`serial` is sequence-backed only under the fork's knob.** With
  `serial_normalization = 'sql_sequence'` (the fork sets it), cockroach
  `serial` PKs are pg-shaped: `information_schema.columns` reports
  `integer` + `nextval('public.blog_posts_id_seq'::REGCLASS)` — introspection
  rides the existing pg path unmodified. Without the knob cockroach renders
  serials as `rowid`-backed (the reason the knob exists; not exercised at the
  fork, which always sets it).
- **Sequence arithmetic is pg-same; sequence *display* is not.**
  `ALTER SEQUENCE … RESTART WITH n` → next `nextval` hands `n` (as pg).
  `SELECT last_value FROM <seq>` right after `RESTART WITH 5` displayed `4`
  while `nextval` handed out 5, then 6 — direct sequence-table reads are not
  ground truth on cockroach (cache display); the harness tidies never read
  them.
- **`SHOW DATABASES` semantics.** cockroach renders
  `database_name|owner|primary_region|…` region columns where pg's `\l` is
  name/owner/encoding/access; the engine never runs it (introspection is
  `information_schema`-based, which cockroach spells pg-compatibly:
  `integer`, `character varying`, `boolean` — recorded here as the reason the
  registry needed no dialect branch).
- **Wire casts.** `::uuid`/`::timestamptz`/`::text` casts exist on cockroach
  (v25.4) — the pg-rung `cast_suffix` binds round-trip (cross-boot test
  resolves the uuid identity on cockroach). Session-expiry filters use
  `now()` — same as the pg sentence.
- **Prepared statements reject multi-command text** — same 42601 class as pg;
  `execute_in_transaction`'s statement split carries over unchanged.

## Engine-surface conformance fixes (cockroach exposed; crates/db + crates/api)

- **`DB_CLIENT` spellings**: the fork boots knex alias spellings
  (`pg`/`postgresql`/`sqlite`) and first-class `mysql2`; the engine's
  `from_client` rejected `pg` (panic `unknown database client/driver: pg` at
  boot). Fix: `Dialect::from_knex_client` — the authoritative
  `DB_CLIENT` resolver mirroring knex 3.1.0 `SUPPORTED_CLIENTS ∪ CLIENT_ALIASES`
  (`lib/constants.js`), machine-checked by the db-crate spelling-table test;
  `state.rs` routes `DB_CLIENT` through it. `pgnative`/`better-sqlite3` are
  rejected at the spelling layer with the divergence recorded (the fork boots
  their knex clients but crashes `getDatabaseClient()` — "Couldn't extract
  database client" — an uncased class).
- **`DB_CLIENT=cockroachdb` boot**: `Db::connect(Dialect::CockroachDb)` opens
  the pg-wire pool and the handle reports `Dialect::Postgres` — mirroring the
  fork exactly (knex `Client_CockroachDB` *extends* `Client_PostgreSQL`; the
  fork's capabilities table maps `cockroachdb` →
  `CapabilitiesHelperPostgres` verbatim). Every dialect-gated pg surface
  (casts, capabilities, `now()` session expiry, wire decode, `$n` placeholders)
  therefore serves cockroach unchanged — proven by the 56/56 replay, the
  cross-boot, and the NUMERIC pin, not assumed.
- No engine read/write/query/query-permissions bug surfaced: the pg rung's
  surface was already cockroach-clean because cockroach is a pg-wire client
  that reproduces the node-pg scalar semantics (bool, int8-as-text, int4 as
  number) and pg-compat `information_schema`.

## uuid / prepared-statement surface

No cockroach-specific engine code exists — the postgres-rung surface
(`crates/db/CONTRACT.toml` `[rung.pg]`) IS the cockroach surface. The deltas
above live in server text (numeric dscale, version string), not in the engine.
