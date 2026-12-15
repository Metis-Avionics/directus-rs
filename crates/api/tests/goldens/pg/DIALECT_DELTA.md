# Postgres-rung goldens + dialect delta

`matrix.json` — the 56-fixture golden matrix **captured from the live fork**
(`pnpm dev` on :8056, `NODE_ENV=development`, seeded parity fixtures) against
the runbook Postgres (`directus_postgres_1`, 127.0.0.1:5100, db
`directus_dev_pg`, 2026-12-15). Captured with the same wire encoding the sqlite
matrix was captured with (spaces/braces/quotes `%`-encoded).

- **Conformance target**: the engine replays these bytes in-process
  (`crates/api/tests/pg_replay.rs`, flag `DIRECTUS_PG_TEST=1`, fork-issued
  admin token as the cross-boot credential) — **56/56 byte-match** after the
  single harness normalization (dev-mode `extensions.stack` stripped).
- **Capture hygiene**: raw response bytes, never re-serialized; capture script
  mirrors `tests/shadow_selftest.rs` `encode_uri_component`.

## Dialect delta — sqlite goldens (`../matrix.json`) vs fork-pg bytes

12 of 56 fixtures diverge; **all** divergence falls into the two byte families
below (plus one capture-timing artifact). Everything else — filters, deep
reads, aliases, quirks, error shapes — is byte-identical across dialects.

| Fixture | sqlite golden | fork-pg | Family | Engine matched fork-pg |
|---|---|---|---|---|
| `plain_get` | `"published":1` | `"published":true` | (1) boolean typing | ✅ 56/56 |
| `fields_wildcard` | `1` | `true` | (1) | ✅ |
| `fields_deep_wildcard` | `1` | `true` | (1) | ✅ |
| `meta_total_count` | `1` | `true` | (1) | ✅ |
| `meta_filter_count` | `1` | `true` | (1) | ✅ |
| `meta_both` | `1` | `true` | (1) | ✅ |
| `group_by` | `{"published":0}` / `1` | `false` / `true` | (1) | ✅ |
| `single_read_meta` | `1` | `true` | (1) | ✅ |
| `post_create` | `"published":1`, `id:6` | `"published":true`, `id:7` | (1) + capture artifact (create-time sequence position) | ✅ |
| `aggregate_count` | `{"count":5}` | `{"count":"5"}` | (2) int8-as-string | ✅ |
| `aggregate_sum` | `{"sum":{"views":150}}` | `{"sum":{"views":"150"}}` | (2) | ✅ |
| `aggregate_sum_bracket_string` | `150` | `"150"` | (2) | ✅ |

**Family (1) — boolean typing.** pg's `BOOLEAN` round-trips natively and the
fork's payload service passes the driver bool through; sqlite stores the same
field under integer affinity, so the fork surfaces `1/0`. The engine mirrors
both verbatim (`decode_cell_sqlite` int path, `decode_cell_postgres` bool
path).

**Family (2) — int8-as-string.** node-pg's default `int8` parser keeps the
text (JS Number precision guard), so *every* bigint at the fork is a string on
pg. Aggregate `count`/`sum` inherit that; `meta` counts alone are converted
back (`meta.ts` runs `Number(records[0].count ?? 0)`). `min`/`max` stay
int4→number; `avg` rides NUMERIC (see below). The engine reproduces each
surface exactly (int8 → string; meta path folds back per `filter_count`).

**NUMERIC (not a matrix delta but a pg-only surface).** `avg(int)` returns
pg's NUMERIC, printed by `numeric_out` in canonical text — engine decodes the
binary wire format to the same string (`"30.0000000000000000"` with full
dscale zeros). sqlite `avg` is a bare float (`30`) — the fork-pg capture for
`aggregate_avg` is the *crash-mode* 500 (`fields is not iterable`), identical
across dialects, so avg bytes are proven in the correct-aggregate mode via the
fork's own working JSON aggregate shape.

## uuid / prepared-statement engine surface (pg-only, no sqlite analog)

Recorded in `crates/db/CONTRACT.toml` `[rung.pg]`:

- Fork identity tables (on pg) carry uuid PKs/FKs (`directus_roles.id`,
  `directus_access.role/user/policy`, `directus_sessions.user/share`). knex
  sends value params **untyped** and pg infers; sqlx declares TEXT — the
  engine appends the column-family cast server-side (`cast_suffix`, sqlite
  stays bare) so behavior matches the fork's driver semantics.
- `directus_sessions.expires` is `timestamptz` on pg (unix-ms integer on the
  sqlite fixture): session-expiry filters use `now()` on pg (the same
  "not expired at request time" filter the fork's `new Date()` bind performs).
- pg prepared statements reject multi-command text (`42601`); sqlite exec
  allows it — write paths split statements inside
  `Db::execute_in_transaction` (the tx scope keeps them atomic).
