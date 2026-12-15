# MySQL-rung goldens + dialect delta

`matrix.json` — the 56-fixture golden matrix **captured from the live fork**
(`pnpm dev` on :8062, `NODE_ENV=development`, seeded parity fixtures) against
the runbook MySQL (`directus_mysql_1`, `mysql:9.7` — 9.7.4, 127.0.0.1:5101, db
`directus_dev_mysql`, seeded parity fixtures 4/5/3/4, 2026-12-15). Captured
with the same wire encoding the sqlite/pg matrices were captured with
(spaces/braces/quotes `%`-encoded).

- **Conformance target**: the engine replays these bytes in-process
  (`crates/api/tests/mysql_replay.rs`, flag `DIRECTUS_MYSQL_TEST=1`, fork-issued
  admin token as the cross-boot credential) — **56/56 byte-match** after the
  single harness normalization (dev-mode `extensions.stack` strip), verified
  two ways: live HTTP capture diff (engine on :8063 vs fork on :8062) and the
  flag-gated in-process replay — plus the auth cross-boot proof
  (`crates/auth/tests/cross_boot.rs` mysql variant) resolving a fork-issued
  token against the char(36)-bearing fork schema.
- **Capture hygiene**: raw response bytes, never re-serialized; capture script
  mirrors `tests/shadow_selftest.rs` `encode_uri_component`.

## Dialect delta — sqlite goldens (`../matrix.json`) vs fork-mysql bytes

10 of 56 fixtures diverge; **all** divergence falls into the two byte families
below. Everything else — filters, deep reads, aliases, quirks, error shapes —
is byte-identical across dialects. Notably the pg families largely **do not**
apply on mysql: boolean typing stays `1/0` (mysql2 parses TINYINT(1) as a
number) and bigint aggregates stay numbers (mysql2 `parseLengthCodedInt`,
`supportBigNumbers` off) — mysql matches sqlite on both.

| Fixture | sqlite golden | fork-mysql | Family | Engine matched fork-mysql |
|---|---|---|---|---|
| `plain_get` | `id,title,…` keys | `author,id,…` keys | (1) alphabetical field order | ✅ 56/56 |
| `fields_wildcard` | `id,title,…` | `author,id,…` | (1) | ✅ |
| `fields_deep_wildcard` | nested `id,name,country` | nested `country,id,name` | (1) | ✅ |
| `meta_total_count` | `id,title,…` | `author,id,…` | (1) | ✅ |
| `meta_filter_count` | `id,title,…` | `author,id,…` | (1) | ✅ |
| `meta_both` | `id,title,…` | `author,id,…` | (1) | ✅ |
| `single_read_meta` | `id,title,…` | `author,id,…` | (1) | ✅ |
| `post_create` | `id,…` keys | `author,null…` keys (id 6 on both) | (1); id matches (fresh counter) | ✅ |
| `aggregate_sum` | `{"views":150}` | `{"views":"150"}` | (2) decimal-as-string | ✅ |
| `aggregate_sum_bracket_string` | `150` | `"150"` | (2) | ✅ |

**Family (1) — alphabetical field order (8 fixtures).** `*` expansion,
single-read defaults and create read-backs emit keys in the fork's schema
field order, which on mysql comes from `@directus/schema`'s MySQL
`overview()`: `INFORMATION_SCHEMA.COLUMNS` walked with **no ORDER BY** — and
MySQL 8/9's data dictionary serves those rows alphabetical by table/column
(fork output verified alphabetical on every fixture table, FK columns
included; the fork's own join+`.sort()` post-processing does not disturb it
on 9.7). pg/sqlite introspection rides definition order, so their fields
come out `id,title,views,published,author`. sqlite-vs-mysql diverges in
exactly these 8; versus pg the same 8 diverge differently (pg boolean
`true/false` vs mysql `1/0` inside the same fixtures).

The engine reproduces the fork's mysql order deterministically via
`ORDER BY COLUMN_NAME` in `crates/schema/src/introspect.rs` — verified
equivalent to the fork's DD order on the capture stack. The DD's no-plan
order is **not contractual across churn** (a TRUNCATE/rebuild cycle flipped
the physical scan back to ordinal order mid-session while the fork's
observed order stayed alphabetical), so the explicit sort is load-bearing.

**Family (2) — decimal-as-string (2 fixtures).** MySQL `SUM(int)` →
`DECIMAL(32,0)` at the server, and mysql2 hands every NEWDECIMAL back as
text (`decimalNumbers` off — knex's mysql2 dialect sets no casting), so
`sum` rides `{"views":"150"}` like pg's numeric-as-text. mysql2's
`LONGLONG` arm does **not** apply: `count(*)` is BIGINT and mysql2 (unlike
node-pg's int8 parser) parses it to a JS number, so `aggregate_count` stays
`{"count":5}` — sqlite-shaped. `aggregate_avg` crashes identically on mysql
(same 500 bytes, `fields is not iterable`); the correct-aggregate mode
proves the DECIMAL decode live-proven on both sides: fork avg-JSON vs
engine `CorrectAggregate` — `{"avg":{"views":"41.5000"}}` byte-equal
(scale-4 DECIMAL text, `rust_decimal` Display preserves the server scale).
The in-process replay asserts those shapes
(`mysql_correct_aggregate_mode_serves_fork_json_aggregate_shape` — folded
into the replay test to keep the shared parity DB race-free).

## What mysql does NOT change (pg-rung divergences that don't apply)

- **Booleans stay `1/0`** — mysql2 has no TINYINT(1)→boolean casting and the
  fork's schema layer types the field `boolean` (its tinyint(1) override)
  but reads hand driver values through uncast. The fork's mysql DDL for a
  boolean field is `tinyint(1) DEFAULT '0'`.
- **Bigint stays a number** — aggregate counts are `{"count":5}`, not pg's
  `"5"`.
- **uuid identity columns are `char(36)`** — the fork's mysql migrations
  spell uuid as varchar-family text; comparisons bind bare (`cast_suffix` is
  empty on mysql), no `::uuid` casts like pg, and the cross-boot proof
  resolves `directus_access`/`directus_roles` joins that way.
- **`int unsigned`** is the fork's auto-increment PK spelling on mysql — the
  decoder routes it through sqlx's unsigned arm; values match sqlite's
  numbers.

## mysql-only engine realities surfaced by this rung (the escalation list)

- **`ALTER TABLE … AUTO_INCREMENT` cannot lower an advanced InnoDB counter**
  (verified live: counter 8, rows ≤5, pin to 6 → no-op). pg's
  `RESTART WITH` has no analog; deletion never resets, restart doesn't reset
  on 8+ (persisted counter), and even `TRUNCATE` recreates from the
  dictionary while `information_schema.AUTO_INCREMENT` is a stale estimate
  (DDL said 6 while the estimate read 8 — the exact-display probe must parse
  `SHOW CREATE TABLE`). The replay's tidy mirrors the fork's own reset path:
  `TRUNCATE` (re-derives the dictionary to 1) + explicit seeded ids 1..5 —
  reruns are byte-stable without reseeding, and the TRUNCATE needs
  `FOREIGN_KEY_CHECKS = 0`, which is session-scoped (every tidy statement
  shares one scope/connection). MariaDB contrast: `ALTER TABLE …
  AUTO_INCREMENT` lowers freely there (note row below).
- **Reads never re-cast driver values on this fork** — the `boolean` field
  type exists in the schema but the wire carries `0/1`; any Rust path casting
  by field type would diverge.
- **mysql parses pg-style double quotes as string literals** — the fork's
  mysql2 lowering backticks every identifier; hardcoded `"directus_sessions"`
  -style raw SQL in the auth/meta reads would silently compare against
  string constants on mysql (caught on cross-boot live-green).
- **`GROUP BY` no longer implicitly sorts** (MySQL 8.0.13+): the fork's
  `get-allowed-sort.ts` injects `sort = group[0]` for grouped queries, and
  `apply-query`'s `sort[0] === group[0]` special case orders by it — the pg
  rung matched only by hash-order coincidence; mysql surfaced the missing
  injection as a live byte divergence.
- **knex runs mysql over the text protocol (`conn.query`)**; sqlx prepares.
  Observably identical for every matrix surface (values decode the same
  across protocols), recorded here as a verified equivalence.
- **DECIMAL/NEWDECIMAL is ASCII text even over the binary protocol**, so the
  rust_decimal text path reproduces mysql2's string surface without a
  protocol fork.

## MariaDB 12.3 rider (fork `DB_CLIENT=mysql` on :5102 — note rows, not a rung)

MariaDB rides the fork's `mysql` client (no `mariadb` mapping in the fork —
PARITY_HARNESS §3). Fork-on-maria vs fork-on-mysql captured: **48/56 byte-
equal; the 8 mismatches are exactly family (1), in the opposite direction**
— MariaDB's `INFORMATION_SCHEMA.COLUMNS` serves the fork **DDL/ordinal
order** (`id,title,views,published,author`, pg/sqlite-shaped) where MySQL
9.7's serves alphabetical. Values, quirks, aggregates (decimal-as-string),
booleans (0/1) and error bytes are identical; the create row landed at id 6
on both (fresh counters).

Engine-on-maria (same binary, `DB_PORT=5102`): **48/56 vs fork-on-maria**,
mismatches = the same 8 order-family fixtures (the engine carries the mysql
rung's pinned alphabetical order) — i.e. the engine tracks the fork on
maria exactly as it does on mysql; a future mariadb rung would need its own
introspection ordering (ordinal on maria vs COLUMN_NAME on mysql) and
nothing else. `ALTER TABLE … AUTO_INCREMENT=6` lowered the maria counter
freely (no persisted-counter quirk), which made the maria capture-tidy a
one-liner. A fork `/server/info` probe shows **no database-version surface**
in this REBORN build (`project/…/version/license` keys only — upstream's
`node`/`database` info block is absent), so the "server-info version string"
divergence case does not apply.

MariaDB container torn down (ephemeral, no volumes); evidence files:
`/tmp/opencode/mysql-rung/node-maria.json`, `rust-maria.json`,
`diff-maria-vs-mysql.json`, `diff-rust-maria.json`.
