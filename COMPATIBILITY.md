# COMPATIBILITY.md — parity target, divergences, and announced breaking changes

Downstream-facing statement of what directus-rs is behaviorally compatible with, where it
knowingly diverges, and what is announced to break. Divergences are stated here before they
ship, not after. This document is the seed of the M4 breaking-changes announcement; it is
distilled from the conformance record, not from marketing intent.

**Last updated:** 2026-12-15
**Status markers** (every claim in this document carries one):

| Marker | Meaning |
|---|---|
| `verified` | demonstrated against evidence committed in this repository |
| `enforced` | a machine-checked gate fails on drift (test/contract/CI) |
| `in-progress` | landed in part; remaining scope is named |
| `pending` | announced, not landed |

**Licensing story:** the behavioral-reference, derivative-compliance, and trademark positions
are recorded in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) (summarized in §6).
**Quirk ledger (public extract):** [docs/quirk-ledger-public.md](docs/quirk-ledger-public.md).

---

## 1. Parity target and verification method

**Behavioral reference: the REBORN fork of Directus** (Node/TypeScript), pinned at a fixed
reference commit and used strictly as a behavioral oracle — it is never a shipped artifact.
This implementation matches the fork, not upstream `directus/directus`: where the fork itself
differs from upstream, the fork's byte behavior is the target, and those deltas are preserved
as parity rather than presented as our changes (`enforced` — see §3 and
[docs/CONFORMANCE.md](docs/CONFORMANCE.md)).

**Verification method** (`enforced` as a CI/capture discipline, [docs/CONFORMANCE.md](docs/CONFORMANCE.md) §6):

- *Byte matrix* — a canonical request matrix of 56 byte-captured fixtures per dialect,
  replayed against the candidate comparing status + a declared header subset + body bytes.
  One normalization is applied, documented and audited (dev-mode `extensions.stack` strip);
  nothing else is normalized.
- *Cross-boot* — credentials issued by the fork are resolved by the Rust side (and verified
  against fork-written identity schema) per dialect, proving the two implementations read the
  same database truth (`crates/auth/tests/cross_boot.rs`).
- *Divergence ledger per dialect* — every fixture that differs between dialects is classified
  into named byte families, per dialect, in
  [crates/api/tests/goldens/*/DIALECT_DELTA.md](crates/api/tests/goldens/pg/DIALECT_DELTA.md)
  and `[rung.*]` rows of [crates/db/CONTRACT.toml](crates/db/CONTRACT.toml).

**Current rung table** (`verified` rows carry committed goldens + replay tests):

| Dialect | Parity | Divergence ledger | Status |
|---|---|---|---|
| PostgreSQL | 56/56 byte-match vs live fork (captured 2026-12-15) | 12/56 two families (boolean typing; int8-as-string) | `verified` |
| MySQL 9.x | 56/56 byte-match vs live fork (MySQL 9.7.4) | 10/56 two families (alphabetical introspection order; decimal-as-string) | `verified` |
| CockroachDB | 56/56 byte-match vs live fork (v25.4, fork-native `cockroachdb` client) | two-way Node deltas recorded (54/56 vs pg; 43/56 vs sqlite), incl. the NUMERIC dscale family | `verified` |
| SQLite | hermetic baseline matrix (56 captures), in-process replay | baseline for all family tables | `verified` |
| MariaDB | rides the MySQL dialect per the fork's own client mapping (fork side: 48/56 rider capture) | order family flips to DDL-ordinal | `pending` (dedicated rung) |
| MS SQL Server | — | — | `pending` (feasibility wave; rung/mssql branch carries a 56/56 rung over the sqlx-mssql-rs TDS bridge, not yet merged) |
| Oracle | 56/56 byte-match vs live fork (23.26.4 Free, fork `oracledb` client, engine over Oracle's own `oracledb 26.0.0-beta.6` pure-Rust TNS driver, `--features oracle`) | 8/56 one oracle family (field order rides the fork's oracledb overview() plan order) + the sibling dev-stack posture (15/56 everywhere) and the client-label row | `verified` |

---

## 2. Extensions — the honest break (announced for M4)

The fork's extension host has two classes, and we do not pretend one behavior covers both.
Doctrine of record: the extension-host rulings (2026-12-15) recorded in the program governance
repository (`metis-program`, `evidence/extension-host-doctrine.md`).

| Extension class | Fork behavior | directus-rs behavior | Status |
|---|---|---|---|
| **Sandbox-class** (fork: isolated-VM copy boundary; SDK limited to `log`/`sleep`/`request`; `directus:api` imports only) | runs in a Node-hosted isolated VM | runs on **embedded Rust JS engines**: the sandbox host is deno_core-embedded (`directus-ext-host`), the flows `exec` op is rquickjs-embedded. Error bytes and execution limits may diverge from the fork's VM; every such divergence is ledgered, not hidden (ledger: [docs/quirk-ledger-public.md](docs/quirk-ledger-public.md) §5). The `directus:api` surface is fork-parity exactly (`log`/`sleep`/`request`, fork-exact strings, case-sensitive method grants) | `in-progress` (M4 — host skeleton landed, sandbox scope + import policy machine-checked) |
| **Unrestricted / unsandboxed** (fork: plain Node ESM imports with full runtime — services, live DB transactions) | full Node access | **HARD BREAK at M4 — loud, not silent.** No Node dependency ships, ever. Extensions in this class stop working at M4; the fork's `EXTENSIONS_MUST_LOAD` semantics govern what *can* load, not what cannot | `pending` (announced here; lands at M4) |
| npm / `node_modules` imports | resolved by Node | **vendor-only**: import resolution accepts exactly `directus:api` and relative vendored specifiers; npm specifiers and bare Node builtins are rejected with typed errors (no silent fallback, no registry fetch) | `enforced` (proptest-fuzzed import policy, `directus-ext-host`) |
| Filter-phase hook failure | fail-closed; catastrophic hook errors abort the whole API process | per-collection failure matrix: each collection's rung is governed policy (`fail-closed` loud 5xx default; optional `fail-open` skip + header). The matrix itself is GRC-governed surface. The fork's abort-the-process defect is retired by design (no shared process to abort) | `pending` (matrix types landed; application at the M4 GRC port) |
| Action hooks | fire-and-forget; lost on crash | **durable by default** (`parity.actions_durable = on`): at-least-once sealed-envelope dispatch with dedupe keys and dead-letter. This is an improvement *and* a behavior change: actions may run at-least-once instead of exactly-once-fire-and-forget; ledgered as a deliberate divergence | `in-progress` (sealed dispatch machine-checked in `directus-ext-host`) |
| Hook `context.database` | the caller's live transaction is shared with hooks | hooks get their **own connection/transaction**; hook writes survive a caller rollback. Divergence ledgered | `pending` (doctrine resolved; lands with the flows port at M4) |
| Marketplace | hosted registry with npm-package distribution | native `/extensions` REST port in M4 (no Node marketplace runtime) | `pending` (M4) |

**Corpus-audit sizing: `pending-this-week`.** The registry corpus audit (sandbox-class vs
unrestricted-class shares, npm-dependency share, api-version spread across the marketplace
listings) lands as a machine-readable artifact (`marketplace-corpus-audit.json`) in the
program governance repository. The class-size numbers in this section are populated from that
artifact when the audit finalizes; until then no share percentage is claimed.

**Fork binary posture:** the fork runs only in the conformance lane as a test oracle; it is
never packaged or shipped by this project (`enforced` at the dependency level — the crate
graph cannot include Node artifacts).

---

## 3. Behavioral divergences (ledger-provenanced)

The ledger stance, stated plainly (`enforced` — machine-checked in the conformance contract
and named proof tests):

1. **Fork bugs are replicated by default, with the fix behind a named flag.** Where the fork
   has a defect, the default candidate behavior is the fork's exact bytes (harness decision:
   replicate byte-exact). The corrected behavior ships behind an explicit flag so the choice
   is a deployment decision, never an accident.
2. **Deliberate improvements are flagged as divergences.** Where a behavior change was ruled
   (durable actions, hook-own-transaction, no-process-abort), it is ledgered as a divergence
   from the fork in §2 above, with its provenance.
3. **Fork-vs-upstream deltas are preserved as parity.** Removed routes and restricted surfaces
   of the fork are matched byte-for-byte and are listed here so downstream clients of *this*
   implementation are not surprised by the fork's own upstream differences.

| Behavior | Fork bytes | directus-rs | Mode / flag | Provenance | Status |
|---|---|---|---|---|---|
| Aggregate crash replication | `GET` map-form aggregates crash the fork with `500 INTERNAL_SERVER_ERROR` (`"fields is not iterable"`) | **Both, mode-flagged.** Default byte-replicates the fork's crash bytes; the correct aggregate behavior ships as the engine's primary path behind `parity.crash_replication` — flag ON (default) = fork bytes, flag OFF = typed correct aggregates. The harness diffs both modes and names the mode in divergence reports; both modes carry named proof tests | `parity.crash_replication` (default **ON**) | fork defect at `api/src/permissions/modules/process-ast/utils/extract-paths-from-query.ts:61`; contract rule `[contract.xtest.aggregate_parity]` in `living.toml` | `enforced` |
| `/server/health` gating | `403 FORBIDDEN` anonymously (upstream leaves it open) | preserved identically (this is fork parity, not a divergence of ours) | — | quirk ledger: `server_health_gated`; byte-pinned in the negative matrix | `enforced` |
| `meta` query values | restricted to `total_count`, `filter_count`; others → `400 INVALID_QUERY` | preserved identically (fork-parity; upstream accepts more) — stated so downstream clients do not report it to us as a bug | — | quirk ledger: `meta_restricted`; byte-pinned | `enforced` |
| `POST /items/:collection/query` | removed by the fork → `404 ROUTE_NOT_FOUND` (upstream has the route) | not implemented; the removed-route 404 shape is byte-preserved | — | quirk ledger: `post_items_query_removed`; byte-pinned | `enforced` |
| System collections via `/items/:collection` | `403 FORBIDDEN` even for admin tokens (fork policy-model gate) | preserved identically | — | quirk ledger: `system_items_denied` | `enforced` |
| m2m through-filter | `403 FORBIDDEN` for relational filter paths (fork field-existence validation) | preserved identically | — | quirk ledger: `m2m_through_filter_denied` | `enforced` |
| Error envelope | `{ errors: [{ message, extensions }] }` with `code` last; `stack` only in development | byte-identical envelope construction; dev `stack` stripped by the audited normalizer on both sides of comparisons | — | conformance contract §1, table-tested | `enforced` |

**Dialect byte families** (differences the fork itself exhibits between drivers — the engine
reproduces each, with zero dialect branches where possible) are ledgered per dialect in
[crates/api/tests/goldens/*/DIALECT_DELTA.md](crates/api/tests/goldens/pg/DIALECT_DELTA.md);
summary table there, status `enforced` by the replay batteries.

---

## 4. Security posture (summary)

| Control | Statement | Status |
|---|---|---|
| Edge transport | TLS 1.3-only (TLS 1.2 compiled out) with post-quantum-hybrid-first key agreement (X25519MLKEM768-class) on the Rust edge | `in-progress` (component-complete in the platform crates; edge deployment lands with the M3 router) |
| Internal fabric | ML-DSA (post-quantum signature) mTLS identity between internal rungs/services | `in-progress` (same wave) |
| Cache integrity | sealed cache tiers — **every tier** seals (sign + verify-before-serve; stale/mismatched entries reject loudly, never serve stale) | `in-progress` (platform-side complete; integration at the `crates/cache` seam pending) |
| Dynamic scanning (DAST) | CI runs continuously: ZAP passive baseline on PRs + full active weekly against a strict committed baseline-diff; Nuclei on PRs + weekly with pinned engine/template sha256s; SQLMap weekly-only on a throwaway seeded target. Every finding normalizes to a versioned findings schema (`mitred.findings/v1`) carrying CWE/CAPEC/ATT&CK mappings | `enforced` (first full-pipeline verdict on record: zero high-risk alerts, zero confirmed SQL injections, one informational finding) — [docs/SECURITY_SCANNING.md](docs/SECURITY_SCANNING.md), [`.scanning/findings-schema.json`](.scanning/findings-schema.json) |
| Attack-surface readout | the scanned surface is itself evidence: a hypergraph interchange (`mitred.interchange/v1`) emitted from the SAME seeded registry the scanners hit (golden-parity proved on every run), ingested by the pinned mitred consumer into the ontology and rendered as the deterministic attack-surface report. The live readout is published per commit at [reports/latest.md](reports/latest.md) (policy: [living.toml](living.toml) `[watching]`; runner: [`.github/workflows/mitred-watch.yml`](.github/workflows/mitred-watch.yml)) | `enforced` (posture table machine-recorded; report commit rule inside) |
| Threat ontology | findings and surfaces map to MITRE ATT&CK/CAPEC/CWE/D3FEND; D3FEND coverage figures are computed from the mapping, not asserted. Control mappings to NIST SP 800-53 and other frameworks are registry rows in the living records (this repo's `living.toml`; program `metis-program/living.toml`) | `in-progress` |
| Honest caveats | the public edge certificate is classical ECDSA (ecosystem compatibility); API token signatures stay classical until Node retires at M5 (fork JWT parity is a functional requirement). Both are recorded deliberately, not overlooked | `enforced` (on the record) |

---

## 5. Platform surfaces status

| Surface | Statement | Status |
|---|---|---|
| `directus:workers` | sealed job lanes over the platform worker substrate (sealed envelopes, dedupe, dead-letter, per-worker breakers) | `in-progress` (M4; typed seams landed in `directus-ext-host`) |
| `directus:ai` | model/rig-based agent tools over the gated data-access layer | `in-progress` (M4) |
| `directus:evidence` | evidence-plane access rides the permission-gated data-access repositories | `in-progress` (M4) |
| SDK invariant | platform SDK surfaces never take a database client; data reaches extensions only through the gated store; imports outside `directus:api` + vendored files are typed-rejected | `enforced` |
| MCP endpoint | parity/compatibility surface only (ecosystem clients expect it); it never gates internal capability and is served behind the same permission gate; graduates through the M4 conformance gate | `in-progress` |
| `/console` (operator console) | feature-gated mount (default-on in dev builds; API-only builds compile it out byte-identical); rides no API auth middleware, mirroring the fork's Studio-outside-the-authed-router posture; browser error-surface parity battery green (chromium + webkit); login/content flows land at M4; the Ladybird primary driver is pending acquisition (recorded honestly, never faked) | `in-progress` |
| Rust API docs | rustdoc builds with warnings-as-errors across all features inside the CI gate — the docs.rs posture. Crate publications are batched on a cadence separate from code waves; unpublished crates carry in-repo version tables | `enforced` (gate) / `pending` (publish batches) |

---

## 6. Provenance and licensing

- **This document** distills, and always defers to, the machine-checked record:
  [docs/CONFORMANCE.md](docs/CONFORMANCE.md) (method), `living.toml` (claims + evidence),
  [crates/db/CONTRACT.toml](crates/db/CONTRACT.toml) and
  [crates/ext-host/CONTRACT.toml](crates/ext-host/CONTRACT.toml) (quirk and rung rows),
  [docs/quirk-ledger-public.md](docs/quirk-ledger-public.md) (public quirk ledger extract).
- **Licensing:** this repository is licensed **MIT** (root `LICENSE`) as an
  MSCL-1.0-GPL product derivative — owner decision of record 2026-12-16.
  Built against behavioral contracts (goldens, differential conformance); no
  reference source file is copied. The reference-implementation notice and the
  per-crate-path **derived-code mapping** (which paths carry the MSCL-1.0-GPL
  lineage; unmodified vendoring = none; acknowledged future GPL-3.0 grant;
  trademark nominative use; no-fee commitment) live in
  [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
  The license review is engineering-grade; a formal legal pass is recommended before first
  external users. Dependency carriers are reviewed in CI (`deny.toml`).
- **Where divergences get their provenance:** every ledger row in this document names the
  fork source location, the committed golden/contract evidence in this repository, and — for
  program-level rulings — the governing record in the `metis-program` repository
  (program governance + evidence: `Metis-Avionics/metis-program`).

**M4 announcements on this page** (current state, re-checked at last-updated date):
the unrestricted/unsandboxed extension class breaks at M4; npm/node_modules imports are
vendor-only; hook transactions are per-hook; actions are durable by default; the marketplace
is a native port. These rows graduate from `pending` to `in-progress`/`enforced` in this
document in the same commit as the landing code, per the repo's evidence rule.
