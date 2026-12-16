# Third-party notices & license posture

This repository is an independent Rust implementation of the Directus API
experience, written against behavioral contracts (test suites, golden
captures, differential conformance) rather than translated source. No
TypeScript source files, code fragments, or file structure from the original
implementation were copied.

## License of this repository

MIT — the Rust code in this repository is licensed MIT (root `LICENSE`,
`Copyright (c) 2026 Metis-Avionics`), per the license decision of record
(2026-12-16): **directus-rs is MIT-licensed as an MSCL-1.0-GPL product
derivative.** The MSCL lineage lives in the notice below, never in the
`license` rows: every `Cargo.toml` declares `license = "MIT"` (workspace row +
the standalone `directus_api_sealed_bench` crate).

## Reference implementation notice

The behavioral reference used during development is Directus, distributed
under the Monospace Sustainable Core License, Version 1.0 (MSCL-1.0-GPL),
Copyright 2026 Monospace Inc.
- No MSCL-licensed *expression* is carried as-is — no vendored fork source of
  any kind (see the derived-code mapping below); the derivative lineage is
  behavioral re-expression, covered by this notice and the decision of record.
- Per behavioral-conformance methodology, divergences from the reference are
  documented rather than absorbed (quirk ledger).
- If any portion of this repository were nonetheless deemed a derivative of
  the reference implementation, it is redistributed consistently with
  MSCL-1.0-GPL (Permitted Purpose: non-competing, no fee imposed; license
  text and notices preserved; grant of future GPL-3.0 acknowledged).
- No fees are charged for this repository or its builds. It exists as a
  free, self-hosting, post-quantum-hardenable implementation layer.

### Derived-code mapping (which crate paths carry the derivative lineage)

Cited decision of record (2026-12-16): the repository is **MIT as an
MSCL-1.0-GPL product derivative** — the lineage below is carried by this
notice, not by the `license` rows.

- **Unmodified upstream vendoring: none.** No file from the reference
  implementation is vendored as-is, in whole or in part; no `.ts` source
  exists in this repository. This row corrects nothing that previously
  misstated — it is stated now as a positive checked fact.
- **Adapted / re-expressed derivative code (MSCL-1.0-GPL lineage notice
  applies), by crate path** — each row is a behavioral port of a fork
  mechanism, proven byte-level against live fork captures (program-side
  inventory: `metis-program/evidence/removal-inventory.md`; per-mechanism
  proofs: the repo quirk ledger and `COMPATIBILITY.md`):
  | crate path | fork mechanism ported | derivative class |
  |---|---|---|
  | `crates/api` | items engine + controllers + envelope discipline (1,598-line fork route; 56/56 golden byte-match across 6 dialects) | adapted re-expression |
  | `crates/auth` | login/refresh/logout, argon2 parameter set, token envelope (fork-exact bytes, m5-gate audited) | adapted re-expression |
  | `crates/schema` | schema-apply rung (POST /collections, /relations, /permissions dispatch) | adapted re-expression |
  | `crates/permissions` | policy/permission engine semantics (process-ast lineage) | adapted re-expression |
  | `crates/query` | filter/AST parse + evaluation semantics | adapted re-expression |
  | `crates/db` | knex query-shape mirror + per-dialect introspection orders | adapted re-expression |
  | `crates/store` | DataAccess valve + payload validate-batch semantics | adapted re-expression |
  | `crates/flows` | 9 of 17 fork flow ops + `redactObject` port (oracle battery byte-pinned) | adapted re-expression |
  | `crates/mcp` | fork MCP route inventory + gate order; the 12-tool catalog mirrors the fork's list **as data, verbatim** | adapted re-expression (data-table parity) |
  | `crates/ext-host` | extension-host capability inventory + `directus:api` log/sleep/request parity | adapted re-expression |
  | `crates/cache` / `crates/router` | fork cache-family semantics / fork route inventory | adapted re-expression |
- **Reference-only (independent work, no derivative lineage claimed):**
  `crates/core` (engine infrastructure), `crates/web` (Dioxus console),
  `xtask`, `xtest`, `testkit`, `tests/web/e2e`,
  `crates/api/benches-sealed` (bench harness), and all CI/policy tooling —
  written to the behavioral contracts, not ported.
- The reference *itself* is used read-only: fork boots serve as the conformance
  oracle; captures live under the repo's committed goldens; nothing from the
  fork binary ships.

## Trademarks

"Directus" and related marks belong to Monospace Inc. This repository uses
them nominatively, solely to identify the behavioral reference and the
compatibility target. No logos or brand assets are reproduced.

## Ecosystem notices

Dependencies are MIT/Apache-2.0/BSD/ISC/Zlib/Unicode-class per `deny.toml`
(carriers reviewed in CI). The rig-core framework is MIT.
