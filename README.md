# directus-rs

**Rust strangler-fig migration of the Directus API** (Node.js → Rust), running on the
Metis-Avionics platform (theSix 0.6.0, daf-six, daf-crypto, daf-agents).

Directus is a headless CMS/API over any SQL database. This repository rebuilds the
API in Rust behind the running Node fork **(`/home/mint/directus`, the behavioral
oracle)** using the strangler-fig pattern: every route exists as a per-route
fallback ladder and moves up the ladder (node → proxy → native) only as each Rust
implementation proves byte-level conformance.

```
┌ Native ─┐ full Rust implementation (M1: items-read engine, M4: writes/auth/…)
↓
┌ Proxy ──┐ Rust edge (M3: TLS 1.3 + hybrid ML-KEM, ML-DSA mTLS, governor policy)
↓
┌ Node ───┘ the un-migrated truth: the fork, called until M5 retirement
```

## Milestones

| Phase | Scope | Status |
|---|---|---|
| **M0** | This scaffold: workspace, exception taxonomy + envelopes, `/server/ping` + `/server/info`, rung-ladder skeleton, CI gate. All crates compile green with real unit tests. | ✅ done |
| **M1** | Items-read engine conformance (query AST → SQL per dialect, permission gate, shadow conformance vs the fork) | scaffolded |
| **M2** | External router split + sealed cache tier (six-tier daf-six cache, generation rebind, governor policy) | partial: sealed local tier + governor kill-switch/cache-pins/metrics landed 2026-12-18; external process + daf-six tiers closure-recorded (`docs/MIGRATION_PHASES.md`) |
| **M3** | Rust edge: TLS 1.3 + hybrid ML-KEM, ML-DSA mTLS, governor rung ladder native→proxy→node | partial: fallback metrics + passthrough-fidelity rule landed 2026-12-18; live proxy + TLS/PQC closure-recorded |
| **M4+** | Writes, auth, assets, websocket, GraphQL + rig-based agents/MCP | designed (`crates/store`, `crates/agents`) |
| **M5** | Node retirement | scoped: falsifiable milestones M5.1–M5.5 in `docs/MIGRATION_PHASES.md`; metrics slice landed, retirement not buildable yet |

The phase contracts live in [`docs/MIGRATION_PHASES.md`](docs/MIGRATION_PHASES.md); conformance
method (`blackbox` suite, shadow-diff harness, golden capture) in
[`docs/CONFORMANCE.md`](docs/CONFORMANCE.md).

## Crate map

| Crate | Role | Status |
|---|---|---|
| `crates/core` | Exception taxonomy (fork-mirrored, 41 upstream classes + the `NotImplemented` valve), wire envelopes (`{ errors: [...] }` / `{ data }`) | ready |
| `crates/schema` | `SchemaOverview` / `CollectionsMap` / `FieldsMap` / `RelationsMap` domain types | scaffold |
| `crates/db` | `Dialect` (fork `DatabaseClient`/`Driver` vocabulary) + `SqlDialect` trait; **no engine dep yet** | scaffold |
| `crates/auth` | Session / token types (redacted `Debug` on tokens) | scaffold |
| `crates/permissions` | `$CURRENT_USER`-family variable kinds, Accountability, raw permission filter | scaffold |
| `crates/query` | Query AST: fields / filter tree / sort / aggregate | scaffold |
| `crates/cache` | Six-tier sealed cache seam + generation rebind | documented seam |
| `crates/store` | `DataAccess` / `CasRepository` (daf-repository semantics) | documented seam |
| `crates/agents` | rig-based tool trait + NoopAgent valve | scaffold |
| `crates/mcp` | MCP parity lane (rmcp =3.15.0): the fork's `/mcp` tool table on the workspace's own axum router — TokenBucket rate limit, static-token auth + OAuth seam, tools through the permission-gated `DataAccess` seam (MCP = parity-only lane; native daf-agents is primary) | scaffold (tools = loud valves until store wiring) |
| `crates/router` | Governor rung ladder + `NotImplemented` valve dispatch | ready for M1 |
| `crates/api` | axum binary: `/server/ping`, `/server/info`, error wire contract, middleware wiring point | ready for M1 |
| `xtask` | `cargo xtask ci` (fmt + clippy + test gate); `pages` renders the static GitHub-Public-Identity site (README + COMPATIBILITY + quirk ledger + Track C M5 progress — no JS) | ready |
| `testkit` | Fault-injection stub, dev-only | ready |

## Platform integration (pending wave — do NOT add these path deps yet)

| Dependency | Version | Lands in | Status | Pin rule |
|---|---|---|---|---|
| `thesix` | **0.6.0** | router governor | path dep until published | `=0.6.0` exact |
| `daf-six` | **0.3.2** | `crates/cache` (six tiers), `crates/store` (repo backing) | path dep until published | `=0.3.2` exact |
| `daf-crypto` | **0.3.2** | `crates/auth` + `crates/store` digests + M3 edge crypto | path dep until published | `=0.3.2` exact |
| `daf-agents` | **0.1.0** | `crates/agents` runtime | path dep until published | `=0.1.0` exact |

Full contracts: [`docs/PLATFORM_INTEGRATION.md`](docs/PLATFORM_INTEGRATION.md).

## Vendored dependencies (taken now)

| Dependency | Version | Why now |
|---|---|---|
| `rig-core` | **`0.48.0-rc.2`** | agents tool surface exists in this scaffold (task spec pins it; verified on crates.io — newest version, `rust_version` 1.97.1, edition 2024; no deviation needed) |

## Conventions

Exact `=version` pins, `cargo xtask ci` as the only gate, loud degradation, conventional
commits, session handover notes — see [`AGENTS.md`](AGENTS.md).

## Quickstart

```sh
just            # list recipes
just ci         # the full gate (what CI runs)
cargo run -p directus-api   # serve /server/ping + /server/info on :8055
curl -s localhost:8055/server/ping   # → pong
```
