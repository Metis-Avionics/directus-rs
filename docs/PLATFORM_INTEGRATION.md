# PLATFORM_INTEGRATION.md — Metis-Avionics platform contracts

Status: **wiring deferred**. The platform integration wave is running; these
dependencies are **not** taken yet (no path deps in any Cargo.toml as of M0). The
seams are documented in the crates that will consume them, and this file is the
contract record.

## Pin rule

* All platform dependencies follow the exact-pin convention (`=X.Y.Z`, same as every
  other dependency — see AGENTS.md §1).
* During integration they land as **path deps** (`/home/mint/theSix`, `/home/mint/theDAF`)
  with a documented `version = "…"`, so the crates.io pin is enforced the moment
  publishing happens. Swapping path → crates.io pin then requires **zero code change**.
* Version upgrades move in the workspace `[workspace.dependencies]` table only, one
  commit per dependency, with the session note recorded.

## Contracts

| Dependency | Pinned version | Consumed by | Seam | Integration status |
|---|---|---|---|---|
| `thesix` | `0.6.0` | `crates/router` (governor) | route/rung policy source, kill switches | documented seam only (`crates/router` module docs) |
| `daf-six` | `0.3.2` | `crates/cache`, `crates/store` | six cache tiers behind the sealed-generation protocol; repository backing for `DataAccess` | documented seam only (`crates/cache` module docs) |
| `daf-crypto` | `0.3.2` | `crates/auth`, `crates/store`, M3 edge | token/session engine, CAS digests (`sha3-256:`), TLS 1.3 + hybrid ML-KEM, ML-DSA mTLS termination | documented seam only (`crates/auth`, `crates/store` module docs) |
| `daf-agents` | `0.1.0` | `crates/agents` | agent runtime the tool trait plugs into | documented seam only (`crates/agents` module docs) |

### theSix 0.6.0 — what the router expects

* The Governor (M2/M3) reads rung policy (route → rung, bake-out percentages, kill
  switches) from theSix 0.6.0 instead of the in-process `Governor` stub. The stub's
  `pin`/`start_rung` shape is the replacement target; the wire-up changes one call
  site (`Governor::start_rung`).
* The external router split (M2) means the governor process may run outside the API
  binary; `crates/router::dispatch_from` stays pure so both processes share it.

### daf-six 0.3.2 — what cache/store expect

* Six cache tiers: `crates/cache` fixes the *sealed generation* semantics that any
  tier implementation must honor: stale generation ⇒ treat as miss, count loudly
  (`TierHealth::record_stale_hit`), never serve, never poison-promote.
* `DataAccess`/`CasRepository` (crates/store) are the daf-repository-semantics seams;
  the daf-six-backed implementation provides the gate + repo machinery, returning
  `directus-core` errors on the wire taxonomy.

### daf-crypto 0.3.2 — what auth/store/edge expect

* Session/token verification engine for `crates/auth` (M4 flows).
* Digest namespace for the CAS (`Digest::new("sha3-256", …)` today — the algorithm
  prefix matches the daf-crypto digest shape).
* M3 edge termination: TLS 1.3 + hybrid ML-KEM key agreement, ML-DSA (post-quantum)
  mTLS between the edge and upstream rungs. Owned by the proxy rung; the native rung
  never sees raw TLS state.

### daf-agents 0.1.0 — what agents expect

* The rig-based tool loop lands at M4 on daf-agents; `AgentTool` output types are
  already rig `ToolOutput`s so the runtime bridges without re-shaping tools.
* The invariant is non-negotiable: tools access data **only** via
  `directus-store` DataAccess repositories behind the permission gate.

## Vendored today (not deferred)

| Dependency | Version | Status at M0 |
|---|---|---|
| `rig-core` | `=0.48.0-rc.2` | pinned, verified on crates.io (newest release, `rust_version` 1.97.1, edition 2024, `max_stable_version` 0.47.2 — the task-pinned rc is the intended target). **No deviation from the task spec.** |

When the platform wave finishes and daf-agents lands, re-evaluate whether rig-core
stays a *direct* pin or becomes a transitive of daf-agents (record decision in the
session notes).
