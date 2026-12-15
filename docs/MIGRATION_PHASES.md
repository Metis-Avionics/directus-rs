# MIGRATION_PHASES.md — M1..M5 of the Node.js → Rust strangler fig

Rule: a phase is *done* only when the blackbox suite (docs/CONFORMANCE.md) is green
against the fork for its whole scope, and the phase contract here is updated in the
same commit as the code.

## M0 — scaffold (done)

Workspace with exact pins, exception taxonomy + envelopes, `/server/ping` +
`/server/info`, the `NotImplemented` valve, rung ladder skeleton, xtask CI gate,
contract docs. All crates compile green with real unit tests. Nothing pretends to
serve data: the store is an explicit valve.

## M1 — items-read engine conformance

* `crates/query` grows the full filter/sort/aggregate parser verified against the
  fork's `apply-query` lowering.
* `crates/db` gains its first engine (postgres first) behind `SqlDialect` — this is
  where the engine dependency is allowed to enter.
* `crates/permissions` compiles raw filters into a typed gate; `crates/store` gets a
  real `DataAccess` implementation (gate inside the store).
* Golden capture batches 1–2 (docs/CONFORMANCE.md) drive acceptance; shadow-diff
  harness goes live in dev.
* Cache: request-level responses become cacheable behind the normalized key
  (`crates/cache::CacheKey` constructor goes real).

## M2 — external router split + sealed cache tier

* The Governor becomes an external process (theSix 0.6.0 policy source): rung
  decisions, bake-outs, kill switches move out of the API binary; `crates/router`'s
  dispatch stays shared and pure.
* The six-tier `daf-six`-backed cache lands with generation rebind (sealed tiers);
  promotion/demotion signals come from `TierHealth` counters.
* Route decisions become cache-aware (per-route cache generation pinning).

## M3 — Rust edge

* The proxy rung becomes the actual Rust edge: TLS 1.3 termination, hybrid ML-KEM
  key agreement, ML-DSA mTLS toward upstream rungs (daf-crypto 0.3.2).
* Governor rung ladder fully operational native → proxy → node, with per-route
  fallback metrics and loud-degradation logging as the only allowed degradation.
* Edge owns: request shadowing samples, response passthrough fidelity (headers, body
  bytes), and the valve retry contract documented in `crates/router`.

## M4+ — writes, auth, assets, realtime, graphs, agents

* Writes (create/update/delete, batch) and the transaction story per dialect.
* Auth: `/auth/login|refresh|logout`, OAuth providers, 2FA (daf-crypto engine).
* Assets: upload/download through `CasRepository`, transformations, `RANGE`/416.
* WebSocket (rest + graphql), heartbeat, collaborative editing.
* GraphQL read/write with fork-matched error projection (`process-error.ts` shapes).
* Agents/MCP on rig + daf-agents: tools built on `AgentTool`, MCP endpoints; the
  invariant (data only via the gated store) enforced by construction.
* Every new route enters the ladder the same way: native rung reports the valve until
  its conformance batch is green.

## M5 — Node retirement

* All routes pinned native (or deliberately retired), the proxy rung becomes the
  terminator, the Node fork is switched off for traffic.
* Exit criteria: 30 days of zero fallback-to-node events across production routes,
  conformance suite as the regression gate, fork commit reference frozen in
  docs/CONFORMANCE.md.
