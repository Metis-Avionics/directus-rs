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

**Landed slice (2026-12-18, outstanding lane D):** `crates/cache::SealedTier`
— a real bounded local tier honouring the sealed-generation protocol (stale
generation ⇒ miss + evict + count, never serve; capacity hard bound, zero
disables) with principal-scoped canonical `CacheKey::normalized` (a response
computed for one principal can never key-collide with another's);
`crates/router::Governor` gained kill switches, unpin, per-route
cache-generation pins stamped onto `RouteDecision`, and fallback metrics.
**Closures (still blocked, recorded):** the external governor process and
theSix policy source are not wired, and the six `daf-six` physical tiers are
not taken as a dependency (docs/PLATFORM_INTEGRATION.md — adopt when the
platform wave lands it; the local tier is the protocol they must match, not
an integration claim). Response caching is not yet wired into the api
binary's handlers, so no wire behaviour changed in this slice.

## M3 — Rust edge

* The proxy rung becomes the actual Rust edge: TLS 1.3 termination, hybrid ML-KEM
  key agreement, ML-DSA mTLS toward upstream rungs (daf-crypto 0.3.2).
* Governor rung ladder fully operational native → proxy → node, with per-route
  fallback metrics and loud-degradation logging as the only allowed degradation.
* Edge owns: request shadowing samples, response passthrough fidelity (headers, body
  bytes), and the valve retry contract documented in `crates/router`.

**Landed slice (2026-12-18, outstanding lane D):** fallback metrics
(`Governor::metrics` — attempts per rung, valve fallbacks, Node answers,
exhaustions; the M5 evidence source) and the pure passthrough-fidelity rule
(`filter_hop_by_hop` / `ProxyResponse::passthrough` — status and body bytes
exact, hop-by-hop and `Connection`-listed headers stripped, RFC 9110
§7.6.1). **Closures (still blocked, recorded):** live proxy forwarding is
not wired into the api binary (no upstream Node client in-process), and
TLS 1.3 / hybrid ML-KEM / ML-DSA mTLS termination is not built — the
daf-crypto TLS surface is not verified in this tree, so building termination
on a guessed API would be scaffold theatre; entry criterion is a verified
daf-crypto edge API plus a loopback upstream fixture. Request shadowing
likewise waits on the live proxy.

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

**Scoped 2026-12-18 (outstanding lane D) — not buildable yet; falsifiable
milestones.** M5 cannot land while M2's external governor/daf-six tiers and
M3's live proxy/TLS edge are closures above and any route still answers from
Node. Each milestone names its entry criteria and the observation that
proves it; a milestone is not done on assertion.

| # | Milestone | Entry criteria | Proving observation | Depends on |
|---|---|---|---|---|
| M5.1 | Route inventory pinned | Every production route enumerated in the governor table with an explicit rung pin (native or deliberately retired) | Governor table dump shows zero unpinned production routes; a route added without a pin fails the gate test | M2 governor wiring into the api binary |
| M5.2 | Zero-fallback evidence window | M5.1 + metrics exported from the running edge (`Governor::metrics`) | 30 consecutive days with `node_answers == 0` and `fallbacks` to Node `== 0` in exported metrics (not log sampling) | M3 live proxy + metrics export |
| M5.3 | Conformance as regression gate | Blackbox suite green against native for every pinned route's scope (docs/CONFORMANCE.md) | CI run of the full conformance suite against the native rung only, fork unreachable, green | M1/M4 route conformance batches |
| M5.4 | Proxy becomes terminator | M5.2 + M5.3; kill switches exercised in staging | Staging traffic served with Node process stopped; valve exhaustion degrades loudly to 503, never silently | M3 TLS edge |
| M5.5 | Fork switch-off + freeze | M5.4 in production for the evidence window | Node fork stopped for traffic; fork commit reference frozen in docs/CONFORMANCE.md; rollback = kill-switch re-pin, rehearsed once | M5.1–M5.4 |

First slice landed with this scoping: the metrics M5.2 reads
(`Governor::metrics`) now exist and are unit-pinned; nothing else in M5 is
claimed.
