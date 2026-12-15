# TRACK_C.md — the Dioxus web console

Owner: Track C (branch `track-c/web-scaffold`, worktree `/home/mint/directus-rs-web`).
Record rows: `living.toml [[domains.interface]]` (appended by this wave).
Contract file: `crates/web/CONTRACT.toml` (machine-checked by `crates/web/tests/contract.rs`).
Statuses are loud everywhere: `planned | in-progress | enforced`. Escalate, never fake.

## 1. What Track C is

The **Vue Studio replacement**. The console is a Dioxus fullstack crate
(`crates/web`, package `directus-web`) that replaces the Vue Studio by **M5**
(the record's handover: "Studio decision (M5): the Dioxus console replaces the
Vue Studio"). The functional-parity definition for that replacement is an
**open user decision** — §7 enumerates the candidates.

User decisions already on the record and implemented by this scaffold:

| decision | value | where enforced |
|---|---|---|
| Dioxus pin | `=0.7.10` exact (signed off; MSRV 1.83 builds on the pinned 1.99.0 toolchain) | `CONTRACT.toml [console].dioxus_pin` + workspace manifest, proven by `tests/contract.rs` |
| Render target | SSR default; hydration targets documented, not enabled | `[console].hydration_targets = ["web (planned M2)", "desktop (planned M2)"]` |
| A11y scope | **full WCAG 2.2 AA**; dual-driver e2e gate | `[a11y]` + the e2e schema (`tests/web/e2e`) |
| Drivers | **Ladybird WebDriver primary** + **Playwright (chromium + webkit) backstop** | e2e schema rule: both backstop engines are mandatory per scenario |
| Consumer rule | the UI is a direct API consumer — no data-plane deps | `CONTRACT.toml [consumer]`, proven against the real manifest by `tests/contract.rs` |

## 2. Architecture

```
                     ┌──────────────────────────────────────────────┐
                     │  api crate (NOT owned by Track C)            │
                     │  Router::new()                               │
                     │    /server/ping  /server/info  …             │
                     │    .fallback(ROUTE_NOT_FOUND envelope)       │
                     │    .middleware(middleware_stack)             │
                     │      app.merge(directus_web::router())  ─┐   │
                     └──────────────────────────────────────────┼───┘
                                                                │ merge
┌───────────────────────────────────────────────────────────────┴───┐
│  crates/web (directus-web)                                        │
│                                                                   │
│  router()  →  axum::Router::new().nest("/console", console)       │
│     console = Router::new().serve_dioxus_application(cfg, App)    │
│        - SSR render fallback INSIDE the scope                     │
│        - #[server] fn routes (parity probes) registered here      │
│                                                                   │
│  app.rs     Route { Landing, AuthGate, ParityHealth, NotFound }   │
│  api.rs     API consumer seam: #[server] parity_report() →        │
│             HTTP (fullstack reqwest) → directus-core envelopes    │
│  pages/     landing · auth-gate (placeholder) · parity-health ·   │
│             envelope_view (render-parity components)              │
│  contract/  CONTRACT.toml parse side (probes, tags, consumer)     │
└───────────────────────────────────────────────────────────────────┘
         │ HTTP only (DIRECTUS_WEB_API_BASE, default 127.0.0.1:8055)
         ▼
   the Directus API (same binary the api crate serves)
```

Key seams, all documented in the owning module's docs:

* **Merge point** (`crates/web/src/router.rs` + crate docs): the api crate
  adds ONE line — `app.merge(directus_web::router())`. The console is nested
  under `/console`, so the merge cannot collide with api routes and the API's
  fork-exact `ROUTE_NOT_FOUND` fallback stays intact outside the scope.
  Inside the scope the console renders its own 404 shell (a UI-shell 404 is
  a UI concern; the envelope 404 is for API routes).
* **Type unification**: dioxus-server requires `axum ^0.8.4`; the workspace
  pins `axum =0.8.9`; the unified table gives both crates ONE axum instance —
  the router types are literally the same type. (`dioxus_server::axum` is a
  re-export of that instance.)
* **Consumer rule** (`crates/web/src/api.rs`): the console reaches data ONLY
  through HTTP against the API (the fullstack runtime's reqwest re-export)
  and renders `directus_core` envelope types. The only internal dependency
  is `directus-core`. This mirrors the agents invariant (tools access data
  only via gated store repositories): both UI and agents ride the API's
  permission gate; neither links the data plane.
* **Loud degradation** (AGENTS.md §5, applied to the UI): an unreachable API
  surfaces a typed `TransportFailure` panel on the parity page; a body that
  matches neither envelope renders the loud malformed surface with the raw
  snippet; nothing is swallowed or auto-retried.
* **Render parity** (`crates/web/src/pages/envelope_view.rs`): error and
  data envelopes are rendered in wire order — message first, extension
  fields at their interface order, `code` LAST (`serde_json
  preserve_order` end-to-end). Proven by `tests/envelope_render.rs` and by
  the probe battery over a real loopback API (`tests/probe_live.rs`).

## 3. The parity probes (the parity-health page)

`[CONTRACT.toml [[parity.probes]]]` declares a probe battery over surfaces
that exist today, with fork-cited expectations and record-cited codes:

| probe | request | expectation | source |
|---|---|---|---|
| `ping` | `GET /server/ping` | HTTP 200, raw text `pong` | fork `api/src/app.ts` (`res.send('pong')`) |
| `server_info` | `GET /server/info` | HTTP 200, `{ data }` envelope | fork `api/src/services/server.ts` (serverInfo) |
| `health_anonymous` | `GET /server/health` | HTTP 403, error envelope, code `FORBIDDEN` | living.toml `[contract.xtest.error_codes]`; REBORN policy gate (anonymous health is gated) |

`--check`-style machine linkage: the contract tests prove every
`expect_code` is a row of the record's error table, so the page's
expectations cannot drift from the API spec silently. The probe battery is
exercised end-to-end over a loopback axum server replaying the M0 surfaces
(with the byte-exact `health_forbidden_anonymously` envelope shape from the
xtest negative suite — see `crates/web/tests/probe_live.rs`).

The transport is **out-of-process HTTP** only. That rule is what makes the
UI a *consumer*: it can never bypass the API's permission middleware.

## 4. Parity roadmap M2 → M5

| milestone | console scope (Track C) | gate to leave the milestone |
|---|---|---|
| **scaffold (this wave)** | compile-green crate; SSR app under `/console` (landing, auth-gate placeholder, parity page); contract + probes; e2e schema + typed driver stubs | `cargo xtask ci` green on the crate incl. contract battery, policy gate, deny |
| **M2 — hydration + assets + e2e wiring** | enable the `web` facade feature + wasm client bin (hydration); static asset dir for the CSR bundle; wire the Ladybird WebDriver adapter (primary) and Playwright chromium+webkit adapters (backstop) against a live API (`DIRECTUS_WEB_API_BASE`); wire the axe-core gate under the backstop; `--run` mode goes live | e2e scenarios run green on both drivers; axe gate green on console routes; SSR↔hydration mismatch battery; divergence matrix empty of `envelope-render` rows |
| **M3 — Rust edge** | console rides the edge rung (TLS 1.3 termination, rung ladder); nothing Track-C-specific beyond riding the api merge; soak the parity page (probes are cheap health traffic) | e2e green through the edge; no fallback-to-node events emitted by console routes |
| **M4 — auth + writes** | real login flow on `/console/auth-gate` (`/auth/login`, token persistence, refresh); content-browse pages over the items engine; error surfaces for 401/403 with the envelope components | `auth-login-flow` and `content-browse` scenarios green on both drivers; INVALID_CREDENTIALS envelope byte-parity at the UI |
| **M5 — Studio replacement | Node retirement** | the console reaches the parity definition chosen from §7; the Vue Studio is switched off for users; studio feature surface is retired route by route with the parity matrix as the regression gate | 30-day zero-fallback criterion (MIGRATION_PHASES.md) **plus** the chosen §7 parity definition green |

The M2 wiring contract for drivers/a11y is spelled out in
`tests/web/e2e/src/a11y.rs` (module docs) — wiring activates a contract that
is already pinned by the schema; no re-plumbing.

## 5. Engine-compat matrix format

Ladybird (primary) and Playwright (chromium + webkit, backstop) can disagree.
Disagreements are **recorded, not averaged away** — the same discipline as
the xtest shadow-diff runner (stable order, loud classification). The
persistence format is `DivergenceReport` (serde-JSON in
`tests/web/e2e/src/divergence.rs`); `render_matrix()` emits the Markdown
table rows.

Report entry: `{ scenario, step, driver, engine, observation, classification }`
with `classification ∈ { engine-compat, a11y-finding, layout, envelope-render }`.

The matrix (the rendered form):

| scenario | step | driver | engine | classification | observation |
|---|---|---|---|---|---|
| `error-surface` | 4 | `playwright-webkit` | WebKit 2.4x | `engine-compat` | axe `input-label` finding present only on webkit (investigate; NOT a console fix) |
| `auth-login-flow` | 5 | `playwright-chromium` | Chromium 13x | `envelope-render` | INVALID_CREDENTIALS envelope missing code-last → **escalate: console defect** |

Rules of the matrix:

* `engine-compat` and `a11y-finding` rows are **engine business** — they may
  block a release only when a release must certify that engine.
* `envelope-render` rows are **console defects** — they escalate exactly
  like a conformance-suite failure (shadow-diff discipline).
* Order is completion-order independent (deterministic sort by scenario →
  step → driver; unit-pinned).

## 6. A11y enforcement plan (full WCAG 2.2 AA)

Two enforcement layers, one source of truth (`CONTRACT.toml [a11y]`):

1. **Schema layer — enforced today.** Every `snapshot-a11y` step in an e2e
   scenario must carry the AA tag set (`wcag2a, wcag2aa, wcag22aa`); the
   static set is cross-checked against the contract by the `--check` gate.
   A scenario that cannot express its a11y scope is a gate failure, not a
   TODO.
2. **Runner layer — wired at M2 (declared, not half-wired).**
   * axe-core runs under the Playwright backstop drivers on every console
     route, with the contract's full tag list (`+ best-practice`). Findings
     render as `A11yFinding` rows; `a11y-clean` expectations assert zero
     findings inside the tags.
   * The Ladybird probe cross-checks the primary's accessibility tree;
     divergences land as `a11y-finding` matrix rows (gaps in ONE engine are
     engine business; findings in BOTH engines are UI fixes).
   * `axerc`/axe runner placeholder: `tests/web/e2e/src/a11y.rs::axe_gate`
     returns a typed `AxeRunnerNotWired` until M2 — never a fake pass.
3. **Shell hygiene from day one.** The scaffold's semantic HTML (landmarks,
   one `h1`, labelled controls on the auth-gate form, no color-only signaling)
   is written to pass the gate, not retrofitted later; the axe gate then
   KEEPS it passing (the enforced e2e contract).

Open plan item for the M2 wave: pick the axe-core rule bundle version at
wiring time and record it next to the tags in the contract (a versioned row,
mirroring the pin discipline).

## 7. OPEN QUESTION — the M5 Studio-parity definition (user decision)

The console replaces the Vue Studio by M5. **What "functional parity" means
at the gate is undecided** — candidates below, with tradeoffs. Nothing
declares parity until the user picks one and it is written back into the
record (CONTRACT + living.toml).

**A. Envelope-and-flow parity (narrow, testable).** Every task the Studio
performs *against the API surface we serve* has a console path producing the
same API traffic (same endpoints, same envelope shapes) — verified by the
e2e battery + the shadow-diff harness reuse.
* Pro: mechanically verifiable with the repo's existing gates; composes with
  the strangler-fig discipline; no "pixel-perfect" rabbit hole.
* Con: does NOT pin Studio UI affordances (custom app UIs, visual editor
  layouts) unless expressed as API traffic.

**B. Feature-surface parity (medium).** A named checklist of Studio
capabilities relevant to OUR fork (auth, content browse/edit, settings,
users/roles, files) each mapped to console routes with e2e scenarios, green
on both drivers. The checklist is the phase contract; parity = checklist
complete.
* Pro: user-shaped; visible progress; fits the roadmap table.
* Con: the checklist needs user curation per phase (each item is a
  decision); risk of scope creep from upstream Studio features we never had.

**C. Byte/visual parity (wide, mostly rejected).** The console looks and
behaves identically to the Vue Studio (visual snapshots, interaction
parity).
* Pro: strongest claim of "replacement".
* Con: pins a deprecated surface's aesthetics to a new framework; high
  permanent cost; conflicts with the Dioxus re-implementation's purpose.
  The repo treats Node/Studio fork behavior as the oracle for WIRE bytes,
  not for pixels — C would extend the oracle beyond its recorded scope.

**D. Hybrid (recommended default, needs the user's list).** A as the hard
gate (API-traffic parity — enforced by existing gates) + a B-style curated
feature checklist as the functional gate at M5. The checklist seed: login,
logout/session refresh, content read (browse/fields), error surfacing,
401/403 surfaces, settings display of `/server/info` — extendable per user
decision at M4 planning.

**Decision needed:** pick A, B, C, or D (or amend). The gate stays
`planned` in both contract files until then; `parity_scenarios_min = 3`
today (the current scenario battery) grows with the choice.

## 8. What is wired vs declared (scaffold status)

| piece | status | evidence |
|---|---|---|
| Dioxus crate compile-green, clippy-clean, tested | **enforced** | `cargo xtask ci` (worktree) |
| router() merge seam (types unify, scope nests) | **enforced (in-process)** | `crates/web/tests/router_seam.rs` |
| Render parity of envelopes (code last) | **enforced** | `crates/web/tests/envelope_render.rs` + `probe_live.rs` |
| Probe transport over HTTP, loud degradation | **enforced (loopback battery)** | `crates/web/tests/probe_live.rs` |
| Consumer rule (no data-plane deps) | **enforced (machine-checked)** | `crates/web/tests/contract.rs` |
| dioxus pin exactness | **enforced (machine-checked)** | `crates/web/tests/contract.rs` |
| e2e scenario schema + `--check` gate | **enforced** | `tests/web/e2e/tests/schema.rs`, `web-e2e --check` |
| Driver adapters (primary + backstop) | **declared stubs, typed refusal (M2)** | `DriverError::NotWired` |
| axe-core / axerc gate | **declared placeholder, typed refusal (M2)** | `a11y::axe_gate::gate` |
| Hydration (web/desktop targets) | **planned M2** | feature inventory in `crates/web/src/lib.rs` |
| Studio parity gate | **planned M5 — definition OPEN (§7)** | `CONTRACT.toml [m5.parity_gate]` |

## 9. Deploy/deploy-adjacent notes (for the api wave)

* The api crate owns the process: it merges `directus_web::router()` and
  serves it; there is NO console binary to launch (`launch`/`logger`
  features intentionally off).
* `DIRECTUS_WEB_API_BASE` (default `http://127.0.0.1:8055`) points the
  console's probes at the API; a deployment that serves the API and console
  from one process should point it at its own listen address (loopback).
* The SSR document handler renders the default skeleton until the M2 asset
  dir lands (no `DIOXUS_ASSET_DIR` integration yet — the M2 note is in the
  router module docs).
