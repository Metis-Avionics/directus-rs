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
* `console-contract` rows are the sibling of `envelope-render` for the
  non-envelope step contract (selector / text / route evidence missing or
  wrong on the served page) — console defects too, escalate.
* `milestone-pending` rows are **later-milestone seam evidence**: the step
  declares `pending = "M4"` (etc.), executes for real, and its unmet
  expectations are recorded here instead of faking green. The owning wave's
  gate REMOVES the marker; the expectations then start gating.
* `driver-pending-acquisition` rows mark the primary engine that is not
  obtainable on the machine yet (Ladybird) — an honest pending state, never
  a simulated run.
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

The scaffold-stage table is kept below for history; the M2-stage live
state is §9 (the stage log).

| piece | status | evidence |
|---|---|---|
| Dioxus crate compile-green, clippy-clean, tested | **enforced** | `cargo xtask ci` (worktree) |
| router() merge seam (types unify, scope nests) | **enforced (in-process)** | `crates/web/tests/router_seam.rs` |
| Render parity of envelopes (code last) | **enforced** | `crates/web/tests/envelope_render.rs` + `probe_live.rs` |
| Probe transport over HTTP, loud degradation | **enforced (loopback battery)** | `crates/web/tests/probe_live.rs` |
| Consumer rule (no data-plane deps) | **enforced (machine-checked)** | `crates/web/tests/contract.rs` |
| dioxus pin exactness | **enforced (machine-checked)** | `crates/web/tests/contract.rs` |
| e2e scenario schema + `--check` gate | **enforced** | `tests/web/e2e/tests/schema.rs`, `web-e2e --check` |
| ~~Driver adapters (primary + backstop)~~ | **wired (M2): backstop enforced, primary pending-acquisition** | see §9.1 |
| ~~axe-core / axerc gate~~ | **wired (M2): enforced under the baseline threshold policy** | see §9.1 |
| Hydration (web/desktop targets) | **planned M2 exit** | feature inventory in `crates/web/src/lib.rs` |
| Studio parity gate | **planned M5 — definition OPEN (§7)** | `CONTRACT.toml [m5.parity_gate]` |

## 9. M2-stage log — the wiring wave (what landed, what is honestly missing)

This section is the stage log of the M2 wiring (the wave after the scaffold):
what went live, the first real run's evidence, and the seams that are still
typed-loud. Statuses stay loud; nothing here is faked.

### 9.1 What went live

| piece | status | evidence |
|---|---|---|
| Router seam: the api merges `directus_web::router()` | **enforced** | `crates/api/src/server.rs::merge_console` + `crates/api/tests/console_seam.rs` (7 tests on the REAL router: landing SSR, byte-equal `pong`, fork 404 envelope outside the scope, console 404 shell inside, anonymous health still `FORBIDDEN`, parity page SSR with loud transport degradation) |
| Console feature posture | **enforced** | `console` default-ON (`crates/api/Cargo.toml`); `--no-default-features` compiles the merge out — API-only builds stay byte-identical (§9 posture) |
| One-process consumer base | **enforced** | main.rs defaults `DIRECTUS_WEB_API_BASE`-unset deployments to the process's own listen address (SET through `directus_web::api::set_api_base_override` — the workspace bans `unsafe`, so no `set_var`) |
| Asset/hydration seam (M2 assets) | **enforced (SSR slice)** | `serve_dioxus_application` mounts dioxus's static walk ONLY when `DIOXUS_PUBLIC_PATH` names a readable dir; declared-but-unreadable = loud warn, no walk, no panic (the scaffold's panic note is closed); committed shell `crates/web/public/index.html` (`lang`, viewport, title — `html-has-lang` holds the served document) |
| e2e drivers (backstop: chromium + webkit) | **enforced** | `web-e2e --run`: real launches (probe = per-engine browser start + version read), sequential batteries over the 3 committed scenarios against the live stack (playwright pin 1.66.0; engine versions recorded in every run: Chromium 160.0.8195.19, WebKit 27.2) |
| Stack boot inside the runner | **enforced** | `tests/web/e2e/src/boot.rs` — the scan-target fixture identity (throwaway seeded sqlite via the selftest fixture APIs, mirror test pinned to `xtask/src/tasks/scan_target.rs`), ambiguous-boot refusal, race-closed state file, kill-on-drop child + tmpdir cleanup, bounded `--secs`; dedicated port `8058` |
| axe a11y gate (WCAG 2.2 AA) | **enforced** | axe-core 4.14.1 (pin mirrored from `tests/web/package.json` into `CONTRACT.toml [a11y]`, machine-checked by `tests/contract.rs`), injected per page, contract tag set, per-tag rule coverage asserted (zero-coverage `wcag*` tag = typed bundle/pin drift failure) |
| A11y threshold policy | **enforced (empty baseline)** | report ALL violations; fail only on violations `tests/web/.a11y/baseline.json` lacks; the committed baseline is EMPTY — the first run's real violation (`target-size` on console links) was FIXED in the console (gate-compliant hit areas), not waived; first-run seeding is the typed `--seed-a11y-baseline` mode |
| Divergence matrix vocabulary | **enforced** | `console-contract`, `milestone-pending`, `driver-pending-acquisition` join the classes; the M2-exit rule stands: `envelope-render` rows never exist on the wired slice |
| Honest pending markers | **enforced** | scenario steps may carry `pending = "M4"` (the login steps do): executed FOR REAL (native form submits), unmet expectations recorded as milestone evidence; removing the marker is the owning wave's gate |
| CI battery | **enforced** | `.github/workflows/web-e2e.yml` (dispatch + `pull_request`): provisions the pins, boots + drives, uploads `{divergence-report.json, divergence-matrix.md, a11y-findings.json, a11y-report.md, run-summary.md, state.json}` |

### 9.2 First real run — divergence matrix highlights (chromium vs webkit)

From the first seeded run and the gated run (artifacts live in
`target/web-e2e/` on each runner; the formats are `§5`):

* **`error-surface` PASSED on BOTH engines** — the parity-health probe
  battery (loopback self-consumer) rendered the anonymous `health` 403
  `FORBIDDEN` envelope verbatim, message-first code-last, from the SSR HTML:
  envelope render parity holds end-to-end through the merged router.
* **a11y: GREEN on every route, baseline EMPTY** — the console shell (one
  `h1`, labelled nav, labelled inputs, `lang` document, no color-only
  signaling) passes the full tag set on both engines after the `target-size`
  fix; per-tag rule coverage (`wcag2a: 57`, `best-practice: 27`) proves the
  pinned bundle carries the contract's tags.
* **the one engine divergence recorded, not averaged**: `target-size` on the
  auth submit button — found by CHROMIUM's axe only (`a11y-finding`, engine
  business). WebKit's axe does not report it on the same page. Watch that
  row: if a later run shows it on BOTH engines it becomes a console defect.
* **pending-M4 rows (4)**: the login submits are real (native form submit,
  page reloads) and the expected `INVALID_CREDENTIALS` envelope cannot
  appear until the M4 `/auth/login` seam lands — recorded as
  `milestone-pending`, never faked.

### 9.3 Ladybird (the PRIMARY) — acquisition status

Checked on the provisioning machine: `ladybird` not on PATH, no distro
package (Mint 22.3 / noble), no `WEB_E2E_LADYBIRD_WEBDRIVER` endpoint. The
engine is therefore the **documented next acquisition** — the adapter
refuses with the typed `driver-pending-acquisition` refusal (its column
reports pending per scenario; NEVER a simulated pass). Acquisition
candidates, in order: (a) the official SerenityOS LibWeb build with its
WebDriver (heavy source build), (b) a maintained Ladybird (+WebDriver)
container image, (c) a published distro package. When it lands: implement
[`LadybirdWebDriver::run_battery`] over the WebDriver JSON protocol and the
primary's a11y probe cross-check joins the matrix.

### 9.4 Root-less webkit provisioning (dev machines)

`playwright install-deps` needs root; this dev box does not grant it. The
bundled `tests/web/provision-webkit-libs.sh` provisions webkit honestly:
apt-DOWNLOAD the `libavif16` dependency closure (no install, user-private
dir), extract it, patch the playwright bundle wrappers to forward
`WEB_E2E_LD_EXTRA` (the vendor wrapper overwrites `LD_LIBRARY_PATH`), and
verify `MiniBrowser` fully resolves before declaring OK. CI (root) uses
`playwright install --with-deps chromium webkit` and never reads the file.

### 9.5 What is still OPEN (typed, loud, with owners)

* **Hydration** (M2 exit): wasm client bin + the `web` facade feature +
  SSR↔hydration mismatch battery — the runner/e2e slice assumes SSR-only
  interactivity this stage (native form submits), so the login flows keep
  their pending markers until hydration + the M4 route land together.
* **M4 login seam**: the `/auth/login` route + session/refresh; when it
  lands, remove the `pending = "M4"` markers (the owning wave's gate) and
  `auth-login-flow` + `content-browse` start full-gating.
* **Ladybird acquisition** (§10.3).
* **M5 parity definition** (§7 — user decision still open).

## 10. Deploy/deploy-adjacent notes

* The api crate owns the process: it merges `directus_web::router()` and
  serves it; there is NO console binary to launch (`launch`/`logger`
  features intentionally off).
* `DIRECTUS_WEB_API_BASE` (default `http://127.0.0.1:8055`) points the
  console's probes at the API; a deployment that serves the API and console
  from one process should point it at its own listen address (loopback).
* The SSR document handler renders the default skeleton until the M2 asset
  dir lands (no `DIOXUS_ASSET_DIR` integration yet — the M2 note is in the
  router module docs).
