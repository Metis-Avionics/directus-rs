//! `directus-web` — Track C, the Dioxus fullstack console of the **directus-rs**
//! workspace.
//!
//! # What this crate is
//!
//! The console replaces the Vue Studio by M5 (the record's handover: "Studio
//! decision (M5): the Dioxus console replaces the Vue Studio"). This scaffold
//! wave lands the crate with **real seams and no fake TODO soup** per the
//! repo hygiene rules (AGENTS.md): every unfinished piece is a documented
//! seam with a named milestone, never a silent fallback.
//!
//! * **Dioxus =0.7.10** (exact, user-signed-off — `CONTRACT.toml [console]
//!   .dioxus_pin`, proven against the [workspace.dependencies] table by
//!   `tests/contract.rs`). MSRV 1.83 builds fine on the pinned 1.99.0
//!   toolchain.
//! * **SSR is the default render target** (server feature, `serve_dioxus_
//!   application` under the console scope). Hydration is a **documented M2
//!   target**, not enabled here: the `web` facade feature + a wasm client
//!   bin arrive with the M2 wave (and `desktop` follows the same shape).
//! * **The UI is a direct API consumer** (`CONTRACT.toml [consumer]`) —
//!   the only internal crate this links is `directus-core` (wire envelopes +
//!   the exception taxonomy). The console talks HTTP to the API through the
//!   fullstack runtime's transport; it never touches the data plane. This
//!   mirrors the agents invariant (tools access data ONLY through the gated
//!   store repositories).
//!
//! # The merge seam with the api crate
//!
//! The api crate is NOT owned by Track C, so this crate ships a ready-made
//! router and the merge is documented here for the api wave:
//!
//! ```rust,ignore
//! // crates/api/src/server.rs — the console merge point (for the api wave):
//! let app = Router::new()
//!     .route("/server/ping", get(ping)) // …existing api routes
//!     .fallback(route_not_found)
//!     .merge(directus_web::router());   // ← the whole Track C seam: one call
//! ```
//!
//! `directus_web::router()` ([`router::router`]) returns an `axum::Router`
//! containing a nested console scope (`/console`) and nothing else: the merge
//! cannot collide with the api crate's route table, and the API's
//! `ROUTE_NOT_FOUND` fallback stays intact outside the console scope (inside
//! the scope the console renders its own not-found page — the fork's 404
//! envelope shape is for API routes, not UI shell routes).
//!
//! The types line up by construction: dioxus-server 0.7.10 requires
//! `axum ^0.8.4`, the workspace pins `axum =0.8.9`, so cargo resolves ONE
//! axum instance shared by both the api crate and this crate
//! (`dioxus_server::axum` is a re-export of that same instance).
//!
//! # Feature inventory (machete-clean discipline, AGENTS.md §1)
//!
//! `dioxus` is compiled with `default-features = false` plus exactly the
//! features the sources use (declared once in `[workspace.dependencies]`):
//!
//! | feature        | why it is on                                                        |
//! |----------------|---------------------------------------------------------------------|
//! | `macro`        | `#[component]` + `rsx!` from dioxus-core-macro                     |
//! | `html`         | RSX element vocabulary (the envelope views render real elements)    |
//! | `signals`      | reactive state for the parity-probe page                            |
//! | `hooks`        | `use_hook` / `use_signal` style hooks used by the probe page        |
//! | `document`     | SSR document handling (title/meta) — the committed M2 shell (`public/index.html`) supplies the document skeleton when `DIOXUS_PUBLIC_PATH` names the dir |
//! | `router`       | the console route tree (`Routable`/`Router`/`Link`)                 |
//! | `fullstack`    | server-function plumbing (`#[server]` + `ServerFnError`)            |
//! | `server`       | the SSR axum server, `DioxusRouterExt`, `ServeConfig`               |
//! | `warnings`     | the facade ships warnings-driven diagnostics                        |
//!
//! Deliberately OFF: `launch` (the api crate runs the router — no own
//! binary), `logger` (the api crate owns tracing), `devtools` (dev-only
//! websocket tooling), `asset`/`cli-config`/`mounted` (client-side asset
//! resolution rides the M2 hydration wave — the SERVER-side static walk is
//! wired: `DIOXUS_PUBLIC_PATH` names the shell dir, see src/router.rs),
//! `web`/`desktop`/`mobile`/`native` (hydration targets of M2 and beyond).
//!
//! # Module map
//!
//! * [`contract`] — the parse side of `CONTRACT.toml` (Track C invariants,
//!   parity probe table) — machine-checked by `tests/contract.rs`.
//! * [`api`] — the API-consumer client seam: typed probes over HTTP,
//!   envelope decoding, and the `#[server]` function the parity page calls.
//! * [`router()`] — `router()`: the axum merge seam (see above).
//! * [`app`] — the console root component + route tree.
//! * [`pages`] — landing, auth-gate placeholder, parity health, and the
//!   envelope rendering components.

pub mod api;
pub mod app;
pub mod contract;
pub mod pages;
pub mod router;

/// The axum router the api crate merges — see the module docs of [`router()`]
/// and the crate docs for the exact merge point.
pub use router::router;
