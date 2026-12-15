//! The axum merge seam: [`router`] is what the api crate mounts, exactly
//! once, without touching any other crate.
//!
//! # Merge contract (the seam for the api wave)
//!
//! The api crate builds the root router (routes + fallback + middleware
//! stack in `crates/api/src/server.rs`); Track C ships an additive, scoped
//! router to merge — see the crate docs for the one-line merge call.
//!
//! Invariants that make the merge collision-free by construction:
//!
//! 1. **Scoped, not floating**: the whole console lives under the contract's
//!    `[console].scope_prefix` (`/console`) as an axum *nest*. The api
//!    crate's routes (`/server/ping`, `/server/info`, …) and its fallback
//!    never overlap — the console's own fallback is nested, so it only sees
//!    paths under the console scope; anything else falls to the API's
//!    `ROUTE_NOT_FOUND` envelope, byte-identical to the fork.
//! 2. **Same axum instance**: dioxus-server requires `axum ^0.8.4`; the
//!    workspace pins `axum =0.8.9`; the unified table gives both crates ONE
//!    `axum` — `Router` types are literally the same type.
//! 3. **No own fallback outside the scope**: `router()` returns
//!    `Router::new().nest(prefix, console_router)`; it sets no root-level
//!    fallback, middleware, or state of its own (the dioxus fullstack state
//!    is inside the nested console router), so the api crate's middleware
//!    ordering (cors → rate-limiter → … → respond) composes around the
//!    console routes exactly as around its own.
//! 4. **Server-function routes register inside the nest**: every `#[server]`
//!    function (today: the parity probe battery) registers on the nested
//!    console router via dioxus's inventory collection during
//!    `serve_dioxus_application` — they are reachable under the prefix, not
//!    at the root.
//!
//! The console itself renders its own not-found page for unknown paths under
//! the scope (nested-fallback): a UI shell 404 is a UI concern; the fork's
//! API 404 envelope shape belongs to API routes.
//!
//! # Static assets / index.html
//!
//! This router mounts the console with `serve_api_application` — SSR + the
//! registered server-function routes, and deliberately NO static-asset walk:
//! dioxus's `serve_static_assets` panics when the asset dir does not exist,
//! and this scaffold has no asset dir yet (no wasm bundle to serve — it
//! arrives with the M2 hydration wave). Note for the M2 wave: mount the
//! asset dir when it exists (the env the CLI tooling expects, e.g.
//! `DIOXUS_PUBLIC_PATH`, is the integration point, documented in
//! docs/TRACK_C.md §roadmap). `ServeConfig::new()` already degrades safely
//! without an index.html: it warns and serves the SSR-only document
//! skeleton.

use dioxus::prelude::{DioxusRouterExt, ServeConfig};

use crate::api::console_scope_prefix;
use crate::app::App;

/// Build the console router for the api crate to merge:
///
/// ```rust,ignore
/// // in the api crate (the merge point — see the crate docs):
/// app = app.merge(directus_web::router());
/// ```
///
/// The router carries the nested console scope with
/// * the dioxus application (SSR render fallback inside the scope),
/// * the registered `#[server]` function routes (the parity probe battery),
///
/// and nothing else — additive to the api crate by construction.
pub fn router() -> axum::Router {
    let prefix = console_scope_prefix();
    let config = ServeConfig::new();
    let console = axum::Router::new().serve_api_application(config, App);
    axum::Router::new().nest(prefix.as_str(), console)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The router is scoped and additive: constructible, and the prefix it
    /// nests under is the contract's rooted path.
    #[test]
    fn the_router_is_scoped_under_the_contract_prefix() {
        let prefix = console_scope_prefix();
        assert!(prefix.starts_with('/'));
        let _router = router();
    }
}
