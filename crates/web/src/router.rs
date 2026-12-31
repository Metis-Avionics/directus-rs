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
//! # Static assets / index.html — the M2 asset & hydration seam
//!
//! The console mounts with `serve_dioxus_application` when the M2 asset
//! convention is live: **`DIOXUS_PUBLIC_PATH` names the directory holding
//! the console shell** (`index.html` + hashed client assets from the dioxus
//! `dx build`). That is the env the dioxus CLI tooling itself resolves
//! (`dioxus_server::public_path` reads the same variable), so the shell and
//! the static walk stay one convention.
//!
//! * `DIOXUS_PUBLIC_PATH` set and readable → the static walk is mounted
//!   (`serve_static_assets` walks the dir) and `index.html` becomes the SSR
//!   document shell. The committed shell is `crates/web/public/index.html`
//!   (`lang`, viewport, title) — the a11y contract holds the document shell
//!   too (`axe html-has-lang` runs on the served document).
//! * Unset (or unreadable) → the scaffold's `serve_api_application` path: NO
//!   static-asset walk (dioxus's walk panics on an unreadable dir — the
//!   scaffold note) and the SSR-only document skeleton. The dev binary
//!   (`cargo run -p directus_api`) runs SSR-only unless the deployment sets
//!   the env; the web-e2e runner boots the stack with the env set, so the
//!   env-driven branch is exercised for real on every run (the unit suite
//!   cannot mutate the process env — the workspace forbids `unsafe`).
//!
//! The env decides BOTH documents: only an explicit, readable directory is
//! trusted. There is deliberately no implicit fallback (the dioxus
//! exe-adjacent `public` default is never consulted by this crate's
//! decision) — a mount the operator did not declare is exactly the silent
//! fallback the repo bans. When files appear in the declared dir, dioxus
//! mounts them at the root of the console router: nested under the console
//! scope, so **static-file serving stays a console-scope concern** (the api
//! crate's own route table never serves console assets).

use std::path::PathBuf;

use dioxus::prelude::{DioxusRouterExt, ServeConfig};

use crate::api::console_scope_prefix;
use crate::app::App;

/// The M2 asset convention: the env naming the console shell directory
/// (`index.html` + hashed client assets). One env, both the SSR shell and
/// the static walk — the same variable the dioxus CLI tooling resolves.
pub const PUBLIC_PATH_ENV: &str = "DIOXUS_PUBLIC_PATH";

/// The M2 asset mount decision, from the raw env value:
///
/// * `None` (env unset) → no walk (SSR-only skeleton, scaffold posture).
/// * `Some(value)` with a readable directory → walk mounted.
/// * `Some(_)` pointing nowhere/readable-less → **no walk**, and dioxus's
///   own walk would panic — the router therefore takes the
///   `serve_api_application` path and emits a loud warn (a declared mount
///   that does not resolve is a deployment error, never a silent skip).
pub fn asset_mount_from_env(env_value: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let value = env_value?;
    let path = PathBuf::from(value);
    if path.as_os_str().is_empty() || std::fs::read_dir(&path).is_err() {
        tracing::warn!(
            env = ?value,
            "DIOXUS_PUBLIC_PATH declared but not a readable directory — console stays SSR-only \
             (no static walk; nothing is silently mounted)"
        );
        return None;
    }
    Some(path)
}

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
/// * the static console-shell assets when [`PUBLIC_PATH_ENV`] names a
///   readable directory (the M2 asset/hydration seam — see the module docs),
///
/// and nothing else — additive to the api crate by construction.
pub fn router() -> axum::Router {
    let prefix = console_scope_prefix();
    // RUSTSEC-2026-0253 closure (docs/ADVERSARIAL-DOGFOOD-2026-12-18.md):
    // `ServeConfig::new()` leaves dioxus-server's incremental renderer
    // (ISRG) disabled (`incremental: None`), so its `InMemoryCache` — the
    // sole `lru::LruCache` instantiation in the tree, keyed by `String` —
    // is never constructed and `LruCache::pop()` is unreachable from this
    // binary. Enabling the incremental renderer re-opens that advisory and
    // requires re-audit first; the unit test below is the tripwire.
    let config = ServeConfig::new();
    // The dioxus walk only happens through `serve_dioxus_application` — and
    // it panics on an unreadable dir — so the mount decision runs FIRST,
    // against the same env dioxus's walk consults (`dioxus_server::public_
    // _path()` reads [`PUBLIC_PATH_ENV`] verbatim). No walk without a
    // readable declared dir; no panic with one.
    if asset_mount_from_env(std::env::var_os(PUBLIC_PATH_ENV).as_deref()).is_some() {
        let console = axum::Router::new().serve_dioxus_application(config, App);
        return axum::Router::new().nest(prefix.as_str(), console);
    }
    let console = axum::Router::new().serve_api_application(config, App);
    axum::Router::new().nest(prefix.as_str(), console)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mount decision is total over the env value's shapes: unset, empty,
    /// unreadable path, and a readable directory.
    #[test]
    fn asset_mount_decision_is_total() {
        let tmp = std::env::temp_dir().join(format!("web-asset-mount-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("tmp asset dir");

        // Unset → no mount.
        assert_eq!(asset_mount_from_env(None), None);
        // Empty value → no mount (an empty declaration is no declaration).
        assert_eq!(asset_mount_from_env(Some(std::ffi::OsStr::new(""))), None);
        // A path that does not exist → no mount + loud warn (no panic).
        assert_eq!(
            asset_mount_from_env(Some(std::ffi::OsStr::new(&format!(
                "{}/does-not-exist",
                tmp.display()
            )))),
            None
        );
        // A readable directory → mount.
        assert_eq!(
            asset_mount_from_env(Some(tmp.as_os_str())),
            Some(tmp.clone())
        );

        std::fs::remove_dir_all(&tmp).ok();
    }

    /// RUSTSEC-2026-0253 tripwire: the production half of this module must
    /// never enable dioxus-server's incremental renderer (ISRG). That cache
    /// is the only `lru::LruCache` in the dependency tree (`lru 0.16.4` via
    /// dioxus-server 0.7.10, whose `lru = "0.16.0"` requirement cannot reach
    /// the fixed `>= 0.18.2`); with `ServeConfig::new()` it is never
    /// constructed, so the advisory's `pop()` path is unreachable. Turning
    /// ISRG on is a deliberate act that must re-audit the advisory (and
    /// delete this test) rather than slip in as a config tweak.
    #[test]
    fn incremental_renderer_stays_disabled_rustsec_2026_0253() {
        let source = include_str!("router.rs");
        let production = source
            .split("#[cfg(test)]")
            .next()
            .expect("production half of router.rs");
        assert!(
            production.contains("ServeConfig::new()"),
            "console config must stay ServeConfig::new() (ISRG disabled)"
        );
        for needle in [".incremental(", "IncrementalRendererConfig"] {
            assert!(
                !production.contains(needle),
                "ISRG enablement ({needle}) re-opens RUSTSEC-2026-0253; \
                 re-audit lru reachability before enabling"
            );
        }
    }

    /// The router is scoped and additive: constructible, and the prefix it
    /// nests under is the contract's rooted path.
    #[test]
    fn the_router_is_scoped_under_the_contract_prefix() {
        let prefix = console_scope_prefix();
        assert!(prefix.starts_with('/'));
        let _router = router();
    }
}
