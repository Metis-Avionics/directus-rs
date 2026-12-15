//! The console root: the app shell and the typed route tree.
//!
//! The route tree is a `Routable` enum — dioxus-router resolves the request
//! URL (SSR: from the injected document/history context) and renders the
//! page component. Adding a console page = adding an enum variant + a
//! component; the e2e scenario files under `tests/web/scenarios/` are the
//! behavioral contract that pins them (runner-agnostic until the M2 driver
//! wiring).
//!
//! A11y stance (WCAG 2.2 AA scope, `CONTRACT.toml [a11y]`): the shell is
//! semantic HTML (landmarks `header`/`main`/`footer`, one `h1`, labelled
//! nav rendered INSIDE the router scope) — the axe-core gate (M2 wiring)
//! holds every route to the contract's tag set.
//!
//! Context note: dioxus-router's `Link` requires the Router context, so the
//! navigation renders inside the page scope ([`ConsoleNav`]), not in the
//! shell around [`Router`].

use dioxus::prelude::*;

use crate::pages::auth_gate::AuthGate;
use crate::pages::landing::Landing;
use crate::pages::not_found::ConsoleNotFound;
use crate::pages::parity_health::ParityHealth;

/// The console route tree. Order matters: the catch-all is last.
#[derive(Clone, Routable, Debug, PartialEq)]
pub enum Route {
    /// `/console` — the landing shell.
    #[route("/")]
    Landing {},
    /// `/console/auth-gate` — placeholder auth gate (M4 login flow seam,
    /// documented in docs/TRACK_C.md §roadmap).
    #[route("/auth-gate")]
    AuthGate {},
    /// `/console/parity-health` — the live API parity probe report.
    #[route("/parity-health")]
    ParityHealth {},
    /// Any other path under the console scope — the console's own not-found
    /// page (API routes keep the fork's 404 envelope; this is the UI shell).
    #[route("/:..segments")]
    ConsoleNotFound { segments: Vec<String> },
}

/// The console shell — SSR is the render target; the M2 hydration wave will
/// bind the same component tree to a wasm client without restructure (the
/// route tree and the pages are target-agnostic).
#[component]
pub fn App() -> Element {
    rsx! {
        div { class: "console", "data-testid": "console-shell",
            header { class: "console__header",
                h1 { "directus-rs console" }
            }
            main { class: "console__main", "data-testid": "console-main",
                Router::<Route> {}
            }
            footer { class: "console__footer",
                p { "Track C — SSR scaffold. Roadmap: docs/TRACK_C.md." }
            }
        }
    }
}

/// The console navigation — rendered INSIDE the route scope (Link requires
/// the router context), labelled for the axe gate.
///
/// The links carry an explicit inline hit-area style: WCAG 2.2 AA `target-
/// size` (22aa) requires interactive targets of at least 24×24 CSS px (or
/// sufficient spacing). The console has no stylesheet this stage (the M2
/// asset wave brings it), so the gate-compliant sizing rides the element
/// itself — the axe baseline stays empty, the gate holds every route.
pub const LINK_STYLE: &str =
    "display:inline-block;min-height:24px;min-width:24px;padding:6px 10px;";

#[component]
pub fn ConsoleNav() -> Element {
    let link_style = LINK_STYLE;
    rsx! {
        nav {
            "aria-label": "Console navigation",
            "data-testid": "console-nav",
            ul {
                li {
                    Link { to: Route::Landing {}, style: "{link_style}", "Landing" }
                }
                li {
                    Link { to: Route::AuthGate {}, style: "{link_style}", "Auth gate" }
                }
                li {
                    Link { to: Route::ParityHealth {}, style: "{link_style}", "Parity health" }
                }
            }
        }
    }
}
