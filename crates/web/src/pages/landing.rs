//! The landing page: what Track C is, at the scope the API serves today.
//!
//! Deliberately static (pure SSR, zero API calls): the landing page renders
//! console state copy — every data-bearing page is the parity_health page's
//! consumer pattern. The auth-gate placeholders point at the M2/M4 roadmap
//! seams (docs/TRACK_C.md §roadmap), not at stubs pretending to do work.

use dioxus::prelude::*;

/// `/console` — the landing shell.
#[component]
pub fn Landing() -> Element {
    rsx! {
        section { "data-testid": "console-landing",
            "aria-labelledby": "console-landing-title",
            crate::app::ConsoleNav {}
            h2 { id: "console-landing-title", "Console" }
            p {
                "SSR scaffold of the Dioxus console (Track C). The console is a direct "
                "API consumer: it renders the API's own envelope shapes and talks HTTP "
                "only — see the parity probe report for the live state."
            }
            ul {
                li {
                    Link {
                        to: crate::app::Route::ParityHealth {},
                        style: crate::app::LINK_STYLE,
                        "Parity health — live probe report"
                    }
                }
                li {
                    Link {
                        to: crate::app::Route::AuthGate {},
                        style: crate::app::LINK_STYLE,
                        "Auth gate (placeholder)"
                    }
                }
            }
        }
    }
}
