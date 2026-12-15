//! The console's own not-found shell.
//!
//! Scope note: paths OUTSIDE the console scope never reach this page — the
//! api crate's fallback answers with the fork's `ROUTE_NOT_FOUND` envelope.
//! Inside the scope, an unknown console path is a UI-shell concern rendered
//! here (nested fallback, see `crate::router` docs).

use dioxus::prelude::*;

/// Any unknown console path → the console's own 404 shell.
#[component]
pub fn ConsoleNotFound(segments: Vec<String>) -> Element {
    rsx! {
        section { "data-testid": "console-not-found",
            "aria-labelledby": "console-not-found-title",
            crate::app::ConsoleNav {}
            h2 { id: "console-not-found-title", "Console page not found" }
            p {
                "No console route matches "
                code {
                    {format_as_path(&segments)}
                }
                "."
            }
            p {
                Link {
                    to: crate::app::Route::Landing {},
                    style: crate::app::LINK_STYLE,
                    "Back to the landing page"
                }
            }
        }
    }
}

fn format_as_path(segments: &[String]) -> String {
    let mut path = String::from("/");
    path.push_str(&segments.join("/"));
    path
}
