//! The auth gate — a placeholder route with a real, typed seam.
//!
//! Directus web auth (`/auth/login` → token persistence → token refresh)
//! lands at M4 (docs/MIGRATION_PHASES.md, M4+ writes/auth); the console's
//! login flow rides on it. Until then this page renders the honest state:
//! the gate exists, the flow it will drive is named, and nothing here
//! pretends to authenticate. The e2e login scenario
//! (`tests/web/scenarios/auth_login_flow.toml`) pins the selector contract
//! (`[data-testid=auth-*]`) this page must satisfy once wired.
//!
//! Form controls are already in a11y-clean shape (labelled inputs, no
//! colour-only signaling) so the axe gate holds them to the contract without
//! retrofit.

use dioxus::prelude::*;

/// `/console/auth-gate` — placeholder auth gate (M4 seam).
#[component]
pub fn AuthGate() -> Element {
    rsx! {
        section { "data-testid": "auth-gate",
            "aria-labelledby": "auth-gate-title",
            crate::app::ConsoleNav {}
            h2 { id: "auth-gate-title", "Auth gate (placeholder)" }
            p {
                "The console login flow arrives with the M4 auth wave (/auth/login, "
                "token persistence, refresh). This placeholder pins the page shell and "
                "the e2e selector contract; no credentials are processed here yet."
            }
            form { "data-testid": "auth-form",
                "aria-labelledby": "auth-form-note",
                div {
                    label { r#for: "auth-email", "Email" }
                    input {
                        id: "auth-email",
                        "data-testid": "auth-email",
                        name: "email",
                        r#type: "email",
                        autocomplete: "email",
                        placeholder: "you@example.invalid",
                    }
                }
                div {
                    label { r#for: "auth-password", "Password" }
                    input {
                        id: "auth-password",
                        "data-testid": "auth-password",
                        name: "password",
                        r#type: "password",
                        autocomplete: "current-password",
                    }
                }
                button { "data-testid": "auth-submit", "type": "submit",
                    "Sign in (wired at M4)"
                }
            }
            p { id: "auth-form-note", "This form is a selector-contract placeholder; submitting it does nothing by design until the M4 auth wave." }
        }
    }
}
