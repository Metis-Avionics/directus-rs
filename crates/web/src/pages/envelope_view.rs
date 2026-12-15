//! Envelope rendering — the *render parity* contract of Track C.
//!
//! The console renders API payloads as the API spec defines them: the fork's
//! respond middleware emits `{ data: … }` on success and
//! `{ errors: [{ message, extensions: { …, code } }] }` on failure, with
//! extension fields at their interface order and `code` LAST
//! (`crates/core/src/envelope.rs` — the byte-pinned wire order of the
//! workspace, honored end-to-end by the `preserve_order` serde_json pin).
//!
//! These components consume the **directus-core envelope types only** —
//! never raw maps — and keep the order when rendering: `tests/
//! envelope_render.rs` pins message-first / code-last in the produced HTML.
//! An undecodable body renders the LOUD [`MalformedBodyView`] fallback with
//! the raw snippet (never rewritten, never swallowed — AGENTS.md §5).

use dioxus::prelude::*;
use directus_core::envelope::{ErrorEntry, ErrorEnvelope};
use serde_json::Value;

/// Decode a wire body into the typed error envelope. `None` when the body is
/// not a failure envelope — callers must render the loud malformed fallback.
pub fn decode_error_body(body_json: &str) -> Option<ErrorEnvelope> {
    let value: Value = serde_json::from_str(body_json).ok()?;
    ErrorEnvelope::from_wire(&value).ok()
}

/// Decode a wire body into the typed data envelope payload (the `data`
/// field). `None` when the body is not a success envelope.
pub fn decode_data_body(body_json: &str) -> Option<Value> {
    let value: Value = serde_json::from_str(body_json).ok()?;
    value.get("data").cloned()
}

fn extension_value(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_else(|_| other.to_string()),
    }
}

/// The failure envelope, rendered message-first, extensions in wire order
/// (code last) — the shape the API spec and the bytes agree on.
#[component]
pub fn ErrorEnvelopeView(envelope: ErrorEnvelope) -> Element {
    rsx! {
        section { class: "envelope envelope--error", "data-testid": "error-envelope",
            "aria-labelledby": "error-envelope-title",
            h3 { id: "error-envelope-title", "Errors" }
            ol {
                "data-testid": "error-envelope-entries",
                {envelope.errors.iter().map(|entry| {
                    rsx! { ErrorEntryView { entry: entry.clone() } }
                })}
            }
        }
    }
}

/// One `errors[i]` entry: `message` then the extensions list (code last).
#[component]
fn ErrorEntryView(entry: ErrorEntry) -> Element {
    rsx! {
        li { class: "envelope__entry", "data-testid": "error-envelope-entry",
            blockquote { class: "envelope__message", "data-testid": "error-envelope-message",
                {entry.message.as_str()}
            }
            dl { class: "envelope__extensions", "data-testid": "error-envelope-extensions",
                {entry.extensions.iter().map(|(key, value)| {
                    rsx! {
                        div { class: "envelope__extension", key: "{key}",
                            dt { {key.as_str()} }
                            dd { {extension_value(value)} }
                        }
                    }
                })}
            }
        }
    }
}

/// The success envelope (`{ data }` payload) — rendered from the typed
/// `data` field, never hand-mangled.
#[component]
pub fn DataEnvelopeView(value: Value) -> Element {
    rsx! {
        section { class: "envelope envelope--data", "data-testid": "data-envelope",
            "aria-labelledby": "data-envelope-title",
            h3 { id: "data-envelope-title", "Data" }
            pre { class: "envelope__json", "data-testid": "data-envelope-json",
                {pretty_json(&value)}
            }
        }
    }
}

fn pretty_json(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
}

/// A body that matched NEITHER envelope shape — rendered verbatim (bounded
/// snippet from the probe layer), loudly.
#[component]
pub fn MalformedBodyView(status: u16, snippet: String) -> Element {
    rsx! {
        section { class: "envelope envelope--malformed", "data-testid": "envelope-malformed",
            "aria-labelledby": "envelope-malformed-title",
            h3 { id: "envelope-malformed-title", "Malformed response body (status {status})" }
            p { "The API sent a body that is neither the success nor the failure envelope. Raw snippet:" }
            pre { "data-testid": "envelope-malformed-snippet", {snippet} }
        }
    }
}

/// The API did not answer — loud degradation, never a silent blank (AGENTS.md §5).
#[component]
pub fn TransportFailureView(reason: String) -> Element {
    rsx! {
        section { class: "envelope envelope--transport", "data-testid": "envelope-transport-failure",
            "aria-labelledby": "envelope-transport-title",
            h3 { id: "envelope-transport-title", "The API is unreachable" }
            p { {reason} }
        }
    }
}
