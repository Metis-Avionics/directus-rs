//! Render-parity battery: the envelope views keep the wire order the API
//! spec (and the byte-pinned goldens) agree on — message first, extension
//! fields at their interface order, `code` LAST.
//!
//! Rendering is real SSR output (`dioxus::ssr::render_element`), so the HTML
//! the browser receives is the exact artifact under test.

use dioxus::prelude::*;
use directus_web::pages::envelope_view::{
    DataEnvelopeView, ErrorEnvelopeView, MalformedBodyView, decode_data_body, decode_error_body,
};
use serde_json::json;

/// A fork-shaped failure envelope (REBORN policy gate: anonymous
/// /server/health → 403 FORBIDDEN, `reason` present, `code` last).
fn forbidden_envelope_json() -> String {
    let body = json!({
        "errors": [{
            "message": "You don't have permission to access this.",
            "extensions": { "reason": "system-tables-through-items", "code": "FORBIDDEN" }
        }]
    });
    body.to_string()
}

#[test]
fn rendered_error_envelope_keeps_wire_order_message_then_code_last() {
    let envelope = decode_error_body(&forbidden_envelope_json()).expect("decodes from the wire");
    let html = dioxus::ssr::render_element(dioxus::prelude::rsx! {
        ErrorEnvelopeView { envelope }
    });

    // The message and both extension keys are rendered.
    // dioxus-ssr escapes apostrophes — match the rendered entity.
    assert!(
        html.contains("You don&#39;t have permission to access this."),
        "message rendered verbatim"
    );
    let reason_pos = html
        .find("<dt>reason</dt>")
        .expect("reason renders inside the extensions list");
    let code_pos = html
        .find("<dt>code</dt>")
        .expect("code renders inside the extensions list");
    assert!(
        reason_pos < code_pos,
        "code must render LAST inside extensions (wire order) — reason at {reason_pos}, code at {code_pos}"
    );
    assert!(html.contains("FORBIDDEN"), "the code value is rendered");
    assert!(
        html.contains("data-testid=\"error-envelope\""),
        "stable selector the e2e scenarios target"
    );
}

/// Code-last survives the from_wire canonicalization of a code-first body:
/// decode re-inserts `code` last, the render follows.
#[test]
fn code_last_survives_decode_of_a_code_first_wire_body() {
    // A wire body that carried code FIRST inside extensions — decode
    // canonicalizes: every field except code, then code appended last.
    let body = json!({
        "errors": [{
            "message": "Invalid user credentials.",
            "extensions": { "code": "INVALID_CREDENTIALS", "reason": "authenticate.ts" }
        }]
    });
    let envelope = decode_error_body(&body.to_string()).expect("decodes from the wire");
    let html = dioxus::ssr::render_element(dioxus::prelude::rsx! {
        ErrorEnvelopeView { envelope }
    });
    let reason_pos = html.find("<dt>reason</dt>").expect("reason rendered");
    let code_pos = html.find("<dt>code</dt>").expect("code rendered");
    assert!(
        reason_pos < code_pos,
        "decoded envelopes canonicalize code to LAST regardless of input order"
    );
    assert!(html.contains("Invalid user credentials."));
}

#[test]
fn data_envelope_renders_the_typed_payload() {
    let body = json!({
        "data": { "project": { "project_name": "Directus", "default_language": "en-US" } }
    });
    let value = decode_data_body(&body.to_string()).expect("data envelope decodes");
    let html = dioxus::ssr::render_element(dioxus::prelude::rsx! {
        DataEnvelopeView { value }
    });
    assert!(html.contains("data-testid=\"data-envelope\""));
    assert!(html.contains("Directus"));
    assert!(html.contains("en-US"));
}

#[test]
fn malformed_bodies_render_loudly_with_the_raw_snippet() {
    let html = dioxus::ssr::render_element(dioxus::prelude::rsx! {
        MalformedBodyView {
            status: 200u16,
            snippet: "<html>not an api</html>".to_owned(),
        }
    });
    assert!(html.contains("data-testid=\"envelope-malformed\""));
    assert!(html.contains("Malformed response body (status 200)"));
    // The raw snippet renders HTML-escaped (dioxus-ssr numeric entities),
    // verbatim bytes otherwise — nothing is rewritten.
    assert!(html.contains("&#60;html&#62;not an api&#60;/html&#62;"));
}

/// A body that is not an envelope decodes to None — the caller MUST render
/// the loud malformed surface (this pins the contract of `decode_*_body`).
#[test]
fn undecodable_bodies_do_not_silently_pass() {
    assert!(decode_error_body("<html>nope</html>").is_none());
    assert!(decode_error_body("{\"data\": {}}").is_none());
    let body = json!({ "errors": "not-a-list" });
    assert!(decode_error_body(&body.to_string()).is_none());
    assert!(decode_data_body("{\"errors\": []}").is_none());
}
