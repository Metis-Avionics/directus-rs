//! `/console/parity-health` — the console's live parity probe report.
//!
//! The page calls the [`crate::api::parity_report`] server function (the
//! contract's probe battery over HTTP) and renders every outcome with the
//! [`crate::pages::envelope_view`] components. Envelope bodies are decoded
//! into the directus-core types at render time; undecodable bodies hit the
//! loud malformed fallback; an unreachable API is the loud transport failure
//! panel — never a silent blank (AGENTS.md §5).
//!
//! # How the data lands (SSR today, hydration at M2)
//!
//! The probes run ONCE per page scope: `spawn` starts the contract battery
//! and the component suspends on it (`suspend(task)`) until results exist.
//! On SSR the renderer waits for the suspended task and re-renders — the
//! served HTML carries the real report. The identical code path suspends the
//! hydrated client at M2.
//!
//! If the probe function itself fails (contract bytes would not parse —
//! impossible on a green build), the page renders the failure text LOUDLY
//! instead of a placeholder.

use dioxus::prelude::*;
use directus_core::envelope::ErrorEnvelope;

use crate::api::parity_report;

use crate::api::{ParityReport, ProbeObservation, ProbeOutcome};
use crate::pages::envelope_view::{
    DataEnvelopeView, MalformedBodyView, TransportFailureView, decode_data_body, decode_error_body,
};

#[component]
pub fn ParityHealth() -> Element {
    let mut report: Signal<Option<Result<ParityReport, String>>> = use_signal(|| None);

    // One probe battery per scope; publish into signal state when done.
    // use_hook (not use_effect) so there is exactly one spawn for the page.
    let task = use_hook(|| {
        spawn(async move {
            let outcome = parity_report().await;
            report.set(Some(outcome.map_err(|error| error.to_string())));
        })
    });

    let Some(results) = report.read().cloned() else {
        // Suspend this scope on the running battery: SSR waits for the task
        // and re-renders; the M2 hydrated client suspends the same way.
        return suspend(task);
    };

    match results {
        Ok(results) => rsx! { ParityReportView { results } },
        Err(reason) => rsx! {
            section { "data-testid": "parity-report-failure",
                "aria-labelledby": "parity-report-failure-title",
                h2 { id: "parity-report-failure-title", "Parity report unavailable" }
                p { {reason} }
            }
        },
    }
}

/// The full report: one probe row per contract row, in contract order.
#[component]
fn ParityReportView(results: ParityReport) -> Element {
    let row_count = results.probes.len();
    rsx! {
        section { "data-testid": "parity-report",
            "aria-labelledby": "parity-report-title",
            crate::app::ConsoleNav {}
            h2 { id: "parity-report-title", "API parity health" }
            p { class: "parity-report__meta",
                "{row_count} probe(s) against "
                code {
                    {results.api_base.clone()}
                }
                " — expectations are the contract's fork-cited rows."
            }
            ul { "data-testid": "parity-report-probes",
                {results.probes.iter().map(|row| {
                    rsx! { ProbeRowView { row: row.clone() } }
                })}
            }
        }
    }
}

/// One probe row: expectation + observation + the spec verdict.
#[component]
fn ProbeRowView(row: ProbeOutcome) -> Element {
    let spec_verdict = match row.matches_spec {
        Some(true) => "matches spec",
        Some(false) => "DIVERGES from spec",
        None => "not comparable (transport or malformed)",
    };
    rsx! {
        li { class: "parity-probe", "data-testid": "parity-probe",
            h3 { class: "parity-probe__id",
                {row.expectation.probe_id.clone()}
            }
            dl { class: "parity-probe__meta",
                div {
                    dt { "Request" }
                    dd {
                        {row.expectation.method.clone()}
                        " "
                        {row.expectation.path.clone()}
                    }
                }
                div {
                    dt { "Expectation" }
                    dd {
                        {format_expectation(&row.expectation.status, row.expectation.kind)}
                        if let Some(code) = row.expectation.code.clone() {
                            span { " — " {code} }
                        }
                    }
                }
                div {
                    dt { "Spec verdict" }
                    dd { "data-testid": "parity-probe-verdict",
                        {spec_verdict}
                    }
                }
            }
            {observation_view(&row.observed)}
        }
    }
}

fn observation_view(observed: &ProbeObservation) -> Element {
    match observed {
        ProbeObservation::RawText { body, .. } => {
            rsx! {
                pre { "data-testid": "probe-raw-text", {body.clone()} }
            }
        }
        ProbeObservation::Data { envelope_json, .. } => match decode_data_body(envelope_json) {
            Some(value) => rsx! { DataEnvelopeView { value } },
            None => rsx! { MalformedBodyView { status: 0, snippet: envelope_json.clone() } },
        },
        ProbeObservation::Error { envelope_json, .. } => {
            let envelope: Option<ErrorEnvelope> = decode_error_body(envelope_json);
            match envelope {
                Some(envelope) => rsx! {
                    crate::pages::envelope_view::ErrorEnvelopeView { envelope }
                },
                None => rsx! { MalformedBodyView { status: 0, snippet: envelope_json.clone() } },
            }
        }
        ProbeObservation::Malformed {
            status,
            body_snippet,
        } => rsx! {
            MalformedBodyView { status: *status, snippet: body_snippet.clone() }
        },
        ProbeObservation::TransportFailure { reason } => rsx! {
            TransportFailureView { reason: reason.clone() }
        },
    }
}

fn format_expectation(status: &u16, kind: crate::contract::ProbeExpectKind) -> String {
    use crate::contract::ProbeExpectKind::*;
    let shape = match kind {
        RawText => "raw text",
        DataEnvelope => "data envelope",
        ErrorEnvelope => "error envelope",
    };
    format!("HTTP {status} — {shape}")
}
