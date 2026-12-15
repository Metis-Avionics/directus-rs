//! The probe transport battery: the parity probes over a REAL loopback HTTP
//! server replaying the M0 API surfaces (`/server/ping`, `/server/info`,
//! anonymous `/server/health` 403 envelope) — the exact path
//! `parity_report` executes for the page, with an injected base (no env, no
//! shared state).
//!
//! Loopback only: this test binds `127.0.0.1:0` (ephemeral) and makes no
//! external network connections.

use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use directus_core::envelope::ErrorEnvelope;
use directus_core::error::DirectusError;
use directus_web::api::ProbeObservation;
use directus_web::api::run_probes_against;
use directus_web::contract;

/// The M0 API surface, byte-faithful:
/// * `/server/ping` — `pong` as `text/html; charset=utf-8` (api/src/app.ts);
/// * `/server/info` — the `{ data }` respond envelope;
/// * `/server/health` — REBORN policy gate: anonymous 403 FORBIDDEN
///   envelope (same construction as crates/api/src/http.rs).
async fn loopback_api() -> Router {
    Router::new()
        .route(
            "/server/ping",
            get(|| async {
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    "pong",
                )
            }),
        )
        .route(
            "/server/info",
            get(|| async {
                Json(directus_core::envelope::DataEnvelope::new(
                    serde_json::json!({
                        "project": {
                            "project_name": "Directus",
                            "default_language": "en-US",
                        }
                    }),
                ))
            }),
        )
        .route(
            "/server/health",
            get(|| async {
                let error = DirectusError::Forbidden { reason: None };
                (
                    StatusCode::from_u16(error.status()).expect("spec statuses are valid"),
                    Json(ErrorEnvelope::single(&error)),
                )
                    .into_response()
            }),
        )
}

/// Every contract probe spec-matches against the replayed API; the error
/// envelope decodes with the fork's wire order (message, …, code last).
#[tokio::test]
async fn every_probe_spec_matches_against_a_real_loopback_api() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback bind");
    let addr = listener.local_addr().expect("bound addr");

    tokio::spawn(async move {
        axum::serve(listener, loopback_api().await)
            .await
            .expect("loopback serve")
    });

    let contract = contract::parse().expect("contract parses");
    let base = format!("http://{addr}");
    let report = run_probes_against(&contract, &base)
        .await
        .expect("probe battery runs");

    assert_eq!(report.api_base, base);
    assert_eq!(
        report.probes.len(),
        contract.parity.probes.len(),
        "one outcome per contract probe, in contract order"
    );

    for row in &report.probes {
        assert_eq!(
            row.matches_spec,
            Some(true),
            "probe {} diverged from spec — observed: {:?}",
            row.expectation.probe_id,
            row.observed
        );
    }

    // The failure envelope came through the full transport chain with the
    // canonical order (message first, code last).
    let health = report
        .probes
        .iter()
        .find(|row| row.expectation.probe_id == "health_anonymous")
        .expect("the health probe row");
    match &health.observed {
        ProbeObservation::Error { envelope_json, .. } => {
            let value: serde_json::Value =
                serde_json::from_str(envelope_json).expect("canonical json");
            let decoded = ErrorEnvelope::from_wire(&value).expect("typed envelope");
            let entry = &decoded.errors[0];
            assert_eq!(
                entry.extensions["code"],
                serde_json::json!("FORBIDDEN"),
                "the anonymous health probe surfaced the REBORN 403 envelope"
            );
            assert!(
                envelope_json.ends_with(r#""code":"FORBIDDEN"}}]}"#),
                "code stays last on the canonical serialization: {envelope_json}"
            );
        }
        other => panic!("expected the Error observation, got {other:?}"),
    }

    // The raw-text probe surfaces the byte-equal pong.
    let ping = report
        .probes
        .iter()
        .find(|row| row.expectation.probe_id == "ping")
        .expect("the ping probe row");
    match &ping.observed {
        ProbeObservation::RawText { body, .. } => assert_eq!(body, "pong"),
        other => panic!("expected the RawText observation, got {other:?}"),
    }
}

/// An unreachable API degrades LOUDLY: every probe becomes a typed
/// TransportFailure rendered on the page — never a silent success.
#[tokio::test]
async fn an_unreachable_api_degrades_loudly() {
    // Port 9 (discard) is unused locally: connecting fails fast, no listener.
    let contract = contract::parse().expect("contract parses");
    let report = run_probes_against(&contract, "http://127.0.0.1:9")
        .await
        .expect("the battery always returns a report");
    assert!(report.probes.len() == contract.parity.probes.len());
    for row in &report.probes {
        assert!(
            matches!(row.observed, ProbeObservation::TransportFailure { .. }),
            "probe {} must degrade LOUDLY on transport failure",
            row.expectation.probe_id
        );
        assert_eq!(row.matches_spec, None, "nothing comparable arrived");
    }
}
