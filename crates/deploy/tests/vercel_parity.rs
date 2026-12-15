//! Vercel parity battery — the fork's `api/src/deployment/drivers/vercel.test.ts`
//! pinned against the Rust adapter, with golden JSON under `tests/golden/vercel/`.
//!
//! Battery map (fork test → ours):
//! `describe('authentication')` → `auth_*`; `describe('error handling')` →
//! `error_*`; `describe('rate limiting')` → `rate_limit_*`; each driver
//! method battery keeps the fork's mock↔expected pairs from the golden file.

use std::sync::Arc;

use directus_deploy::driver::{DeployDriver, TriggerOptions};
use directus_deploy::env::{VercelCredentials, VercelOptions};
use directus_deploy::error::DeployError;
use directus_deploy::registry::get_deployment_driver;
use directus_deploy::transport::HttpMethod;
use directus_deploy::types::{Ms, Project, Status};
use directus_deploy::vercel::{VercelDriver, map_status};
use directus_deploy::webhooks::WebhookHeaders;
use serde_json::{Value, json};

mod support;

use support::{FixedClock, MockTransport, RecordingSleeper, golden, runtime};

fn driver_with_team(transport: Arc<MockTransport>, team: Option<&str>) -> Arc<dyn DeployDriver> {
    Arc::new(VercelDriver::new(
        VercelCredentials {
            access_token: "test-token".to_string(),
        },
        VercelOptions {
            team_id: team.map(str::to_string),
        },
        runtime(
            transport,
            Arc::new(FixedClock(1_700_000_000_000)),
            RecordingSleeper::new(),
            support::fixed_secret32([0x42; 32]),
        ),
    ))
}

fn driver(transport: Arc<MockTransport>) -> Arc<dyn DeployDriver> {
    driver_with_team(transport.clone(), None)
}

fn auth_header(request: &directus_deploy::transport::HttpRequest) -> Option<&str> {
    // Node HTTP normalizes header names to lowercase on the wire.
    request
        .headers
        .iter()
        .find(|(name, _)| name == "authorization")
        .map(|(_, value)| value.as_str())
}

// ── authentication (fork describe('authentication')) ─────────────────────

#[tokio::test]
async fn auth_sends_bearer_token_in_authorization_header() {
    // Fork vercel.test.ts:36-48.
    let transport = MockTransport::new();
    transport.push_json(200, &Value::Null);
    let drv = driver(transport.clone());

    drv.test_connection().await.expect("testConnection");

    let requests = transport.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(auth_header(&requests[0]), Some("Bearer test-token"));
}

#[tokio::test]
async fn auth_includes_team_id_param_when_set() {
    // Fork vercel.test.ts:50-58.
    let transport = MockTransport::new();
    transport.push_json(200, &Value::Null);
    let drv = driver_with_team(transport.clone(), Some("team-123"));

    drv.test_connection().await.expect("testConnection");

    let url = &transport.requests()[0].url;
    assert!(url.contains("teamId=team-123"), "url {url}");
}

// ── error handling (fork describe('error handling')) ─────────────────────

#[tokio::test]
async fn error_throws_invalid_credentials_on_401() {
    // Fork vercel.test.ts:62-66.
    let transport = MockTransport::new();
    transport.push_json(401, &json!({ "error": { "message": "Unauthorized" } }));
    let drv = driver(transport.clone());

    let err = drv.list_projects().await.expect_err("401 invalid");
    assert_eq!(err, DeployError::InvalidCredentials);
}

#[tokio::test]
async fn error_throws_invalid_credentials_on_403() {
    // Fork vercel.test.ts:68-72.
    let transport = MockTransport::new();
    transport.push_json(403, &json!({ "error": { "message": "Forbidden" } }));
    let drv = driver(transport.clone());

    let err = drv.list_projects().await.expect_err("403 invalid");
    assert_eq!(err, DeployError::InvalidCredentials);
}

#[tokio::test]
async fn error_throws_service_unavailable_on_other_errors() {
    // Fork vercel.test.ts:74-78 — reason comes from body.error.message.
    let transport = MockTransport::new();
    transport.push_json(
        500,
        &json!({ "error": { "message": "Internal Server Error" } }),
    );
    let drv = driver(transport.clone());

    let err = drv.list_projects().await.expect_err("500 unavailable");
    assert_eq!(
        err,
        DeployError::ServiceUnavailable {
            service: "vercel".into(),
            reason: "Internal Server Error".to_string(),
        }
    );
}

// ── rate limiting (fork describe('rate limiting')) ───────────────────────

#[tokio::test]
async fn rate_limit_retries_on_429_and_succeeds_on_second_attempt() {
    // Fork vercel.test.ts:81-94 — reset timestamp in the past →
    // Math.max(past - now, 1000) = 1000ms minimum wait; 2 requests total.
    let transport = MockTransport::new();
    transport.push_response_headers(
        429,
        "Too Many Requests",
        vec![("x-ratelimit-reset".to_string(), "1".to_string())],
        Vec::new(),
    );
    transport.push_json(200, &json!({ "projects": [] }));

    let sleeper = RecordingSleeper::new();
    let drv = Arc::new(VercelDriver::new(
        VercelCredentials {
            access_token: "test-token".to_string(),
        },
        VercelOptions::default(),
        runtime(
            transport.clone(),
            Arc::new(FixedClock(1_700_000_000_000)),
            sleeper.clone(),
            support::fixed_secret32([0x42; 32]),
        ),
    ));

    let result = drv.list_projects().await.expect("list after retry");
    assert_eq!(result, Vec::<Project>::new());
    assert_eq!(transport.requests().len(), 2);
    assert_eq!(sleeper.slept(), vec![1000]);
}

#[tokio::test]
async fn rate_limit_throws_hit_rate_limit_after_3_retries() {
    // Fork vercel.test.ts:96-101 — 1 initial + 3 retries, then
    // HitRateLimitError (limit from the header — abs(0) here).
    let transport = MockTransport::new();
    transport.push_response_headers(
        429,
        "Too Many Requests",
        vec![("x-ratelimit-reset".to_string(), "1".to_string())],
        Vec::new(),
    );
    transport.push_response_headers(
        429,
        "Too Many Requests",
        vec![("x-ratelimit-reset".to_string(), "1".to_string())],
        Vec::new(),
    );
    transport.push_response_headers(
        429,
        "Too Many Requests",
        vec![("x-ratelimit-reset".to_string(), "1".to_string())],
        Vec::new(),
    );
    transport.push_response_headers(
        429,
        "Too Many Requests",
        vec![("x-ratelimit-reset".to_string(), "1".to_string())],
        Vec::new(),
    );

    let drv = driver(transport.clone());
    let err = drv.list_projects().await.expect_err("rate limited");

    assert!(
        matches!(err, DeployError::RateLimited { .. }),
        "expected RateLimited, got {err:?}"
    );
    assert_eq!(transport.requests().len(), 4, "1 initial + 3 retries");
}

// ── testConnection + listProjects (golden pairs) ─────────────────────────

#[tokio::test]
async fn test_connection_url_is_v9_projects_limit_1() {
    // Fork vercel.test.ts:104-114.
    let transport = MockTransport::new();
    transport.push_json(200, &Value::Null);
    let drv = driver(transport.clone());

    drv.test_connection().await.expect("testConnection");

    let url = &transport.requests()[0].url;
    assert!(url.contains("/v9/projects"), "url {url}");
    assert!(url.contains("limit=1"), "url {url}");
}

#[tokio::test]
async fn list_projects_returns_mapped_projects() {
    // Fork vercel.test.ts:116-135 + golden pair.
    let g = golden("vercel/drivers");
    let case = &g["list_projects"][0];
    let transport = MockTransport::new();
    transport.push_json(200, &case["mock"]);
    let drv = driver(transport.clone());

    let projects = drv.list_projects().await.expect("listProjects");
    let serialized = serde_json::to_value(&projects).expect("serialize");
    assert_eq!(serialized, case["expected"]);
}

#[tokio::test]
async fn list_projects_paginates_on_next_cursor() {
    // Fork vercel.test.ts:145-165.
    let g = golden("vercel/drivers");
    let case = &g["list_projects"][1];
    let transport = MockTransport::new();
    for page in case["mock_pages"].as_array().expect("pages") {
        transport.push_json(200, page);
    }
    let drv = driver(transport.clone());

    let projects = drv.list_projects().await.expect("listProjects");
    let serialized = serde_json::to_value(&projects).expect("serialize");
    assert_eq!(serialized, case["expected"]);
    assert_eq!(
        transport.requests().len(),
        case["expected_request_count"].as_u64().expect("count") as usize
    );
    // Second request carries the until cursor.
    let second = &transport.requests()[1].url;
    assert!(second.contains("until=1700000000000"), "url {second}");
}

#[tokio::test]
async fn list_projects_bounds_the_pagination_loop() {
    // Deviation D2: the fork's do/while has no cap; ours fails loudly at
    // MAX_PAGES with an always-full-page provider.
    let transport = MockTransport::new();
    transport.set_fallback(
        200,
        &json!({
            "projects": (0..100).map(|i| json!({ "id": format!("proj-{i}"), "name": format!("App {i}") })).collect::<Vec<_>>(),
            "pagination": { "next": 1 }
        }),
    );
    let drv = driver(transport.clone());

    let err = drv.list_projects().await.expect_err("bounded");
    assert!(
        matches!(err, DeployError::BoundsExceeded { .. }),
        "err {err:?}"
    );
}

// ── getProject (golden pairs) ────────────────────────────────────────────

#[tokio::test]
async fn get_project_returns_production_details() {
    // Fork vercel.test.ts:168-207.
    let g = golden("vercel/drivers");
    let transport = MockTransport::new();
    transport.push_json(200, &g["get_project"]["mock"]);
    let drv = driver(transport.clone());

    let project = drv.get_project("proj-1").await.expect("getProject");
    let serialized = serde_json::to_value(&project).expect("serialize");
    assert_eq!(serialized, g["get_project"]["expected"]);
}

#[tokio::test]
async fn get_project_handles_minimal_fields() {
    // Fork vercel.test.ts:209-218.
    let g = golden("vercel/drivers");
    let transport = MockTransport::new();
    transport.push_json(200, &g["get_project"]["minimal_mock"]);
    let drv = driver(transport.clone());

    let project = drv.get_project("proj-2").await.expect("getProject");
    let serialized = serde_json::to_value(&project).expect("serialize");
    assert_eq!(serialized, g["get_project"]["minimal_expected"]);
}

// ── listDeployments + getDeployment (golden pairs) ───────────────────────

#[tokio::test]
async fn list_deployments_returns_mapped_deployments() {
    // Fork vercel.test.ts:221-266.
    let g = golden("vercel/drivers");
    let transport = MockTransport::new();
    transport.push_json(200, &g["list_deployments"]["mock"]);
    let drv = driver(transport.clone());

    let deployments = drv
        .list_deployments("proj-1", None)
        .await
        .expect("listDeployments");
    let serialized = serde_json::to_value(&deployments).expect("serialize");
    assert_eq!(serialized, g["list_deployments"]["expected"]);

    // The wire URL carries the encoded projectId + default limit 20.
    let url = &transport.requests()[0].url;
    assert!(
        url.contains("/v6/deployments?projectId=proj-1&limit=20"),
        "url {url}"
    );
}

#[tokio::test]
async fn get_deployment_returns_details() {
    // Fork vercel.test.ts:269-294.
    let g = golden("vercel/drivers");
    let transport = MockTransport::new();
    transport.push_json(200, &g["get_deployment"]["mock"]);
    let drv = driver(transport.clone());

    let details = drv.get_deployment("dpl-1").await.expect("getDeployment");
    let serialized = serde_json::to_value(&details).expect("serialize");
    assert_eq!(serialized, g["get_deployment"]["expected"]);
}

#[tokio::test]
async fn get_deployment_falls_back_to_state_when_status_missing() {
    // Fork vercel.test.ts:296-303.
    let g = golden("vercel/drivers");
    let transport = MockTransport::new();
    transport.push_json(200, &g["get_deployment"]["state_fallback_mock"]);
    let drv = driver(transport.clone());

    let details = drv.get_deployment("dpl-1").await.expect("getDeployment");
    let serialized = serde_json::to_value(&details).expect("serialize");
    assert_eq!(
        serialized["status"],
        g["get_deployment"]["state_fallback_status"]
    );
}

// ── triggerDeployment (body goldens) ─────────────────────────────────────

#[tokio::test]
async fn trigger_deployment_fetches_project_then_posts() {
    // Fork vercel.test.ts:306-345.
    let g = golden("vercel/drivers");
    let transport = MockTransport::new();
    transport.push_json(200, &g["trigger"]["project_mock"]);
    transport.push_json(200, &g["trigger"]["deploy_mock"]);
    let drv = driver(transport.clone());

    let result = drv
        .trigger_deployment("proj-1", TriggerOptions::default())
        .await
        .expect("trigger");

    let serialized = serde_json::to_value(&result).expect("serialize");
    assert_eq!(serialized, g["trigger"]["expected"]);

    // Body golden.
    let trigger = &transport.requests()[1];
    assert!(trigger.method == HttpMethod::Post, "trigger is POST");
    let body: Value = serde_json::from_slice(trigger.body.as_deref().expect("body")).expect("json");
    assert_eq!(body, g["trigger"]["expected_body"], "fork body shape");
    assert!(
        trigger.url.contains("/v13/deployments"),
        "url {}",
        trigger.url
    );
}

#[tokio::test]
async fn trigger_deployment_omits_target_for_preview() {
    // Fork vercel.test.ts:347-356.
    let g = golden("vercel/drivers");
    let transport = MockTransport::new();
    transport.push_json(200, &json!({ "id": "proj-1", "name": "My App" }));
    transport.push_json(
        200,
        &json!({ "id": "dpl-new", "status": "BUILDING", "createdAt": 1700000000000i64 }),
    );
    let drv = driver(transport.clone());

    drv.trigger_deployment(
        "proj-1",
        TriggerOptions {
            preview: true,
            clear_cache: false,
        },
    )
    .await
    .expect("trigger");

    let trigger = &transport.requests()[1];
    let body: Value = serde_json::from_slice(trigger.body.as_deref().expect("body")).expect("json");
    assert!(
        body.get("target").is_none(),
        "preview must omit target: {body}"
    );
    let _ = &g["trigger"]["preview_case"];
}

#[tokio::test]
async fn trigger_deployment_adds_force_new_for_clear_cache() {
    // Fork vercel.test.ts:358-367.
    let transport = MockTransport::new();
    transport.push_json(200, &json!({ "id": "proj-1", "name": "My App" }));
    transport.push_json(
        200,
        &json!({ "id": "dpl-new", "status": "BUILDING", "createdAt": 1700000000000i64 }),
    );
    let drv = driver(transport.clone());

    drv.trigger_deployment(
        "proj-1",
        TriggerOptions {
            preview: false,
            clear_cache: true,
        },
    )
    .await
    .expect("trigger");

    let url = &transport.requests()[1].url;
    assert!(url.contains("forceNew=1"), "url {url}");
}

// ── cancelDeployment (fork describe('cancelDeployment')) ─────────────────

#[tokio::test]
async fn cancel_patches_the_cancel_endpoint() {
    // Fork vercel.test.ts:370-380.
    let transport = MockTransport::new();
    transport.push_json(200, &json!({}));
    let drv = driver(transport.clone());

    let status = drv.cancel_deployment("dpl-1").await.expect("cancel");

    assert_eq!(status, Status::Canceled);
    let cancel = &transport.requests()[0];
    assert!(cancel.method == HttpMethod::Patch, "cancel is PATCH");
    assert!(
        cancel.url.contains("/v12/deployments/dpl-1/cancel"),
        "url {}",
        cancel.url
    );
}

#[tokio::test]
async fn cancel_returns_actual_status_when_already_finished() {
    // Fork vercel.test.ts:382-392 — 400 then getDeployment READY → ready.
    let transport = MockTransport::new();
    transport.push_json(400, &json!({ "error": { "message": "Cannot cancel" } }));
    transport.push_json(
        200,
        &json!({ "id": "dpl-1", "projectId": "prj-1", "state": "READY", "createdAt": 1700000000000i64 }),
    );
    let drv = driver(transport.clone());

    let status = drv.cancel_deployment("dpl-1").await.expect("cancel");
    assert_eq!(status, Status::Ready);
    assert_eq!(transport.requests().len(), 2);
}

#[tokio::test]
async fn cancel_throws_when_still_building_and_cancel_fails() {
    // Fork vercel.test.ts:394-402 — the fork's verbatim ServiceUnavailable reason.
    let transport = MockTransport::new();
    transport.push_json(400, &json!({ "error": { "message": "Cannot cancel" } }));
    transport.push_json(
        200,
        &json!({ "id": "dpl-1", "projectId": "prj-1", "state": "BUILDING", "createdAt": 1700000000000i64 }),
    );
    let drv = driver(transport.clone());

    let err = drv
        .cancel_deployment("dpl-1")
        .await
        .expect_err("unavailable");
    assert_eq!(
        err,
        DeployError::ServiceUnavailable {
            service: "vercel".into(),
            reason: "Could not cancel the deployment: dpl-1".to_string(),
        }
    );
}

// ── getDeploymentLogs (golden pairs) ─────────────────────────────────────

#[tokio::test]
async fn logs_return_filtered_and_mapped_entries() {
    // Fork vercel.test.ts:405-425 — delimiter filtered, command → info.
    let g = golden("vercel/drivers");
    let transport = MockTransport::new();
    transport.push_json(200, &g["logs"]["mock"]);
    let drv = driver(transport.clone());

    let logs = drv.get_deployment_logs("dpl-1", None).await.expect("logs");
    let serialized = serde_json::to_value(&logs).expect("serialize");
    assert_eq!(serialized, g["logs"]["expected"]);
}

#[tokio::test]
async fn logs_pass_since_as_epoch_millis() {
    // Fork vercel.test.ts:427-435.
    let transport = MockTransport::new();
    transport.push_json(200, &json!([]));
    let drv = driver(transport.clone());

    drv.get_deployment_logs("dpl-1", Some(Ms::from_unix_millis(1_700_000_000_000)))
        .await
        .expect("logs");

    let url = &transport.requests()[0].url;
    assert!(url.contains("since=1700000000000"), "url {url}");
}

// ── webhooks (fork describe('registerWebhook' | 'unregisterWebhook')) ────

#[tokio::test]
async fn register_webhook_posts_url_events_and_project_ids() {
    // Fork vercel.test.ts:460-479.
    let transport = MockTransport::new();
    transport.push_json(200, &json!({ "id": "hook_123", "secret": "whsec_abc" }));
    let drv = driver(transport.clone());

    let registration = drv
        .register_webhook(
            "https://example.com/webhooks/vercel",
            &["prj_123".to_string(), "prj_456".to_string()],
        )
        .await
        .expect("register");

    assert_eq!(registration.webhook_ids, vec!["hook_123".to_string()]);
    assert_eq!(registration.webhook_secret, "whsec_abc");

    let wire = &transport.requests()[0];
    assert!(wire.method == HttpMethod::Post);
    assert!(wire.url.contains("/v1/webhooks"), "url {}", wire.url);

    let body: Value = serde_json::from_slice(wire.body.as_deref().expect("body")).expect("json");
    assert_eq!(body["url"], "https://example.com/webhooks/vercel");
    let events = body["events"].as_array().expect("events");
    for wanted in [
        "deployment.created",
        "deployment.succeeded",
        "deployment.error",
        "deployment.canceled",
    ] {
        assert!(
            events.iter().any(|e| e == wanted),
            "events must contain {wanted}"
        );
    }
    assert_eq!(body["projectIds"], json!(["prj_123", "prj_456"]));
}

#[tokio::test]
async fn unregister_webhook_deletes_each_id() {
    // Fork vercel.test.ts:482-492.
    let transport = MockTransport::new();
    transport.push_json(200, &json!({}));
    transport.push_json(200, &json!({}));
    let drv = driver(transport.clone());

    drv.unregister_webhook(&["hook_123".to_string(), "hook_9".to_string()])
        .await
        .expect("unregister");

    let wire = &transport.requests()[0];
    assert!(wire.method == HttpMethod::Delete);
    assert!(
        wire.url.contains("/v1/webhooks/hook_123"),
        "url {}",
        wire.url
    );
    assert_eq!(transport.requests().len(), 2, "one delete per id");
}

#[tokio::test]
async fn unregister_webhook_throws_when_a_delete_fails() {
    // Fork vercel.ts:400-406 (no catch): a failing delete propagates — the
    // pinned difference from the fork's Netlify allSettled arm.
    let transport = MockTransport::new();
    transport.push_json(200, &json!({}));
    transport.push_json(404, &json!({ "error": { "message": "not found" } }));
    let drv = driver(transport.clone());

    let err = drv
        .unregister_webhook(&["hook_1".to_string(), "hook_2".to_string()])
        .await
        .expect_err("second delete fails");
    assert!(
        matches!(err, DeployError::ServiceUnavailable { .. }),
        "err {err:?}"
    );
}

// ── verifyAndParseWebhook (fork describe('verifyAndParseWebhook')) ────────

fn driver_for_webhooks() -> Arc<dyn DeployDriver> {
    driver(MockTransport::new())
}

fn headers_sig(signature: &str) -> WebhookHeaders {
    WebhookHeaders::from_pairs(&[("x-vercel-signature".to_string(), signature.to_string())])
}

#[test]
fn webhook_verify_recomputed_signature_matches_the_golden() {
    // Both directions: recompute over the byte-exact raw and compare; then
    // verify through the driver.
    let g = golden("vercel/webhook-verify");
    let secret = g["secret"].as_str().expect("secret");

    for case in g["cases"].as_array().expect("cases") {
        let raw = case["raw"].as_str().expect("raw").as_bytes().to_vec();
        let expected = case["signature"].as_str().expect("signature");
        let computed =
            directus_deploy::vercel::expected_signature(secret, &raw).expect("hmac computes");
        assert_eq!(computed, expected, "golden signature for {}", case["type"]);
    }
}

#[test]
fn webhook_verify_valid_signature_parses_the_event() {
    // Fork vercel.test.ts:514-530.
    let g = golden("vercel/webhook-verify");
    let case = &g["cases"][0];
    let secret = g["secret"].as_str().expect("secret");
    let raw = case["raw"].as_str().expect("raw").as_bytes();
    let drv = driver_for_webhooks();

    let event = drv
        .verify_and_parse_webhook(
            raw,
            &headers_sig(case["signature"].as_str().expect("sig")),
            secret,
        )
        .expect("event parses");

    let serialized = serde_json::to_value(&event).expect("serialize");
    for (key, value) in case["expected"].as_object().expect("expected keys") {
        assert_eq!(&serialized[key], value, "field {key}");
    }
}

#[test]
fn webhook_verify_rejects_invalid_signature() {
    // Fork vercel.test.ts:532-539.
    let g = golden("vercel/webhook-verify");
    let case = &g["cases"][0];
    let secret = g["secret"].as_str().expect("secret");
    let raw = case["raw"].as_str().expect("raw").as_bytes();
    let drv = driver_for_webhooks();

    let event = drv.verify_and_parse_webhook(raw, &headers_sig("invalid-sig"), secret);
    assert!(event.is_none(), "invalid signature must reject");
}

#[test]
fn webhook_verify_rejects_missing_signature_header() {
    // Fork vercel.test.ts:541-548.
    let g = golden("vercel/webhook-verify");
    let case = &g["cases"][0];
    let secret = g["secret"].as_str().expect("secret");
    let raw = case["raw"].as_str().expect("raw").as_bytes();
    let drv = driver_for_webhooks();

    let event = drv.verify_and_parse_webhook(raw, &WebhookHeaders::from_pairs(&[]), secret);
    assert!(event.is_none(), "missing header must reject");
}

#[test]
fn webhook_verify_rejects_unsupported_event_type() {
    // Fork vercel.test.ts:550-558 — signed but unknown type.
    let g = golden("vercel/webhook-verify");
    let case = &g["cases"].as_array().expect("cases")[4];
    let secret = g["secret"].as_str().expect("secret");
    let raw = case["raw"].as_str().expect("raw").as_bytes();
    let drv = driver_for_webhooks();

    let event = drv.verify_and_parse_webhook(
        raw,
        &headers_sig(case["signature"].as_str().expect("sig")),
        secret,
    );
    assert!(event.is_none(), "unsupported type must reject");
}

#[test]
fn webhook_verify_event_type_maps_to_status() {
    // Fork vercel.test.ts:560-573 (each case in the golden).
    let g = golden("vercel/webhook-verify");
    let secret = g["secret"].as_str().expect("secret");
    let drv = driver_for_webhooks();

    for case in g["cases"].as_array().expect("cases") {
        let Some(expected_status) = case.get("expected_status") else {
            continue;
        };
        let raw = case["raw"].as_str().expect("raw").as_bytes();
        let event = drv
            .verify_and_parse_webhook(
                raw,
                &headers_sig(case["signature"].as_str().expect("sig")),
                secret,
            )
            .expect("supported event parses");
        let serialized = serde_json::to_value(&event).expect("serialize");
        assert_eq!(&serialized["status"], expected_status, "{}", case["type"]);
    }
}

// ── mapStatus table (fork describe('mapStatus'), vercel.test.ts:438-458) ──

#[test]
fn map_status_matches_the_fork_table() {
    let g = golden("registry");
    for case in g["vercel_status_map"]["cases"].as_array().expect("cases") {
        let input = case[0].as_str().map(str::to_string);
        let wanted = case[1].as_str().expect("expected");
        let got = serde_json::to_value(map_status(input.as_deref())).expect("serialize status");
        assert_eq!(got, Value::from(wanted), "case {case:?}");
    }
}

// ── registry (fork api/src/deployment.test.ts) ───────────────────────────

#[test]
fn registry_lists_supported_providers_in_fork_order() {
    // Fork deployment.test.ts:40-49.
    let g = golden("registry");
    let supported = directus_deploy::registry::supported_provider_types();
    let got: Vec<String> = supported
        .iter()
        .map(|p| {
            serde_json::to_value(p)
                .expect("serialize provider")
                .as_str()
                .expect("provider str")
                .to_string()
        })
        .collect();
    assert_eq!(
        serde_json::to_value(&got).expect("serialize"),
        g["registry"]["supported_order"]
    );
}

#[test]
fn registry_unsupported_provider_message_is_verbatim() {
    // Fork deployment.test.ts:33-37.
    let g = golden("registry");
    let parsed: Result<directus_deploy::types::ProviderType, DeployError> =
        g["registry"]["unsupported_provider"]
            .as_str()
            .expect("provider")
            .parse();
    let err = parsed.expect_err("unsupported");
    assert_eq!(err.to_string(), g["registry"]["unsupported_message"]);
    assert!(matches!(err, DeployError::UnsupportedProvider { .. }));
}

#[test]
fn registry_get_deployment_driver_parities_the_fork_constructor() {
    // Fork deployment.test.ts:11-31 — constructing via the registry with the
    // fork's credentials/options pairs.
    let g = golden("registry");

    for provider in g["registry"]["supported_order"].as_array().expect("order") {
        let provider_type: directus_deploy::types::ProviderType = provider
            .as_str()
            .expect("provider")
            .parse()
            .expect("supported");
        let creds = g["registry_instances"]
            .get(provider.as_str().expect("str"))
            .expect("credentials pair");

        let boxed = get_deployment_driver(
            provider_type,
            &creds["credentials"],
            &creds["options"],
            runtime(
                MockTransport::new(),
                Arc::new(FixedClock(0)),
                RecordingSleeper::new(),
                support::fixed_secret32([0; 32]),
            ),
        )
        .expect("driver constructs");

        assert_eq!(boxed.provider(), provider_type);
    }
}
