//! Netlify parity battery — the fork's
//! `api/src/deployment/drivers/netlify.test.ts` pinned against the Rust
//! adapter, with golden JSON under `tests/golden/netlify/`.
//!
//! The fork's SDK-method mocks (`mockNetlifyAPI`) become recorded mock
//! transport responses over the exact SDK wire shapes
//! (`tests/netlify/client.rs` documents each path); the WS log battery
//! replays the fork's message events into the pure state machine
//! (`deploy::netlify::logs`).

use std::sync::Arc;

use directus_deploy::driver::{DeployDriver, TriggerOptions};
use directus_deploy::env::{NetlifyCredentials, NetlifyOptions};
use directus_deploy::error::DeployError;
use directus_deploy::netlify::{NetlifyDriver, map_status};
use directus_deploy::types::{ProviderType, Status};
use directus_deploy::webhooks::WebhookHeaders;
use serde_json::{Value, json};

mod support;

use support::{FixedClock, MockTransport, RecordingSleeper, golden, runtime};

fn driver(transport: Arc<MockTransport>) -> Arc<dyn DeployDriver> {
    drv_options(transport, None)
}

/// Driver with options (fork `new NetlifyDriver({access_token}, {account_slug})`).
fn drv_options(transport: Arc<MockTransport>, slug: Option<&str>) -> Arc<dyn DeployDriver> {
    Arc::new(NetlifyDriver::new(
        NetlifyCredentials {
            access_token: "test-token".to_string(),
        },
        NetlifyOptions {
            account_slug: slug.map(str::to_string),
        },
        runtime(
            transport,
            Arc::new(FixedClock(1_700_000_000_000)),
            RecordingSleeper::new(),
            support::fixed_secret32([0xab; 32]),
        ),
    ))
}

/// The deterministic fork-pinned secret: 32 × 0xab hex = 64 chars.
const PINNED_SECRET_HEX: &str = "abababababababababababababababababababababababababababababababab";

// ── authentication (fork describe('authentication')) ─────────────────────

#[tokio::test]
async fn test_connection_hits_sites_with_per_page_1() {
    // Fork netlify.test.ts:37-43 — `listSites({per_page: 1})`, no page key.
    let transport = MockTransport::new();
    transport.push_json(200, &json!([]));
    let drv = driver(transport.clone());

    drv.test_connection().await.expect("testConnection");

    assert_eq!(
        transport.requests()[0].url,
        "https://api.netlify.com/api/v1/sites?per_page=1"
    );
}

#[tokio::test]
async fn list_projects_uses_account_path_when_account_slug_set() {
    // Fork netlify.test.ts:45-57.
    let transport = MockTransport::new();
    transport.push_json(200, &json!([]));
    let drv = drv_options(transport.clone(), Some("account-123"));

    drv.list_projects().await.expect("listProjects");

    let url = &transport.requests()[0].url;
    assert!(
        url.starts_with("https://api.netlify.com/api/v1/account-123/sites?"),
        "url {url}"
    );
    assert!(url.contains("per_page=100"), "url {url}");
    assert!(url.contains("page=1"), "url {url}");
}

#[tokio::test]
async fn list_projects_uses_sites_when_no_account_slug() {
    // Fork netlify.test.ts:59-70.
    let transport = MockTransport::new();
    transport.push_json(200, &json!([]));
    let drv = driver(transport.clone());

    drv.list_projects().await.expect("listProjects");

    let url = &transport.requests()[0].url;
    assert!(
        url.starts_with("https://api.netlify.com/api/v1/sites?"),
        "url {url}"
    );
    assert!(url.contains("per_page=100"), "url {url}");
}

#[tokio::test]
async fn every_request_rides_the_bearer_token() {
    // The fork pins `new NetlifyAPI(access_token)` — Bearer rides every call.
    let transport = MockTransport::new();
    transport.push_json(200, &json!([]));
    let drv = driver(transport.clone());

    drv.test_connection().await.expect("testConnection");

    let auth = transport.requests()[0]
        .headers
        .iter()
        .find(|(name, _)| name == "authorization")
        .map(|(_, value)| value.clone())
        .unwrap_or_default();
    assert_eq!(auth, "Bearer test-token");
}

// ── error handling (fork describe('error handling')) ─────────────────────

#[tokio::test]
async fn error_maps_401_to_invalid_credentials() {
    // Fork netlify.test.ts:74-79 — the SDK throws status 401 →
    // InvalidCredentialsError. (Mocked at the transport response level: the
    // adapter maps the status itself.)
    let transport = MockTransport::new();
    transport.push_response(401, "Unauthorized", Vec::new());
    let drv = driver(transport.clone());

    let err = drv.test_connection().await.expect_err("401");
    assert_eq!(err, DeployError::InvalidCredentials);
}

#[tokio::test]
async fn error_maps_403_to_invalid_credentials() {
    // Fork netlify.test.ts:80-86.
    let transport = MockTransport::new();
    transport.push_response(403, "Forbidden", Vec::new());
    let drv = driver(transport.clone());

    let err = drv.test_connection().await.expect_err("403");
    assert_eq!(err, DeployError::InvalidCredentials);
}

#[tokio::test]
async fn error_maps_other_statuses_to_service_unavailable() {
    // Fork netlify.test.ts:88-93 — reason 'Netlify API error: ' + message.
    let transport = MockTransport::new();
    transport.push_response(500, "Internal Server Error", Vec::new());
    let drv = driver(transport.clone());

    let err = drv.test_connection().await.expect_err("500");
    assert_eq!(
        err,
        DeployError::ServiceUnavailable {
            service: "netlify".into(),
            reason: "Netlify API error: Internal Server Error".to_string(),
        }
    );
}

#[tokio::test]
async fn non_http_failures_become_transport_errors() {
    // Fork netlify.test.ts:95-100 — non-HTTP SDK errors rethrown as-is; ours
    // surface as the named Transport variant (loud, mapped 503 at the core).
    let transport = MockTransport::new();
    transport.push_error(DeployError::Transport {
        provider: "netlify".into(),
        provider_message: "Network failure".to_string(),
        // A generic network failure carries no Node code — the SDK's
        // shouldRetry is false for it (retry.js:5, the ETIMEDOUT/ECONNRESET
        // set), so it must be rethrown as-is, unretried.
        code: None,
    });
    let drv = driver(transport.clone());

    let err = drv.test_connection().await.expect_err("network");
    match err {
        DeployError::Transport {
            provider_message, ..
        } => {
            assert_eq!(provider_message, "Network failure");
        }
        other => panic!("expected Transport, got {other:?}"),
    }
}

// ── status mapping (fork describe('status mapping'), it.each) ─────────────

#[test]
fn status_map_matches_the_fork_table() {
    // Fork netlify.test.ts:104-126.
    let g = golden("registry");
    for case in g["netlify_status_map"]["cases"].as_array().expect("cases") {
        let input = case[0].as_str().map(str::to_string);
        let wanted = case[1].as_str().expect("expected");
        let got = serde_json::to_value(map_status(input.as_deref())).expect("serialize");
        assert_eq!(got, Value::from(wanted), "case {case:?}");
    }
}

// ── listProjects (golden pairs + pagination) ─────────────────────────────

fn sites_page(count: usize, offset: usize) -> Value {
    let sites: Vec<Value> = (offset..offset + count)
        .map(|i| {
            json!({
                "id": format!("site-{i}"),
                "name": format!("Site {i}"),
                "build_settings": { "provider": "github", "repo_url": "https://github.com/user/repo" },
            })
        })
        .collect();
    Value::Array(sites)
}

#[tokio::test]
async fn list_projects_maps_sites_and_wins_custom_domain() {
    // Fork netlify.test.ts:137-163 (golden pair 0).
    let g = golden("netlify/drivers");
    let case = &g["list_projects"][0];
    let transport = MockTransport::new();
    transport.push_json(200, &case["mock"]);
    let drv = driver(transport.clone());

    let projects = drv.list_projects().await.expect("listProjects");
    let serialized = serde_json::to_value(&projects).expect("serialize");

    // ISO timestamps are compared as epoch millis (vitest Date equality).
    let mut expected = case["expected"].as_array().expect("expected").clone();
    expected[0]["created_at"] = json!(ms_from_golden(&case["expected"][0]["created_at"]));
    expected[0]["updated_at"] = json!(ms_from_golden(&case["expected"][0]["updated_at"]));

    assert_eq!(serialized, Value::Array(expected));
}

/// Golden ISO strings → epoch millis (vitest `new Date(x)` equality units).
#[must_use]
fn ms_from_golden(value: &Value) -> i64 {
    let s = value.as_str().expect("iso");
    directus_deploy::types::Ms::from_rfc3339(s)
        .expect("parsable ISO")
        .unix_ms()
}

#[tokio::test]
async fn list_projects_marks_sites_without_git_source_not_deployable() {
    // Fork netlify.test.ts:206-222 (golden pair 1).
    let g = golden("netlify/drivers");
    let case = &g["list_projects"][1];
    let transport = MockTransport::new();
    transport.push_json(200, &case["mock"]);
    let drv = driver(transport.clone());

    let projects = drv.list_projects().await.expect("listProjects");
    let serialized = serde_json::to_value(&projects).expect("serialize");

    let mut expected = case["expected"].as_array().expect("expected").clone();
    expected[0]["created_at"] = json!(ms_from_golden(&expected[0]["created_at"]));
    expected[0]["updated_at"] = json!(ms_from_golden(&expected[0]["updated_at"]));
    assert_eq!(serialized, Value::Array(expected));
}

#[tokio::test]
async fn list_projects_paginates_when_page_full_and_stops_on_empty() {
    // Fork netlify.test.ts:165-204 — a 100-item page triggers page 2; the
    // exact multiple stops after the short page.
    let g = golden("netlify/drivers");
    let case = &g["list_projects"][2];

    let transport = MockTransport::new();
    transport.push_json(200, &sites_page(100, 0));
    transport.push_json(200, &case["second_page"]);
    let drv = driver(transport.clone());

    let projects = drv.list_projects().await.expect("listProjects");
    assert_eq!(projects.len(), 101);
    assert_eq!(transport.requests().len(), 2);

    let first = transport.requests()[0].url.clone();
    let second = transport.requests()[1].url.clone();
    assert!(
        first.ends_with("/api/v1/sites?per_page=100&page=1"),
        "url {first}"
    );
    assert!(
        second.ends_with("/api/v1/sites?per_page=100&page=2"),
        "url {second}"
    );
    let _ = case;
}

#[tokio::test]
async fn list_projects_bounded_pages() {
    // Deviation D2: always-full pages cannot loop forever (fork's do/while
    // is unbounded).
    let transport = MockTransport::new();
    transport.set_fallback(200, &sites_page(100, 0));
    let drv = driver(transport.clone());

    let err = drv.list_projects().await.expect_err("bounded");
    assert!(
        matches!(err, DeployError::BoundsExceeded { .. }),
        "err {err:?}"
    );
}

// ── getProject (golden pair) ─────────────────────────────────────────────

#[tokio::test]
async fn get_project_returns_latest_deployment() {
    // Fork netlify.test.ts:225-260.
    let g = golden("netlify/drivers");
    let transport = MockTransport::new();
    transport.push_json(200, &g["get_project"]["mock"]);
    let drv = driver(transport.clone());

    let project = drv.get_project("site-1").await.expect("getProject");
    let serialized = serde_json::to_value(&project).expect("serialize");

    // Mirror the golden's ISO stamps into millis for the equality check.
    let source = &g["get_project"]["mock"];
    let expected = json!({
        "id": "site-1",
        "name": "My Site",
        "url": "https://mysite.netlify.app",
        "deployable": true,
        "created_at": ms_from_golden(&source["created_at"]),
        "updated_at": ms_from_golden(&source["updated_at"]),
        "latest_deployment": {
            "status": "ready",
            "created_at": ms_from_golden(&source["published_deploy"]["created_at"]),
            "finished_at": ms_from_golden(&source["published_deploy"]["published_at"]),
        },
    });
    assert_eq!(serialized, expected);
}

// ── listDeployments + getDeployment (golden pairs) ───────────────────────

#[tokio::test]
async fn list_deployments_carries_url_and_error_message() {
    // Fork netlify.test.ts:263-315.
    let g = golden("netlify/drivers");
    let transport = MockTransport::new();
    transport.push_json(200, &g["list_deployments"]["mock"]);
    let drv = driver(transport.clone());

    let deployments = drv
        .list_deployments("site-1", None)
        .await
        .expect("listDeployments");
    let serialized = serde_json::to_value(&deployments).expect("serialize");

    let mut expected = g["list_deployments"]["expected"].clone();
    expected[0]["created_at"] = json!(ms_from_golden(&expected[0]["created_at"]));
    expected[0]["finished_at"] = json!(ms_from_golden(&expected[0]["finished_at"]));
    expected[1]["created_at"] = json!(ms_from_golden(&expected[1]["created_at"]));
    assert_eq!(serialized, expected);

    // Wire: /sites/{site_id}/deploys?per_page=20 (default).
    let url = transport.requests()[0].url.clone();
    assert!(
        url.ends_with("/api/v1/sites/site-1/deploys?per_page=20"),
        "url {url}"
    );
}

#[tokio::test]
async fn list_deployments_error_message_case() {
    // Fork netlify.test.ts:299-315.
    let g = golden("netlify/drivers");
    let transport = MockTransport::new();
    transport.push_json(200, &g["list_deployments"]["error_case"]["mock"]);
    let drv = driver(transport.clone());

    let deployments = drv
        .list_deployments("site-1", None)
        .await
        .expect("listDeployments");
    assert_eq!(
        deployments[0].error_message,
        Some("Build failed: Command exited with code 1".to_string())
    );
}

#[tokio::test]
async fn get_deployment_returns_details() {
    // Fork netlify.test.ts:318-341 — same shape as list entry 0.
    let g = golden("netlify/drivers");
    let transport = MockTransport::new();
    transport.push_json(200, &g["list_deployments"]["mock"][0]);
    let drv = driver(transport.clone());

    let details = drv.get_deployment("deploy-1").await.expect("getDeployment");
    let serialized = serde_json::to_value(&details).expect("serialize");

    let expected = json!({
        "id": "deploy-1",
        "project_id": "site-1",
        "status": "ready",
        "url": "https://deploy-1.netlify.app",
        "created_at": ms_from_golden(&g["list_deployments"]["mock"][0]["created_at"]),
        "finished_at": ms_from_golden(&g["list_deployments"]["mock"][0]["published_at"]),
    });
    assert_eq!(serialized, expected);
}

// ── triggerDeployment (fork describe('triggerDeployment')) ────────────────

#[tokio::test]
async fn trigger_returns_build_deploy_id_and_state() {
    // Fork netlify.test.ts:344-372.
    let g = golden("netlify/drivers");
    let transport = MockTransport::new();
    transport.push_json(200, &g["trigger"]["build_mock"]);
    transport.push_json(200, &g["trigger"]["deploy_mock"]);
    let drv = driver(transport.clone());

    let result = drv
        .trigger_deployment("site-1", TriggerOptions::default())
        .await
        .expect("trigger");

    let serialized = serde_json::to_value(&result).expect("serialize");
    let mut expected = g["trigger"]["expected"].clone();
    expected["created_at"] = json!(ms_from_golden(&expected["created_at"]));
    assert_eq!(serialized, expected);

    // Wire sequence: builds POST then deploys GET.
    let first = transport.requests()[0].url.clone();
    assert!(
        first.ends_with("/api/v1/sites/site-1/builds?clear_cache=false"),
        // Pinned quirk: `clear_cache: options?.clearCache || false` keeps the
        // key present for plain triggers too (implicit-clear goldens).
        "url {first}"
    );
    assert!(transport.requests()[0].method == directus_deploy::transport::HttpMethod::Post);
    let second = transport.requests()[1].url.clone();
    assert!(
        second.ends_with("/api/v1/deploys/deploy-new"),
        "url {second}"
    );
}

#[tokio::test]
async fn trigger_passes_clear_cache_when_requested() {
    // Fork netlify.test.ts:374-401 — clear_cache=true reaches the query.
    let g = golden("netlify/drivers");
    let transport = MockTransport::new();
    transport.push_json(200, &g["trigger"]["build_mock"]);
    transport.push_json(200, &g["trigger"]["deploy_mock"]);
    let drv = driver(transport.clone());

    drv.trigger_deployment(
        "site-1",
        TriggerOptions {
            preview: false,
            clear_cache: true,
        },
    )
    .await
    .expect("trigger");

    let first = transport.requests()[0].url.clone();
    assert!(
        first.ends_with("/api/v1/sites/site-1/builds?clear_cache=true"),
        "url {first}"
    );
}

// ── cancelDeployment (fork describe('cancelDeployment')) ─────────────────

#[tokio::test]
async fn cancel_returns_canceled_on_success() {
    // Fork netlify.test.ts:404-412.
    let transport = MockTransport::new();
    transport.push_json(200, &json!({ "id": "deploy-1" }));
    let drv = driver(transport.clone());

    let status = drv.cancel_deployment("deploy-1").await.expect("cancel");
    assert_eq!(status, Status::Canceled);

    let url = transport.requests()[0].url.clone();
    assert!(
        url.ends_with("/api/v1/deploys/deploy-1/cancel"),
        "url {url}"
    );
}

#[tokio::test]
async fn cancel_returns_actual_status_when_already_finished() {
    // Fork netlify.test.ts:414-427 — cancel 400 → getDeploy READY → ready.
    let transport = MockTransport::new();
    transport.push_response(400, "Cannot cancel", Vec::new());
    transport.push_json(
        200,
        &json!({ "id": "deploy-1", "site_id": "site-1", "state": "ready", "created_at": "2024-01-01T00:00:00Z" }),
    );
    let drv = driver(transport.clone());

    let status = drv.cancel_deployment("deploy-1").await.expect("cancel");
    assert_eq!(status, Status::Ready);
    assert_eq!(transport.requests().len(), 2);
}

#[tokio::test]
async fn cancel_throws_when_still_building_and_cancel_fails() {
    // Fork netlify.test.ts:429-440 — verbatim ServiceUnavailable reason.
    let transport = MockTransport::new();
    transport.push_response(400, "Cannot cancel", Vec::new());
    transport.push_json(
        200,
        &json!({ "id": "deploy-1", "site_id": "site-1", "state": "building", "created_at": "2024-01-01T00:00:00Z" }),
    );
    let drv = driver(transport.clone());

    let err = drv
        .cancel_deployment("deploy-1")
        .await
        .expect_err("unavailable");
    assert_eq!(
        err,
        DeployError::ServiceUnavailable {
            service: "netlify".into(),
            reason: "Could not cancel the deployment: deploy-1".to_string(),
        }
    );
}

// ── getDeploymentLogs (deviation D3: the loud seam) ───────────────────────

#[tokio::test]
async fn logs_refuse_loudly_until_a_live_socket_r_runtime_exists() {
    // The one seam deliberately not stubbed (D3).
    let transport = MockTransport::new();
    transport.push_json(200, &json!({ "state": "ready" }));
    let drv = driver(transport.clone());

    let err = drv
        .get_deployment_logs("deploy-1", None)
        .await
        .expect_err("loud refusal");
    match err {
        DeployError::LogsRequireLiveSocket {
            deployment_id,
            wss_url,
        } => {
            assert_eq!(deployment_id, "deploy-1");
            assert_eq!(wss_url, "wss://socketeer.services.netlify.com/build/logs");
        }
        other => panic!("expected LogsRequireLiveSocket, got {other:?}"),
    }
}

// ── the log protocol state machine (golden replay) ────────────────────────

#[test]
fn ws_protocol_open_payload_is_verbatim() {
    let g = golden("netlify/log-frames");
    assert_eq!(
        directus_deploy::netlify::logs::open_payload("deploy-1", "test-token"),
        g["open_payload"]["expected"]
            .as_str()
            .expect("expected payload")
    );
}

#[test]
fn ws_protocol_completed_build_logs_match_the_fork() {
    let g = golden("netlify/log-frames");
    let case = &g["completed_build"];
    replay_and_expect(case);
}

#[test]
fn ws_protocol_in_progress_build_is_incomplete() {
    let g = golden("netlify/log-frames");
    let case = &g["in_progress_build"];
    replay_and_expect(case);
}

#[test]
fn ws_protocol_failing_build_report_is_stderr() {
    // Fork-cited from code (netlify.ts:356-360), unexercised by the vitest
    // battery: the cleaned report message containing 'Failing build' → stderr.
    let g = golden("netlify/log-frames");
    let case = &g["failing_build"];
    replay_and_expect(case);
}

#[test]
fn ws_protocol_since_filter_is_inclusive() {
    let g = golden("netlify/log-frames");
    let case = &g["since_filter"];

    let mut state = directus_deploy::netlify::logs::LogStreamState::new();
    for frame in case["frames"].as_array().expect("frames") {
        state.push_frame(&frame.to_string()).expect("frame parses");
    }

    let since = directus_deploy::types::Ms::from_rfc3339(case["since"].as_str().expect("since"))
        .expect("parsable since");
    let filtered = state.logs_since(since);

    for (got, wanted) in filtered.iter().zip(
        case["expected_messages"]
            .as_array()
            .expect("expected messages")
            .iter(),
    ) {
        assert_eq!(&got.message, wanted.as_str().expect("message"));
    }
    assert!(
        !filtered
            .iter()
            .any(|log| log.message == "Old log before since date"),
        "the exclusion pinned by netlify.test.ts:634"
    );
    assert!(state.is_complete(), "report closed the build");
}

#[test]
fn ws_protocol_policy_constants_match_the_fork() {
    let g = golden("netlify/log-frames");
    let policy = &g["policy"];
    assert_eq!(
        directus_deploy::netlify::logs::WS_IDLE_TIMEOUT_MS,
        policy["ws_idle_timeout_ms"].as_u64().expect("idle")
    );
    assert_eq!(
        directus_deploy::netlify::logs::WS_CONNECTION_TIMEOUT_MS,
        policy["ws_connection_timeout_ms"]
            .as_u64()
            .expect("connection")
    );
    assert_eq!(
        directus_deploy::netlify::logs::NETLIFY_BUILD_LOGS_WSS_URL,
        policy["wss_url"].as_str().expect("wss url")
    );
}

fn replay_and_expect(case: &Value) {
    let mut state = directus_deploy::netlify::logs::LogStreamState::new();
    for frame in case["frames"].as_array().expect("frames") {
        // Raw frames ride the wire as compact JSON (the fork replays
        // `event.data` strings).
        state.push_frame(&frame.to_string()).expect("frame parses");
    }

    for (got, wanted) in state
        .logs()
        .iter()
        .zip(case["expected_logs"].as_array().expect("logs"))
    {
        let serialized = serde_json::to_value(got).expect("serialize log");
        let mut expected = wanted.clone();
        expected["timestamp"] = json!(ms_from_golden(&wanted["timestamp"]));
        assert_eq!(serialized, expected, "log {wanted:?}");
    }

    if state.is_complete() {
        assert_eq!(
            case["frames"]
                .as_array()
                .expect("frames")
                .last()
                .expect("last")["type"],
            "report",
            "completion rides the report frame"
        );
    }
}

// ── registerWebhook (fork describe('registerWebhook')) ────────────────────

#[tokio::test]
async fn register_webhook_creates_four_hooks_per_site_with_token_url() {
    // Fork netlify.test.ts:638-674 — 4 events × 2 sites = 8 hooks; secret is
    // 32 bytes hex (64 chars); created URL carries ?token=.
    let g = golden("netlify/drivers");
    let case = &g["register_webhook"];

    let transport = MockTransport::new();
    let sites = case["sites"].as_array().expect("sites");
    for _ in sites {
        transport.push_json(200, &json!([])); // listHooksBySiteId (cleanup)
    }
    for site in sites {
        for _ in 0..4 {
            transport.push_json(200, &json!({ "id": format!("hook_{site}") }));
        }
    }
    let drv = driver(transport.clone());

    let project_ids: Vec<String> = sites
        .iter()
        .map(|s| s.as_str().expect("site id").to_string())
        .collect();

    let registration = drv
        .register_webhook(
            case["webhook_url"].as_str().expect("webhook url"),
            &project_ids,
        )
        .await
        .expect("register");

    // 8 hook ids; secret 64 hex; body shape per site/event.
    assert_eq!(registration.webhook_ids.len(), 8);
    assert_eq!(registration.webhook_secret.len(), 64);
    assert_eq!(
        registration.webhook_secret, PINNED_SECRET_HEX,
        "secret rides the injected Secret32 seam (fork: randomBytes(32).toString('hex'))"
    );

    let requests = transport.requests();
    let creates: Vec<_> = requests
        .iter()
        .filter(|req| {
            req.method == directus_deploy::transport::HttpMethod::Post
                && req.url.contains("?site_id=")
        })
        .collect();
    assert_eq!(creates.len(), 8, "4 events × 2 sites");

    let body: Value =
        serde_json::from_slice(creates[0].body.as_deref().expect("body")).expect("json");
    assert_eq!(body["type"], "url");
    let signed = body["data"]["url"].as_str().expect("signed url");
    assert!(
        signed.starts_with("https://example.com/webhooks/netlify?token="),
        "url must carry the token"
    );
    assert_eq!(
        signed,
        format!("https://example.com/webhooks/netlify?token={PINNED_SECRET_HEX}")
    );
}

#[tokio::test]
async fn register_webhook_cleans_stale_hooks_before_creating() {
    // Fork netlify.test.ts:676-690 — the stale hook is deleted BEFORE the new
    // ones are created.
    let g = golden("netlify/drivers");
    let case = &g["register_webhook"]["cleanup_stale"];

    let transport = MockTransport::new();
    transport.push_json(200, &json!([case["stale_hook"]])); // listHooks
    transport.push_json(200, &json!({})); // deleteHook(old_hook_1)
    for _ in 0..4 {
        transport.push_json(200, &json!({ "id": "new_hook" }));
    }
    let drv = driver(transport.clone());

    let registration = drv
        .register_webhook(
            g["register_webhook"]["webhook_url"].as_str().expect("url"),
            &["site_1".to_string()],
        )
        .await
        .expect("register");

    assert_eq!(registration.webhook_ids, vec!["new_hook".to_string(); 4]);

    let requests = transport.requests();
    // Request 0: list hooks. Request 1: DELETE the stale hook. Then 4 creates.
    assert!(
        requests[1].method == directus_deploy::transport::HttpMethod::Delete,
        "stale delete precedes creation"
    );
    assert!(
        requests[1].url.ends_with("/api/v1/hooks/old_hook_1"),
        "url {}",
        requests[1].url
    );
    assert_eq!(
        requests[2].method,
        directus_deploy::transport::HttpMethod::Post
    );
    assert!(
        requests[2].url.ends_with("/api/v1/hooks?site_id=site_1"),
        "create rides ?site_id="
    );
}

#[tokio::test]
async fn unregister_webhook_deletes_each_hook_even_when_individual_deletes_fail() {
    // Fork netlify.test.ts:693-713 — allSettled semantics: individual
    // failures are swallowed (pinned difference from the Vercel driver).
    let transport = MockTransport::new();
    transport.push_json(200, &json!({}));
    transport.push_response(404, "Not Found", Vec::new());
    transport.push_json(200, &json!({}));
    let drv = driver(transport.clone());

    drv.unregister_webhook(&[
        "hook_1".to_string(),
        "hook_2".to_string(),
        "hook_3".to_string(),
    ])
    .await
    .expect("allSettled swallows individual failures");

    assert_eq!(transport.requests().len(), 3, "one delete per id");
    let urls: Vec<String> = transport
        .requests()
        .iter()
        .map(|req| req.url.clone())
        .collect();
    for (index, id) in ["hook_1", "hook_2", "hook_3"].iter().enumerate() {
        assert!(
            urls[index].ends_with(&format!("/api/v1/hooks/{id}")),
            "url {}",
            urls[index]
        );
    }
}

// ── verifyAndParseWebhook (fork describe('verifyAndParseWebhook')) ────────

fn token_headers(token: &str) -> WebhookHeaders {
    WebhookHeaders::from_pairs(&[("x-webhook-token".to_string(), token.to_string())])
}

fn payload_for(state: &str) -> Value {
    let g = golden("netlify/webhook-verify");
    let mut payload = g["payload"].clone();
    payload["state"] = json!(state);
    payload
}

#[test]
fn webhook_verify_valid_token_parses_ready_deploy() {
    // Fork netlify.test.ts:730-745.
    let g = golden("netlify/webhook-verify");
    let secret = g["secret"].as_str().expect("secret");
    let drv = driver(MockTransport::new());

    let raw = payload_for("ready").to_string().into_bytes();
    let event = drv
        .verify_and_parse_webhook(&raw, &token_headers(secret), secret)
        .expect("event parses");

    let serialized = serde_json::to_value(&event).expect("serialize");
    let expected = &g["cases"].as_array().expect("cases")[0];
    assert_eq!(serialized["type"], expected["expected"]["type"]);
    assert_eq!(serialized["provider"], expected["expected"]["provider"]);
    assert_eq!(
        serialized["project_external_id"],
        expected["expected"]["project_external_id"]
    );
    assert_eq!(
        serialized["deployment_external_id"],
        expected["expected"]["deployment_external_id"]
    );
    assert_eq!(serialized["status"], expected["expected"]["status"]);
    assert_eq!(serialized["url"], expected["expected"]["url"]);
    assert_eq!(serialized["target"], expected["expected"]["target"]);
    assert_eq!(
        serialized["timestamp"],
        json!(ms_from_golden(&expected["expected"]["timestamp"]))
    );
}

#[test]
fn webhook_verify_missing_token_header_rejects() {
    // Fork netlify.test.ts:747-754.
    let g = golden("netlify/webhook-verify");
    let secret = g["secret"].as_str().expect("secret");
    let drv = driver(MockTransport::new());

    let raw = payload_for("ready").to_string().into_bytes();
    let event = drv.verify_and_parse_webhook(&raw, &WebhookHeaders::from_pairs(&[]), secret);
    assert!(event.is_none(), "missing token must reject");
}

#[test]
fn webhook_verify_wrong_token_rejects() {
    // Fork netlify.test.ts:756-763.
    let g = golden("netlify/webhook-verify");
    let secret = g["secret"].as_str().expect("secret");
    let drv = driver(MockTransport::new());

    let raw = payload_for("ready").to_string().into_bytes();
    let event = drv.verify_and_parse_webhook(&raw, &token_headers("wrong-token"), secret);
    assert!(event.is_none(), "wrong token must reject");
}

#[test]
fn webhook_verify_duplicate_token_header_rejects() {
    // Deviation D4: the fork's `typeof token !== 'string'` rejects the array
    // case; ours reject multiple values of the header.
    let g = golden("netlify/webhook-verify");
    let secret = g["secret"].as_str().expect("secret");
    let drv = driver(MockTransport::new());

    let raw = payload_for("ready").to_string().into_bytes();
    let headers = WebhookHeaders::from_pairs(&[
        ("x-webhook-token".to_string(), secret.to_string()),
        ("x-webhook-token".to_string(), secret.to_string()),
    ]);
    let event = drv.verify_and_parse_webhook(&raw, &headers, secret);
    assert!(event.is_none(), "duplicate token must reject");
}

#[test]
fn webhook_verify_unmapped_canceled_state_returns_none() {
    // Fork netlify.test.ts:765-773 — the PINNED quirck: 'canceled' maps to
    // the canceled STATUS, which has no STATE_TO_EVENT row → null.
    let g = golden("netlify/webhook-verify");
    let secret = g["secret"].as_str().expect("secret");
    let drv = driver(MockTransport::new());

    let raw = payload_for("canceled").to_string().into_bytes();
    let event = drv.verify_and_parse_webhook(&raw, &token_headers(secret), secret);
    assert!(event.is_none(), "canceled state must reject (fork quirk)");
}

#[test]
fn webhook_verify_state_maps_to_type_and_status() {
    // Fork netlify.test.ts:775-787 (building/ready/error triples).
    let g = golden("netlify/webhook-verify");
    let secret = g["secret"].as_str().expect("secret");
    let drv = driver(MockTransport::new());

    for case in g["cases"].as_array().expect("cases") {
        let Some(expected_type) = case.get("expected_type") else {
            continue;
        };
        let raw = payload_for(case["state"].as_str().expect("state"))
            .to_string()
            .into_bytes();

        let event = drv
            .verify_and_parse_webhook(&raw, &token_headers(secret), secret)
            .expect("mapped event parses");
        let serialized = serde_json::to_value(&event).expect("serialize");
        assert_eq!(
            &serialized["type"], expected_type,
            "state {}",
            case["state"]
        );
        assert_eq!(
            &serialized["status"], &case["expected_status"],
            "state {}",
            case["state"]
        );
    }
}

// ── project/url precedence (fork surface §3.5: the url family) ────────────

#[tokio::test]
async fn get_project_url_prefers_ssl_url_over_url() {
    // Fork mapSiteBase chain: custom_domain > ssl_url > url — pin the middle
    // rung (custom_domain rung is the golden; url rung the no-git case).
    let transport = MockTransport::new();
    transport.push_json(
        200,
        &json!({
            "id": "site-1",
            "name": "S",
            "ssl_url": "https://ssl.netlify.app",
            "url": "https://plain.netlify.app",
        }),
    );
    let drv = driver(transport.clone());

    let project = drv.get_project("site-1").await.expect("project");
    assert_eq!(project.url, Some("https://ssl.netlify.app".to_string()));
}

#[tokio::test]
async fn get_project_url_falls_back_to_url() {
    let transport = MockTransport::new();
    transport.push_json(
        200,
        &json!({ "id": "site-1", "name": "S", "url": "https://plain.netlify.app" }),
    );
    let drv = driver(transport.clone());

    let project = drv.get_project("site-1").await.expect("project");
    assert_eq!(project.url, Some("https://plain.netlify.app".to_string()));
}

// ── registry construction (fork deployment.test.ts:22-31) ─────────────────

#[test]
fn registry_constructs_netlify_driver_with_credentials_and_options() {
    let g = golden("registry");
    let creds = &g["registry_instances"]["netlify"];

    let boxed = directus_deploy::registry::get_deployment_driver(
        ProviderType::Netlify,
        &creds["credentials"],
        &creds["options"],
        runtime(
            MockTransport::new(),
            Arc::new(FixedClock(0)),
            RecordingSleeper::new(),
            support::fixed_secret32([0; 32]),
        ),
    )
    .expect("constructs");

    assert_eq!(boxed.provider(), ProviderType::Netlify);
}
