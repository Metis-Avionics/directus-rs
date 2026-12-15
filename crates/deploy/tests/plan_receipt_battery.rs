//! Orchestration battery — the plan/execute/rollback seams (mission
//! requirements layered on the fork surface) with the loud idempotency
//! receipts, plus the env-contract loader.

use std::sync::Arc;

use directus_deploy::driver::{DeployDriver, TriggerOptions};
use directus_deploy::env::{DeployCredentialSources, DriverCredentials, DriverOptions};
use directus_deploy::env::{NetlifyCredentials, NetlifyOptions, VercelCredentials, VercelOptions};
use directus_deploy::error::DeployError;
use directus_deploy::netlify::NetlifyDriver;
use directus_deploy::plan::{DeploySpec, PlanAction, SyncWebhooksSpec};
use directus_deploy::receipt::{ExecuteMode, OutcomeStatus};
use directus_deploy::vercel::VercelDriver;
use serde_json::{Value, json};

mod support;

use support::{FixedClock, MockTransport, RecordingSleeper, golden, runtime};

fn vercel(transport: Arc<MockTransport>) -> Arc<dyn DeployDriver> {
    Arc::new(VercelDriver::new(
        VercelCredentials {
            access_token: "test-token".to_string(),
        },
        VercelOptions::default(),
        runtime(
            transport,
            Arc::new(FixedClock(1_700_000_000_000)),
            RecordingSleeper::new(),
            support::fixed_secret32([0x11; 32]),
        ),
    ))
}

fn netlify(transport: Arc<MockTransport>) -> Arc<dyn DeployDriver> {
    Arc::new(NetlifyDriver::new(
        NetlifyCredentials {
            access_token: "test-token".to_string(),
        },
        NetlifyOptions::default(),
        runtime(
            transport,
            Arc::new(FixedClock(1_700_000_000_000)),
            RecordingSleeper::new(),
            support::fixed_secret32([0x22; 32]),
        ),
    ))
}

fn sync_spec(existing: Vec<&str>, projects: Vec<&str>) -> DeploySpec {
    DeploySpec::SyncWebhooks(SyncWebhooksSpec {
        webhook_url: "https://directus.example.com/deployments/webhooks/vercel".to_string(),
        project_ids: projects.into_iter().map(str::to_string).collect(),
        existing_webhook_ids: existing.into_iter().map(str::to_string).collect(),
    })
}

// ── plan: pure (zero transport calls) ────────────────────────────────────

#[test]
fn plan_decomposes_webhook_sync_like_fork_syncwebhook() {
    // Fork services/deployment.ts:240-305: unregister-existing → register.
    let transport = MockTransport::new();
    let drv = vercel(transport.clone());

    let plan = drv
        .plan(&sync_spec(vec!["hook_old"], vec!["prj_1", "prj_2"]))
        .expect("plan");

    assert_eq!(plan.provider, directus_deploy::types::ProviderType::Vercel);
    assert_eq!(plan.actions.len(), 2);
    assert_eq!(plan.actions[0].name(), "unregister_webhooks");
    assert_eq!(plan.actions[1].name(), "register_webhooks");
    // Zero transport calls during plan.
    assert!(
        transport.requests().is_empty(),
        "plan must be pure (no transport)"
    );
}

#[test]
fn plan_preserves_the_zero_projects_early_continue() {
    // Fork services/deployment.ts:262-276: no tracked projects → never fire
    // the register call. The plan carries the unregister arm only.
    let transport = MockTransport::new();
    let drv = vercel(transport.clone());

    let plan = drv
        .plan(&sync_spec(vec!["hook_old"], Vec::new()))
        .expect("plan");

    assert_eq!(
        plan.actions.len(),
        1,
        "register must be omitted for zero projects"
    );
    let PlanAction::UnregisterWebhooks { webhook_ids } = &plan.actions[0] else {
        panic!("expected unregister arm");
    };
    assert_eq!(webhook_ids, &["hook_old".to_string()]);
}

#[test]
fn plan_bounds_webhook_targets_loudly() {
    // Deviation D2: fork arrays are unchecked; ours fail loudly at 64.
    let transport = MockTransport::new();
    let drv = vercel(transport.clone());

    let many: Vec<String> = (0..65).map(|i| format!("prj_{i}")).collect();
    let spec = DeploySpec::SyncWebhooks(SyncWebhooksSpec {
        webhook_url: "https://directus.example.com/deployments/webhooks/vercel".to_string(),
        project_ids: many,
        existing_webhook_ids: Vec::new(),
    });

    let err = drv.plan(&spec).expect_err("bounded");
    assert!(
        matches!(err, DeployError::BoundsExceeded { .. }),
        "err {err:?}"
    );
}

// ── execute: dry-run by default, zero provider calls ──────────────────────

#[tokio::test]
async fn dry_run_reports_would_apply_without_any_provider_call() {
    let transport = MockTransport::new();
    let drv = vercel(transport.clone());

    let plan = drv
        .plan(&sync_spec(vec!["hook_old"], vec!["prj_1"]))
        .expect("plan");
    let receipt = drv
        .execute(plan, ExecuteMode::default())
        .await
        .expect("receipt");

    assert_eq!(receipt.mode, ExecuteMode::DryRun);
    assert!(
        transport.requests().is_empty(),
        "dry-run performs NO provider calls"
    );
    for outcome in &receipt.outcomes {
        assert_eq!(
            outcome.status,
            OutcomeStatus::WouldApply,
            "outcome {outcome:?}"
        );
    }
    assert!(
        receipt.created_webhook_ids.is_empty(),
        "nothing created in dry-run"
    );
}

#[tokio::test]
async fn execute_sync_webhooks_unregister_is_best_effort_continue() {
    // Fork services/deployment.ts:279-287: a failing unregister arm is
    // warned and execution CONTINUES to register (outcome Failed + note).
    let transport = MockTransport::new();
    transport.push_response(500, "boom", Vec::new()); // delete old hook
    transport.push_json(200, &json!({ "id": "hook_new", "secret": "whsec_new" }));
    let drv = vercel(transport.clone());

    let plan = drv
        .plan(&sync_spec(vec!["hook_old"], vec!["prj_1"]))
        .expect("plan");
    let receipt = drv
        .execute(plan, ExecuteMode::Apply)
        .await
        .expect("receipt");

    assert_eq!(receipt.outcomes[0].status, OutcomeStatus::Failed);
    assert_eq!(receipt.outcomes[1].status, OutcomeStatus::Applied);
    assert_eq!(receipt.created_webhook_ids, vec!["hook_new".to_string()]);
    assert_eq!(receipt.prior_webhook_ids, vec!["hook_old".to_string()]);
    assert_eq!(
        receipt.webhook_url,
        Some("https://directus.example.com/deployments/webhooks/vercel".to_string())
    );
    // The secrets never ride the receipt — redacted notes only.
    let serialized: Value = serde_json::to_value(&receipt).expect("serialize receipt");
    let receipt_text = serialized.to_string();
    assert!(
        !receipt_text.contains("whsec_new"),
        "receipts must not carry secrets"
    );
    assert!(transport.requests().len() == 2, "delete + register");
}

#[tokio::test]
async fn execute_skips_the_empty_unregister_arm_with_the_fork_reason() {
    // Idempotency receipt: fork early-continue on the zero-webhook branch
    // (services/deployment.ts:262).
    let transport = MockTransport::new();
    transport.push_json(200, &json!({ "id": "hook_new", "secret": "whsec_new" }));
    let drv = vercel(transport.clone());

    let plan = drv
        .plan(&sync_spec(Vec::new(), vec!["prj_1"]))
        .expect("plan");
    let receipt = drv
        .execute(plan, ExecuteMode::Apply)
        .await
        .expect("receipt");

    assert_eq!(receipt.outcomes[0].status, OutcomeStatus::Skipped);
    assert!(
        receipt.outcomes[0]
            .detail
            .contains("services/deployment.ts:262"),
        "the skip reason cites the fork branch"
    );
    assert_eq!(receipt.outcomes[1].status, OutcomeStatus::Applied);
    assert_eq!(
        transport.requests().len(),
        1,
        "only the register call fired"
    );
}

#[tokio::test]
async fn execute_propagates_register_failures_like_the_fork_throw() {
    // Fork syncWebhook has no catch around register (services/deployment.ts:295)
    // → the error propagates.
    let transport = MockTransport::new();
    transport.push_json(500, &json!({ "error": { "message": "nope" } }));
    let drv = vercel(transport.clone());

    let plan = drv
        .plan(&sync_spec(Vec::new(), vec!["prj_1"]))
        .expect("plan");
    let err = drv
        .execute(plan, ExecuteMode::Apply)
        .await
        .expect_err("register throws");
    assert!(
        matches!(err, DeployError::ServiceUnavailable { .. }),
        "err {err:?}"
    );
}

#[tokio::test]
async fn netlify_register_through_execute_cleans_stale_hooks_first() {
    // Fork registerWebhook's cleanupStaleHooks loop rides the Netlify arm
    // (netlify.ts:398-414) — observable through the transport under execute.
    let transport = MockTransport::new();
    transport.push_json(200, &json!([{ "id": "stale", "data": { "url": "https://directus.example.com/deployments/webhooks/netlify?token=old" } }]));
    transport.push_json(200, &json!({})); // stale delete (allSettled)
    for _ in 0..4 {
        transport.push_json(200, &json!({ "id": "fresh" }));
    }
    let drv = netlify(transport.clone());

    let spec = DeploySpec::SyncWebhooks(SyncWebhooksSpec {
        webhook_url: "https://directus.example.com/deployments/webhooks/netlify".to_string(),
        project_ids: vec!["site_1".to_string()],
        existing_webhook_ids: Vec::new(),
    });
    let plan = drv.plan(&spec).expect("plan");
    let receipt = drv
        .execute(plan, ExecuteMode::Apply)
        .await
        .expect("receipt");

    assert_eq!(receipt.created_webhook_ids, vec!["fresh".to_string(); 4]);
    let requests = transport.requests();
    assert_eq!(requests.len(), 6, "list + delete + 4 creates");
    assert!(
        requests[1].url.ends_with("/api/v1/hooks/stale"),
        "stale cleanup ran inside the netlify register"
    );
}

// ── rollback: only webhook registration is reversible ────────────────────

#[tokio::test]
async fn rollback_refuses_trigger_receipts_loudly() {
    // The fork's only reversion for a build is an explicit cancel — never
    // automatic.
    let transport = MockTransport::new();
    let drv = vercel(transport.clone());

    let receipt = directus_deploy::receipt::ExecutionReceipt {
        plan_id: "plan-1".to_string(),
        provider: directus_deploy::types::ProviderType::Vercel,
        mode: ExecuteMode::Apply,
        outcomes: vec![directus_deploy::receipt::ActionOutcome {
            action: PlanAction::TriggerDeployment {
                project_id: "prj_1".to_string(),
                options: TriggerOptions::default(),
            },
            status: OutcomeStatus::Applied,
            detail: "triggered".to_string(),
        }],
        created_webhook_ids: Vec::new(),
        prior_webhook_ids: Vec::new(),
        webhook_url: None,
        project_ids: Vec::new(),
        notes: Vec::new(),
    };

    let err = drv.rollback(&receipt).await.expect_err("not reversible");
    assert_eq!(
        err,
        DeployError::NotReversible {
            action: "trigger_deployment".into(),
        }
    );
}

#[tokio::test]
async fn rollback_unregisters_created_hooks_and_restores_the_prior_registration() {
    // Reversibility: the created hooks go away; the prior registration is
    // re-created (fresh secret — the note is loud, the provider cannot
    // resurrect the old one).
    let transport = MockTransport::new();
    // Rollback wire order: 4 unregisters (created hooks), then the restore's
    // register_webhook — which per fork parity sweeps stale hooks first
    // (listHooksBySiteId → none left: the original apply's cleanup removed
    // the prior hooks when it created the new ones), then 4 re-creates.
    for _ in 0..4 {
        transport.push_json(200, &json!({}));
    }
    transport.push_json(200, &json!([]));
    for _ in 0..4 {
        transport.push_json(200, &json!({ "id": "restored" }));
    }
    let drv = netlify(transport.clone());

    let receipt = directus_deploy::receipt::ExecutionReceipt {
        plan_id: "plan-1".to_string(),
        provider: directus_deploy::types::ProviderType::Netlify,
        mode: ExecuteMode::Apply,
        outcomes: vec![],
        created_webhook_ids: vec!["fresh".to_string(); 4],
        prior_webhook_ids: vec!["old_hook".to_string()],
        webhook_url: Some("https://directus.example.com/deployments/webhooks/netlify".to_string()),
        project_ids: vec!["site_1".to_string()],
        notes: Vec::new(),
    };

    let reverted = drv.rollback(&receipt).await.expect("rollback");
    assert_eq!(reverted.outcomes.len(), 2, "unregister + re-register");
    assert_eq!(reverted.outcomes[0].status, OutcomeStatus::Applied);
    assert_eq!(reverted.outcomes[1].status, OutcomeStatus::Applied);
    assert!(
        reverted
            .notes
            .iter()
            .any(|note| note.contains("fresh secret")),
        "the secret-rotation note is loud: {:?}",
        reverted.notes
    );
    assert_eq!(
        transport.requests().len(),
        9,
        "4 deletes + the restore's stale-hook sweep + 4 creates"
    );
}

#[tokio::test]
async fn rollback_of_a_dry_run_receipt_is_a_noop_with_reason() {
    let transport = MockTransport::new();
    let drv = vercel(transport.clone());

    let receipt = directus_deploy::receipt::ExecutionReceipt {
        plan_id: "plan-1".to_string(),
        provider: directus_deploy::types::ProviderType::Vercel,
        mode: ExecuteMode::DryRun,
        outcomes: Vec::new(),
        created_webhook_ids: Vec::new(),
        prior_webhook_ids: Vec::new(),
        webhook_url: None,
        project_ids: Vec::new(),
        notes: Vec::new(),
    };

    let reverted = drv.rollback(&receipt).await.expect("rollback");
    assert_eq!(reverted.outcomes[0].status, OutcomeStatus::Skipped);
    assert!(
        reverted.outcomes[0].detail.contains("dry-run"),
        "the reason names the dry-run"
    );
}

// ── the env contract ─────────────────────────────────────────────────────

#[test]
fn env_contract_names_only_no_secrets_in_code() {
    // The crate knows the NAMES; the lookup is caller-provided.
    let sources = DeployCredentialSources::from_lookup(&|name| match name {
        "DEPLOY_VERCEL_ACCESS_TOKEN" => Some("tok-1".to_string()),
        "DEPLOY_VERCEL_TEAM_ID" => Some("team-9".to_string()),
        _ => None,
    });

    let (credentials, options) = sources
        .credentials_for(directus_deploy::types::ProviderType::Vercel)
        .expect("vercel token present");
    match (credentials, options) {
        (DriverCredentials::Vercel(cred), DriverOptions::Vercel(opts)) => {
            assert_eq!(cred.access_token, "tok-1");
            assert_eq!(opts.team_id, Some("team-9".to_string()));
        }
        other => panic!("unexpected {other:?}"),
    }

    // The netlify arm is loud about the missing contract entry.
    let err = sources
        .credentials_for(directus_deploy::types::ProviderType::Netlify)
        .expect_err("netlify token missing");
    assert_eq!(
        err,
        DeployError::MissingEnvAuth {
            variable: "DEPLOY_NETLIFY_ACCESS_TOKEN".into(),
        }
    );
}

#[test]
fn env_contract_builds_drivers_that_parse_the_fork_columns() {
    // The registry + env contract compose: fork deployment.test.ts
    // instance shape via env lookup.
    let g = golden("registry");
    let sources = DeployCredentialSources::from_lookup(&|name| {
        if name == "DEPLOY_NETLIFY_ACCESS_TOKEN" {
            Some("tok-netlify".to_string())
        } else {
            None
        }
    });

    let (credentials, options) = sources
        .credentials_for(directus_deploy::types::ProviderType::Netlify)
        .expect("netlify present");

    // The fork's registry instance pair for type-shape parity.
    let creds = &g["registry_instances"]["netlify"];
    let (from_columns, options_from_columns) = directus_deploy::env::parse_provider_columns(
        directus_deploy::types::ProviderType::Netlify,
        &creds["credentials"],
        &creds["options"],
    )
    .expect("columns parse");

    assert!(matches!(credentials, DriverCredentials::Netlify(_)));
    assert!(matches!(from_columns, DriverCredentials::Netlify(_)));
    // The column pair carries the account slug; the env pair does not.
    let _ = options_from_columns;
    let _ = options;
}

#[test]
fn env_contract_missing_token_is_loud_with_the_env_name() {
    let empty = DeployCredentialSources::from_lookup(&|_| None);
    let err = empty
        .credentials_for(directus_deploy::types::ProviderType::Vercel)
        .expect_err("loud");
    assert_eq!(
        err,
        DeployError::MissingEnvAuth {
            variable: "DEPLOY_VERCEL_ACCESS_TOKEN".into(),
        }
    );
}
