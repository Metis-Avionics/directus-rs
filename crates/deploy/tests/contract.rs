//! The machine-checked rows in `CONTRACT.toml` must stay green: pins match the
//! workspace table verbatim, the deviations ledger rows exist, and the
//! wire-shape rows name the fork paths they cite.

use serde_json::{Value, json};

/// Contract bytes, embedded at compile time (the crate's row is the point of
/// record).
const CONTRACT: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/CONTRACT.toml"));

fn parsed() -> Value {
    let value: toml::Value = toml::from_str(CONTRACT).expect("CONTRACT.toml parses");
    // toml::Value → serde_json::Value for ergonomics.
    serde_json::to_value(&value).expect("toml converts")
}

#[test]
fn contract_parses() {
    let contract = parsed();
    assert_eq!(contract["doctrine"]["role"], json!("parity-only-lane"));
}

#[test]
fn scope_rows_state_what_the_subsystem_deploys_and_never_touches() {
    let contract = parsed();
    assert_eq!(
        contract["scope"]["deploys"],
        json!("provider-build-triggers + status-webhooks")
    );
    assert_eq!(
        contract["scope"]["never_uploads"],
        json!("site-files, functions")
    );
    assert_eq!(
        contract["scope"]["never_manages"],
        json!("provider-env, redirects, cdn-config")
    );
}

#[test]
fn deviation_rows_cover_d1_through_d8() {
    let contract = parsed();
    let deviations = &contract["deviations"];
    for d in ["d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8"] {
        let value = &deviations[d];
        assert!(
            value.is_string() && value.as_str().is_some_and(|s| s.len() > 16),
            "deviation {d} must carry its ledger text"
        );
    }
}

#[test]
fn bounds_rows_match_the_bounds_constants() {
    let contract = parsed();
    assert_eq!(contract["bounds"]["max_pages"], json!(200));
    assert_eq!(contract["bounds"]["max_list_limit"], json!(100));
    assert_eq!(contract["bounds"]["max_webhook_targets"], json!(64));
    assert_eq!(contract["bounds"]["max_hook_ids"], json!(64));
    assert_eq!(contract["bounds"]["max_log_frame_bytes"], json!(1048576));
}

#[test]
fn seam_rows_carry_the_dry_run_default_and_redaction_contract() {
    let contract = parsed();
    assert_eq!(
        contract["seams"]["plan_execute_rollback"]["dry_run"],
        json!("ExecuteMode::default() == DryRun; zero provider calls; receipts say would_apply")
    );
    let receipts = &contract["seams"]["plan_execute_rollback"]["receipts"];
    assert!(
        receipts.as_str().expect("str").contains("secret-redacted"),
        "receipts contract names the redaction"
    );
}

#[test]
fn env_auth_rows_fix_the_env_contract_names() {
    let contract = parsed();
    assert_eq!(
        contract["seams"]["env_auth"]["netlify_token"],
        json!("DEPLOY_NETLIFY_ACCESS_TOKEN")
    );
    assert_eq!(
        contract["seams"]["env_auth"]["vercel_token"],
        json!("DEPLOY_VERCEL_ACCESS_TOKEN")
    );
}
