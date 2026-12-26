//! Recommendation D abuse-case battery (Leo, 2026-12-18): deny-by-
//! default sub-scopes per effect class for `ops:bridge`.
//! Every bypass the OPS-BRIDGE-ANALYSIS named has a named test proving
//! it closed, and every granted sub-scope a control proving it works.
//! Engine stub records dispatches: a refusal must never reach it.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use serde_json::{Value, json};

use directus_ext_host::bound_executor::{BoundBridgeError, BoundBridgeExecutor};
use directus_ext_host::bridge::{ApprovedBridgeCall, BridgeError};
use directus_ext_host::capability::{
    BridgeSubScopes, Capability, CapabilitySet, GrantState, MailRate,
};
use directus_ext_host::policy_file::{PolicyFile, PolicyParseError};
use directus_ext_host::scope::{RequestMethod, SandboxScope, UrlScope};
use directus_flows::engine::{FlowEngine, KeyedData, OpStatus, OperationContext, OperationOutcome};

struct CountingEngine {
    dispatches: Arc<AtomicUsize>,
}

#[async_trait]
impl FlowEngine for CountingEngine {
    async fn execute_operation(
        &self,
        _op_type: &str,
        _payload: &KeyedData,
        _context: &OperationContext,
    ) -> Result<OperationOutcome, directus_core::error::DirectusError> {
        self.dispatches.fetch_add(1, Ordering::SeqCst);
        Ok(OperationOutcome {
            status: OpStatus::Resolve,
            data: json!({"dispatched": true}),
            options: json!({}),
        })
    }

    async fn execute_operation_with_options(
        &self,
        op_type: &str,
        _options: &Value,
        payload: &KeyedData,
        context: &OperationContext,
    ) -> Result<OperationOutcome, directus_core::error::DirectusError> {
        self.execute_operation(op_type, payload, context).await
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

fn make_executor(set: CapabilitySet) -> (BoundBridgeExecutor, Arc<AtomicUsize>) {
    let dispatches = Arc::new(AtomicUsize::new(0));
    let executor = BoundBridgeExecutor::new(
        Arc::new(CountingEngine {
            dispatches: dispatches.clone(),
        }),
        set,
        OperationContext::default(),
    );
    (executor, dispatches)
}

fn call(op: &str, options: Value) -> ApprovedBridgeCall {
    ApprovedBridgeCall {
        op: op.to_string(),
        options,
        data: json!({}),
    }
}

fn call_data(op: &str, options: Value, data: Value) -> ApprovedBridgeCall {
    ApprovedBridgeCall {
        op: op.to_string(),
        options,
        data,
    }
}

fn bridge_only(ops: &[&str]) -> CapabilitySet {
    CapabilitySet::builder()
        .grant(Capability::OpsBridge, GrantState::Allow)
        .bridge_refinement(ops.iter().map(|op| (*op).to_string()).collect())
        .build()
}

fn mail_scoped() -> CapabilitySet {
    CapabilitySet::builder()
        .grant(Capability::OpsBridge, GrantState::Allow)
        .bridge_refinement(BTreeSet::from(["mail".to_string()]))
        .bridge_subscopes(BridgeSubScopes {
            mail_recipients: vec!["*@acme.example".to_string()],
            mail_templates: BTreeSet::from(["welcome".to_string()]),
            mail_from_names: BTreeSet::from(["Acme".to_string()]),
            mail_reply_to: vec!["*@acme.example".to_string()],
            mail_rate: Some(MailRate {
                max_sends: 2,
                window_secs: 3600,
            }),
            ..Default::default()
        })
        .build()
}

fn mail_options(extra: Value) -> Value {
    let mut options = json!({
        "to": "user@acme.example",
        "type": "markdown",
        "subject": "hi",
        "body": "hello"
    });
    if let (Some(base), Some(extra)) = (options.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            base.insert(key.clone(), value.clone());
        }
    }
    options
}

fn assert_refused(error: &BoundBridgeError, needle: &str) {
    assert!(
        matches!(
            error,
            BoundBridgeError::Refused(BridgeError::NotGranted { .. })
        ),
        "typed refusal expected: {error:?}"
    );
    assert!(
        error.to_string().contains(needle),
        "refusal must name {needle:?}: {error}"
    );
}

/// The flagged concern, closed: a `request` row without
/// `network:fetch` grants no egress.
#[test]
fn request_row_without_network_fetch_refused() {
    runtime().block_on(async {
        let (executor, dispatches) = make_executor(bridge_only(&["request"]));
        let error = executor
            .execute_call(call(
                "request",
                json!({"url": "http://169.254.169.254/", "method": "GET", "body": null}),
            ))
            .await
            .expect_err("no fetch grant, no egress");
        assert_refused(&error, "network:fetch");
        assert_eq!(dispatches.load(Ordering::SeqCst), 0, "engine untouched");
    });
}

/// Bare `network:fetch` allow does not satisfy the conjunction.
#[test]
fn bare_network_allow_does_not_satisfy_conjunction() {
    runtime().block_on(async {
        let set = CapabilitySet::builder()
            .grant(Capability::OpsBridge, GrantState::Allow)
            .bridge_refinement(BTreeSet::from(["request".to_string()]))
            .grant(Capability::NetworkFetch, GrantState::Allow)
            .build();
        let (executor, dispatches) = make_executor(set);
        let error = executor
            .execute_call(call(
                "request",
                json!({"url": "https://acme.example/", "method": "GET", "body": null}),
            ))
            .await
            .expect_err("bare allow grants no destination");
        assert_refused(&error, "no destination");
        assert_eq!(dispatches.load(Ordering::SeqCst), 0);
    });
}

fn fetch_scoped() -> CapabilitySet {
    CapabilitySet::builder()
        .grant(Capability::OpsBridge, GrantState::Allow)
        .bridge_refinement(BTreeSet::from(["request".to_string()]))
        .grant(Capability::NetworkFetch, GrantState::Allow)
        .fetch_refinement(
            vec![UrlScope::new("https://acme.example/**")],
            vec![RequestMethod::Get],
        )
        .build()
}

/// Destination + method rows bound the bridge request; the granted
/// shape still works (control).
#[test]
fn request_outside_fetch_rows_refused() {
    runtime().block_on(async {
        let (executor, dispatches) = make_executor(fetch_scoped());
        for (url, method) in [
            ("https://acme.example.evil.example/", "GET"),
            ("https://acme.example/feed", "POST"),
            ("https://acme.example/feed", "TRACE"),
        ] {
            let error = executor
                .execute_call(call(
                    "request",
                    json!({"url": url, "method": method, "body": null}),
                ))
                .await
                .expect_err("outside rows");
            assert_refused(&error, "network:fetch");
        }
        assert_eq!(dispatches.load(Ordering::SeqCst), 0, "engine untouched");
        executor
            .execute_call(call(
                "request",
                json!({"url": "https://acme.example/feed", "method": "GET", "body": null}),
            ))
            .await
            .expect("in-scope request dispatches");
        assert_eq!(dispatches.load(Ordering::SeqCst), 1);
    });
}

/// The check sees the rendered URL, not the template.
#[test]
fn templated_url_checked_post_template() {
    runtime().block_on(async {
        let (executor, dispatches) = make_executor(fetch_scoped());
        let error = executor
            .execute_call(call_data(
                "request",
                json!({"url": "{{ $trigger.u }}", "method": "GET", "body": null}),
                json!({"u": "http://169.254.169.254/"}),
            ))
            .await
            .expect_err("templated metadata URL refused");
        assert_refused(&error, "outside the fetch scope rows");
        assert_eq!(dispatches.load(Ordering::SeqCst), 0);
    });
}

/// Mail with op row only: no recipient rows, no mail.
#[test]
fn mail_without_subscope_rows_refused() {
    runtime().block_on(async {
        let (executor, dispatches) = make_executor(bridge_only(&["mail"]));
        let error = executor
            .execute_call(call("mail", mail_options(json!({}))))
            .await
            .expect_err("empty rows deny mail");
        assert_refused(&error, "mail-recipients");
        assert_eq!(dispatches.load(Ordering::SeqCst), 0);
    });
}

/// Recipients bound across to/cc/bcc, including display-name smuggling;
/// in-scope mail dispatches (control).
#[test]
fn mail_recipient_outside_rows_refused() {
    runtime().block_on(async {
        let (executor, dispatches) = make_executor(mail_scoped());
        for extra in [
            json!({"to": "x@external.example"}),
            json!({"cc": "x@external.example"}),
            json!({"bcc": "Innocent <x@external.example>"}),
            json!({"to": "user@acme.example, x@external.example"}),
        ] {
            let error = executor
                .execute_call(call("mail", mail_options(extra)))
                .await
                .expect_err("external recipient refused");
            assert_refused(&error, "outside the mail-recipients rows");
        }
        assert_eq!(dispatches.load(Ordering::SeqCst), 0, "lane untouched");
        executor
            .execute_call(call("mail", mail_options(json!({}))))
            .await
            .expect("in-scope mail dispatches");
        assert_eq!(dispatches.load(Ordering::SeqCst), 1);
    });
}

/// fromName/replyTo/template pinning.
#[test]
fn mail_fromname_replyto_template_pinned() {
    runtime().block_on(async {
        let (executor, dispatches) = make_executor(mail_scoped());
        for (extra, needle) in [
            (json!({"fromName": "IT Security"}), "fromName"),
            (json!({"replyTo": "x@external.example"}), "replyTo"),
            (
                json!({"type": "template", "template": "password-reset"}),
                "template",
            ),
            (json!({"type": "template"}), "template"), // default base unlisted
        ] {
            let error = executor
                .execute_call(call("mail", mail_options(extra)))
                .await
                .expect_err("unpinned mail shape refused");
            assert_refused(&error, needle);
        }
        assert_eq!(dispatches.load(Ordering::SeqCst), 0);
        executor
            .execute_call(call(
                "mail",
                mail_options(json!({
                    "fromName": "Acme",
                    "replyTo": "support@acme.example",
                    "type": "template",
                    "template": "welcome"
                })),
            ))
            .await
            .expect("pinned shape dispatches");
        assert_eq!(dispatches.load(Ordering::SeqCst), 1);
    });
}

/// Rate rows enforced with a typed refusal, not log-and-null.
#[test]
fn mail_rate_rows_enforced() {
    runtime().block_on(async {
        let (executor, dispatches) = make_executor(mail_scoped());
        for _ in 0..2 {
            executor
                .execute_call(call("mail", mail_options(json!({}))))
                .await
                .expect("within rate");
        }
        let error = executor
            .execute_call(call("mail", mail_options(json!({}))))
            .await
            .expect_err("third send in window refused");
        assert_refused(&error, "rate rows exhausted");
        assert_eq!(dispatches.load(Ordering::SeqCst), 2);
    });
}

/// Trigger transitivity scoped by target.
#[test]
fn trigger_target_not_allowlisted_refused() {
    runtime().block_on(async {
        let set = CapabilitySet::builder()
            .grant(Capability::OpsBridge, GrantState::Allow)
            .bridge_refinement(BTreeSet::from(["trigger".to_string()]))
            .bridge_subscopes(BridgeSubScopes {
                trigger_flows: BTreeSet::from(["flow-safe".to_string()]),
                ..Default::default()
            })
            .build();
        let (executor, dispatches) = make_executor(set);
        let error = executor
            .execute_call(call("trigger", json!({"flow": "flow-with-request-op"})))
            .await
            .expect_err("unlisted target refused");
        assert_refused(&error, "trigger-flows");
        assert_eq!(dispatches.load(Ordering::SeqCst), 0);
        executor
            .execute_call(call("trigger", json!({"flow": "flow-safe"})))
            .await
            .expect("allow-listed target dispatches");
        assert_eq!(dispatches.load(Ordering::SeqCst), 1);

        // No rows at all: presence gate refuses.
        let (executor, _) = make_executor(bridge_only(&["trigger"]));
        let error = executor
            .execute_call(call("trigger", json!({"flow": "flow-safe"})))
            .await
            .expect_err("empty rows deny triggering");
        assert_refused(&error, "trigger-flows");
    });
}

/// Notification recipient + permissions pinning ($full needs its row).
#[test]
fn notification_full_permissions_needs_row() {
    runtime().block_on(async {
        let set = CapabilitySet::builder()
            .grant(Capability::OpsBridge, GrantState::Allow)
            .bridge_refinement(BTreeSet::from(["notification".to_string()]))
            .bridge_subscopes(BridgeSubScopes {
                notification_recipients: vec!["user-*".to_string()],
                ..Default::default()
            })
            .build();
        let (executor, dispatches) = make_executor(set);
        let error = executor
            .execute_call(call(
                "notification",
                json!({"recipient": "user-1", "subject": "s", "permissions": "$full"}),
            ))
            .await
            .expect_err("$full without its row refused");
        assert_refused(&error, "notification-permissions");
        let error = executor
            .execute_call(call(
                "notification",
                json!({"recipient": "admin-1", "subject": "s", "permissions": "$trigger"}),
            ))
            .await
            .expect_err("recipient outside rows refused");
        assert_refused(&error, "notification-recipients");
        assert_eq!(dispatches.load(Ordering::SeqCst), 0);
        executor
            .execute_call(call(
                "notification",
                json!({"recipient": "user-1", "subject": "s", "permissions": "$trigger"}),
            ))
            .await
            .expect("$trigger pin dispatches");
        assert_eq!(dispatches.load(Ordering::SeqCst), 1);
    });
}

/// Sleep conjoins time; log conjoins the bound parity scope.
#[test]
fn sleep_and_log_conjunctions() {
    runtime().block_on(async {
        let (executor, dispatches) = make_executor(bridge_only(&["sleep", "log"]));
        let error = executor
            .execute_call(call("sleep", json!({"milliseconds": 1})))
            .await
            .expect_err("sleep without time refused");
        assert_refused(&error, "time");
        assert_eq!(dispatches.load(Ordering::SeqCst), 0);

        let (executor, dispatches) = make_executor(bridge_only(&["log"]));
        let executor = executor.with_sandbox_scope(SandboxScope::default());
        let error = executor
            .execute_call(call("log", json!({"message": "x"})))
            .await
            .expect_err("log without parity scope refused");
        assert_refused(&error, "parity log scope");
        assert_eq!(dispatches.load(Ordering::SeqCst), 0);
    });
}

/// Valved rows refused at policy parse; sub-scope grammar parses and
/// binds; overlay bare row clears defaults refinement.
#[test]
fn policy_grammar_subscopes_valved_and_overlay() {
    // Valved row: loud parse refusal naming the valve.
    assert!(matches!(
        PolicyFile::parse(
            "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"ops:bridge\" = { grant = \"allow\", ops = [\"item-delete\"] }",
        ),
        Err(PolicyParseError::ValvedOp { op, .. }) if op == "item-delete"
    ));
    // Sub-scope grammar binds into the set.
    let policy = PolicyFile::parse(
        r#"
schema = "ext-host.policy.v1"
[extension.acme.capabilities]
"ops:bridge" = { grant = "allow", ops = ["mail", "trigger"], mail-recipients = ["*@acme.example"], mail-templates = ["welcome"], mail-from-names = ["Acme"], mail-reply-to = ["*@acme.example"], mail-rate-max = 5, mail-rate-window-secs = 60, trigger-flows = ["flow-safe"], notification-recipients = ["user-*"], notification-permissions = ["$full"] }
"#,
    )
    .expect("sub-scope grammar parses");
    let set = policy.capability_set(Some("acme"));
    assert!(set.check_bridge_op("mail").is_ok());
    assert!(set.check_bridge_subscope_presence("mail").is_ok());
    assert!(set.check_bridge_subscope_presence("trigger").is_ok());
    // Rate rows both-or-neither, positive.
    assert!(matches!(
        PolicyFile::parse(
            "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"ops:bridge\" = { grant = \"allow\", ops = [\"mail\"], mail-rate-max = 5 }",
        ),
        Err(PolicyParseError::BadBridgeScope { .. })
    ));
    assert!(matches!(
        PolicyFile::parse(
            "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"ops:bridge\" = { grant = \"allow\", ops = [\"mail\"], mail-rate-max = 0, mail-rate-window-secs = 60 }",
        ),
        Err(PolicyParseError::BadBridgeScope { .. })
    ));
    // Recipient patterns are address-shaped.
    assert!(matches!(
        PolicyFile::parse(
            "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"ops:bridge\" = { grant = \"allow\", ops = [\"mail\"], mail-recipients = [\"acme.example\"] }",
        ),
        Err(PolicyParseError::BadBridgeScope { .. })
    ));
    // Overlay: bare extension row clears defaults refinement (a bare
    // allow is inert even when defaults carried rows).
    let policy = PolicyFile::parse(
        r#"
schema = "ext-host.policy.v1"
[defaults.capabilities]
"ops:bridge" = { grant = "deny", ops = ["request"] }
"network:fetch" = { grant = "deny", fetch-urls = ["https://acme.example/**"], fetch-methods = ["GET"] }
[extension.acme.capabilities]
"ops:bridge" = "allow"
"network:fetch" = "allow"
"#,
    )
    .expect("overlay policy parses");
    let set = policy.capability_set(Some("acme"));
    assert!(
        set.check_bridge_op("request").is_err(),
        "bare allow inherits no op rows"
    );
    assert!(
        set.check_network_fetch("https://acme.example/x", RequestMethod::Get)
            .is_err(),
        "bare allow inherits no fetch rows"
    );
}
