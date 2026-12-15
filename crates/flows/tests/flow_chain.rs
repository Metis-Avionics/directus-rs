//! The chain battery — fork `flows.ts` semantics (keyed data, successors,
//! statuses, options templating, audit gates, error_on_reject, return) with
//! exec as the single real op and the loud valves.

use directus_core::error::DirectusError;
use directus_flows::engine::{
    BuiltinFlowEngine, FlowAudit, FlowDefinition, FlowRunResult, NullFlowAudit, OpStatus,
    OperationContext, OperationNode, flow_return, rejection_payload, run_builtin_flow, run_flow,
};
use directus_flows::ops::VALVED_OPERATION_TYPES;
use directus_flows::options::{apply_options_data, get};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

fn simple_flow(trigger: &str, trigger_options: Value, nodes: Vec<OperationNode>) -> FlowDefinition {
    FlowDefinition {
        id: "f1".into(),
        trigger: trigger.into(),
        options: trigger_options,
        accountability: None,
        operation: Some(0),
        nodes,
    }
}

fn node(
    op_type: &str,
    options: Value,
    resolve: Option<usize>,
    reject: Option<usize>,
) -> OperationNode {
    OperationNode {
        id: format!("op-{op_type}"),
        op_type: op_type.into(),
        key: "op1".into(),
        options,
        resolve,
        reject,
    }
}

/// Fork: returned object → keyed-data flow; the write-back key + $last.
#[tokio::test(flavor = "multi_thread")]
async fn exec_resolve_writes_keyed_data() {
    let engine = BuiltinFlowEngine::fork_default();
    let flow = simple_flow(
        "webhook",
        json!({}),
        vec![node(
            "exec",
            json!({ "code": "module.exports = (d) => ({ echo: d.$trigger.greeting });" }),
            None,
            None,
        )],
    );
    let run = match run_builtin_flow(
        &engine,
        &flow,
        json!({ "greeting": "hey" }),
        &OperationContext::default(),
    )
    .await
    .expect("walk")
    {
        FlowRunResult::Run(run) => run,
        other => panic!("run expected: {other:?}"),
    };

    assert_eq!(run.last_status, OpStatus::Resolve);
    assert_eq!(run.last_status, run.last_status);
    assert_eq!(
        run.keyed_data.get("$trigger"),
        Some(&json!({ "greeting": "hey" }))
    );
    assert_eq!(run.keyed_data.get("op1"), Some(&json!({ "echo": "hey" })));
    assert_eq!(run.keyed_data.get("$last"), run.keyed_data.get("op1"));
    assert_eq!(run.steps.len(), 1);
    assert_eq!(run.steps[0].status, OpStatus::Resolve);
}

/// Fork: thrown/rejected script → the reject branch carries the classified
/// data; the reject successor runs.
#[tokio::test(flavor = "multi_thread")]
async fn exec_reject_routes_the_reject_branch() {
    let engine = BuiltinFlowEngine::fork_default();
    let flow = FlowDefinition {
        id: "f1".into(),
        trigger: "webhook".into(),
        options: json!({}),
        accountability: None,
        operation: Some(0),
        nodes: vec![
            OperationNode {
                id: "op-exec".into(),
                op_type: "exec".into(),
                key: "exec1".into(),
                options: json!({ "code": "module.exports = () => { throw new Error('boom'); };" }),
                resolve: None,
                reject: Some(1), // the rejected-data reader
            },
            OperationNode {
                id: "op-read".into(),
                op_type: "exec".into(),
                key: "read1".into(),
                options: json!({ "code": "module.exports = (d) => ({ saw: d.$last.message });" }),
                resolve: None,
                reject: None,
            },
        ],
    };
    let run = match run_builtin_flow(&engine, &flow, json!({}), &OperationContext::default())
        .await
        .expect("walk")
    {
        FlowRunResult::Run(run) => run,
        other => panic!("run expected: {other:?}"),
    };
    assert_eq!(run.last_status, OpStatus::Resolve);
    assert_eq!(
        run.keyed_data.get("exec1").and_then(|v| v.get("message")),
        Some(&json!("boom"))
    );
    assert_eq!(run.keyed_data.get("read1"), Some(&json!({ "saw": "boom" })));
}

/// Unknown op types (not in the fork's registry) → the fork's `unknown`
/// outcome: data null, successor null, warn.
#[tokio::test(flavor = "multi_thread")]
async fn unknown_op_types_route_unknown() {
    let engine = BuiltinFlowEngine::fork_default();
    let flow = simple_flow(
        "webhook",
        json!({}),
        vec![node("not-a-real-op", json!({ "code": "x" }), None, None)],
    );
    let run = match run_builtin_flow(&engine, &flow, json!({}), &OperationContext::default())
        .await
        .expect("walk")
    {
        FlowRunResult::Run(run) => run,
        other => panic!("run expected: {other:?}"),
    };
    assert_eq!(run.last_status, OpStatus::Unknown);
    assert_eq!(run.keyed_data.get("op1"), Some(&Value::Null));
    // $last only moves on real outcomes... the fork writes keyedData[key] and
    // keyedData[$last] for unknown ones too (successor stops the walk).
    assert_eq!(run.keyed_data.get("$last"), Some(&Value::Null));
}

/// The valve: every fork-known-but-unported op routes LOUD as
/// DirectusError::NotImplemented — never a chain reject, never unknown.
#[tokio::test(flavor = "multi_thread")]
async fn unported_ops_route_the_valve() {
    let engine = BuiltinFlowEngine::fork_default();
    for op_type in VALVED_OPERATION_TYPES.iter() {
        let flow = simple_flow(
            "webhook",
            json!({}),
            vec![node(op_type, json!({}), None, None)],
        );
        let err = run_builtin_flow(&engine, &flow, json!({}), &OperationContext::default())
            .await
            .expect_err("valve");
        match err {
            directus_flows::engine::FlowWalkError::Valve(DirectusError::NotImplemented) => {}
            other => panic!("{op_type} must route the NotImplemented valve, got {other:?}"),
        }
    }
}

/// Options templating: {{ path }} full-tag substitution against the keyed
/// scope (fork applyOptionsData placement).
#[tokio::test(flavor = "multi_thread")]
async fn options_template_against_keyed_data() {
    let engine = BuiltinFlowEngine::fork_default();
    let flow = FlowDefinition {
        id: "f1".into(),
        trigger: "webhook".into(),
        options: json!({}),
        accountability: None,
        operation: Some(0),
        nodes: vec![OperationNode {
            id: "op-exec".into(),
            op_type: "exec".into(),
            key: "exec1".into(),
            options: json!({ "code": "module.exports = () => 'written for {{ $trigger.name }}';" }),
            resolve: None,
            reject: None,
        }],
    };
    let run = match run_builtin_flow(
        &engine,
        &flow,
        json!({ "name": "mint" }),
        &OperationContext::default(),
    )
    .await
    .expect("walk")
    {
        FlowRunResult::Run(run) => run,
        other => panic!("run expected: {other:?}"),
    };
    assert_eq!(
        run.keyed_data.get("exec1"),
        Some(&json!("written for mint"))
    );
}

/// Audit gates: activity when accountability !== null, revisions when 'all'
/// (fork flows.ts:490-531) — hook-counted.
#[tokio::test(flavor = "multi_thread")]
async fn audit_rode_the_fork_gates() {
    #[derive(Default)]
    struct Counter {
        activity: Mutex<usize>,
        revision: Mutex<usize>,
    }
    #[async_trait::async_trait]
    impl FlowAudit for Counter {
        async fn record_activity(
            &self,
            _e: &directus_flows::engine::FlowRun,
            _c: &directus_flows::engine::OperationContext,
        ) -> Result<(), directus_core::error::DirectusError> {
            *self.activity.lock().expect("m") += 1;
            Ok(())
        }
        async fn record_revision(
            &self,
            _e: &directus_flows::engine::FlowRun,
            _c: &directus_flows::engine::OperationContext,
        ) -> Result<(), directus_core::error::DirectusError> {
            *self.revision.lock().expect("m") += 1;
            Ok(())
        }
    }
    let counter = Arc::new(Counter::default());

    let engine = BuiltinFlowEngine::fork_default();
    let flow = simple_flow(
        "webhook",
        json!({}),
        vec![node(
            "exec",
            json!({ "code": "module.exports = () => 1;" }),
            None,
            None,
        )],
    );

    // accountability = null → NO audit rows at all.
    run_flow(
        &engine,
        Some(&*counter),
        &flow,
        json!({}),
        &OperationContext::default(),
    )
    .await
    .expect("walk");
    assert_eq!(*counter.activity.lock().expect("m"), 0);
    assert_eq!(*counter.revision.lock().expect("m"), 0);

    // accountability = 'all' → activity + revision.
    let mut all_flow = flow.clone();
    all_flow.accountability = Some("all".into());
    run_flow(
        &engine,
        Some(&*counter),
        &all_flow,
        json!({}),
        &OperationContext::default(),
    )
    .await
    .expect("walk");
    assert_eq!(*counter.activity.lock().expect("m"), 1);
    assert_eq!(*counter.revision.lock().expect("m"), 1);

    // accountability = 'track' → activity only.
    let mut track_flow = flow.clone();
    track_flow.accountability = Some("track".into());
    run_flow(
        &engine,
        Some(&*counter),
        &track_flow,
        json!({}),
        &OperationContext::default(),
    )
    .await
    .expect("walk");
    assert_eq!(*counter.activity.lock().expect("m"), 2);
    assert_eq!(*counter.revision.lock().expect("m"), 1);
}

/// The error_on_reject gate: manual/webhook (async unset) + last reject →
/// keyedData[$last] rides verbatim (fork `throw keyedData[$last]`).
#[tokio::test(flavor = "multi_thread")]
async fn error_on_reject_surfaces_keyed_last_verbatim() {
    let engine = BuiltinFlowEngine::fork_default();
    let flow = simple_flow(
        "manual",
        json!({ "error_on_reject": true }),
        vec![node(
            "exec",
            json!({ "code": "module.exports = () => { throw { code: 'CUSTOM_RULE', note: 'no' }; };" }),
            None,
            None,
        )],
    );
    match run_builtin_flow(&engine, &flow, json!({}), &OperationContext::default())
        .await
        .expect("walk")
    {
        FlowRunResult::Rejected(rejected) => {
            // Thrown plain objects ride AS-IS (fork flows.ts:624-626).
            assert_eq!(
                rejected.payload,
                json!({ "code": "CUSTOM_RULE", "note": "no" })
            );
        }
        FlowRunResult::Run(run) => panic!("rejection gate expected, got run {run:?}"),
    }

    // async=true manual flows do NOT surface the rejection (fork gate).
    let flow = simple_flow(
        "manual",
        json!({ "error_on_reject": true, "async": true }),
        vec![node(
            "exec",
            json!({ "code": "module.exports = () => { throw 'no'; };" }),
            None,
            None,
        )],
    );
    let _ = run_builtin_flow(&engine, &flow, json!({}), &OperationContext::default())
        .await
        .expect("no gate");

    // event+filter triggers surface the rejection regardless (fork gate 2).
    let flow = simple_flow(
        "event",
        json!({ "type": "filter" }),
        vec![node(
            "exec",
            json!({ "code": "module.exports = () => { throw 'filter-said-no'; };" }),
            None,
            None,
        )],
    );
    match run_builtin_flow(&engine, &flow, json!({}), &OperationContext::default())
        .await
        .expect("walk")
    {
        FlowRunResult::Rejected(rejected) => {
            assert_eq!(rejected.payload, json!("filter-said-no"));
        }
        other => panic!("filter rejection expected: {other:?}"),
    }
}

/// The `return:` projection (fork flows.ts:546-552).
#[tokio::test(flavor = "multi_thread")]
async fn flow_return_projection() {
    let run = simple_run().await;
    // return absent → None (the fork returns undefined).
    let flow = simple_flow("webhook", json!({}), vec![]);
    assert_eq!(flow_return(&flow, &run), None);

    // return: '$all' → the full keyed data.
    let flow = simple_flow("webhook", json!({ "return": "$all" }), vec![]);
    let all = flow_return(&flow, &run).expect("$all");
    assert_eq!(all["$trigger"], json!({ "greeting": "hey" }));
    assert_eq!(all["op1"], json!({ "echo": "hey" }));

    // return: a path → get(keyedData, path).
    let flow = simple_flow("webhook", json!({ "return": "$trigger.greeting" }), vec![]);
    assert_eq!(flow_return(&flow, &run), Some(json!("hey")));

    let flow = simple_flow("webhook", json!({ "return": "op1.echo" }), vec![]);
    assert_eq!(flow_return(&flow, &run), Some(json!("hey")));

    // Missing path → None.
    let flow = simple_flow("webhook", json!({ "return": "$trigger.absent" }), vec![]);
    assert_eq!(flow_return(&flow, &run), None);

    // rejection_payload helper mirrors the fork's keyedData[$last] read.
    assert_eq!(
        rejection_payload(&run),
        json!({ "echo": "hey" }),
        "$last == the last op body"
    );
}

async fn simple_run() -> directus_flows::engine::FlowRun {
    let engine = BuiltinFlowEngine::fork_default();
    let flow = simple_flow(
        "webhook",
        json!({}),
        vec![node(
            "exec",
            json!({ "code": "module.exports = (d) => ({ echo: d.$trigger.greeting });" }),
            None,
            None,
        )],
    );
    match run_builtin_flow(
        &engine,
        &flow,
        json!({ "greeting": "hey" }),
        &OperationContext::default(),
    )
    .await
    .expect("walk")
    {
        FlowRunResult::Run(run) => run,
        other => panic!("run expected: {other:?}"),
    }
}

/// NullFlowAudit is the default no-op (wireable later).
#[tokio::test(flavor = "multi_thread")]
async fn null_audit_is_a_noop() {
    let engine = BuiltinFlowEngine::fork_default();
    let mut flow = simple_flow("webhook", json!({}), vec![]);
    flow.accountability = Some("all".into());
    flow.operation = None; // no ops — the walk itself exercises the audit gates
    run_flow(
        &engine,
        Some(&NullFlowAudit),
        &flow,
        json!({}),
        &OperationContext::default(),
    )
    .await
    .expect("walk");
}

/// The options module: full-tag substitution rides non-strings (objects
/// stay objects); inline tags stringify per the fork resolveFn.
#[test]
fn options_templating_edges() {
    let scope = json!({
        "$trigger": { "body": { "a": 1 } },
        "key": "value",
        "obj": { "x": null },
        "arr": [1, 2],
        "nul": null
    });

    // Full-tag: the object rides AS-IS.
    assert_eq!(
        apply_options_data(&json!({ "k": "{{ $trigger.body }}" }), &scope, &[]),
        json!({ "k": { "a": 1 } })
    );

    // Inline: objects stringify (fork resolveFn JSON.stringify).
    assert_eq!(
        apply_options_data(
            &json!({ "k": "prefix {{ $trigger.body }} suffix" }),
            &scope,
            &[]
        ),
        json!({ "k": "prefix {\"a\":1} suffix" })
    );

    // typeof null === 'object' → the text "null" inline (fork resolveFn).
    assert_eq!(
        apply_options_data(&json!({ "k": "n={{ nul }}" }), &scope, &[]),
        json!({ "k": "n=null" })
    );
    assert_eq!(
        apply_options_data(&json!({ "k": "a={{ arr }}" }), &scope, &[]),
        json!({ "k": "a=[1,2]" })
    );

    // Unresolved (skipUndefinedKeys empty) → literal "undefined" text
    // (micromustache explicit:true stringify).
    assert_eq!(
        apply_options_data(&json!({ "k": "got {{ missing }}" }), &scope, &[]),
        json!({ "k": "got undefined" })
    );

    // Unresolved full-tag whose value IS undefined falls INLINE when the
    // key is in the skip list: the `{{ path }}` template text survives.
    assert_eq!(
        apply_options_data(&json!({ "k": "{{ missing }}" }), &scope, &["k".to_string()]),
        json!({ "k": "{{ missing }}" })
    );

    // get(): paths through objects and indexed arrays.
    assert_eq!(get(&scope, "$trigger.body.a"), Some(json!(1)));
    assert_eq!(get(&json!({ "a": [1, 2] }), "a[1]"), Some(json!(2)));
    assert_eq!(get(&scope, "absent.deep"), None);
}
