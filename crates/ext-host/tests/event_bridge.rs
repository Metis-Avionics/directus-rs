//! The event bridge battery — the integration half (the sequential/replacement
//! unit rows live in src/event.rs). Pin the registration protocol ordering,
//! the wildcard tiering, budget typing and the durable-lane receipt shape.

use std::collections::VecDeque;

use serde_json::{Value, json};

use directus_ext_host::event::{
    ActionDispatchError, ActionDispatcher, DedupeReceipt, DispatchBudget, FilterChannel,
    FilterDispatchErrorKind, FilterHandlerExecutor, HandlerId, HandlerKind, HandlerMap,
    HandlerReturn, LocalFilterChannel,
};

type ExecutorResult = Result<HandlerReturn, FilterDispatchErrorKind>;

/// A scripted executor: pops scripted returns in visit order, recording ids.
struct Script {
    visits: Vec<HandlerId>,
    returns: VecDeque<HandlerReturn>,
}

impl FilterHandlerExecutor for Script {
    fn on_filter(
        &mut self,
        handler: HandlerId,
        _payload: &Value,
        budget: DispatchBudget,
    ) -> ExecutorResult {
        // The budget rides to the executor (typed, never ambient).
        let _ = budget.per_handler_timeout_ms;
        self.visits.push(handler);
        Ok(self
            .returns
            .pop_front()
            .unwrap_or(HandlerReturn::KeepPayload))
    }
}

fn channel(script: Script) -> LocalFilterChannel<Script> {
    LocalFilterChannel::new(HandlerMap::default(), script)
}

/// Cross-handler payload replacement is visible downstream: handler A
/// replaces, handler B keeps A's output — the chain's END is A's replacement
/// carried through (fork emitter.ts:34-60).
#[test]
fn replacement_chains_downstream() {
    let mut returns = VecDeque::new();
    returns.push_back(HandlerReturn::Replace(json!({"stage": "a-out"})));
    returns.push_back(HandlerReturn::KeepPayload);
    let mut c = channel(Script {
        visits: Vec::new(),
        returns,
    });
    c.handlers().register("items.create", HandlerKind::Filter);
    c.handlers().register("items.create", HandlerKind::Filter);
    let out = c
        .dispatch_filter(
            "items.create",
            json!({"stage": "start"}),
            DispatchBudget::default(),
        )
        .expect("chain dispatch");
    assert_eq!(out, json!({"stage": "a-out"}));
    assert_eq!(c.executor().visits.len(), 2, "both handlers ran, in order");
}

/// Wildcard resolution tiers: exact listeners first, wildcard listeners
/// after, each tier in registration order (eventemitter2 shape).
#[test]
fn wildcard_tiering_preserves_order() {
    let mut c = channel(Script {
        visits: Vec::new(),
        returns: VecDeque::new(),
    });
    let exact = c.handlers().register("items.create", HandlerKind::Filter);
    let wildcard = c.handlers().register("items.*", HandlerKind::Filter);
    c.dispatch_filter("items.create", json!(1), DispatchBudget::default())
        .expect("dispatch");
    assert_eq!(
        c.executor().visits,
        vec![exact, wildcard],
        "exact tier, then wildcard tier"
    );
}

/// A handler timeout is typed (the kind, the event, the handler) — the loud
/// default fail-closed posture, never a silent skip.
#[test]
fn timeout_failures_are_typed_and_loud() {
    struct Timeout;
    impl FilterHandlerExecutor for Timeout {
        fn on_filter(
            &mut self,
            _handler: HandlerId,
            _payload: &Value,
            _budget: DispatchBudget,
        ) -> ExecutorResult {
            Err(FilterDispatchErrorKind::HandlerTimeout)
        }
    }
    let mut c = LocalFilterChannel::new(HandlerMap::default(), Timeout);
    let handler = c.handlers().register("x", HandlerKind::Filter);
    let error = c
        .dispatch_filter("x", json!(null), DispatchBudget::default())
        .expect_err("typed timeout");
    assert_eq!(error.handler, Some(handler));
    assert!(error.to_string().contains("timed out"), "loud: {error}");
}

/// Actions are DURABLE-BY-DEFAULT (Q4=A): dispatch submits on the lane with
/// the policy clock injected (receipt shape = (producer, job_id)); the fork's
/// fire-and-forget does not exist here.
#[test]
fn action_dispatch_submits_with_the_policy_clock() {
    // A local receipt-lane stub implementing the trait — the substrate impl
    // (WorkersSdk::dispatch_action) is battery-tested in tests/workers_lane.rs.
    struct Lane;
    impl ActionDispatcher for Lane {
        fn dispatch_action(
            &self,
            event: &str,
            _payload: &Value,
            created_unix_seconds: u64,
        ) -> Result<DedupeReceipt, ActionDispatchError> {
            assert!(
                created_unix_seconds > 0,
                "the policy clock is injected, never ambient"
            );
            assert!(!event.is_empty(), "the event names itself");
            Ok(DedupeReceipt {
                producer: "ext-host".to_string(),
                job_id: format!("action.{event}"),
            })
        }
    }
    let receipt = Lane
        .dispatch_action("items.archive", &json!({}), 1735999000)
        .expect("durable submission");
    assert_eq!(receipt.producer, "ext-host");
    assert!(receipt.job_id.starts_with("action."));
}

/// The durable lane the engine wave wires: the receipt factory
/// (`WorkersSdk::action_lane`) parses under the substrate grammar and is
/// producible (never the reserved dead-letter lane).
#[test]
fn the_durable_lane_seam_is_wired_thin() {
    let topic = directus_ext_host::platform::workers::WorkersSdk::action_lane()
        .expect("the flow.ext-action lane parses");
    assert_eq!(topic.to_string(), "flow.ext-action");
}
