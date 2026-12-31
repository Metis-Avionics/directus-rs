//! The event-bridge JS dispatch loop battery (W4, behind the `host`
//! feature): `directus:events` registers handlers as v8 function handles
//! (the fork's register shapes + TypeError texts), the dispatch loop
//! executes the W1 `FilterChannel` contract FOR REAL, actions ride the
//! durable lane (Q4=A), and the composition matrix extension holds — a
//! loader-admitted module with an ops grant CALLS a real op through the
//! bridge from inside a handler; without the grant the same call refuses;
//! the dispatch itself never consults a capability (the planes stay
//! independent).
#![cfg(feature = "host")]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

use directus_ext_host::bound_executor::BoundBridgeExecutor;
use directus_ext_host::bridge::BridgeExecutor;
use directus_ext_host::capability::{Capability, CapabilitySet, GrantState};
use directus_ext_host::engine::HostRuntime;
use directus_ext_host::event::ActionDispatchError;
use directus_ext_host::event::{ActionDispatcher, DedupeReceipt, DispatchBudget};
use directus_ext_host::loader::{DiskSourceReader, LoaderTables};
use directus_ext_host::policy_file::PolicyFile;
use directus_ext_host::scope::{ResourceCaps, SandboxScope};

/// An entry that registers two replacement-pipeline handlers + an action
/// listener (the action lane's registered row rides the same map).
const ENTRY_PIPELINE: &[u8] = b"import { filter } from \"directus:events\";\n\
filter(\"items.create\", (p) => ({ n: p.n + 1 }));\n\
filter(\"items.create\", (p) => ({ n: p.n * 10 }));\n";

/// A handler that returns undefined (the keep shape).
const ENTRY_KEEP: &[u8] = b"import { filter } from \"directus:events\";\n\
filter(\"x\", (p) => undefined);\n";

/// A wildcard row FIRST, exact row second (exact tier resolves first).
const ENTRY_TIERS: &[u8] = b"import { filter } from \"directus:events\";\n\
filter(\"items.*\", (p) => ({ ...p, wild: 1 }));\n\
filter(\"items.create\", (p) => ({ ...p, exact: 1 }));\n";

/// An async handler (the promise resolve row).
const ENTRY_ASYNC: &[u8] = b"import { filter } from \"directus:events\";\n\
filter(\"y\", async (p) => ({ n: p.n + 5 }));\n";

/// A hanging handler (the budget row).
const ENTRY_HANG: &[u8] = b"import { filter } from \"directus:events\";\n\
filter(\"hang\", (p) => new Promise(() => {}));\n";

/// A throwing handler (the typed abort row).
const ENTRY_THROW: &[u8] = b"import { filter } from \"directus:events\";\n\
filter(\"boom\", () => { throw new Error(\"the handler fault\"); });\n";

/// The composition flagship: a registered handler calls a REAL op through
/// the bridge (the promise result replaces the payload).
const ENTRY_OPS_FLAGSHIP: &[u8] = b"import { filter } from \"directus:events\";\n\
import { call } from \"directus:ops\";\n\
filter(\"items.create\", (p) => call(\"exec\", { code: \"module.exports = () => 1 + \" + p.n }, {}));\n";

/// The typecheck battery entry: a non-string event refuses with the fork's
/// TypeError text (the module evaluation surfaces it).
const ENTRY_BAD_EVENT: &[u8] = b"import { filter } from \"directus:events\";\n\
filter(123, () => undefined);\n";

/// The function typecheck battery entry (the action noun).
const ENTRY_BAD_HANDLER: &[u8] = b"import { action } from \"directus:events\";\n\
action(\"items.update\", \"not-a-function\");\n";

/// An events-only entry (the plane-independence row: dispatch runs under
/// a deny-all capability view).
const ENTRY_EVENTS_ONLY: &[u8] = b"import { filter } from \"directus:events\";\n\
filter(\"items.create\", (p) => ({ n: p.kept + 1 }));\n";

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ext-host-w4-evt-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ignored = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("vendor/acme")).expect("fixture dirs");
        Self { root }
    }

    /// Write + pin one vendor file under `acme/`; returns the full
    /// `[[module]]` TOML row (real pins over the exact bytes).
    fn row(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.root.join("vendor").join(name);
        let _ignored = std::fs::create_dir_all(path.parent().expect("parent"));
        std::fs::write(&path, bytes).expect("fixture file");
        format!(
            "\n[[module]]\nname = \"{name}\"\nroot = \"vendor\"\npath = \"{name}\"\
\nsha256 = \"{}\"\nsize = {}\n",
            directus_ext_host::loader::to_hex(&directus_ext_host::loader::sha256(bytes)),
            bytes.len()
        )
    }

    fn base(&self) -> &std::path::Path {
        &self.root
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ignored = std::fs::remove_dir_all(&self.root);
    }
}

/// The action-lane recording stub (the durable lane: Q4=A, sync submit).
#[derive(Default)]
struct RecordingActions {
    events: std::sync::Mutex<Vec<(String, Value, u64)>>,
    fail: bool,
}

impl RecordingActions {
    fn submitted(&self) -> Vec<(String, Value, u64)> {
        self.events.lock().expect("record mutex").clone()
    }
}

impl ActionDispatcher for RecordingActions {
    fn dispatch_action(
        &self,
        event: &str,
        payload: &Value,
        created_unix_seconds: u64,
    ) -> Result<DedupeReceipt, ActionDispatchError> {
        if self.fail {
            return Err(ActionDispatchError::LaneUnavailable {
                event: event.to_string(),
            });
        }
        self.events.lock().expect("record mutex").push((
            event.to_string(),
            payload.clone(),
            created_unix_seconds,
        ));
        Ok(DedupeReceipt {
            producer: "ext-host".to_string(),
            job_id: format!("action.{event}"),
        })
    }
}

/// The ops bridge grant text (what the flagship row binds).
const OPS_GRANTED_POLICY: &str = concat!(
    "schema = \"ext-host.policy.v1\"\n",
    "\n[extension.acme-hook.capabilities]\n",
    "\"ops:bridge\" = { grant = \"allow\", ops = [\"exec\"] }\n"
);

/// The ops-bridge capability set matching the grant text.
fn exec_grant() -> CapabilitySet {
    CapabilitySet::builder()
        .grant(Capability::OpsBridge, GrantState::Allow)
        .bridge_refinement(["exec".to_string()].into_iter().collect())
        .build()
}

/// Boot a runtime over the fixture row: manifest (the pinned entry) +
/// policy (the ops grant) + the executor binding + the action lane.
async fn boot(
    fixture: &Fixture,
    entry: &[u8],
    policy_text: Option<&str>,
    actions: Option<Arc<dyn ActionDispatcher>>,
    bridge: Option<Arc<dyn BridgeExecutor>>,
) -> Result<HostRuntime, directus_ext_host::engine::HostError> {
    let manifest = format!(
        "schema = \"ext-host.loader.v1\"\
\n\n[limits]\nmax-module-bytes = 65536\nmax-total-bytes = 131072\nmax-modules = 64\
\n\n[cache]\nmax-entries = 128\nmax-total-bytes = 262144\
\n\n[root.vendor]\ndir = \"vendor\"\
\n{}",
        fixture.row("acme/hook.js", entry)
    );
    let tables = Arc::new(
        LoaderTables::materialize(&manifest, fixture.base())
            .map_err(directus_ext_host::engine::HostError::Loader)?,
    );
    // The empty file: no grants at all (the deny-all default view).
    const NO_GRANTS_POLICY: &str = "schema = \"ext-host.policy.v1\"\n";
    let policy = policy_text.unwrap_or(NO_GRANTS_POLICY);
    let capabilities = PolicyFile::parse(policy)
        .expect("the parsed policy")
        .capability_set(if policy_text.is_none() {
            None
        } else {
            Some("acme-hook")
        });
    let bindings = directus_ext_host::engine::HostBindings {
        transport: None,
        bridge,
        actions,
    };
    let runtime = HostRuntime::new(
        SandboxScope {
            log: true,
            ..SandboxScope::default()
        },
        ResourceCaps::default(),
        capabilities,
        bindings,
        tables,
        Arc::new(DiskSourceReader),
    )?;
    Ok(runtime)
}

fn current_thread() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
}

use directus_ext_host::engine::HostError;

#[test]
fn the_dispatch_loop_replaces_in_registration_order() {
    current_thread().block_on(async move {
        let fixture = Fixture::new("pipeline");
        let mut runtime = boot(&fixture, ENTRY_PIPELINE, None, None, None)
            .await
            .expect("boot");
        runtime
            .evaluate_entrypoint("acme/hook.js")
            .await
            .expect("the entry evaluates");
        assert_eq!(
            runtime.registered_handlers(),
            2,
            "both filters registered through the events module"
        );
        let outcome = runtime
            .dispatch_filter("items.create", json!({"n": 1}), DispatchBudget::default())
            .await
            .expect("the dispatch");
        assert_eq!(outcome, json!({"n": 20}), "sequential: (1+1)*10");
    });
}

#[test]
fn zero_listeners_is_the_zero_cost_skip() {
    current_thread().block_on(async move {
        let fixture = Fixture::new("skip");
        let mut runtime = boot(&fixture, ENTRY_KEEP, None, None, None)
            .await
            .expect("boot");
        runtime
            .evaluate_entrypoint("acme/hook.js")
            .await
            .expect("eval");
        let payload = json!({"untouched": 1});
        let outcome = runtime
            .dispatch_filter("no.such.event", payload.clone(), DispatchBudget::default())
            .await
            .expect("skip is not an error");
        assert_eq!(outcome, payload);
    });
}

#[test]
fn undefined_returns_keep_the_payload() {
    current_thread().block_on(async move {
        let fixture = Fixture::new("keep");
        let mut runtime = boot(&fixture, ENTRY_KEEP, None, None, None)
            .await
            .expect("boot");
        runtime
            .evaluate_entrypoint("acme/hook.js")
            .await
            .expect("eval");
        let payload = json!({"kept": true});
        let outcome = runtime
            .dispatch_filter("x", payload.clone(), DispatchBudget::default())
            .await
            .expect("the keep dispatch");
        assert_eq!(outcome, payload, "undefined keeps");
    });
}

#[test]
fn exact_listeners_resolve_before_wildcards() {
    current_thread().block_on(async move {
        // The wildcard row registered FIRST resolves AFTER the exact:
        // eventemitter2 wildcard tiering (the W1 HandlerMap contract).
        let fixture = Fixture::new("tiers");
        let mut runtime = boot(&fixture, ENTRY_TIERS, None, None, None)
            .await
            .expect("boot");
        runtime
            .evaluate_entrypoint("acme/hook.js")
            .await
            .expect("eval");
        let outcome = runtime
            .dispatch_filter("items.create", json!({}), DispatchBudget::default())
            .await
            .expect("the tier dispatch");
        assert_eq!(
            outcome,
            json!({"exact": 1, "wild": 1}),
            "exact first, wildcard after"
        );
    });
}

#[test]
fn promise_handlers_resolve_through_the_event_loop() {
    current_thread().block_on(async move {
        let fixture = Fixture::new("promise");
        let mut runtime = boot(&fixture, ENTRY_ASYNC, None, None, None)
            .await
            .expect("boot");
        runtime
            .evaluate_entrypoint("acme/hook.js")
            .await
            .expect("eval");
        let outcome = runtime
            .dispatch_filter("y", json!({"n": 37}), DispatchBudget::default())
            .await
            .expect("the promise resolves");
        assert_eq!(outcome, json!({"n": 42}), "the async handler replaced");
    });
}

#[test]
fn the_budget_times_a_hanging_handler_loud() {
    current_thread().block_on(async move {
        let fixture = Fixture::new("hang");
        let mut runtime = boot(&fixture, ENTRY_HANG, None, None, None)
            .await
            .expect("boot");
        runtime
            .evaluate_entrypoint("acme/hook.js")
            .await
            .expect("eval");
        let outcome = runtime
            .dispatch_filter(
                "hang",
                json!({}),
                DispatchBudget {
                    per_handler_timeout_ms: 100,
                },
            )
            .await;
        let error = outcome.expect_err("the hang times out");
        use directus_ext_host::event::FilterDispatchErrorKind;
        assert_eq!(error.kind, FilterDispatchErrorKind::HandlerTimeout);
        assert!(error.handler.is_some(), "the failing handler is named");
        assert!(error.to_string().contains("timed out"), "loud: {error}");
    });
}

#[test]
fn a_throwing_handler_aborts_the_chain_typed() {
    current_thread().block_on(async move {
        let fixture = Fixture::new("throw");
        let mut runtime = boot(&fixture, ENTRY_THROW, None, None, None)
            .await
            .expect("boot");
        runtime
            .evaluate_entrypoint("acme/hook.js")
            .await
            .expect("eval");
        let outcome = runtime
            .dispatch_filter("boom", json!({}), DispatchBudget::default())
            .await;
        let error = outcome.expect_err("the throw aborts");
        use directus_ext_host::event::FilterDispatchErrorKind;
        assert_eq!(error.kind, FilterDispatchErrorKind::HandlerErrored);
        assert_eq!(error.handler.map(|id| id.index()), Some(0));
        assert!(error.to_string().contains("errored"), "loud: {error}");
    });
}

#[test]
fn the_fork_typeerror_texts_reassert_at_the_registration_op() {
    // The fork's register shapes (register/filter.ts:6-
    // register/action.ts:6): 'Filter event has to be of type string' +
    // 'Action handler has to be of type function', byte-exact.
    current_thread().block_on(async move {
        let fixture = Fixture::new("typechecks");
        {
            // The non-string EVENT (the filter noun).
            let mut runtime = boot(&fixture, ENTRY_BAD_EVENT, None, None, None)
                .await
                .expect("boot");
            let outcome = runtime.evaluate_entrypoint("acme/hook.js").await;
            let message = match &outcome {
                Err(HostError::Core(core)) => core.to_string(),
                other => panic!("expected the event typecheck refusal, got {other:?}"),
            };
            assert!(
                message.contains("Filter event has to be of type string"),
                "the fork's exact text: {message}"
            );
            assert_eq!(runtime.registered_handlers(), 0, "nothing registered");
        }
        {
            // The non-function HANDLER (the action noun).
            let mut runtime = boot(&fixture, ENTRY_BAD_HANDLER, None, None, None)
                .await
                .expect("boot2");
            let outcome = runtime.evaluate_entrypoint("acme/hook.js").await;
            let message = match &outcome {
                Err(HostError::Core(core)) => core.to_string(),
                other => panic!("expected the handler typecheck refusal, got {other:?}"),
            };
            assert!(
                message.contains("Action handler has to be of type function"),
                "the fork's exact text: {message}"
            );
        }
    });
}

#[test]
fn the_composition_flagship_an_ops_grant_calls_a_real_op_from_a_handler() {
    current_thread().block_on(async move {
        // A loader-admitted module + an ops grant: the handler's bridge
        // call executes the REAL exec op, the promise result replaces the
        // payload (both planes + both sides cooperating end to end).
        let fixture = Fixture::new("flagship");
        let mut runtime = boot(
            &fixture,
            ENTRY_OPS_FLAGSHIP,
            Some(OPS_GRANTED_POLICY),
            None,
            Some(Arc::new(BoundBridgeExecutor::fork_default(exec_grant()))),
        )
        .await
        .expect("boot");
        runtime
            .evaluate_entrypoint("acme/hook.js")
            .await
            .expect("eval");
        assert_eq!(runtime.registered_handlers(), 1, "the flagship registered");
        let outcome = runtime
            .dispatch_filter("items.create", json!({"n": 4}), DispatchBudget::default())
            .await
            .expect("the flagship dispatch");
        assert_eq!(
            outcome,
            json!(5),
            "the real op's result replaced the payload (1 + 4)"
        );
    });
}

#[test]
fn without_the_ops_grant_the_same_call_refuses() {
    current_thread().block_on(async move {
        // The W2 resolve gate: the same module composition WITHOUT the
        // grant refuses at import time — nothing evaluates, nothing
        // registers, nothing dispatches.
        let fixture = Fixture::new("no-grant");
        let mut runtime = boot(&fixture, ENTRY_OPS_FLAGSHIP, None, None, None)
            .await
            .expect("boot");
        let outcome = runtime.evaluate_entrypoint("acme/hook.js").await;
        let message = match &outcome {
            Err(HostError::Core(core)) => core.to_string(),
            other => panic!("expected the import refusal, got {other:?}"),
        };
        assert!(
            message.contains("requires an ops:bridge grant"),
            "the loud W2 refusal: {message}"
        );
        assert_eq!(runtime.registered_handlers(), 0);
        let dispatch = runtime
            .dispatch_filter("items.create", json!({"n": 4}), DispatchBudget::default())
            .await
            .expect("zero registered handlers is the skip");
        assert_eq!(dispatch, json!({"n": 4}));
    });
}

#[test]
fn deny_all_never_changes_a_dispatch_the_planes_stay_independent() {
    current_thread().block_on(async move {
        // The W3 composition carries to the event plane: capabilities
        // NEVER consult dispatch (a deny-all deployment still runs the
        // registered handlers — their own crosses stay gated); the
        // loader plane admitted the module that registered them.
        let fixture = Fixture::new("planes");
        let mut runtime = boot(&fixture, ENTRY_EVENTS_ONLY, None, None, None)
            .await
            .expect("boot");
        runtime
            .evaluate_entrypoint("acme/hook.js")
            .await
            .expect("eval");
        let outcome = runtime
            .dispatch_filter(
                "items.create",
                json!({"kept": 41}),
                DispatchBudget::default(),
            )
            .await
            .expect("the dispatch rides, capability-free");
        assert_eq!(outcome, json!({"n": 42}), "the handler's payload");
    });
}

#[test]
fn actions_ride_the_durable_lane_and_refuse_unbound_loud() {
    current_thread().block_on(async move {
        let fixture = Fixture::new("durable");
        let recorder = Arc::new(RecordingActions {
            events: std::sync::Mutex::new(Vec::new()),
            fail: false,
        });
        let mut runtime = boot(
            &fixture,
            ENTRY_PIPELINE,
            None,
            Some(Arc::clone(&recorder) as Arc<dyn ActionDispatcher>),
            None,
        )
        .await
        .expect("boot");
        runtime.evaluate_entrypoint("acme/hook.js").await.expect("eval");
        // The registered ACTION lane: the filter dispatch never touched it
        // (the durable lane is the only action route).
        let receipt = runtime
            .dispatch_action("items.update", &json!({"id": 7}), 1735999000)
            .expect("the durable submit");
        assert_eq!(receipt.producer, "ext-host");
        assert_eq!(receipt.job_id, "action.items.update");
        let submitted = recorder.submitted();
        assert_eq!(
            submitted,
            vec![("items.update".to_string(), json!({"id": 7}), 1735999000)],
            "exactly one sealed-envelope submission"
        );
        drop(runtime);
        // Unbound = typed loud LaneUnavailable (the durable posture).
        let fixture2 = Fixture::new("unbound");
        let runtime2 = boot(&fixture2, ENTRY_KEEP, None, None, None).await.expect("boot2");
        let error = runtime2
            .dispatch_action("items.update", &json!({}), 0)
            .expect_err("unbound is loud");
        assert!(
            matches!(error, ActionDispatchError::LaneUnavailable { ref event } if event == "items.update"),
            "typed: {error:?}"
        );
    });
}
