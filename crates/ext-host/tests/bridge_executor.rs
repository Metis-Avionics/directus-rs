//! The flows-engine bridge adapter battery (W4): the
//! [`BoundBridgeExecutor`] binds the ops:bridge to the REAL flows engine
//! (`directus_flows`'s fork-parity 17-op registry). Rows:
//!
//! * the REAL executor executes — `exec` computes for real through
//!   rquickjs (doctrine Q7=B), fork-default registry;
//! * the fork's options templating rides the ENGINE's dispatch
//!   (flows.ts:590): bridge-validated raw options template against the
//!   call's keyed data before the op runs;
//! * the `$env` context rides the injected [`OperationContext`]
//!   (the fork's FLOWS_ENV_ALLOW_LIST pick);
//! * valved op rows refuse at the bridge gate (recommendation D);
//! * the W2 gates re-assert at the ENGINE boundary — default-DENY,
//!   undeclared op rows, payload shape (the both-sides check);
//! * chain rejects surface their bytes loud; `unknown` is a loud registry
//!   drift; keyed data must be an object;
//! * the trait object rides the engine slot shape (`Arc<dyn BridgeExecutor>`).

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Value, json};

use directus_ext_host::bound_executor::{BoundBridgeError, BoundBridgeExecutor};
use directus_ext_host::bridge::{BridgeError, BridgeExecutor};
use directus_ext_host::capability::{Capability, CapabilitySet, GrantState};
use directus_ext_host::policy_file::PolicyFile;
use directus_flows::engine::{FlowEngine, KeyedData, OpStatus, OperationContext, OperationOutcome};

fn current_thread() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
}

fn granted(ops: &[&str]) -> CapabilitySet {
    let rows: BTreeSet<String> = ops.iter().map(|op| (*op).to_string()).collect();
    CapabilitySet::builder()
        .grant(Capability::OpsBridge, GrantState::Allow)
        .bridge_refinement(rows)
        .build()
}

/// A fully-approved call straight from the pure gate (the battery's
/// admission helper — the engine-side re-assert is exercised separately).
fn approved(
    op: &str,
    options: Value,
    data: Value,
) -> directus_ext_host::bridge::ApprovedBridgeCall {
    directus_ext_host::bridge::ApprovedBridgeCall {
        op: op.to_string(),
        options,
        data,
    }
}

/// A controllable engine stub for the outcome-mapping rows (the REAL
/// engine rows run `BuiltinFlowEngine::fork_default` below).
struct StubEngine {
    status: OpStatus,
    data: Value,
    error: Option<directus_core::error::DirectusError>,
}

impl StubEngine {
    fn status(status: OpStatus, data: Value) -> Self {
        Self {
            status,
            data,
            error: None,
        }
    }
}

#[async_trait]
impl FlowEngine for StubEngine {
    async fn execute_operation(
        &self,
        _op_type: &str,
        _payload: &KeyedData,
        _context: &OperationContext,
    ) -> Result<OperationOutcome, directus_core::error::DirectusError> {
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        Ok(OperationOutcome {
            status: self.status,
            data: self.data.clone(),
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

#[test]
fn the_adapter_executes_the_real_exec_op_end_to_end() {
    current_thread().block_on(async move {
        // The REAL fork-default 17-op registry: exec resolves its return
        // value through the adapter, the W2 gates passed on both sides.
        let executor = BoundBridgeExecutor::fork_default(granted(&["exec"]));
        let outcome = executor
            .execute_call(approved(
                "exec",
                json!({"code": "module.exports = () => 1 + 2"}),
                json!({}),
            ))
            .await
            .expect("the real engine executes exec");
        assert_eq!(outcome, json!(3), "the op's own result rides out");
    });
}

#[test]
fn the_policy_file_pipeline_feeds_the_adapter() {
    current_thread().block_on(async move {
        // The production pipeline: the fail-closed policy-text parse → the
        // capability set → the adapter (the engine default view).
        let policy = PolicyFile::parse(concat!(
            "schema = \"ext-host.policy.v1\"\n",
            "\n[extension.bridger.capabilities]\n",
            "\"ops:bridge\" = { grant = \"allow\", ops = [\"exec\"] }\n"
        ))
        .expect("the composed policy parses");
        let capabilities = policy.capability_set(Some("bridger"));
        let executor = BoundBridgeExecutor::fork_default(capabilities);
        let outcome = executor
            .execute_call(approved(
                "exec",
                json!({"code": "module.exports = () => 40 + 2"}),
                json!({}),
            ))
            .await
            .expect("the granted op executes through the adapter");
        assert_eq!(outcome, json!(42));
    });
}

#[test]
fn the_engine_templates_options_against_the_keyed_data() {
    current_thread().block_on(async move {
        // The fork's flows.ts:590: options template BEFORE dispatch — the
        // bridge validated the RAW shape; the engine resolved the tag.
        let executor = BoundBridgeExecutor::fork_default(granted(&["exec"]));
        let outcome = executor
            .execute_call(approved(
                "exec",
                json!({"code": "module.exports = () => {{ $trigger.n }} + 2"}),
                json!({"n": 40}),
            ))
            .await
            .expect("the templated script executes");
        assert_eq!(outcome, json!(42), "the fork's templating rode the engine");
    });
}

#[test]
fn the_context_env_pick_executes_though_the_bridge() {
    current_thread().block_on(async move {
        // The fork's FLOWS_ENV_ALLOW_LIST pick rides $env
        // (flows.ts:93, exec.ts:26): the injected context surfaces it
        // only through an explicit env:read grant + key row (dogfood
        // 2026-12-18 — ops:bridge alone must not seed env).
        let capabilities = CapabilitySet::builder()
            .grant(Capability::OpsBridge, GrantState::Allow)
            .bridge_refinement(BTreeSet::from(["exec".to_string()]))
            .grant(Capability::EnvRead, GrantState::Allow)
            .env_refinement(BTreeSet::from(["K".to_string()]))
            .build();
        let executor = BoundBridgeExecutor::new(
            Arc::new(directus_flows::engine::BuiltinFlowEngine::fork_default()),
            capabilities,
            OperationContext {
                env: json!({"K": "v"}),
                accountability: None,
                // Main-line flows gained the per-flow id (mail limiter
                // bucket); a bridge call is not a flow run — None.
                flow_id: None,
            },
        );
        let outcome = executor
            .execute_call(approved(
                "exec",
                json!({"code": "module.exports = () => process.env.K"}),
                json!({}),
            ))
            .await
            .expect("the env pick rides the keyed data");
        assert_eq!(outcome, json!("v"));
    });
}

#[test]
fn unported_ops_refuse_at_the_bridge_gate() {
    current_thread().block_on(async move {
        // Recommendation D: item-create is valved (fork-known-but-
        // unported); a bridge row for it refuses at the gate — it
        // never reaches the flows valve, so the grant cannot silently
        // go live at port time.
        let executor = BoundBridgeExecutor::fork_default(granted(&["item-create"]));
        let error = executor
            .execute_call(approved(
                "item-create",
                json!({"collection": "posts", "emitEvents": true, "permissions": "$full"}),
                json!({}),
            ))
            .await
            .expect_err("valved rows refuse at the gate");
        assert!(
            matches!(
                error,
                BoundBridgeError::Refused(BridgeError::NotGranted { .. })
            ),
            "typed: {error:?}"
        );
        assert!(error.to_string().contains("valved"), "loud: {error}");
    });
}

#[test]
fn the_engine_boundary_reasserts_the_default_deny() {
    current_thread().block_on(async move {
        // The both-sides check: a deny-all view refuses at the ADAPTER
        // even for a call that (hypothetically) skipped the sandbox op's
        // gate — the engine side NEVER executes unapproved calls.
        let executor = BoundBridgeExecutor::fork_default(CapabilitySet::deny_all());
        let error = executor
            .execute_call(approved("transform", json!({"json": "{}"}), json!({})))
            .await
            .expect_err("default-DENY at the engine boundary");
        assert!(
            matches!(
                error,
                BoundBridgeError::Refused(BridgeError::NotGranted { .. })
            ),
            "typed: {error:?}"
        );
        assert!(error.to_string().contains("default-DENY"), "loud: {error}");
    });
}

#[test]
fn the_engine_boundary_reasserts_the_per_op_rows() {
    current_thread().block_on(async move {
        let executor = BoundBridgeExecutor::fork_default(granted(&["transform"]));
        let error = executor
            .execute_call(approved("log", json!({"message": "hi"}), json!({})))
            .await
            .expect_err("log is not in the bound rows");
        assert!(
            matches!(
                error,
                BoundBridgeError::Refused(BridgeError::NotGranted { .. })
            ),
            "typed: {error:?}"
        );
        assert!(
            error.to_string().contains("not in the bridge op rows"),
            "loud: {error}"
        );
    });
}

#[test]
fn the_engine_boundary_reasserts_the_payload_gate() {
    current_thread().block_on(async move {
        let executor = BoundBridgeExecutor::fork_default(granted(&["exec"]));
        let error = executor
            .execute_call(approved("exec", json!({"code": 7}), json!({})))
            .await
            .expect_err("the payload class re-asserts");
        assert!(
            matches!(
                error,
                BoundBridgeError::Refused(BridgeError::PayloadInvalid { .. })
            ),
            "typed: {error:?}"
        );
        assert!(
            error.to_string().contains("must be string"),
            "loud: {error}"
        );
    });
}

#[test]
fn non_object_keyed_data_refuses_before_the_engine() {
    current_thread().block_on(async move {
        let executor = BoundBridgeExecutor::new(
            Arc::new(StubEngine::status(OpStatus::Resolve, json!(null))),
            granted(&["transform"]),
            OperationContext::default(),
        );
        let error = executor
            .execute_call(approved("transform", json!({"json": "{}"}), json!(7)))
            .await
            .expect_err("the keyed-data shape gate");
        assert_eq!(
            error,
            BoundBridgeError::KeyedDataNotObject { kind: "number" },
            "typed with the loud kind: {error}"
        );
    });
}

#[test]
fn reject_outcomes_surface_the_bytes_loud() {
    current_thread().block_on(async move {
        let executor = BoundBridgeExecutor::new(
            Arc::new(StubEngine::status(
                OpStatus::Reject,
                json!({"TypeError": "the thrown bytes"}),
            )),
            granted(&["log"]),
            OperationContext::default(),
        );
        let error = executor
            .execute_call(approved("log", json!({"message": "x"}), json!({})))
            .await
            .expect_err("a reject has no successor on the bridge");
        assert!(
            matches!(error, BoundBridgeError::Rejected { ref value, .. }
                if value.contains("the thrown bytes")),
            "the reject bytes surface: {error:?}"
        );
        assert!(error.to_string().contains("rejected"), "loud: {error}");
    });
}

#[test]
fn unknown_dispatch_is_a_loud_registry_drift() {
    current_thread().block_on(async move {
        // The pure gate's allow-list IS the flows registry; a stub engine
        // that dispatches unknown against an allow-listed op is the drift
        // the adapter refuses loudly (boot bug, never a null success).
        let executor = BoundBridgeExecutor::new(
            Arc::new(StubEngine::status(OpStatus::Unknown, json!(null))),
            granted(&["log"]),
            OperationContext::default(),
        );
        let error = executor
            .execute_call(approved("log", json!({"message": "x"}), json!({})))
            .await
            .expect_err("drift is loud");
        assert!(
            matches!(error, BoundBridgeError::RegistryDrift { ref op } if op == "log"),
            "typed: {error:?}"
        );
        assert!(
            error.to_string().contains("registry drift"),
            "loud: {error}"
        );
    });
}

#[test]
fn the_engine_error_rides_loud_for_non_valve_faults() {
    current_thread().block_on(async move {
        let executor = BoundBridgeExecutor::new(
            Arc::new(StubEngine {
                status: OpStatus::Resolve,
                data: json!(null),
                error: Some(directus_core::error::DirectusError::Forbidden {
                    reason: Some("the engine fault".to_string()),
                }),
            }),
            granted(&["log"]),
            OperationContext::default(),
        );
        let error = executor
            .execute_call(approved("log", json!({"message": "x"}), json!({})))
            .await
            .expect_err("the engine error rides");
        assert!(
            matches!(error, BoundBridgeError::Engine { ref reason, .. } if reason.contains("the engine fault"))
                || error
                    .to_string()
                    .contains("the engine fault"),
            "typed with the engine reason: {error:?}"
        );
    });
}

#[test]
fn the_trait_object_rides_the_engine_slot_shape() {
    current_thread().block_on(async move {
        // The production wiring: `Arc<dyn BridgeExecutor>` — what
        // HostRuntime::new's `bridge` slot carries — executes through the
        // trait (the string-form failure wraps the typed message).
        let executor: Arc<dyn BridgeExecutor> =
            Arc::new(BoundBridgeExecutor::fork_default(granted(&["exec"])));
        let outcome = executor
            .execute_bridge(approved(
                "exec",
                json!({"code": "module.exports = () => 2 * 21"}),
                json!({}),
            ))
            .await
            .expect("the trait object executes");
        assert_eq!(outcome, json!(42));

        // Recommendation D: `item-create` is valved; the trait form
        // carries the gate refusal loud.
        let valve: Arc<dyn BridgeExecutor> =
            Arc::new(BoundBridgeExecutor::fork_default(granted(&["item-create"])));
        let failure = valve
            .execute_bridge(approved(
                "item-create",
                json!({"collection": "posts", "emitEvents": true, "permissions": "$full"}),
                json!({}),
            ))
            .await
            .expect_err("the gate refusal's string form is loud");
        assert!(
            failure.contains("valved"),
            "the JS error text carries the refusal: {failure}"
        );
    });
}

#[test]
fn the_debug_shape_names_the_real_engine() {
    // The binding prints the REAL engine posture (no second engine ships).
    let executor = BoundBridgeExecutor::fork_default(CapabilitySet::deny_all());
    let rendered = format!("{executor:?}");
    assert!(rendered.contains("directus_flows"), "loud: {rendered}");
    assert!(
        !rendered.contains("V8"),
        "the adapter is not an engine build"
    );
}
