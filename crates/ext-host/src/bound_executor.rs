//! The flows-engine bridge adapter (W4): [`BoundBridgeExecutor`] binds the
//! ops:bridge's approved calls to the REAL flows engine
//! (`directus_flows::engine::FlowEngine` — the fork-parity 17-op registry,
//! `exec` real, the other ids loud fork-known valves), riding the typed
//! seam `ApprovedBridgeCall`.
//!
//! The W2 posture CARRIES THROUGH — **the default-DENY capability set gates
//! every call on BOTH sides**: the sandbox op re-gates W2-first (the pure
//! gate, `engine.rs::op_bridge_call`), and the adapter re-asserts the SAME
//! three gates (registry → grant + per-op rows → payload) at the engine
//! boundary before any execution. Deterministic and identical on both
//! sides: `approve` is a total pure function, so a second, independently
//! reachable path cannot smuggle an unapproved call into execution.
//!
//! Execution semantics ride the fork's dispatch (flows.ts:555-635 as
//! ported in `directus_flows::engine`):
//! * `options` are TEMPLATED against the keyed data by the engine
//!   (flows.ts:590) — the bridge validated the raw shape; templating is
//!   the engine's, not the bridge's;
//! * `data` seeds the keyed data (`$trigger`/`$last`/`$accountability`/
//!   `$env`, flows.ts:460-465); the fork's `$env` pick is the injected
//!   [`OperationContext::env`] (the caller's allow-listed scope);
//! * a successful op resolves [`crate::bridge::BridgeExecutor`] with the op's own
//!   result (`data: result ?? null`, flows.ts:612);
//! * a chain `reject` is surfaced LOUD (the reject bytes in the failure
//!   text) — a single-op bridge call has no `op.reject` successor to route
//!   into, so the failure cannot be silently swallowed;
//! * fork-known-but-unported ops surface the migration valve
//!   (`DirectusError::NotImplemented`, AGENTS §5) loud — the rung ladder
//!   routes them to the next rung, never a fake chain outcome.

use std::fmt;
use std::sync::Arc;

use serde_json::Value;

use directus_flows::engine::{FlowEngine, OperationContext, seed_keyed_data};

use crate::bridge::{ApprovedBridgeCall, BridgeError, BridgeExecutor, BridgeRequest, OpsBridge};
use crate::capability::CapabilitySet;

/// The adapter's typed, loud failures (the trait carries the string form;
/// the battery pins the variants — never a bare text match for the typed
/// classes).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BoundBridgeError {
    /// The both-sides capability/allow-list/payload re-assert refused the
    /// call (the W2 gate order, re-run at the engine boundary).
    #[error(transparent)]
    Refused(#[from] BridgeError),
    /// The keyed-data payload is not a JSON object (the flows engine's
    /// keyed data is an object map — fork flows.ts:59-62).
    #[error("keyed data must be a JSON object for the flows engine; got {kind}")]
    KeyedDataNotObject {
        /// The JSON kind that arrived.
        kind: &'static str,
    },
    /// A fork-known-but-unported op: the flows valve rode OUT of the
    /// engine (`DirectusError::NotImplemented`, the rung-ladder valve).
    #[error(
        "NotImplemented (flows valve): op \"{op}\" is not natively ported — the rung ladder routes this to the next rung"
    )]
    Valve {
        /// The op that surfaced the valve.
        op: String,
    },
    /// A directus_core error of another class, surfaced loud.
    #[error("flows engine error for op \"{op}\": {reason}")]
    Engine {
        /// The op that failed.
        op: String,
        /// The engine's reason.
        reason: String,
    },
    /// The engine dispatched `unknown` for an allow-listed op id — the
    /// registries drifted (boot bug; the pure gate's allow-list is the
    /// flows registry ITSELF, so this arms only against a mis-bound
    /// engine). Loud, never a null success.
    #[error(
        "registry drift: op \"{op}\" passed the ops:bridge allow-list (the flows registry) but the bound engine dispatched unknown"
    )]
    RegistryDrift {
        /// The op the engine failed to resolve.
        op: String,
    },
    /// The op's chain outcome is `reject`: the reject bytes surface in the
    /// failure (the fork's `to_reject_value` payload, flows.ts:627-634).
    #[error("op \"{op}\" rejected: {value}")]
    Rejected {
        /// The op that rejected.
        op: String,
        /// The reject payload (compact JSON).
        value: String,
    },
}

impl BoundBridgeError {
    /// The compact JSON rendering for failure texts (deterministic).
    fn compact(value: &Value) -> String {
        match value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        }
    }
}

/// The flows-engine bridge adapter: one bound engine + the extension's
/// capability view + the injected [`OperationContext`] (the fork's `$env`
/// pick + accountability). Debug-printable; the engine is the REAL
/// `directus_flows` executor (no second engine lives in ext-host).
#[derive(Clone)]
pub struct BoundBridgeExecutor {
    engine: Arc<dyn FlowEngine>,
    capabilities: CapabilitySet,
    context: OperationContext,
    /// The fork-parity sandbox scope, when the binder supplies it
    /// (recommendation D: bridge `log` conjoins the parity log scope
    /// when bound; unbound, the bridge op row itself is the log grant
    /// — the api rung must bind it, recorded in POLICY_SPEC).
    sandbox_scope: Option<crate::scope::SandboxScope>,
}

impl fmt::Debug for BoundBridgeExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundBridgeExecutor")
            .field("engine", &"directus_flows engine (dyn FlowEngine)")
            .field("capabilities", &"capability set (default-DENY view)")
            .field("context", &"injected OperationContext")
            .finish()
    }
}

impl BoundBridgeExecutor {
    /// Bind over a REAL flows engine + the extension's capability set
    /// (default-DENY view, W2) + the injected operation context.
    pub fn new(
        engine: Arc<dyn FlowEngine>,
        capabilities: CapabilitySet,
        context: OperationContext,
    ) -> Self {
        Self {
            engine,
            capabilities,
            context,
            sandbox_scope: None,
        }
    }

    /// Bind the fork-parity sandbox scope (log conjunction,
    /// recommendation D).
    pub fn with_sandbox_scope(mut self, scope: crate::scope::SandboxScope) -> Self {
        self.sandbox_scope = Some(scope);
        self
    }

    /// The fork-default binding: [`directus_flows::engine::BuiltinFlowEngine::fork_default`]
    /// (the 17-op registry, exec real on rquickjs, fork-default exec
    /// limits + tracing log sink) + the given capability set + an empty
    /// context.
    pub fn fork_default(capabilities: CapabilitySet) -> Self {
        Self::new(
            Arc::new(directus_flows::engine::BuiltinFlowEngine::fork_default()),
            capabilities,
            OperationContext::default(),
        )
    }

    /// The typed execution half: the both-sides re-assert, the keyed-data
    /// shape gate, then the REAL engine dispatch (valves ride loud).
    ///
    /// # Errors
    /// [`BoundBridgeError`] — typed, loud; every variant names the op.
    pub async fn execute_call(&self, call: ApprovedBridgeCall) -> Result<Value, BoundBridgeError> {
        // (1) The BOTH-SIDES re-assert: the pure W2 gate (17-op registry
        // allow-list → capability grant + per-op rows → typed payload)
        // runs AGAIN at the engine boundary. Deterministic: identical
        // input, identical outcome — a call that crossed here without the
        // op-level gate is refused identically (default-DENY gates every
        // call, W2).
        let reasserted = OpsBridge::new(self.capabilities.clone())
            .approve(BridgeRequest {
                op: &call.op,
                options: &call.options,
                data: &call.data,
            })
            .map_err(BoundBridgeError::from)?;

        // (2) The keyed-data shape: the engine's keyed data is a JSON
        // object map (fork flows.ts:59-62) — anything else refuses before
        // the engine sees a byte (fail closed, loud kind).
        let Value::Object(keyed_payload) = reasserted.data.clone() else {
            return Err(BoundBridgeError::KeyedDataNotObject {
                kind: crate::bridge::kind_of(&reasserted.data),
            });
        };

        // (3) Capability composition (dogfood 2026-12-18): the injected
        // context's `$env` is filtered through THIS extension's
        // `env:read` grant + key rows before seeding — an ops:bridge
        // grant for a harmless op (transform/exec templating
        // `{{ $env.KEY }}`) must not become an env read the capability
        // plane never granted. No env grant = empty `$env`.
        let mut context = self.context.clone();
        context.env = self.capabilities.filter_env(&context.env);

        // (4) The REAL dispatch: seed the keyed data ($trigger/$last/
        // $accountability/$env — the fork's flows.ts:460-465, the call's
        // data riding $trigger/$last), let the engine template the
        // options against it (flows.ts:590), execute.
        let keyed = seed_keyed_data(Value::Object(keyed_payload), &context);

        // (5) Effect sub-scopes (recommendation D, Leo 2026-12-18):
        // every effectful op is bounded by rows, checked against the
        // TEMPLATED options (the same deterministic templating the
        // engine is about to run), so `{{ $trigger.url }}` cannot
        // smuggle an out-of-scope destination past a raw-shape check.
        // Presence was already asserted at approve time on both sides;
        // this is the destination check proper. Redirect hops: the
        // transport contract must re-assert `check_network_fetch` per
        // hop (no transport is bound in-tree yet — recorded closure,
        // POLICY_SPEC §3).
        let refused = |refusal| BoundBridgeError::Refused(BridgeError::NotGranted { refusal });
        match call.op.as_str() {
            "request" | "mail" | "trigger" | "notification" => {
                let templated = directus_flows::options::apply_options_data(
                    &reasserted.options,
                    &Value::Object(keyed.clone()),
                    &[],
                );
                match call.op.as_str() {
                    "request" => {
                        let url = templated
                            .get("url")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        // No GET fallback: an unparseable method is a
                        // refusal, never a silently weaker check.
                        let method = templated
                            .get("method")
                            .and_then(Value::as_str)
                            .and_then(crate::scope::RequestMethod::parse)
                            .ok_or_else(|| {
                                refused(crate::capability::CapabilityRefusal::ScopeViolation {
                                    capability: crate::capability::Capability::NetworkFetch,
                                    detail: format!(
                                        "method {:?} is not one of GET|POST|PATCH|PUT|DELETE",
                                        templated.get("method")
                                    ),
                                })
                            })?;
                        self.capabilities
                            .check_network_fetch(url, method)
                            .map_err(refused)?;
                    }
                    "mail" => self
                        .capabilities
                        .check_bridge_mail(&templated)
                        .map_err(refused)?,
                    "trigger" => self
                        .capabilities
                        .check_bridge_trigger(&templated)
                        .map_err(refused)?,
                    _ => self
                        .capabilities
                        .check_bridge_notification(&templated)
                        .map_err(refused)?,
                }
            }
            // Timer effect conjoins `time` (also presence-checked).
            "sleep" => self.capabilities.check_time().map_err(refused)?,
            // Log conjoins the parity log scope when the binder
            // supplies it.
            "log" => {
                if let Some(scope) = &self.sandbox_scope
                    && !scope.allows_log()
                {
                    return Err(refused(
                        crate::capability::CapabilityRefusal::ScopeViolation {
                            capability: crate::capability::Capability::OpsBridge,
                            detail: "op \"log\" refused: parity log scope not granted".to_string(),
                        },
                    ));
                }
            }
            _ => {}
        }

        let outcome = self
            .engine
            .execute_operation_with_options(&call.op, &reasserted.options, &keyed, &context)
            .await;
        match outcome {
            // The valve rides OUT (AGENTS §5): NotImplemented to the caller.
            Err(valve) => match valve {
                directus_core::error::DirectusError::NotImplemented => {
                    Err(BoundBridgeError::Valve { op: call.op })
                }
                other => Err(BoundBridgeError::Engine {
                    op: call.op,
                    reason: other.to_string(),
                }),
            },
            Ok(outcome) => match outcome.status {
                // flows.ts:612: the op's own result rides OUT.
                directus_flows::engine::OpStatus::Resolve => Ok(outcome.data),
                // A single-op bridge call has NO reject successor: the
                // reject bytes surface loud instead of being swallowed.
                directus_flows::engine::OpStatus::Reject => Err(BoundBridgeError::Rejected {
                    op: call.op,
                    value: BoundBridgeError::compact(&outcome.data),
                }),
                // The pure gate's allow-list IS the flows registry: an
                // unknown dispatch here is boot-bug drift, loudly named.
                directus_flows::engine::OpStatus::Unknown => {
                    Err(BoundBridgeError::RegistryDrift { op: call.op })
                }
            },
        }
    }
}

#[async_trait::async_trait(?Send)]
impl BridgeExecutor for BoundBridgeExecutor {
    /// The trait hand-off: the typed failure's Display (already loud,
    /// op-precise). The V8 op wraps it as
    /// `ops:bridge execution failed: {reason}`.
    async fn execute_bridge(&self, call: ApprovedBridgeCall) -> Result<Value, String> {
        self.execute_call(call)
            .await
            .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use async_trait::async_trait;
    use serde_json::json;

    use super::*;
    use directus_flows::engine::{KeyedData, OpStatus, OperationOutcome};

    /// A controllable engine stub for the outcome-mapping rows (the REAL
    /// engine rows ride [`directus_flows::engine::BuiltinFlowEngine`]).
    struct StubEngine {
        status: OpStatus,
        data: Value,
        error: Option<directus_core::error::DirectusError>,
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

    impl StubEngine {
        fn resolve(data: Value) -> Self {
            Self {
                status: OpStatus::Resolve,
                data,
                error: None,
            }
        }
    }

    fn granted(ops: &[&str]) -> CapabilitySet {
        let rows: BTreeSet<String> = ops.iter().map(|op| (*op).to_string()).collect();
        CapabilitySet::builder()
            .grant(
                crate::capability::Capability::OpsBridge,
                crate::capability::GrantState::Allow,
            )
            .bridge_refinement(rows)
            .build()
    }

    fn call(op: &str, options: Value) -> ApprovedBridgeCall {
        ApprovedBridgeCall {
            op: op.to_string(),
            options,
            data: json!({}),
        }
    }

    fn current_thread() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime")
    }

    #[test]
    fn resolve_outcomes_return_the_ops_own_data() {
        current_thread().block_on(async move {
            let executor = BoundBridgeExecutor::new(
                Arc::new(StubEngine::resolve(json!({"echoed": 1}))),
                granted(&["log"]),
                OperationContext::default(),
            );
            let outcome = executor
                .execute_call(call("log", json!({"message": "hi"})))
                .await;
            assert_eq!(outcome.expect("resolve"), json!({"echoed": 1}));
        });
    }

    #[test]
    fn the_real_fork_default_engine_executes_the_exec_op() {
        current_thread().block_on(async move {
            // The REAL 17-op executor: exec resolves its returned value.
            let executor = BoundBridgeExecutor::fork_default(granted(&["exec"]));
            let outcome = executor
                .execute_call(call(
                    "exec",
                    json!({"code": "module.exports = () => 1 + 2"}),
                ))
                .await;
            assert_eq!(outcome.expect("exec executes for real"), json!(3));
        });
    }

    /// Dogfood 2026-12-18: `$env` seeding rides `env:read`. A transform
    /// grant alone cannot template the injected env out; an env grant
    /// with key rows sees exactly those keys.
    #[test]
    fn bridge_env_seed_rides_the_env_read_grant() {
        current_thread().block_on(async move {
            let context = OperationContext {
                env: json!({"SECRET_KEY": "s3cr3t-value", "LOG_LEVEL": "info"}),
                ..OperationContext::default()
            };
            let probe = || {
                call(
                    "transform",
                    json!({"json": "{\"a\": \"{{ $env.SECRET_KEY }}\", \"b\": \"{{ $env.LOG_LEVEL }}\"}"}),
                )
            };

            let no_env = BoundBridgeExecutor::new(
                Arc::new(directus_flows::engine::BuiltinFlowEngine::fork_default()),
                granted(&["transform"]),
                context.clone(),
            );
            let outcome = no_env.execute_call(probe()).await.expect("transform runs");
            assert!(
                !outcome.to_string().contains("s3cr3t-value"),
                "env leaked without env:read: {outcome}"
            );
            assert!(
                !outcome.to_string().contains("info"),
                "env leaked without env:read: {outcome}"
            );

            let with_env = BoundBridgeExecutor::new(
                Arc::new(directus_flows::engine::BuiltinFlowEngine::fork_default()),
                CapabilitySet::builder()
                    .grant(
                        crate::capability::Capability::OpsBridge,
                        crate::capability::GrantState::Allow,
                    )
                    .bridge_refinement(BTreeSet::from(["transform".to_string()]))
                    .grant(
                        crate::capability::Capability::EnvRead,
                        crate::capability::GrantState::Allow,
                    )
                    .env_refinement(BTreeSet::from(["LOG_LEVEL".to_string()]))
                    .build(),
                context,
            );
            let outcome = with_env.execute_call(probe()).await.expect("transform runs");
            assert!(outcome.to_string().contains("info"), "granted key: {outcome}");
            assert!(
                !outcome.to_string().contains("s3cr3t-value"),
                "ungranted key leaked: {outcome}"
            );
        });
    }

    /// Dogfood 2026-12-18: bridge `request` composes with
    /// `network:fetch`; the per-op row alone grants no egress, and a
    /// templated URL is checked after templating.
    #[test]
    fn bridge_request_rides_network_fetch() {
        current_thread().block_on(async move {
            let executor = BoundBridgeExecutor::fork_default(granted(&["request"]));
            let error = executor
                .execute_call(call(
                    "request",
                    json!({"url": "https://example.com/", "method": "GET", "body": null}),
                ))
                .await
                .expect_err("no network:fetch grant, no egress");
            assert!(
                matches!(
                    error,
                    BoundBridgeError::Refused(BridgeError::NotGranted { .. })
                ),
                "typed: {error:?}"
            );
        });
    }

    #[test]
    fn valved_op_rows_refuse_at_the_gate() {
        current_thread().block_on(async move {
            // Recommendation D: a valved op row refuses at the bridge
            // gate — it never reaches the flows valve, so a grant
            // written today cannot silently go live at port time.
            let executor = BoundBridgeExecutor::fork_default(granted(&["item-create"]));
            let error = executor
                .execute_call(call(
                    "item-create",
                    json!({"collection": "posts", "emitEvents": true, "permissions": "$full"}),
                ))
                .await
                .expect_err("valved rows refuse");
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
    fn the_both_sides_reassert_refuses_ungranted_calls() {
        current_thread().block_on(async move {
            // The adapter's own gate: default-DENY views refuse EVERY
            // call even if the caller never passed through the sandbox op.
            let executor = BoundBridgeExecutor::fork_default(CapabilitySet::deny_all());
            let error = executor
                .execute_call(call("log", json!({"message": "hi"})))
                .await
                .expect_err("default-DENY at the adapter");
            assert!(
                matches!(
                    error,
                    BoundBridgeError::Refused(BridgeError::NotGranted { .. })
                ),
                "the capability layer refused, typed: {error:?}"
            );
            assert!(error.to_string().contains("default-DENY"), "loud: {error}");
        });
    }

    #[test]
    fn the_both_sides_reassert_refuses_undelcared_op_rows() {
        current_thread().block_on(async move {
            let executor = BoundBridgeExecutor::fork_default(granted(&["transform"]));
            let error = executor
                .execute_call(call("exec", json!({"code": "return 1"})))
                .await
                .expect_err("exec is not in the bound op rows");
            assert!(
                matches!(
                    error,
                    BoundBridgeError::Refused(BridgeError::NotGranted { .. })
                ),
                "typed: {error:?}"
            );
        });
    }

    #[test]
    fn non_object_keyed_data_refuses_before_the_engine() {
        current_thread().block_on(async move {
            let executor = BoundBridgeExecutor::new(
                Arc::new(StubEngine::resolve(json!(null))),
                granted(&["transform"]),
                OperationContext::default(),
            );
            let error = executor
                .execute_call(ApprovedBridgeCall {
                    op: "transform".into(),
                    options: json!({"json": "{}"}),
                    data: json!(7),
                })
                .await
                .expect_err("shaped fail");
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
                Arc::new(StubEngine {
                    status: OpStatus::Reject,
                    data: json!({"TypeError": "thrown bytes"}),
                    error: None,
                }),
                granted(&["log"]),
                OperationContext::default(),
            );
            let error = executor
                .execute_call(call("log", json!({"message": "x"})))
                .await
                .expect_err("reject surfaces");
            assert!(
                matches!(error, BoundBridgeError::Rejected { ref value, .. }
                    if value.contains("thrown bytes")),
                "the reject bytes are in the failure: {error:?}"
            );
        });
    }

    #[test]
    fn unknown_dispatch_is_a_loud_registry_drift() {
        current_thread().block_on(async move {
            let executor = BoundBridgeExecutor::new(
                Arc::new(StubEngine {
                    status: OpStatus::Unknown,
                    data: json!(null),
                    error: None,
                }),
                granted(&["log"]),
                OperationContext::default(),
            );
            let error = executor
                .execute_call(call("log", json!({"message": "x"})))
                .await
                .expect_err("drift is loud");
            assert!(
                matches!(error, BoundBridgeError::RegistryDrift { ref op } if op == "log"),
                "typed: {error:?}"
            );
        });
    }
}
