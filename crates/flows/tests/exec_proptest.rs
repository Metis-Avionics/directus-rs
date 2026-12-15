//! Proptest battery: arbitrary JSON payloads round-trip the JS boundary
//! (in as the fork's `$0.data`, out as resolve data), and oversized scripts
//! always reject pre-engine. The trust boundary of exec IS the data
//! boundary — the fork's sieveFunctions/serializeErrors step is a structural
//! no-op for a typed JSON chain, so payload fidelity is the contract.

use proptest::prelude::*;
use serde_json::{Value, json};

fn arbitrary_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        // JSON-safe exact integers (|n| ≤ 2^53 — exact f64 round-trip).
        (-9007199254740992i64..=9007199254740992i64).prop_map(|n| json!(n)),
        any::<f64>()
            // Canonical JSON domain: integral doubles ARE integers (JS
            // stringify renders them integer-form, and the boundary
            // normalize matches — the integer leaf covers them); -0.0
            // normalizes to 0 (fork wire-parity).
            .prop_filter("frac+finite", |f| f.is_finite() && f.fract() != 0.0)
            .prop_map(|f| json!(f)),
        ".*".prop_map(Value::String),
    ];

    leaf.prop_recursive(
        3, // levels
        8, // nodes per level
        4, // items per collection
        |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
                prop::collection::hash_map("[a-z]{1,4}", inner, 0..4)
                    .prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        },
    )
}

fn engine() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_time()
        .build()
        .expect("tokio runtime")
}

fn sink() -> std::sync::Arc<dyn directus_flows::exec::LogSink> {
    std::sync::Arc::new(directus_flows::exec::TracingLogSink)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Arbitrary payloads survive the boundary untouched (echo via $trigger).
    #[test]
    fn payloads_round_trip_the_boundary(payload in arbitrary_json()) {
        let payload = payload.clone();
        let outcome = engine().block_on(async {
            directus_flows::exec::execute(
                "module.exports = function(data) { return data.$trigger.payload; };",
                json!({ "$trigger": { "payload": payload.clone() } }),
                directus_flows::exec::ExecLimits::default(),
                sink(),
            )
            .await
        });
        match outcome {
            directus_flows::exec::ExecOutcome::Resolve(returned) => {
                prop_assert_eq!(returned, payload);
            }
            // Only the two typed guards may reject, and never for the
            // generated depth-3 payloads.
            directus_flows::exec::ExecOutcome::Reject(fault) => {
                prop_assert!(
                    matches!(
                        fault,
                        directus_flows::error::ExecFault::MarshalDepth
                            | directus_flows::error::ExecFault::ResultNotSerializable { .. }
                    ),
                    "arbitrary JSON payload failed with {fault:?}"
                );
            }
        }
    }

    /// Scripts over the cap always reject pre-engine (ours-only guard);
    /// scripts under the cap never hit the size guard. The cap rides the
    /// named-cap constructor, so the battery stays cheap (no 1 MiB parses).
    #[test]
    fn script_size_guard_is_pure(
        size in 0usize..640usize,
        filler in "[a-z]{4}",
    ) {
        let cap = 256usize;
        let limits = directus_flows::exec::ExecLimits::default().with_script_size(cap);
        let mut code = filler.repeat(size / filler.len().max(1) + 1);
        code.truncate(size);
        let outcome = engine().block_on(async {
            directus_flows::exec::execute(
                code.clone(),
                json!({}),
                limits,
                sink(),
            )
            .await
        });
        if code.len() > cap {
            prop_assert!(
                matches!(
                    outcome,
                    directus_flows::exec::ExecOutcome::Reject(
                        directus_flows::error::ExecFault::ScriptTooLarge { .. }
                    )
                ),
                "oversized scripts reject with ScriptTooLarge"
            );
        } else {
            prop_assert!(
                !matches!(
                    outcome,
                    directus_flows::exec::ExecOutcome::Reject(
                        directus_flows::error::ExecFault::ScriptTooLarge { .. }
                    )
                ),
                "under-cap scripts never hit the size guard"
            );
        }
    }
}
