//! The ops:bridge allow-list battery — the 17-op registry, the typed
//! payloads, and the fixed gate order, pinned at the integration boundary
//! (the module's own unit tests stay inside `bridge.rs`; this file is the
//! drift detector between the bridge table, the flows registry, and the
//! policy loader).
//!
//! Doctrine rows pinned here (W2 brief):
//! * The allow-list is EXACTLY the 17 registry operation ids the flows
//!   engine exposes (`directus_flows::ops::FORK_OPERATION_TYPES` — ONE
//!   authority; the bridge mirrors nothing).
//! * Every op owns exactly one typed-payload spec row (table↔registry
//!   consistency; drift is a loud refusal, never a pass-through).
//! * The gate order is FIXED: registry allow-list → capability grant +
//!   per-op rows → typed payloads (unknown ids refuse as `UnknownOp` even
//!   on a completely deny-all set).
//! * End-to-end: a policy FILE parse produces the extension's
//!   [`CapabilitySet`], and the bridge refuses everything the policy did
//!   not grant — no grant, no hop.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use directus_ext_host::bridge::{
    BridgeError, BridgeRequest, FLOW_OP_IDS, OP_PAYLOAD_SPECS, OpsBridge,
};
use directus_ext_host::capability::{Capability, CapabilitySet, GrantState};
use directus_ext_host::policy_file::PolicyFile;
use directus_flows::ops::FORK_OPERATION_TYPES;

/// A grant subset around `ops:bridge` (rows over the given op ids).
fn bridge_set(ops: &[&str]) -> OpsBridge {
    let rows: BTreeSet<String> = ops.iter().map(|op| op.to_string()).collect();
    let mut builder = CapabilitySet::builder();
    builder = builder.grant(Capability::OpsBridge, GrantState::Allow);
    if !rows.is_empty() {
        builder = builder.bridge_refinement(rows);
    }
    // Recommendation D presence gates: sleep conjoins time, trigger
    // needs target rows — the payload-shape rows below carry them.
    builder = builder
        .grant(Capability::Time, GrantState::Allow)
        .bridge_subscopes(directus_ext_host::capability::BridgeSubScopes {
            trigger_flows: BTreeSet::from(["f".to_string()]),
            ..Default::default()
        });
    OpsBridge::new(builder.build())
}

/// A request helper (the op/options/data triple the sandbox submits).
fn request<'a>(op: &'a str, options: &'a Value, data: &'a Value) -> BridgeRequest<'a> {
    BridgeRequest { op, options, data }
}

#[test]
fn the_allow_list_is_exactly_the_flows_registry() {
    // ONE authority: the bridge const IS the flows table (by construction
    // a reference to it); the pin keeps the alias honest.
    assert_eq!(FLOW_OP_IDS.len(), 17, "the registry has exactly 17 ops");
    for op in FLOW_OP_IDS {
        assert!(
            FORK_OPERATION_TYPES.contains(op),
            "registry member {op:?} rides the flows table"
        );
        assert!(
            !op.is_empty() && op.chars().all(|c| c.is_ascii_lowercase() || c == '-'),
            "registry ids are fork-spelled lowercase ids: {op:?}"
        );
    }
    let unique: BTreeSet<&str> = FLOW_OP_IDS.iter().copied().collect();
    assert_eq!(unique.len(), 17, "no duplicate ids in the bridge table");

    // The typed-payload table covers EXACTLY the registry — one row per op.
    let specs = OpsBridge::payload_specs();
    assert_eq!(specs.len(), 17, "one payload spec per registry op");
    for op in FLOW_OP_IDS {
        let spec = specs
            .get(op)
            .unwrap_or_else(|| panic!("missing spec row for {op:?}"));
        assert!(!spec.required.is_empty(), "{op:?} carries required fields");
        for row in spec.required.iter().chain(spec.optional.iter()) {
            assert!(!row.field.is_empty(), "{op:?} field names are non-empty");
            assert!(!row.cite.is_empty(), "{op:?} fields cite the fork oracle");
        }
        let mut fields: BTreeSet<&str> = spec.required.iter().map(|row| row.field).collect();
        let optional_count = fields.len();
        fields.extend(spec.optional.iter().map(|row| row.field));
        assert_eq!(
            fields.len(),
            optional_count + spec.optional.len(),
            "no duplicate field rows within {op:?}"
        );
        assert!(
            OP_PAYLOAD_SPECS.iter().filter(|row| row.op == *op).count() == 1,
            "exactly one table row bears {op:?}"
        );
    }
}

#[test]
fn the_gate_order_is_fixed_and_typed() {
    // (1) The registry allow-list runs FIRST — an unknown op refuses as
    // UnknownOp even on a completely deny-all set.
    let deny_all = OpsBridge::new(CapabilitySet::deny_all());
    let options = json!({"message": "x"});
    let data = json!({});
    assert!(matches!(
        deny_all.approve(request("made-up-op", &options, &data)),
        Err(BridgeError::UnknownOp { op }) if op == "made-up-op"
    ));
    // (2) The capability layer SECOND — a known op on a deny-all set
    // refuses as NotGranted (never as a payload error).
    assert!(matches!(
        deny_all.approve(request("log", &options, &data)),
        Err(BridgeError::NotGranted { .. })
    ));
    // (3) The typed payload THIRD — a granted row with a malformed payload
    // refuses as PayloadInvalid (the grant never short-circuits the shape;
    // `transform.json` is string|object per the fork declaration).
    let granted = bridge_set(&["log", "transform"]);
    assert!(matches!(
        granted.approve(request("transform", &json!({"json": 7}), &data)),
        Err(BridgeError::PayloadInvalid { .. })
    ));
}

#[test]
fn the_typed_payload_table_is_fail_closed() {
    let granted_log = bridge_set(&["log"]);
    let data = json!({});

    // Required + class + the extra-field refusal (the fork passes unknown
    // fields through; the bridge is DELIBERATELY stricter — documented W2
    // divergence, the permission posture).
    let ok = granted_log
        .approve(request("log", &json!({"message": "bridge"}), &data))
        .expect("log {message} passes");
    assert_eq!(ok.op, "log");
    assert_eq!(ok.options, json!({"message": "bridge"}));
    assert_eq!(ok.data, json!({}));

    let missing = granted_log
        .approve(request("log", &json!({}), &data))
        .expect_err("no options");
    assert!(
        matches!(&missing, BridgeError::PayloadInvalid { reason, .. } if reason.contains("missing required")),
        "loud, field-precise: {missing}"
    );

    let undeclared = granted_log
        .approve(request(
            "log",
            &json!({"message": "x", "sneaky": true}),
            &data,
        ))
        .expect_err("unknown field");
    assert!(
        // Merge reconciliation: failopen round one renamed the refusal
        // to "unknown field" (harden6b updated this assertion to match);
        // round two (b58509f) restored "not declared" in bridge.rs, so
        // the assertion follows the merged code wording.
        matches!(&undeclared, BridgeError::PayloadInvalid { reason, .. } if reason.contains("not declared")),
        "allow-listed fields only: {undeclared}"
    );

    // The per-op rows refuse ops the policy did not name — even registry
    // members (a grant without scope rows scopes nothing: fail closed).
    assert!(matches!(
        granted_log.approve(request("transform", &json!({"json": "{}"}), &data)),
        Err(BridgeError::NotGranted { .. })
    ));

    // A bare allow (no op rows) refuses every op (the empty-row posture).
    let bare = bridge_set(&[]);
    assert!(matches!(
        bare.approve(request("log", &json!({"message": "x"}), &data)),
        Err(BridgeError::NotGranted { .. })
    ));
}

#[test]
fn the_payload_shapes_match_the_fork_declarations() {
    // Per-op spot pins: the classes the fork's `type Options` declares
    // (each oracle-cited in the table itself; the fork's acceptance shapes
    // are what the bridge validates).
    let sleep = bridge_set(&["sleep"]);
    assert!(
        sleep
            .approve(request("sleep", &json!({"milliseconds": 100}), &json!({})))
            .is_ok(),
        "milliseconds is string|number"
    );
    assert!(
        sleep
            .approve(request(
                "sleep",
                &json!({"milliseconds": "$MS"}),
                &json!({})
            ))
            .is_ok(),
        "the fork accepts templatized stringed values"
    );
    let condition = bridge_set(&["condition"]);
    assert!(
        condition
            .approve(request("condition", &json!({}), &json!({})))
            .is_err(),
        "condition.filter is required"
    );
    assert!(
        condition
            .approve(request(
                "condition",
                &json!({"filter": "no-object"}),
                &json!({})
            ))
            .is_err(),
        "filter must be an object"
    );
    let trigger = bridge_set(&["trigger"]);
    assert!(
        trigger
            .approve(request(
                "trigger",
                &json!({"flow": "f", "payload": "x"}),
                &json!({})
            ))
            .is_ok(),
        "payload is string|object[]|null per the fork declaration"
    );
    let transform = bridge_set(&["transform"]);
    assert!(
        transform
            .approve(request(
                "transform",
                &json!({"json": {"inline": true}}),
                &json!({})
            ))
            .is_ok(),
        "transform.json is string|object"
    );
}

/// End-to-end: policy FILE → extension set → bridge hop, and everything
/// the policy did not grant stays refused (no grant, no hop).
#[test]
fn the_policy_file_feeds_the_bridge_and_the_bridge_refuses_the_rest() {
    let policy = PolicyFile::parse(
        "schema = \"ext-host.policy.v1\"\n\
         [extension.acme-hook.capabilities]\n\
         \"ops:bridge\" = { grant = \"allow\", ops = [\"log\", \"transform\"] }\n",
    )
    .expect("the policy parses");
    let granted = OpsBridge::new(policy.capability_set(Some("acme-hook")));
    assert!(
        granted
            .approve(request(
                "log",
                &json!({"message": "via policy"}),
                &json!({})
            ))
            .is_ok()
    );
    assert!(matches!(
        granted.approve(request(
            "mail",
            &json!({"to": "a", "type": "t", "subject": "s"}),
            &json!({})
        )),
        Err(BridgeError::NotGranted { .. })
    ));

    // An extension the file does not name: the defaults view — with no
    // defaults row, deny-all: every op refuses.
    let ghost = OpsBridge::new(policy.capability_set(Some("ghost-ext")));
    assert!(matches!(
        ghost.approve(request("log", &json!({"message": "x"}), &json!({}))),
        Err(BridgeError::NotGranted { .. })
    ));
}
