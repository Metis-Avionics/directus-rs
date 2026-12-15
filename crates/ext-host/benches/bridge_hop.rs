//! The bridge-hop bench — the W2 seam cost, measured where it is
//! deterministic: the PURE approve hop (capability check + 17-op registry
//! allow-list + typed payload validation + approved-call construction).
//! This is the exact work a bridged op call spends OUTSIDE the engine —
//! the V8 round-trip cost is not benched here (criterion + engine boot is
//! the W3 battery's job); the pure hop is the seam cost CI can gate.
//!
//! Benches (all with the same trivial keyed data):
//! * `bridge_refusal_default` — deny-all set: the refusal is measured too
//!   (loud degradation must also be cheap — every sandboxed call in a
//!   default-deny deployment takes THIS path).
//! * `bridge_hop_granted` — the granted, validated transform hop.
//! * `bridge_hop_payload_invalid` — the granted-but-malformed path.
//! * `policy_parse_small` — the full policy-file parse of the spec example
//!   (the loader-side reference cost; once per manifest load, per wave).

use std::hint::black_box;
use std::sync::Arc;

use criterion::{Criterion, criterion_group, criterion_main};
use serde_json::json;

use directus_ext_host::bridge::{BridgeRequest, OpsBridge};
use directus_ext_host::capability::{
    AskDecision, AskPrompter, Capability, CapabilitySet, GrantState,
};

/// The spec-example-echo prompter: grants everything asked (the bench set
/// uses explicit allow rows, so the prompter is inert — it exists to pin
/// the builder surface shape).
#[derive(Debug)]
struct GrantAll;

impl AskPrompter for GrantAll {
    fn prompt(&self, _capability: Capability) -> AskDecision {
        AskDecision::GrantOnce
    }
}

fn granted_set(ops: &[&str]) -> CapabilitySet {
    let rows: std::collections::BTreeSet<String> = ops.iter().map(|op| op.to_string()).collect();
    CapabilitySet::builder()
        .grant(Capability::OpsBridge, GrantState::Allow)
        .bridge_refinement(rows)
        .ask_prompter(Arc::new(GrantAll))
        .build()
}

fn bench_bridge_refusal_default(group: &mut Criterion) {
    let bridge = OpsBridge::new(CapabilitySet::deny_all());
    let options = json!({"message": "bench"});
    let data = json!({});
    group.bench_function("bridge_refusal_default", |b| {
        b.iter(|| {
            let request = BridgeRequest {
                op: black_box("log"),
                options: black_box(&options),
                data: black_box(&data),
            };
            bridge.approve(request)
        })
    });
}

fn bench_bridge_hop_granted(group: &mut Criterion) {
    let bridge = OpsBridge::new(granted_set(&["transform"]));
    let options = json!({"json": "{\"seam\":\"bench\"}"});
    let data = json!({"$trigger": {"id": 1}});
    group.bench_function("bridge_hop_granted", |b| {
        b.iter(|| {
            let request = BridgeRequest {
                op: black_box("transform"),
                options: black_box(&options),
                data: black_box(&data),
            };
            black_box(bridge.approve(request).expect("the granted bench hop"))
        })
    });
}

fn bench_bridge_hop_payload_invalid(group: &mut Criterion) {
    let bridge = OpsBridge::new(granted_set(&["item-create"]));
    let options = json!({"collection": 7, "emitEvents": true, "permissions": "$full"});
    let data = json!({});
    group.bench_function("bridge_hop_payload_invalid", |b| {
        b.iter(|| {
            let request = BridgeRequest {
                op: black_box("item-create"),
                options: black_box(&options),
                data: black_box(&data),
            };
            bridge.approve(request)
        })
    });
}

fn bench_policy_parse_small(group: &mut Criterion) {
    let document = concat!(
        "schema = \"ext-host.policy.v1\"\n",
        "[extension.acme-hook.capabilities]\n",
        "\"network:fetch\" = { grant = \"allow\", fetch-urls = [\"https://acme.example/**\"], fetch-methods = [\"GET\", \"POST\"] }\n",
        "\"fs:scoped\" = { grant = \"allow\", paths = [\"acme/data/**\"], write = true }\n",
        "\"env:read\" = { grant = \"allow\", keys = [\"LOG_LEVEL\", \"TRACE_ID\"] }\n",
        "\"time\" = \"allow\"\n",
        "\"ops:bridge\" = { grant = \"allow\", ops = [\"log\", \"transform\"] }\n",
    );
    let mut group = group.benchmark_group("policy");
    group.bench_function("parse_small", |b| {
        b.iter(|| directus_ext_host::policy_file::PolicyFile::parse(black_box(document)))
    });
    group.finish();
}

criterion_group!(
    bridge_hop,
    bench_bridge_refusal_default,
    bench_bridge_hop_granted,
    bench_bridge_hop_payload_invalid,
    bench_policy_parse_small,
);
criterion_main!(bridge_hop);
