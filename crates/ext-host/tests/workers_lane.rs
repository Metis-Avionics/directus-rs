//! The directus:workers seam battery — sealed-envelope round trips over the
//! REAL daf-messaging worker facade (CONTRACT invariant durable-actions):
//! lanes, dedupe key, seal/open (meta-chain verified), grammar rejects, the
//! loud registry, and the consumer's failure taxonomy.

use std::sync::Arc;

use daf_crypto::Keyring;
use daf_messaging::worker::failure::JobFailure;
use daf_messaging::worker::job::DedupeKey;
use daf_messaging::worker::registry::WorkerRegistry;
use daf_messaging::worker::topic::JobTopic;
use serde_json::{Value, json};

use directus_ext_host::event::ActionDispatcher;
use directus_ext_host::parity::ParityError;
use directus_ext_host::platform::workers::{
    ExtHostWorker, JobSink, LANE_EXT_ACTION, PRODUCER_NAME, SubmitError, WorkersSdk,
};

/// A fresh deterministic-enough keyring (PQC key generation; the tests mint
/// per-suite like daf-messaging's own battery).
fn keyring() -> Arc<Keyring> {
    Arc::new(Keyring::generate("ext-host-test").expect("test keyring generates"))
}

fn sdk() -> WorkersSdk {
    WorkersSdk::new(keyring())
}

type Bytes = Vec<u8>;

fn roundtrip_body(
    submit: &directus_ext_host::platform::workers::SealedSubmit,
    keys: &Keyring,
) -> (JobTopic, Bytes) {
    let body = submit
        .envelope
        .open(keys)
        .expect("the sealed round-trip opens with the SAME keyring");
    (body.meta.topic, body.payload)
}

/// The action lane: `flow.ext-action`, producer `ext-host`, dedupe pair
/// `(ext-host, action.<event>)`, sealed at rest, meta-chain verified.
#[test]
fn action_submit_seals_into_the_ext_action_lane() {
    let keys = keyring();
    let workers = WorkersSdk::new(Arc::clone(&keys));
    let submit = workers
        .submit_action("items.create", &json!({ "id": 7 }), 1735999000)
        .expect("action submits");
    assert_eq!(
        submit.topic.to_string(),
        format!("flow.{LANE_EXT_ACTION}"),
        "the consumer-map row lane"
    );
    assert!(submit.topic.is_producible(), "never the reserved lane");
    assert_eq!(submit.dedupe.producer.as_str(), PRODUCER_NAME);
    assert!(
        submit
            .dedupe
            .job_id
            .as_str()
            .starts_with("action.items.create"),
        "the event sanitized into the identity grammar: {submit:?}"
    );
    let (topic, payload) = roundtrip_body(&submit, &keys);
    assert_eq!(topic.to_string(), "flow.ext-action");
    let payload = serde_json::from_slice::<Value>(&payload).expect("json action record");
    assert_eq!(payload["event"], json!("items.create"));
    assert_eq!(payload["payload"], json!({ "id": 7 }));
    // Tamper class, proven through the SDK surface: a FOREIGN keyring (same
    // key_id, fresh keypair) never opens the seal — the sealed-at-rest
    // identity chain is verified bit-for-bit at consume, never trusted.
    let foreign = keyring();
    assert!(
        submit.envelope.open(&foreign).is_err(),
        "a foreign keyring is a typed open rejection"
    );
}

/// Dedupe-shape honesty: the SAME event mints the SAME identity (idempotent
/// replay-submission is safe); the receipt display is the dedupe pair.
#[test]
fn action_dispatch_receipt_is_the_dedupe_pair() {
    let dispatcher = sdk();
    let first = dispatcher
        .dispatch_action("server.stop", &json!({ "reason": "test" }), 1735999000)
        .expect("durable receipt");
    let second = dispatcher
        .dispatch_action("server.stop", &json!({ "reason": "test" }), 1735999000)
        .expect("durable receipt");
    assert_eq!(first.producer, PRODUCER_NAME);
    assert_eq!(
        first.job_id, second.job_id,
        "the same event → the same identity"
    );
    assert_eq!(
        first.to_string(),
        format!("{}/{}", first.producer, first.job_id),
        "the receipt displays as the (producer, job_id) pair"
    );
}

/// Flow and schedule lanes land exactly where the consumer map files them.
#[test]
fn flow_and_schedule_lanes_track_the_consumer_map() {
    let keys = keyring();
    let workers = WorkersSdk::new(Arc::clone(&keys));
    let submit = workers
        .submit_flow("notify", "job-1", 1735999000, b"operation-payload")
        .expect("flow submit");
    assert_eq!(submit.topic.to_string(), "flow.notify");
    let (topic, bytes) = roundtrip_body(&submit, &keys);
    assert_eq!(topic.to_string(), "flow.notify");
    assert_eq!(
        bytes,
        b"operation-payload".to_vec(),
        "raw-bytes bodies round-trip"
    );

    let schedule = workers
        .submit_schedule("telemetry", "job-2", 1735999000, b"schedule-payload")
        .expect("schedule submit");
    // `telemetry` is one of the fork's six schedule surfaces — same grammar.
    assert_eq!(schedule.topic.to_string(), "schedule.telemetry");
}

/// The sealed-body bound is PRE-checked here, typed before crypto.
#[test]
fn oversized_bodies_reject_before_sealing() {
    let oversized = vec![0u8; directus_ext_host::platform::workers::SEALED_BODY_MAX + 1];
    let outcome = sdk().submit_flow("notify", "big", 1735999000, &oversized);
    match outcome {
        Err(SubmitError::BodyTooLarge { len, max }) => {
            assert_eq!(max, directus_ext_host::platform::workers::SEALED_BODY_MAX);
            assert_eq!(len, oversized.len());
        }
        other => panic!("typed BodyTooLarge expected, got {other:?}"),
    }
}

/// Substrate-grammar rejects stay typed all the way through the SDK.
#[test]
fn grammar_rejects_fail_closed_at_each_link() {
    assert!(matches!(
        sdk().submit_flow("Invalid Operation!", "j", 1735999000, b"x"),
        Err(SubmitError::Topic(_))
    ));
    assert!(matches!(
        sdk().submit_flow("notify", "bad job id", 1735999000, b"x"),
        Err(SubmitError::Identity(_) | SubmitError::JobMeta(_))
    ));
    // unix-second 0 is not a timestamp (the substrate rejects CreatedZero).
    assert!(matches!(
        sdk().submit_flow("notify", "j", 0, b"x"),
        Err(SubmitError::JobMeta(_))
    ));
}

/// The loud registry: registration works once; duplicates/reserved lanes are
/// typed rejections at REGISTRATION time (never silent parking at dispatch).
#[test]
fn the_worker_registers_loudly() {
    struct Sink;
    impl JobSink for Sink {
        fn consume(
            &self,
            _topic: &JobTopic,
            _dedupe: &DedupeKey,
            _body: &[u8],
        ) -> Result<(), JobFailure> {
            Ok(())
        }
    }
    let lanes = vec![WorkersSdk::action_lane().expect("action lane")];
    let mut registry = WorkerRegistry::new();
    ExtHostWorker::new(lanes.clone(), Arc::new(Sink))
        .register(&mut registry)
        .expect("first registration lands");
    assert_eq!(registry.len(), 1);
    ExtHostWorker::new(lanes, Arc::new(Sink))
        .register(&mut registry)
        .expect_err("duplicate worker name is a typed registry reject");
}

/// A parity fault riding a payload is a TERMINAL substrate failure — the
/// dead-letter mapping (never a retry that re-runs a poisoned payload).
#[test]
fn parity_faults_classify_terminal() {
    let parity = ParityError::TypeError {
        message: "Request url has to be of type string".to_string(),
    };
    match directus_ext_host::platform::workers::parity_fault_failure(&parity) {
        JobFailure::Terminal { reason } => {
            assert!(
                reason.contains("has to be of type string"),
                "loud: {reason}"
            );
        }
        other => panic!("terminal expected, got {other:?}"),
    }
}
