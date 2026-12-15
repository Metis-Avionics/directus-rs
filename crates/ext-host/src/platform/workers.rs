//! `directus:workers` — the worker-substrate platform SDK. Extension-host
//! durable work (actions per Q4=A, schedules, async flow operations) submits
//! SEALED job envelopes through the daf-messaging worker facade:
//! [`JobTopic::Flow`]/[`JobTopic::Schedule`] lanes, the Inbox
//! `(producer, job_id)` dedupe key ([`DedupeKey`]), and
//! [`JobEnvelope::seal`] — bodies are ML-KEM/AEAD sealed at rest, never
//! plaintext (the substrate rule: wherever Node workers would ALSO have run).
//!
//! ## Consumer map row (filed in living.toml via the orchestrator handoff)
//!
//! | extension-host surface            | lane                | substrate surface |
//! |-----------------------------------|---------------------|-------------------|
//! | action events (durable, Q4=A)     | `flow.ext-action`   | one `ext-host` worker ([ExtHostWorker]) |
//! | extension-manifest schedules      | `schedule.<name>`   | per-schedule workers |
//! | extension async flow operations   | `flow.<operation>`  | per-operation workers |
//!
//! (fork mapping parity: `api/src/schedules` → `schedule.<name>`,
//! `flows.ts` async ops → `flow.<operation>` per the worker facade table.)
//!
//! **Publishing status (record, not a TODO):** daf-messaging rides a PATH dep
//! with the exact pin `=0.3.4` — crates.io max stable (0.3.1) is behind the
//! theDAF workspace line, so per AGENTS §1 the pin is exact and the flip to a
//! registry pin is the post-publish step recorded in CONTRACT.toml.

use std::sync::Arc;

use daf_crypto::Keyring;
use daf_messaging::worker::envelope::{JobEnvelope, JobEnvelopeError};
use daf_messaging::worker::failure::JobFailure;
use daf_messaging::worker::job::{DedupeKey, JobId, JobMeta, JobMetaError, ProducerId};
use daf_messaging::worker::registry::{RegistryError, SealedJob, Worker, WorkerCx, WorkerRegistry};
use daf_messaging::worker::topic::{JobTopic, TopicError, TopicName};
use serde_json::Value;

use crate::event::{ActionDispatchError, ActionDispatcher, DedupeReceipt};
use crate::parity::ParityError;

/// The producer identity ext-host jobs mint (grammar: identity fields are
/// `[A-Za-z0-9_.-]`, 1..=64 bytes — the substrate validates fail-closed).
pub const PRODUCER_NAME: &str = "ext-host";

/// The durable-action lane name — the extension-host consumer-map row
/// (`flow.ext-action`). Grammar-checked at lane construction.
pub const LANE_EXT_ACTION: &str = "ext-action";

/// Hard cap on a serialized SDK payload crossing via one envelope (the
/// substrate's sealed-body bound — `SEALED_BODY_MAX`, 2 MiB). Pre-checked
/// HERE with a typed error; the substrate's own bound is a debug assert.
pub const SEALED_BODY_MAX: usize = 2_097_152;

/// Submission failures along the SDK path — every link typed, none silent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SubmitError {
    /// The lane name failed the substrate grammar (fail closed).
    #[error("job topic: {0}")]
    Topic(#[from] TopicError),
    /// Producer/job-id identity failed the substrate grammar.
    #[error("job meta: {0}")]
    JobMeta(#[from] JobMetaError),
    /// The identity failed the substrate grammar.
    #[error("job identity: {0}")]
    Identity(#[from] daf_messaging::worker::job::JobFieldError),
    /// The seal rejected (crypto failure / tamper class).
    #[error("job envelope: {0}")]
    Envelope(#[from] JobEnvelopeError),
    /// The payload exceeds the sealed-body bound — pre-checked here so the
    /// rejection is typed BEFORE any crypto work.
    #[error("payload of {len} bytes exceeds the sealed-body bound {max}")]
    /// The sealed payload crossed the codec's hard 2 MiB cap.
    BodyTooLarge {
        /// The payload's byte length.
        len: usize,
        /// The sealed-body cap it exceeded.
        max: usize,
    },
    /// The SDK payload failed JSON serialization (typed, loud — not a
    /// subverted crypto failure class).
    #[error("payload serialization: {0}")]
    Serialization(String),
}

/// A successfully sealed submission: the typed lane, the Inbox dedupe key,
/// and the sealed envelope (at-rest form for the queue).
#[derive(Debug, Clone)]
pub struct SealedSubmit {
    /// The typed lane the job rides.
    pub topic: JobTopic,
    /// The `(producer, job_id)` Inbox key (idempotent consume).
    pub dedupe: DedupeKey,
    /// The sealed envelope.
    pub envelope: JobEnvelope,
}

impl SealedSubmit {
    /// The dedupe key as display text (`<producer>/<job_id>`).
    pub fn dedupe_display(&self) -> String {
        format!("{}", self.dedupe)
    }
}

/// The workers SDK bound to one node keyring. All submits are sealed by the
/// same authority [`Keyring::seal_self`] (daf-crypto).
pub struct WorkersSdk {
    keys: Arc<Keyring>,
}

impl std::fmt::Debug for WorkersSdk {
    /// Debug never names key material — the keyring is a presence, not bytes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkersSdk")
            .field("keys", &"<keyring>")
            .finish()
    }
}

impl WorkersSdk {
    /// Clone is a cheap keyring-share (the arc).
    pub fn clone_share(&self) -> Self {
        Self {
            keys: Arc::clone(&self.keys),
        }
    }

    /// Bind to the node keyring (the caller-supplied authority — this crate
    /// never mints keys).
    pub fn new(keys: Arc<Keyring>) -> Self {
        Self { keys }
    }

    /// The durable-action lane topic (`flow.ext-action`) — grammar-checked
    /// at construction (fail closed).
    ///
    /// # Errors
    /// [`TopicError`] if [LANE_EXT_ACTION] ever failed grammar (a constant —
    /// checked by tests; typed for the sealed-posture honesty).
    pub fn action_lane() -> Result<JobTopic, TopicError> {
        let name = TopicName::parse(LANE_EXT_ACTION)?;
        Ok(JobTopic::Flow(name))
    }

    /// Submit ONE durable action payload (the action-lane record): the event
    /// name rides BOTH the body (`{"event": <event>, "payload": <payload>}`}
    /// — the fork's action meta parity) and the job identity
    /// (`action_job_id`'s sanitized form); `created_unix_seconds` is
    /// supplier-injected (policy clock, never ambient).
    ///
    /// # Errors
    /// [`SubmitError`] along the topic/meta/seal path.
    pub fn submit_action(
        &self,
        event: &str,
        payload: &Value,
        created_unix_seconds: u64,
    ) -> Result<SealedSubmit, SubmitError> {
        let record = serde_json::json!({ "event": event, "payload": payload });
        let body = serde_json::to_vec(&record)
            .map_err(|error| SubmitError::Serialization(error.to_string()))?;
        let topic = Self::action_lane()?;
        let job = Self::job_id(&action_job_id(event))?;
        self.envelope(topic, job, created_unix_seconds, &body)
    }

    /// Submit an extension flow-operation job (`flow.<operation>` lane).
    ///
    /// # Errors
    /// [`SubmitError`] along the topic/meta/seal path.
    pub fn submit_flow(
        &self,
        operation: &str,
        job_id: &str,
        created_unix_seconds: u64,
        body: &[u8],
    ) -> Result<SealedSubmit, SubmitError> {
        let name = TopicName::parse(operation)?;
        self.envelope(
            JobTopic::Flow(name),
            Self::job_id(job_id)?,
            created_unix_seconds,
            body,
        )
    }

    /// Submit an extension-schedule job (`schedule.<name>` lane).
    ///
    /// # Errors
    /// [`SubmitError`] along the topic/meta/seal path.
    pub fn submit_schedule(
        &self,
        schedule_name: &str,
        job_id: &str,
        created_unix_seconds: u64,
        body: &[u8],
    ) -> Result<SealedSubmit, SubmitError> {
        let name = TopicName::parse(schedule_name)?;
        self.envelope(
            JobTopic::Schedule(name),
            Self::job_id(job_id)?,
            created_unix_seconds,
            body,
        )
    }

    /// Grammar-checked job-id alias.
    fn job_id(job_id: &str) -> Result<JobId, SubmitError> {
        Ok(JobId::parse(job_id)?)
    }

    /// The single seal path (one authority, one bound check, one chain).
    fn envelope(
        &self,
        topic: JobTopic,
        job_id: JobId,
        created_unix_seconds: u64,
        body: &[u8],
    ) -> Result<SealedSubmit, SubmitError> {
        if body.len() > SEALED_BODY_MAX {
            return Err(SubmitError::BodyTooLarge {
                len: body.len(),
                max: SEALED_BODY_MAX,
            });
        }
        let producer = ProducerId::parse(PRODUCER_NAME)?;
        let meta = JobMeta::new(topic.clone(), producer, job_id, created_unix_seconds)?;
        let dedupe = meta.dedupe_key();
        let envelope = JobEnvelope::seal(&self.keys, meta, body)?;
        Ok(SealedSubmit {
            topic,
            dedupe,
            envelope,
        })
    }
}

impl ActionDispatcher for WorkersSdk {
    fn dispatch_action(
        &self,
        event: &str,
        payload: &Value,
        created_unix_seconds: u64,
    ) -> Result<DedupeReceipt, ActionDispatchError> {
        // Durable = at-least-once; the substrate's idempotent consume keyed
        // on the (producer, job_id) dedupe pair makes replay-submission safe.
        self.submit_action(event, payload, created_unix_seconds)
            .map(|submit| DedupeReceipt {
                producer: PRODUCER_NAME.to_string(),
                job_id: submit.dedupe.job_id.as_str().to_string(),
            })
            .map_err(|error| ActionDispatchError::EnvelopeRejected {
                event: event.to_string(),
                reason: submit_reason(&error),
            })
    }
}

/// The uniform rejection reason — every [`SubmitError`] link is loud text on
/// the same typed shape (the substrate never sees an unknown rejection).
fn submit_reason(error: &SubmitError) -> String {
    match error {
        SubmitError::Topic(topic) => topic.to_string(),
        SubmitError::JobMeta(meta) => meta.to_string(),
        SubmitError::Identity(identity) => identity.to_string(),
        SubmitError::Envelope(envelope) => envelope.to_string(),
        SubmitError::Serialization(reason) => reason.clone(),
        SubmitError::BodyTooLarge { len, max } => {
            format!("payload of {len} bytes exceeds the bound {max}")
        }
    }
}

/// The action job id: the event name sanitized into the identity grammar
/// (`[A-Za-z0-9_.-]`) with a bounded length — deterministic per event, so
/// the substrate's idempotent consume dedupes replays of the same event id.
fn action_job_id(event: &str) -> String {
    let sanitized: String = event
        .chars()
        .take(56)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("action.{sanitized}")
}

/// Event-grammar note: event NAMES never ride the identity directly — the
/// job id is always `action_job_id`'s sanitized form. A [`ParityError`]
/// riding an action payload is a TERMINAL substrate failure (bad payload →
/// dead-letter) — the loud classification the failure ladder keys on
/// (daf-messaging `JobFailure`).
pub fn parity_fault_failure(parity: &ParityError) -> JobFailure {
    JobFailure::Terminal {
        reason: parity.to_string(),
    }
}

/// The consumer sink this host's worker forwards claimed jobs into — typed,
/// so the substrate's failure taxonomy (bounded retry → dead-letter) is the
/// ONLY escalation path.
pub trait JobSink: Send + Sync {
    /// Consume one opened (verified) job body.
    ///
    /// # Errors
    /// [`JobFailure`] — the substrate's retry/dead-letter taxonomy.
    fn consume(&self, topic: &JobTopic, dedupe: &DedupeKey, body: &[u8]) -> Result<(), JobFailure>;
}

/// The `ext-host` worker: serves the extension-host lanes, opens claimed
/// sealed jobs (meta-chain verified before any payload is returned) and
/// forwards to the sink. Registered into the substrate's [`WorkerRegistry`]
/// (the loud misconfiguration boundary — duplicate/reserved lanes are typed
/// rejects at REGISTRATION).
pub struct ExtHostWorker {
    lanes: Vec<JobTopic>,
    sink: Arc<dyn JobSink>,
}

impl ExtHostWorker {
    /// Build from lanes + sink.
    pub fn new(lanes: Vec<JobTopic>, sink: Arc<dyn JobSink>) -> Self {
        Self { lanes, sink }
    }

    /// Register into the substrate registry (typed misconfiguration rejects).
    ///
    /// # Errors
    /// [`RegistryError`] — bad name, duplicate/reserved lanes.
    pub fn register(self, registry: &mut WorkerRegistry) -> Result<(), RegistryError> {
        registry.register(Arc::new(self))
    }
}

#[async_trait::async_trait]
impl Worker for ExtHostWorker {
    fn name(&self) -> &str {
        PRODUCER_NAME
    }

    fn topics(&self) -> Vec<JobTopic> {
        self.lanes.clone()
    }

    async fn handle(&self, job: &SealedJob, cx: &WorkerCx) -> Result<(), JobFailure> {
        if cx.deadline_is_past() {
            return Err(JobFailure::DeadlineExceeded {
                deadline_unix_seconds: cx.deadline_unix_seconds.unwrap_or_default(),
                now_unix_seconds: cx.now_unix_seconds,
            });
        }
        let body = job.open(&cx.keys).map_err(|error| JobFailure::Terminal {
            reason: error.to_string(),
        })?;
        self.sink
            .consume(&body.meta.topic, &body.meta.dedupe_key(), &body.payload)
    }
}
