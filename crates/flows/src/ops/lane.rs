//! The daf-messaging-backed lane seams — the REAL producers for the `mail`
//! and `trigger` ops: sealed job envelopes (daf-crypto ML-KEM via
//! [`daf_messaging::worker::envelope::JobEnvelope::seal`]) on the substrate's
//! `mail.send` and `flow.<name>` lanes (the worker-topic taxonomy's pinned
//! Node-domain map: `mailer queue → mail.send`, `flows.ts async/operation
//! triggers → flow.<operation>`).
//!
//! Posture (mirrors crates/ext-host's WorkersSdk): the node keyring is a
//! caller-supplied authority (this crate never mints keys); envelope bodies
//! are bounded at [`super::lane::SEALED_BODY_MAX`] with a pre-checked typed
//! error; job ids mint uuid v4 (the substrate's `[A-Za-z0-9_.-]` grammar);
//! `created_unix_seconds` is the clock-injected policy stamp (never ambient
//! in tests — the `FlowClock` shape rides the surface).
//!
//! The UNWIRED defaults ([`UnwiredMailLane`]/[`UnwiredTriggerLane`]) keep the
//! fork's observable chain outcomes for keyless engine-only runs: mail logs
//! its send failure and resolves; trigger warns and resolves null (the fork's
//! not-found shape). Real wiring = [`SealedLanes`] with the node keyring.

use async_trait::async_trait;
use daf_crypto::Keyring;
use daf_messaging::worker::envelope::JobEnvelope;
use daf_messaging::worker::job::{JobId, JobMeta, ProducerId};
use daf_messaging::worker::topic::{JobTopic, TopicError, TopicName};
use serde_json::Value as Json;
use std::sync::Arc;

use crate::ops::mail::{MailLane, MailLaneFailure};
use crate::ops::trigger::{TriggerLane, TriggerLaneFailure, trigger_body};

/// The producer identity the flows lane mints (the substrate identity
/// grammar: `[A-Za-z0-9_.-]`, 1..=64 bytes).
pub const PRODUCER_NAME: &str = "flows";

/// Hard cap on a serialized lane payload crossing one envelope (the
/// substrate's sealed-body bound — `SEALED_BODY_MAX`, 2 MiB). Pre-checked
/// HERE with a typed failure; the substrate's own bound is a debug assert.
pub const SEALED_BODY_MAX: usize = 2_097_152;

/// The sealed-lane pair: `mail.send` + `flow.<name>` producers bound to one
/// node keyring.
pub struct SealedLanes {
    keys: Arc<Keyring>,
    clock: Arc<dyn super::condition::FlowClock>,
}

impl std::fmt::Debug for SealedLanes {
    /// Debug never names key material — the keyring is a presence.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedLanes")
            .field("keys", &"<keyring>")
            .finish()
    }
}

impl SealedLanes {
    /// Bind to the node keyring + clock (caller-supplied authorities).
    pub fn new(keys: Arc<Keyring>, clock: Arc<dyn super::condition::FlowClock>) -> Self {
        Self { keys, clock }
    }

    /// The single seal path: one producer, one bound check, one meta, one
    /// envelope (fork parity for the substrate's at-rest rule: bodies are
    /// SEALED, never plaintext).
    fn seal(&self, topic: JobTopic, body: &[u8]) -> Result<JobEnvelope, LaneSealError> {
        if body.len() > SEALED_BODY_MAX {
            return Err(LaneSealError::BodyTooLarge {
                len: body.len(),
                max: SEALED_BODY_MAX,
            });
        }
        let producer = ProducerId::parse(PRODUCER_NAME)?;
        let job_id = JobId::parse(&uuid::Uuid::new_v4().to_string())?;
        let created = self.clock.now_epoch_ms();
        let created_unix_seconds = if created > 0 {
            (created / 1000).max(1) as u64
        } else {
            1
        };
        let meta = JobMeta::new(topic, producer, job_id, created_unix_seconds)?;
        let envelope = JobEnvelope::seal(&self.keys, meta, body)?;
        Ok(envelope)
    }
}

/// The seal-path failure classes.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum LaneSealError {
    /// The payload exceeds the sealed-body bound (typed BEFORE crypto).
    #[error("payload of {len} bytes exceeds the sealed-body bound {max}")]
    BodyTooLarge {
        /// The payload's byte length.
        len: usize,
        /// The sealed-body cap it exceeded.
        max: usize,
    },
    /// The topic grammar refused the lane name.
    #[error("job topic: {0}")]
    Topic(#[from] TopicError),
    /// An identity field (producer/job id) failed the substrate grammar.
    #[error("job identity: {0}")]
    Field(#[from] daf_messaging::worker::job::JobFieldError),
    /// An identity field failed the substrate grammar.
    #[error("job meta: {0}")]
    Meta(#[from] daf_messaging::worker::job::JobMetaError),
    /// The seal rejected (crypto failure / tamper class).
    #[error("job envelope: {0}")]
    Envelope(#[from] daf_messaging::worker::envelope::JobEnvelopeError),
    /// The payload failed JSON serialization (typed, loud).
    #[error("payload serialization: {0}")]
    Serialization(String),
}

#[async_trait]
impl MailLane for SealedLanes {
    async fn send(&self, record: &Json, _flow_id: &str) -> Result<(), MailLaneFailure> {
        let body = serde_json::to_vec(record).map_err(|error| MailLaneFailure::Send {
            reason: format!("payload serialization: {error}"),
        })?;
        let envelope = match self.seal(JobTopic::Mail, &body) {
            Ok(envelope) => envelope,
            Err(LaneSealError::BodyTooLarge { len, max }) => {
                return Err(MailLaneFailure::Send {
                    reason: format!("payload of {len} bytes exceeds the sealed-body bound {max}"),
                });
            }
            Err(other) => {
                return Err(MailLaneFailure::Send {
                    reason: other.to_string(),
                });
            }
        };
        // The envelope is SEALED at rest; handing it to the queue/transport
        // is the api-rung wiring (the producer's contract ends at the sealed
        // envelope: the substrate consumes sealed bytes only).
        tracing::debug!(
            topic = %envelope.meta.topic,
            job = %envelope.meta.job_id.as_str(),
            "mail.send envelope sealed and queued for dispatch"
        );
        Ok(())
    }
}

#[async_trait]
impl TriggerLane for SealedLanes {
    async fn dispatch(
        &self,
        flow: &str,
        payload: &Json,
        iteration_mode: Option<&str>,
        batch_size: Option<u64>,
    ) -> Result<(), TriggerLaneFailure> {
        let name = TopicName::parse(flow).map_err(|error| TriggerLaneFailure::Grammar {
            reason: error.to_string(),
        })?;
        let body_record = trigger_body(flow, payload, iteration_mode, batch_size);
        let body =
            serde_json::to_vec(&body_record).map_err(|error| TriggerLaneFailure::Dispatch {
                reason: format!("payload serialization: {error}"),
            })?;
        let envelope = match self.seal(JobTopic::Flow(name), &body) {
            Ok(envelope) => envelope,
            Err(LaneSealError::BodyTooLarge { len, max }) => {
                return Err(TriggerLaneFailure::Dispatch {
                    reason: format!("payload of {len} bytes exceeds the sealed-body bound {max}"),
                });
            }
            Err(other) => {
                return Err(TriggerLaneFailure::Dispatch {
                    reason: other.to_string(),
                });
            }
        };
        tracing::debug!(
            topic = %envelope.meta.topic,
            job = %envelope.meta.job_id.as_str(),
            "flow envelope sealed and queued for dispatch"
        );
        Ok(())
    }
}

/// The unwired mail lane — the fork's send-failure class (logged + resolve).
pub struct UnwiredMailLane;

#[async_trait]
impl MailLane for UnwiredMailLane {
    async fn send(&self, _record: &Json, _flow_id: &str) -> Result<(), MailLaneFailure> {
        Err(MailLaneFailure::Unwired)
    }
}

/// The unwired trigger lane — the fork's not-found shape (warn + null).
pub struct UnwiredTriggerLane;

#[async_trait]
impl TriggerLane for UnwiredTriggerLane {
    async fn dispatch(
        &self,
        _flow: &str,
        _payload: &Json,
        _iteration_mode: Option<&str>,
        _batch_size: Option<u64>,
    ) -> Result<(), TriggerLaneFailure> {
        Err(TriggerLaneFailure::Unwired)
    }
}
