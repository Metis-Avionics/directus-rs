//! Shared parity-test harness: recorded mock transport + deterministic
//! clock/sleeper/secret seams, mirroring the fork's vitest mocks
//! (`vi.hoisted` axios/SDK mocks).

#![allow(dead_code)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use directus_deploy::runtime::{Clock, Secret32, Sleeper};
use directus_deploy::transport::{HttpRequest, HttpResponse, HttpTransport};

/// A queued response or error, mirroring the fork's
/// `mockResolvedValueOnce/mockRejectedValueOnce` sequencing.
#[derive(Debug, Clone)]
pub enum Queued {
    Response(HttpResponse),
    Error(directus_deploy::error::DeployError),
}

/// Recorded mock transport: queues responses, records requests in arrival
/// order (`mockAxiosRequest.mock.calls` / SDK-call analog).
#[derive(Debug, Default)]
pub struct MockTransport {
    queue: Mutex<VecDeque<Queued>>,
    fallback: Mutex<Option<HttpResponse>>,
    recorded: Mutex<Vec<HttpRequest>>,
    slept_ms: Mutex<Vec<u64>>,
}

impl MockTransport {
    /// New empty mock.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Queue a canned 200 JSON response (fork `createAxiosResponse(200, data)`).
    pub fn push_json(self: &Arc<Self>, status: u16, data: &serde_json::Value) {
        self.push_response(status, "OK", data.to_string().into_bytes());
    }

    /// Queue a canned raw response.
    pub fn push_response(self: &Arc<Self>, status: u16, status_text: &str, body: Vec<u8>) {
        self.queue
            .lock()
            .expect("mock transport queue")
            .push_back(Queued::Response(HttpResponse {
                status,
                status_text: status_text.to_string(),
                headers: Vec::new(),
                body,
            }));
    }

    /// Queue a canned response with headers (rate-limit fixtures).
    pub fn push_response_headers(
        self: &Arc<Self>,
        status: u16,
        status_text: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) {
        self.queue
            .lock()
            .expect("mock transport queue")
            .push_back(Queued::Response(HttpResponse {
                status,
                status_text: status_text.to_string(),
                headers,
                body,
            }));
    }

    /// Queue an error (fork `mockRejectedValueOnce`).
    pub fn push_error(self: &Arc<Self>, err: directus_deploy::error::DeployError) {
        self.queue
            .lock()
            .expect("mock transport queue")
            .push_back(Queued::Error(err));
    }

    /// Static fallback when the queue is empty (fork `.mockResolvedValue`).
    pub fn set_fallback(self: &Arc<Self>, status: u16, data: &serde_json::Value) {
        *self.fallback.lock().expect("mock transport fallback") = Some(HttpResponse {
            status,
            status_text: "OK".to_string(),
            headers: Vec::new(),
            body: data.to_string().into_bytes(),
        });
    }

    /// The recorded requests (fork `mock.calls`).
    #[must_use]
    pub fn requests(&self) -> Vec<HttpRequest> {
        self.recorded
            .lock()
            .expect("mock transport recorded")
            .clone()
    }

    /// The sleeps the adapter computed (fork timing assertions).
    #[must_use]
    pub fn sleeps(&self) -> Vec<u64> {
        self.slept_ms.lock().expect("mock transport sleeps").clone()
    }
}

#[async_trait]
impl HttpTransport for MockTransport {
    async fn send(
        &self,
        request: HttpRequest,
    ) -> Result<HttpResponse, directus_deploy::error::DeployError> {
        self.recorded.lock().expect("record").push(request);

        let next = self.queue.lock().expect("queue").pop_front();
        match next {
            Some(Queued::Response(response)) => Ok(response),
            Some(Queued::Error(err)) => Err(err),
            None => {
                let fallback = self.fallback.lock().expect("fallback").clone();
                fallback.ok_or_else(|| directus_deploy::error::DeployError::Transport {
                    provider: "mock".into(),
                    provider_message: "no canned response queued (mock exhausted)".to_string(),
                    code: None,
                })
            }
        }
    }
}

/// Fixed clock (`Date.now` frozen at the vitest fixtures' epoch).
#[derive(Debug)]
pub struct FixedClock(pub i64);

impl Clock for FixedClock {
    fn now_ms(&self) -> i64 {
        self.0
    }
}

/// Recording sleeper: computed waits land in its ledger (fork fake-timer
/// assertions ride the values the adapter computed).
#[derive(Debug, Default)]
pub struct RecordingSleeper {
    ledger: Mutex<Vec<u64>>,
}

impl RecordingSleeper {
    /// New recording sleeper.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// The computed waits, in order.
    #[must_use]
    pub fn slept(&self) -> Vec<u64> {
        self.ledger.lock().expect("sleeper ledger").clone()
    }
}

#[async_trait]
impl Sleeper for RecordingSleeper {
    async fn sleep_ms(&self, ms: u64) {
        self.ledger.lock().expect("sleeper ledger").push(ms);
    }
}

/// Deterministic secret generator (fork `randomBytes(32)` pinned to a
/// recognizable 64-hex string for webhooks).
#[derive(Debug)]
pub struct FixedSecret32(pub [u8; 32]);

#[must_use]
pub fn fixed_secret32(value: [u8; 32]) -> Arc<dyn Secret32> {
    Arc::new(FixedSecret32(value))
}

impl Secret32 for FixedSecret32 {
    fn fill(&self) -> Result<[u8; 32], directus_deploy::error::DeployError> {
        Ok(self.0)
    }
}

/// Build a runtime over the given seams.
#[must_use]
pub fn runtime(
    transport: Arc<MockTransport>,
    clock: Arc<dyn Clock>,
    sleeper: Arc<dyn Sleeper>,
    secret: Arc<dyn Secret32>,
) -> Arc<directus_deploy::runtime::DeployRuntime> {
    Arc::new(directus_deploy::runtime::DeployRuntime::new(
        transport, clock, sleeper, secret,
    ))
}

/// A JSON object built exactly like `JSON.stringify` compact form (for
/// signature goldens).
#[must_use]
pub fn json_from(value: &str) -> serde_json::Value {
    serde_json::from_str(value).expect("golden JSON parses")
}

/// Read a golden fixture.
#[must_use]
pub fn golden(path: &str) -> serde_json::Value {
    let raw = match path {
        "vercel/drivers" => include_str!("../golden/vercel/drivers.json"),
        "vercel/webhook-verify" => include_str!("../golden/vercel/webhook-verify.json"),
        "netlify/drivers" => include_str!("../golden/netlify/drivers.json"),
        "netlify/webhook-verify" => include_str!("../golden/netlify/webhook-verify.json"),
        "netlify/log-frames" => include_str!("../golden/netlify/log-frames.json"),
        "registry" => include_str!("../golden/registry.json"),
        other => panic!("unknown golden fixture {other}"),
    };
    serde_json::from_str(raw).expect("golden fixture parses")
}
