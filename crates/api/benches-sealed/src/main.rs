//! The sealed-ceiling E2E bench — the SEALED half of the measurement vehicle.
//!
//! Same boot (`#[path] ../benches/boot.rs`), same 56-matrix shapes, same
//! raw-hyper load driver (`#[path] ../benches/loadgen.rs`), same served
//! router as the plain workspace bench — ONE difference per `--mode`:
//!
//! * `plain` — none (control run from inside this crate: a like-for-like
//!   split against the workspace `e2e` bench on this crate's own dep graph).
//! * `sealed` — every response payload takes the theSealedEntry round-trip:
//!   `Keyring::seal_self` (ML-KEM-1024 → KDF → AEAD) then `Keyring::open`
//!   (authenticate-then-decrypt) — the cache-tier seal / verify-before-serve
//!   posture the SEAL EVERY TIER record row names.
//! * `sealed-fabric` — the fabric round-trip on top:
//!   `SecureMessaging::send` (seal + ML-DSA-87 signature over the sealed
//!   canonical bytes) → `receive` (verify-before-open, then open). ML-DSA-87
//!   sign/verify is the dominant cost — the honest upper bound of "every
//!   tier seals and verifies".
//!
//! The sealing layer rides an axum middleware INSIDE this bench crate — the
//! shipped api crate carries no sealing code and no platform deps; the
//! workspace gate stays hermetic.
//!
//! Output: the same report JSON as the plain bench (req/s + latency
//! percentiles), labeled with the seal mode. The committed comparison
//! artifact pairs plain vs sealed under identical shapes/concurrency.

#[path = "../../benches/boot.rs"]
mod boot;
#[path = "../../benches/loadgen.rs"]
mod loadgen;

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use axum::Router;
use http_body_util::BodyExt as _;
use loadgen::{FullBody, QUANTILES, report_json, run_load, shapes, write_report};
use std::time::{Duration, Instant};

struct Args {
    mode: String,
    secs: u64,
    concurrency: usize,
    out: Option<String>,
}

fn parse_args(args: &[String]) -> Args {
    let mut pending: Option<char> = None;
    let mut out = Args {
        mode: "sealed".to_owned(),
        secs: 10,
        concurrency: 8,
        out: None,
    };

    for arg in args {
        match pending.take() {
            Some('m') => out.mode = arg.clone(),
            Some('s') => out.secs = arg.parse().expect("--secs N"),
            Some('c') => out.concurrency = arg.parse().expect("--concurrency C"),
            Some('o') => out.out = Some(arg.clone()),
            _ => match arg.as_str() {
                "--mode" => pending = Some('m'),
                "--secs" => pending = Some('s'),
                "--concurrency" => pending = Some('c'),
                "--out" => pending = Some('o'),
                // cargo run does not inject flags, but stay posture-identical
                // with the other harnesses: ignore unknown flags loudly.
                other => eprintln!("[sealed-bench] ignored argv {other:?}"),
            },
        }
    }

    out
}

// ── theSealedEntry round-trip surfaces ──────────────────────────────────────

/// `sealed` mode: thesix tier posture (ML-KEM seal → AEAD open).
fn tier_ring() -> thesix::Keyring {
    thesix::Keyring::generate("directus-rs-sealed-bench-tier").expect("bench tier keyring")
}

/// `sealed-fabric` mode: daf-messaging posture (seal + ML-DSA sign →
/// verify-before-open → open).
fn fabric_ring() -> daf_crypto::Keyring {
    daf_crypto::Keyring::generate("directus-rs-sealed-bench-fabric").expect("bench fabric keyring")
}

enum SealLayer {
    Tier(thesix::Keyring),
    Fabric { messaging: daf_messaging::SecureMessaging, ek: Vec<u8>, suite: daf_crypto::MlKemSuite },
    Noop,
}

impl SealLayer {
    fn new(mode: &str) -> (SealLayer, String) {
        match mode {
            "sealed" => (
                SealLayer::Tier(tier_ring()),
                "theSealedEntry tier: thesix 0.6.1 Keyring.seal_self → open (ML-KEM-1024 + AEAD)".to_owned(),
            ),
            "sealed-fabric" => {
                let ring = fabric_ring();
                let ek = ring.kem_encapsulation_key_bytes().to_vec();
                let messaging = daf_messaging::SecureMessaging::new(ring);
                (
                    SealLayer::Fabric { messaging, ek, suite: daf_crypto::MlKemSuite::default() },
                    "fabric: daf-messaging 0.3.4 SecureMessaging.send → receive \
                     (ML-KEM seal + ML-DSA-87 sign, verify-before-open)"
                        .to_owned(),
                )
            }
            "plain" => (
                SealLayer::Noop,
                "control: no sealing (like-for-like split headroom)".to_owned(),
            ),
            other => panic!("--mode {other:?} is one of plain|sealed|sealed-fabric"),
        }
    }

}

impl SealLayer {
    fn round_trip(&self, payload: &[u8]) -> Vec<u8> {
        match self {
            SealLayer::Tier(ring) => {
                let sealed = ring.seal_self(payload).expect("bench tier seal");
                ring.open(&sealed).expect("bench tier open")
            }
            SealLayer::Fabric { messaging, ek, suite } => {
                let message = daf_messaging::SecureMessaging::send(messaging, payload, ek, *suite)
                    .expect("bench fabric send");
                daf_messaging::SecureMessaging::receive(messaging, &message, *suite)
                    .expect("bench fabric receive")
            }
            SealLayer::Noop => payload.to_vec(),
        }
    }
}

async fn seal_middleware(
    seal: axum::extract::State<SealLayerArc>,
    request: Request,
    next: Next,
) -> Response {
    let response = next.run(request).await;

    let (parts, body) = response.into_parts();
    let payload = match axum::body::to_bytes(body, 8 * 1024 * 1024).await {
        Ok(bytes) => bytes,
        Err(error) => {
            // Streaming anomaly — never serve silently: a loud 500 keeps a
            // green-looking bench artifact honest.
            return Response::builder()
                .status(500)
                .body(axum::body::Body::from(format!(
                    "sealed-bench body collect failed: {error}"
                )))
                .expect("error response");
        }
    };

    // THE MEASURED STEP — theSealedEntry round trip on the serve path.
    let opened = seal.0.round_trip(payload.as_ref());

    let mut response = Response::builder()
        .status(parts.status)
        .body(axum::body::Body::from(opened))
        .expect("sealed response rebuild");
    *response.headers_mut() = parts.headers;
    response
}

type SealLayerArc = std::sync::Arc<SealLayer>;

// ── boot the bench router for the mode ─────────────────────────────────────

async fn boot_router(
    mode: &str,
) -> (Router, String, String) {
    let (inner, admin_token) = boot::seeded_router().await;
    let (layer, description) = SealLayer::new(mode);

    let router = match layer {
        SealLayer::Noop => inner,
        _ => inner.layer(axum::middleware::from_fn_with_state(
            SealLayerArc::new(layer),
            seal_middleware,
        )),
    };

    (router, admin_token, description)
}

async fn try_connect(
    addr: std::net::SocketAddr,
) -> Option<hyper::client::conn::http1::SendRequest<FullBody>> {
    let stream = tokio::net::TcpStream::connect(addr).await.ok()?;
    stream.set_nodelay(true).ok();
    let (send, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .ok()?;
    tokio::task::spawn(async move {
        let _ = connection.await;
    });
    Some(send)
}

async fn wait_until_pong(addr: std::net::SocketAddr) {
    for _ in 0..200 {
        if let Ok(Some(mut send)) =
            tokio::time::timeout(Duration::from_millis(250), try_connect(addr)).await
        {
            let request = hyper::Request::builder()
                .method(hyper::http::Method::GET)
                .uri(hyper::Uri::from_static("http://bench/server/ping"))
                .header("host", "bench")
                .body(FullBody::new(hyper::body::Bytes::new()))
                .expect("ping request");
            if let Ok(response) = send.send_request(request).await {
                let _ = response.into_body().collect().await;
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("bench server never answered /server/ping");
}

async fn run() -> serde_json::Value {
    let args = parse_args(&std::env::args().skip(1).collect::<Vec<_>>());

    let (router, admin_token, description) = boot_router(&args.mode).await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("ephemeral bind");
    let addr = listener.local_addr().expect("listen addr");

    let shutdown = std::sync::Arc::new(tokio::sync::Notify::new());
    let shutdown_task = {
        let shutdown = std::sync::Arc::clone(&shutdown);
        async move {
            shutdown.notified().await;
        }
    };
    let server = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(shutdown_task)
            .await
            .expect("bench server");
    });

    wait_until_pong(addr).await;

    let shapes = shapes();
    let started = Instant::now();
    let deadline = started + Duration::from_secs(args.secs);

    let stats = run_load(addr, &shapes, &admin_token, args.concurrency, deadline).await;
    let measured = started.elapsed().as_secs_f64();

    shutdown.notify_waiters();
    server.abort();

    let samples: Vec<u64> = stats
        .latencies_ns
        .iter()
        .map(|&ns| u64::try_from(ns).unwrap_or(u64::MAX))
        .collect();
    let percentiles = directus_xtest::loadgen::percentiles_blocking(
        samples,
        QUANTILES.to_vec(),
    )
    .await;

    let mut report = report_json(
        "e2e",
        measured,
        args.concurrency,
        &stats,
        [percentiles[0], percentiles[1], percentiles[2], percentiles[3]],
    );
    report["mode"] = serde_json::json!(args.mode);
    report["seal_layer"] = serde_json::json!(description);
    report["matrix"] = serde_json::json!("crates/api/tests/goldens/matrix.json (56 shapes)");
    report["db"] = serde_json::json!("sqlite in-memory, shadow-selftest seed shape");

    report
}

fn main() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("sealed bench runtime");

    let report = runtime.block_on(run());

    println!("{}", serde_json::to_string_pretty(&report).expect("report"));
    let out = parse_args(&std::env::args().skip(1).collect::<Vec<_>>()).out;
    if let Some(out) = out {
        write_report(std::path::Path::new(&out), &report);
    }
}
