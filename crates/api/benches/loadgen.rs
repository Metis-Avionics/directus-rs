//! Bench harness shared module: the 56-shape load driver.
//!
//! Both [[bench]] targets (`e2e`, `rss_capture`) and the standalone sealed
//! bench crate (`crates/api/benches-sealed/`) include this module via
//! `#[path]` — ONE source of truth for the request shapes, the raw-hyper
//! transport, and the report serialization.
//!
//! Shapes: the committed rung matrix (`crates/api/tests/goldens/matrix.json`,
//! 56 entries — the same bytes the shadow selftest replays). All 56 ride the
//! load, with one documented posture: `post_create` carries its capture-time
//! body (pinned `id: 6`) — under load the first insert succeeds and every
//! later one takes the identical constraint-error path on BOTH engines, so
//! comparability holds (no row spam; the write pipeline + error envelope stay
//! in the mix). The 404-quirk POST (`/items/blog_posts/query`, fork-removed
//! route) rides as the exact 404 shape.
//!
//! Transport: raw hyper client (no reqwest) — the measurement must see the
//! protocol stack, not convenience-shape overhead. One HTTP/1.1 connection
//! per worker; responses drain sequentially per worker, so the connection is
//! ready between shapes; a lost connection re-handshakes once and retries the
//! shape. Latencies are per-request monotonic ns; percentiles are nearest-
//! rank via `directus_xtest::loadgen::percentiles_blocking` (the rayon
//! boundary consumer the lint blesses: spawn_blocking + rayon::scope).

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::http::{Method, Uri};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use std::time::{Duration, Instant};

/// hyper 1.x client body over raw bytes (one definition, one name).
pub type FullBody = Full<Bytes>;

/// The rung matrix bytes — the committed goldens (56 fixed request shapes).
pub const MATRIX: &str = include_str!("../tests/goldens/matrix.json");

/// One load shape: (id, method) over the 56-shape matrix.
#[derive(Debug, Clone)]
pub struct Shape {
    /// The shape's stable id (the matrix entry key).
    pub id: String,
    /// The wire method (GET/POST — the capture-time verb).
    pub method: String,
    /// The absolute path with its `?query` attached — the matrix stores
    /// the exact wire path.
    pub path: String,
    /// The POST body when the shape is a POST (the capture-time body,
    /// verbatim; `None` otherwise).
    pub body: Option<String>,
}

/// Parse the matrix into load shapes, ordered by id (deterministic — the
/// worker stride rides this list).
pub fn shapes() -> Vec<Shape> {
    let entries: Vec<Value> = serde_json::from_str(MATRIX).expect("goldens matrix parses");
    let mut shapes: Vec<Shape> = entries
        .into_iter()
        .map(|entry| Shape {
            id: entry
                .get("id")
                .and_then(Value::as_str)
                .expect("shape id")
                .to_owned(),
            method: entry
                .get("method")
                .and_then(Value::as_str)
                .expect("shape method")
                .to_owned(),
            path: entry
                .get("path")
                .and_then(Value::as_str)
                .expect("shape path")
                .to_owned(),
            body: entry.get("body").and_then(Value::as_str).map(str::to_owned),
        })
        .collect();
    shapes.sort_by(|a, b| a.id.cmp(&b.id));
    shapes
}

/// One measured request round trip. `Ok(nanos)` = a completed probe;
/// `Err(())` = the connection is gone (the caller re-handshakes).
async fn probe_one(
    send: &mut hyper::client::conn::http1::SendRequest<FullBody>,
    shape: &Shape,
    token: &str,
) -> Result<u128, ()> {
    let started = Instant::now();

    let uri = Uri::builder()
        .scheme("http")
        .authority("bench")
        .path_and_query(shape.path.clone())
        .build()
        .map_err(|_| ())?;

    let mut builder = hyper::Request::builder()
        .method(Method::from_bytes(shape.method.as_bytes()).expect("matrix method"))
        .uri(uri)
        .header("host", "bench")
        .header("accept", "application/json");

    if shape.body.is_some() {
        builder = builder.header("content-type", "application/json");
    }

    if !token.is_empty() {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }

    let payload = shape
        .body
        .as_ref()
        .map_or_else(Bytes::new, |body| Bytes::from(body.clone()));
    let request = builder.body(FullBody::new(payload)).map_err(|_| ())?;

    let response = send.send_request(request).await.map_err(|_| ())?;
    // Drain the body: the shape cost INCLUDES the transfer-decode (both
    // engines serialize the same responses over the same transport).
    let _ = response.into_body().collect().await;

    Ok(started.elapsed().as_nanos())
}

/// Load driver: bounded-concurrency workers over the shape list until
/// `deadline`. One connection per worker; re-handshake once on a lost one.
pub async fn run_load(
    base_addr: std::net::SocketAddr,
    shapes: &[Shape],
    token: &str,
    concurrency: usize,
    deadline: Instant,
) -> LoadStats {
    let mut handles = Vec::with_capacity(concurrency);

    for worker in 0..concurrency {
        let shapes = shapes.to_vec();
        let token = token.to_owned();
        let (tx, rx) = tokio::sync::oneshot::channel::<Vec<u128>>();
        handles.push(rx);

        tokio::task::spawn(async move {
            let mut samples: Vec<u128> = Vec::new();
            let mut send = connect(base_addr).await;

            // Deterministic worker stride: worker w starts on shape w, then
            // advances `concurrency` per completed request — together the
            // workers walk the whole matrix per round, in order.
            let mut n = worker;

            while Instant::now() < deadline {
                let shape = &shapes[n % shapes.len()];

                match probe_one(&mut send, shape, &token).await {
                    Ok(elapsed) => {
                        samples.push(elapsed);
                        n += concurrency;
                    }
                    Err(()) => {
                        // Connection went away: back off, re-handshake, and
                        // retry THE SAME shape (the stride advances only on a
                        // measured probe — no shape lost, none double-counted
                        // as the same request twice).
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        send = connect(base_addr).await;
                    }
                }
            }

            let _ = tx.send(samples);
        });
    }

    let mut latencies: Vec<u128> = Vec::new();
    let mut total = 0u64;
    for rx in handles {
        if let Ok(samples) = rx.await {
            total += u64::try_from(samples.len()).unwrap_or(u64::MAX);
            latencies.extend(samples);
        }
    }

    LoadStats {
        shapes: u64::try_from(shapes.len()).unwrap_or_default(),
        requests: total,
        latencies_ns: latencies,
    }
}

async fn connect(addr: std::net::SocketAddr) -> hyper::client::conn::http1::SendRequest<FullBody> {
    let stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("bench connect");
    stream.set_nodelay(true).ok();

    let (send, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("bench handshake");

    tokio::task::spawn(async move {
        let _ = connection.await;
    });

    send
}

/// Raw load outcome (percentiles are computed by the caller through the
/// boundary-pattern dispatcher).
#[derive(Debug, Clone)]
pub struct LoadStats {
    /// Number of shapes in the matrix (56).
    pub shapes: u64,
    /// Completed requests across all workers.
    pub requests: u64,
    /// Per-request latencies in ns (unordered — percentile input).
    pub latencies_ns: Vec<u128>,
}

/// The latency-quantile anchor list: p50, p95, p99, max (all nearest-rank).
pub const QUANTILES: [f64; 4] = [0.50, 0.95, 0.99, 1.0];

/// Serialize the standard report (numbers only — the harness posture notes
/// ride the committed artifact copies in crates/api/benches/data/).
pub fn report_json(
    label: &str,
    duration_secs: f64,
    concurrency: usize,
    stats: &LoadStats,
    latencies: [u64; 4],
) -> Value {
    let req_per_sec = if duration_secs <= 0.0 {
        0.0
    } else {
        (stats.requests as f64 / duration_secs).round()
    };

    serde_json::json!({
        "label": label,
        "duration_secs": duration_secs,
        "concurrency": concurrency,
        "matrix_shapes": stats.shapes,
        "requests": stats.requests,
        "req_per_sec": req_per_sec,
        "latency_ns": {
            "p50": latencies[0],
            "p95": latencies[1],
            "p99": latencies[2],
            "max": latencies[3],
        },
    })
}

/// Write the report pretty-printed (artifact posture: committed JSON).
pub fn write_report(path: &std::path::Path, report: &Value) {
    let pretty = serde_json::to_string_pretty(report).expect("report serializes");
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("artifact dir");
    }
    std::fs::write(path, pretty + "\n").expect("artifact write");
}
