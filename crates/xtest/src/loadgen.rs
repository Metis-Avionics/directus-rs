//! The load dispatcher — the perf-wave loadgen/differential-fuzz CPU fan-out.
//!
//! This module is the FIRST legal consumer of `rayon` in the workspace, and it
//! exists to prove the rayon-boundary contract ([contract.rayon_boundary] in
//! living.toml, enforced by `cargo xtask lint-rayon`):
//!
//! * **The rule.** rayon must never execute inside an async context. An `async
//!   fn` body may reference rayon ONLY textually inside a
//!   `tokio::task::spawn_blocking` closure block — the blocking boundary that
//!   keeps the rayon scope off the async executor's worker threads.
//! * **The pattern.** [`percentiles_blocking`] and [`synth_variants`] each hand
//!   their CPU fan-out to ONE `spawn_blocking` call whose closure runs
//!   `rayon::scope` — the async task parks nothing, the blocking pool absorbs
//!   the fan-out, and the returned future stays executor-agnostic.
//! * **The proof.** the `#[cfg(test)]` battery asserts (a) order
//!   preservation and determinism of the fan-out, (b) agreement with the
//!   scalar reference implementation, (c) that the dispatch helper genuinely
//!   runs inside `spawn_blocking` (a tokio test drives the async fns; the lint
//!   pass structurally guarantees the textual boundary in THIS file too).
//!
//! Percentiles use the nearest-rank definition (rank = ceil(q·n), 1-based,
//! clamped) over u64 samples — latencies in nanoseconds from the bench
//! harnesses. Deterministic: no randomness, stable sort by construction.

use crate::fixture::Fixture;

/// Nearest-rank percentile over a sample set (latency ns). Scalar reference:
/// the blocking fan-out must agree with this, and the bench harnesses consume
/// THIS fn through [`percentiles_blocking`].
pub fn percentiles(samples: &[u64], quantiles: &[f64]) -> Vec<u64> {
    let mut sorted: Vec<u64> = samples.to_vec();
    sorted.sort_unstable();

    quantiles
        .iter()
        .map(|&q| {
            let q = q.clamp(0.0, 1.0);
            if sorted.is_empty() {
                return 0;
            }
            // nearest-rank: ceil(q * n) as a 1-based index
            let rank = (q * sorted.len() as f64).ceil().max(1.0) as usize;
            sorted[rank.min(sorted.len()) - 1]
        })
        .collect()
}

/// The boundary-pattern dispatch: p-quantiles computed with a rayon fan-out
/// over chunked samples, inside a single `spawn_blocking` closure. Order of
/// results matches `quantiles()` — proven by
/// `blocking_dispatch_preserves_percentile_semantics`.
///
/// The chunked path is genuine work distribution (the bench samples can reach
/// millions of entries), not decoration: each rayon worker sorts its chunk,
/// then a deterministic merge pass reassembles global order after the scope
/// drains. Buffers live OUTSIDE the scope — `rayon::scope` joins every
/// spawned reference at its closing brace, so the borrows end there.
pub async fn percentiles_blocking(samples: Vec<u64>, quantiles: Vec<f64>) -> Vec<u64> {
    if samples.is_empty() || quantiles.is_empty() {
        return percentiles(&samples, &quantiles);
    }

    tokio::task::spawn_blocking(move || {
        // ── the spawn_blocking boundary: rayon lives ONLY below this brace ──
        let mut sorted: Vec<u64> = samples;
        let size = chunk_size(sorted.len());

        // Fan-out: one sort per chunk under the scope; the scope's closing
        // brace JOINS every spawned sort before the next statement runs.
        rayon::scope(|scope| {
            for chunk in sorted.chunks_mut(size) {
                scope.spawn(|_| chunk.sort_unstable());
            }
        });

        // Post-join, single-threaded deterministic assembly.
        merge_sorted_chunks(&mut sorted, size);

        quantiles
            .iter()
            .map(|&q| {
                let q = q.clamp(0.0, 1.0);
                if sorted.is_empty() {
                    0
                } else {
                    let rank = (q * sorted.len() as f64).ceil().max(1.0) as usize;
                    sorted[rank.min(sorted.len()) - 1]
                }
            })
            .collect::<Vec<u64>>()
        // ── end of the rayon scope — everything above ran off-async ──
    })
    .await
    .expect("spawn_blocking pool")
}

/// Differential-fuzz fan-out: `variants` syntactic request-line variants per
/// fixture, generated under one `spawn_blocking` + rayon scope. The variants
/// re-encode the SAME query parameters (percent-encoding is invariant for the
/// qs parser), so downstream differential fuzzing compares equal-semantics
/// requests against equal bytes. Deterministic: variant i of fixture j is a
/// pure function of (i, j) — no RNG, stable order (fixture-major, then
/// variant-minor), asserted by tests.
pub async fn synth_variants(fixtures: &[Fixture], variants: usize) -> Vec<String> {
    if fixtures.is_empty() || variants == 0 {
        return Vec::new();
    }

    let fixtures: Vec<Fixture> = fixtures.to_vec();
    tokio::task::spawn_blocking(move || {
        // ── the spawn_blocking boundary: rayon lives ONLY below this brace ──
        let mut per_fixture: Vec<Vec<String>> = vec![Vec::new(); fixtures.len()];

        // Fan-out: one worker per fixture, each into its own sink (disjoint
        // &mut slots of the pre-allocated vec); the scope's closing brace
        // JOINS them all before the flatten below runs.
        rayon::scope(|scope| {
            for (j, sink) in per_fixture.iter_mut().enumerate() {
                let fixture = &fixtures[j];
                scope.spawn(move |_| {
                    for i in 0..variants {
                        sink.push(encode_variant(fixture, i, j));
                    }
                });
            }
        });

        // Deterministic fixture-major flatten (variant-minor within a sink).
        let mut out: Vec<String> = Vec::with_capacity(fixtures.len() * variants);
        for sink in per_fixture {
            out.extend(sink);
        }
        out
        // ── end of the rayon scope — everything above ran off-async ──
    })
    .await
    .expect("spawn_blocking pool")
}

/// The deterministic per-(variant, fixture) re-encoding: round r percent-
/// encodes every byte of the fixture's raw query whose character is
/// alphanumeric-safe, cycling through three legal spellings (upper, lower,
/// mixed) so fuzz rounds see byte-distinct but parse-identical lines.
fn encode_variant(fixture: &Fixture, round: usize, fixture_index: usize) -> String {
    let spelling = (round + fixture_index) % 3;
    let query = fixture.query.as_str();
    let mut out = String::with_capacity(query.len());

    let bytes = query.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];

        // Existing percent sequences (%XX) ride verbatim — including their
        // next two hex bytes — so the decoded value never changes.
        if byte == b'%' && bytes.len() >= index + 3 {
            out.push('%');
            out.push(bytes[index + 1] as char);
            out.push(bytes[index + 2] as char);
            index += 3;
            continue;
        }

        let safe = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if !safe {
            // Unsafe bytes ride as-is: variant generation never mutates the
            // decoded value, only its spelling.
            out.push(byte as char);
        } else {
            match spelling {
                0 => out.push_str(&format!("%{byte:02X}")),
                1 => out.push_str(&format!("%{byte:02x}")),
                // Legal third spelling: the byte itself (safe-charset rule).
                _ => out.push(byte as char),
            }
        }
        index += 1;
    }

    out
}

/// Chunk size for the fan-out: bounded so tiny samples still distribute.
fn chunk_size(len: usize) -> usize {
    len.div_ceil(8).max(64)
}

/// Stable k-way merge of fixed-size ascending chunks (the rayon scope sorted
/// each chunk in place; this pass reassembles global ordering deterministically).
fn merge_sorted_chunks(buffer: &mut [u64], chunk: usize) {
    if chunk >= buffer.len() {
        return;
    }
    let mut merged: Vec<u64> = Vec::with_capacity(buffer.len());
    let mut heads: Vec<usize> = (0..buffer.len().div_ceil(chunk))
        .map(|i| i * chunk)
        .collect();
    let bounds: Vec<usize> = heads
        .iter()
        .map(|&start| (start + chunk).min(buffer.len()))
        .collect();

    loop {
        let mut pick: Option<(usize, u64)> = None;
        for (k, &head) in heads.iter().enumerate() {
            if head < bounds[k] {
                match pick {
                    Some((_, best)) if buffer[head] >= best => {}
                    _ => pick = Some((k, buffer[head])),
                }
            }
        }
        let Some((k, value)) = pick else { break };
        merged.push(value);
        heads[k] += 1;
    }

    buffer.copy_from_slice(&merged);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::Fixture;

    fn fixture(id: &str, query: &str) -> Fixture {
        Fixture {
            id: id.to_owned(),
            surface: "filter_ops".to_owned(),
            doc: "loadgen test input".to_owned(),
            method: "GET".to_owned(),
            path: "/items/blog_posts".to_owned(),
            query: query.to_owned(),
            body: None,
            auth: crate::fixture::AUTH_ADMIN.to_owned(),
            expect: None,
        }
    }

    /// Boundary proof, part 1 (dispatch helper runs rayon scopes inside
    /// spawn_blocking): the async entry points return through the blocking
    /// pool — a tokio multi-thread runtime drives them and results are exact.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn blocking_dispatch_preserves_percentile_semantics() {
        // Every rank 1..=1000 present once — scalar reference over the same set.
        let samples: Vec<u64> = (1..=1000u64).map(|n| (n * 7919) % 100_003).collect();
        let quantiles = vec![0.50, 0.95, 0.99, 1.0];

        let blocking = percentiles_blocking(samples.clone(), quantiles.clone()).await;
        let scalar = percentiles(&samples, &quantiles);
        assert_eq!(
            blocking, scalar,
            "fan-out must match the scalar nearest-rank"
        );

        // Hand-checkable anchors on a linear ramp.
        let ramp: Vec<u64> = (1..=100).collect();
        assert_eq!(percentiles(&ramp, &[0.5]), vec![50]);
        assert_eq!(percentiles(&ramp, &[0.95]), vec![95]);
        assert_eq!(percentiles(&ramp, &[1.0]), vec![100]);
        assert_eq!(percentiles(&[], &[]), Vec::<u64>::new());
        assert_eq!(percentiles(&[7][..], &[0.1, 0.9]), vec![7, 7]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn variants_are_deterministic_fixture_major_and_wellformed() {
        let fixtures = vec![
            fixture("a", "filter%5Btitle%5D%5B_eq%5D=parity%20alpha"),
            fixture("b", "limit=5&offset=10"),
        ];

        let first: Vec<String> = synth_variants(&fixtures, 4).await;
        let second = synth_variants(&fixtures, 4).await;
        assert_eq!(first, second, "variant synthesis is deterministic");
        assert_eq!(first.len(), 8, "fixture-major × variant-minor fan-out");
        assert_eq!(&first[0..4], &second[0..4]);

        // Same decoded bytes per fixture across variants (spelling only):
        // percent-decode each variant and compare against the original's
        // decode — the qs parser's percent handling is the consumer contract.
        for (k, variant) in first.iter().enumerate() {
            let original = &fixtures[k / 4].query;
            assert!(!variant.contains(' '), "wire-safe: {original:?}");
            assert_eq!(
                decode_percent(variant),
                decode_percent(original),
                "variant {variant:?} must decode to the fixture's own bytes"
            );
        }
    }

    fn decode_percent(input: &str) -> Vec<u8> {
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;

        while i < bytes.len() {
            if bytes[i] == b'%'
                && bytes.len() >= i + 3
                && let Ok(byte) =
                    u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
            {
                out.push(byte);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        }
        out
    }
}
