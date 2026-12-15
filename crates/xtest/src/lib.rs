//! `directus-xtest` — the conformance harness for the directus-rs strangler
//! project. It proves behavioral parity against the live Node fork reference
//! (`/home/mint/directus`, runbook: `docs/PARITY_HARNESS.md` in that repo).
//!
//! # Architecture
//!
//! ```text
//! matrix.rs      canonical fixture matrix: one request per query-engine
//!                surface, derived from the fork's request grammar
//!                (api/src/controllers/items.ts + api/src/utils/sanitize-query.ts)
//!                and the REBORN quirk ledger. Persisted as JSON in fixtures/.
//! boot.rs        boots the fork (fresh sqlite, env-only flags), seeds via
//!                scripts/parity-seed.py, returns an admin token.
//! http.rs        minimal blocking HTTP/1.1 client; byte-exact bodies.
//! normalize.rs   NODE_ENV-stability normalization + header selection.
//! capture.rs     golden capture: fixture → live reference → goldens/*.json.
//! shadow.rs      shadow-diff: identical request to Node and Rust; first
//!                divergence per route, with offending bytes.
//! negative.rs    quirk-ledger error cases; error-envelope byte parity.
//! ```
//!
//! # Normalization rules (exact — mirrored in living.toml [contract.xtest])
//!
//! Both capture and shadow-diff apply the SAME normalizer to both sides, so
//! bytes converge on everything the fork's ambient environment varies and on
//! nothing else:
//!
//! 1. **Header selection.** Only `content-type`, `x-powered-by`,
//!    `cache-control`, `vary`, `allow` are recorded and compared, in that
//!    declared order, names lowercased, values trimmed, first occurrence wins.
//!    Every other header (`date`, `content-length`, `etag`, `connection`,
//!    `set-cookie`, …) is excluded *by construction* — never stored, never
//!    compared. Date/content-length are re-derived per connection; etag varies
//!    with stack redaction; hop-by-hop headers are not conformance surface.
//! 2. **`stack_dev_redaction`.** With `NODE_ENV=development` the fork includes
//!    `extensions.stack` (absolute host paths) in error envelopes. That key is
//!    REMOVED from every `errors[i].extensions` object of an error envelope
//!    (status ≥ 400 whose body parses as `{"errors": [...]}`). Key order is
//!    preserved (`preserve_order`): removal cannot displace `code`, which the
//!    fork places last. Success bodies are never normalized — byte-exact.
//!    The Rust side implements the identical rule so the bug-for-bug
//!    aggregate-500 capture (quirk ledger) diffs clean.
//! 3. **No other transformation.** Bodies must be valid UTF-8 or the harness
//!    errors loudly ([`HarnessError::NonUtf8Body`]); no timestamp rewriting, no
//!    key sorting — JSON key order is part of the parity we hold byte-exact
//!    (docs/CONFORMANCE.md §3, hence `serde_json/preserve_order`).
//!
//! # Reproducibility
//!
//! Golden capture always runs against a FRESH bootstrap (`boot.rs` deletes the
//! sqlite file; the fork creates the admin user only on install, from
//! `ADMIN_EMAIL`/`ADMIN_PASSWORD` env — CLI flags are ignored on the fork), then
//! seeds deterministically via the reference `scripts/parity-seed.py`. Fixture
//! policy inherits the seed script's rule: never define `id` explicitly on
//! `POST /collections` (fork auto-adds the PK; duplicates otherwise).
//!
//! # Loud degradation
//!
//! Every failure crossing the API boundary is a typed [`HarnessError`] — no
//! panics, no swallowed results, no partially-written goldens. Missing servers
//! time out loudly ([`HarnessError::Timeout`]), non-JSON bodies keep their
//! exact bytes, malformed fixtures are rejected at load with the file name.

pub mod boot;
pub mod capture;
pub mod diff;
pub mod fixture;
pub mod http;
pub mod loadgen;
pub mod matrix;
pub mod negative;
pub mod normalize;
pub mod shadow;
pub mod soak;

mod error;

pub use error::{HarnessError, HarnessResult};
