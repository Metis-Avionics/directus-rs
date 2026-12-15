//! The Netlify adapter — the fork's
//! `api/src/deployment/drivers/netlify.ts` (503 LOC) split into:
//!
//! * [`client`] — the `@netlify/api` SDK subset the driver exercises, rebuilt
//!   on the transport seam with the exact wire shapes (base
//!   `https://api.netlify.com/api/v1`, Bearer auth, picoquery-style query
//!   serialization, and the SDK's 429-retry: `MAX_RETRY=5`, wait
//!   `max(X-RateLimit-Reset*1000 − now, 1000)`).
//! * [`driver`] — the `NetlifyDriver` trait impl (mappings verbatim).
//! * [`logs`] — the pure `socketeer` log protocol state machine (`\r`/ANSI
//!   cleaning, `report` completion, `Failing build` → stderr — byte-exact,
//!   the live WSS dial is the documented D3 seam).

pub mod client;
pub mod driver;
pub mod logs;

pub use driver::{NetlifyDriver, map_status};
pub use logs::strip_ansi;
