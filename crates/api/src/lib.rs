//! `directus-api` — the axum binary crate of the directus-rs migration
//! (lib target so the shadow selftest drives the same router in-process).
//!
//! M1 scope: `/server/ping`, `/server/info`, `/server/health` (quirk-gated)
//! and the items read/create slice served natively against the sqlite/postgres
//! engine. `POST /items/:collection/query` stays unrouted (fork removed it →
//! `ROUTE_NOT_FOUND` parity). Valve: handler NotImplemented degrades loudly to
//! SERVICE_UNAVAILABLE (no fallback rung wired inside this process).
//!
//! M4 scope (crates/auth `login`): the `/auth/login` · `/auth/refresh` ·
//! `/auth/logout` routes (`crate::auth`) — email+password → argon2 verify →
//! access/refresh tokens, the `directus_sessions` write, session-cookie
//! resolution in the authenticate layer, and the fork's exact error bytes.

pub mod auth;
pub mod http;
pub mod items;
pub mod ladder;
pub mod server;
pub mod state;

pub use server::router;
