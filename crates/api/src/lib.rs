//! `directus-api` — the axum binary crate of the directus-rs migration
//! (lib target so the shadow selftest drives the same router in-process).
//!
//! M1 scope: `/server/ping`, `/server/info`, `/server/health` (quirk-gated)
//! and the items read/create slice served natively against the sqlite/postgres
//! engine. `POST /items/:collection/query` stays unrouted (fork removed it →
//! `ROUTE_NOT_FOUND` parity). Valve: handler NotImplemented degrades loudly to
//! SERVICE_UNAVAILABLE (no fallback rung wired inside this process).
//!
//! The schema-apply rung routes the fork's schema-management write slice:
//! `POST /collections` + `/relations` + `/permissions` (+ `/policies`, the
//! same items-create shape the fork's PoliciesService serves) — the DDL and
//! meta-row writes `collections.rs`/`relations.rs`/`permissions.rs` own, and
//! the db crate's DDL emitter mirrors.

mod auth;
mod body;
pub mod collections;
pub mod extensions_studio;
pub mod files;
pub mod graphql;
pub mod grc;
pub mod http;
pub mod items;
pub mod ladder;
pub mod license_status;
pub mod management;
pub mod nested;
pub mod permissions;
pub mod reads;
pub mod relations;
pub mod schema_diff;
pub mod server;
pub mod state;
pub mod storage;
pub mod translate;
pub mod tus;
pub mod utils;
pub mod versions;
pub mod websocket;

pub use server::{router, serve};
