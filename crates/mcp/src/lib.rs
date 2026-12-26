//! `directus-mcp` — the MCP parity lane (rmcp), the fork's `/mcp` surface in
//! pure Rust on the api's axum router.
//!
//! ## Doctrine (extension doctrine, user 2026-12-15)
//!
//! **MCP is a parity-only lane.** The native `daf-agents` surface
//! (crates/agents) is the primary agentic transport; this crate exists to
//! mirror the fork's MCP wire surface (the fork ships a native MCP server:
//! `api/src/controllers/mcp/` → `api/src/ai/mcp/`), never to invent on it.
//!
//! ## The data invariant (same rule as the agents)
//!
//! **Tool code reaches data ONLY through `directus-store`'s `DataAccess`
//! repositories, behind the permission gate.** A tool never touches a
//! database client, never receives raw repository handles, and never
//! broadens its caller's accountability. The permission gate is part of the
//! store implementation (the trait is the facade — see crates/store module
//! docs), so a transport that can call `DataAccess` is already gated.
//!
//! During the migration the runtime carries
//! [`directus_store::PlaceholderDataAccess`], so every tool call reports the
//! loud [`NotImplemented`](directus_core::error::DirectusError::NotImplemented)
//! valve instead of pretending data access works — the wire shape is real
//! today, the data plane lands at M4 with the real store wiring.
//!
//! ## Fork route inventory (what the fork serves; mirrored here)
//!
//! | Fork surface | This crate |
//! |---|---|
//! | `POST /mcp` (JSON-RPC over a simplified single-request transport; `GET` → 405 `Allow: POST`) | rmcp `StreamableHttpService`, stateless, nested under `/mcp` (`routes.mount_guard_env` = `MCP_ENABLED`) |
//! | unauthenticated → `401` + `WWW-Authenticate: Bearer resource_metadata="…/​.well-known/oauth-protected-resource/mcp", scope="mcp:access"` | [`auth`], same header construction (RFC 6750/9728) |
//! | OAuth lane checks: header-only transport, `mcp:access` scope, audience `PUBLIC_URL/mcp` | [`auth`] scaffold seam — typed decision + loud M4 valve (login endpoint lands it) |
//! | settings gate `mcp_enabled` ("MCP must be enabled") | [`gates::McpSettings`] (env scaffold until the settings-table read lands M4) |
//! | rate limiters ahead of authenticate | [`rate_limit`] — daf-resilience `TokenBucket`, the probed fixed-window fork mapping |
//! | tool catalog `ALL_TOOLS` (11 tools; 12.8.0 removed `system-prompt`) + registry root tools | [`inventory`] + [`handler::DirectusMcpServer`] |
//! | `/.well-known/*` OAuth discovery (12.8.0: OAuth+CIMD on by default, MCP opt-in, DCR off) | [`oauth`] metadata + fail-closed authorize/token/register valves, mounted only when OAuth is effectively on; full OAuth + `/mcp-oauth/clients` admin CRUD remain M4 |
//!
//! ## Mounting
//!
//! `router()` returns an axum `Router` the api crate merges exactly once
//! (the Track C console seam pattern: one merge call, feature-gated). With
//! `MCP_ENABLED` unset/false the returned router carries no `/mcp` route, so
//! requests fall through to the api's fork-exact `ROUTE_NOT_FOUND` fallback
//! — the fork does not mount the route at all without the env.

#![forbid(unsafe_code)]

pub mod auth;
pub mod gates;
pub mod handler;
pub mod inventory;
pub mod oauth;
pub mod rate_limit;
pub mod router;

pub use handler::DirectusMcpServer;
pub use inventory::{McpToolSpec, ROOT_TOOLS, TOOLS};
pub use rate_limit::{McpRateLimiter, McpRateLimiterConfig};
pub use router::{McpRuntime, router};
