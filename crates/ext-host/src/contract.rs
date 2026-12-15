//! Embedded contract bytes (the crates/web / crates/db pattern):
//! `CONTRACT.toml` is machine-checked by `tests/contract.rs`, which
//! `include_str!`s BOTH the contract file and the real manifests — pin
//! drift fails the gate, never a client.

/// The ext-host contract rows (parsed + asserted by `tests/contract.rs`).
pub const CONTRACT_TOML: &str = include_str!("../CONTRACT.toml");

/// This crate's manifest, as compiled (the dependency-shape assertions read
/// these bytes, not the workspace state).
pub const CRATE_MANIFEST: &str = include_str!("../Cargo.toml");

/// The workspace manifest as compiled (the single-pinned dep table).
pub const WORKSPACE_MANIFEST: &str = include_str!("../../../Cargo.toml");
