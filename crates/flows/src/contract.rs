//! The machine-checked contract bytes (the crates/db / crates/ext-host
//! convention): CONTRACT.toml, the crate manifest and the workspace manifest
//! are embedded and asserted by `tests/contract.rs`. Drift fails THE GATE,
//! never a client.

/// The flows contract — divergence ledger, limits parity, sandbox surface,
/// chain-seam rows.
pub const CONTRACT_TOML: &str = include_str!("../CONTRACT.toml");

/// This crate's manifest.
pub const CRATE_MANIFEST: &str = include_str!("../Cargo.toml");

/// The workspace manifest (two levels up).
pub const WORKSPACE_MANIFEST: &str = include_str!("../../../Cargo.toml");
