//! Task sub-modules — composite tasks that run more than one process.
//!
//! Only the scan-target bootstrap lives here today ([`scan_target`]); adding a
//! task beyond the scan-target bootstrap is a separate ownership decision (see
//! AGENTS.md and living.toml).

pub mod scan_target;
