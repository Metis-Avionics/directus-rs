//! The console pages: landing, auth-gate placeholder, parity health, and the
//! not-found shell — plus the shared envelope rendering components
//! ([`envelope_view`]) that hold the *render parity* contract (wire order,
//! code last).

pub mod auth_gate;
pub mod envelope_view;
pub mod landing;
pub mod not_found;
pub mod parity_health;
