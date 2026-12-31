//! Licence-status surface (Directus 12.8.0 delta, original
//! implementation, labelled divergence).
//!
//! Upstream 12.8.0 adds licence-violation resolution: collections and
//! flows deactivated through it carry an `inactive-license` status and
//! can be restored from Settings > License. This build does NOT
//! implement Monospace licence validation, tier limits, grace periods
//! or violation resolution, and it never reads, accepts, or
//! circumvents a Monospace/Directus licence key (settings writes
//! reject `license_key`/`license_token` — see `management`).
//!
//! What it does serve, admin-only, is directus-rs's OWN licence state:
//!
//! * the operator-declared state (`DIRECTUS_RS_LICENSE_STATE` =
//!   `active` | `inactive-license`; anything else, including absence,
//!   is `unknown` — fail-closed, never assumed active);
//! * live counts of collections/flows currently carrying the
//!   `inactive-license` status, when those tables are readable
//!   (`null` when not — unknown, never zero-by-assumption);
//! * an explicit divergence label, so no client mistakes this shape
//!   for the upstream licence API.
//!
//! If any `inactive-license` rows exist, the reported status is
//! `inactive-license` whatever the operator declared: observed
//! deactivation outranks declaration.

use axum::extract::State;
use axum::response::Response;
use directus_core::error::DirectusError;
use directus_db::{Sql, SqlDialect};
use serde_json::{Value, json};

use crate::items::{Accountable, error_response};
use crate::management::{data, require_admin};
use crate::state::AppState;

/// The status value 12.8.0 assigns to licence-deactivated
/// collections/flows.
pub const INACTIVE_LICENSE: &str = "inactive-license";

/// Operator-declared directus-rs licence state. Deliberately tiny:
/// this build has no licence server to consult, so the only honest
/// states are declared-active, declared-inactive, and unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsLicenseState {
    /// Operator declared `active`.
    Active,
    /// Operator declared `inactive-license`.
    InactiveLicense,
    /// Absent, unrecognised, or unreadable — fail-closed default.
    Unknown,
}

impl RsLicenseState {
    /// Parse the operator declaration. Exact spellings only; garbage
    /// is `Unknown`, never a guess at intent.
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            Some("active") => Self::Active,
            Some(INACTIVE_LICENSE) => Self::InactiveLicense,
            _ => Self::Unknown,
        }
    }

    /// Read the declaration from the environment.
    pub fn from_env() -> Self {
        Self::parse(std::env::var("DIRECTUS_RS_LICENSE_STATE").ok().as_deref())
    }

    /// Wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::InactiveLicense => INACTIVE_LICENSE,
            Self::Unknown => "unknown",
        }
    }
}

/// Combine the declared state with observed `inactive-license` row
/// counts into the reported status. Observed deactivation wins;
/// unreadable counts (`None`) downgrade a declared `active` to
/// `unknown` — this surface never reports active on partial evidence.
pub fn resolve_status(
    declared: RsLicenseState,
    collections_inactive: Option<usize>,
    flows_inactive: Option<usize>,
) -> RsLicenseState {
    let observed = collections_inactive.unwrap_or(0) + flows_inactive.unwrap_or(0);
    if observed > 0 {
        return RsLicenseState::InactiveLicense;
    }
    if declared == RsLicenseState::Active
        && (collections_inactive.is_none() || flows_inactive.is_none())
    {
        return RsLicenseState::Unknown;
    }
    declared
}

/// The response body (inside the standard `data` envelope).
pub fn status_body(
    declared: RsLicenseState,
    collections_inactive: Option<usize>,
    flows_inactive: Option<usize>,
) -> Value {
    let status = resolve_status(declared, collections_inactive, flows_inactive);
    json!({
        "status": status.as_str(),
        "declared_status": declared.as_str(),
        "source": "directus-rs",
        "upstream_compatible": false,
        "divergence": "directus-rs reports its own licence state only; it does not validate, accept, or circumvent any Monospace/Directus licence key, and this shape is not the upstream licence API",
        "inactive_license": {
            "collections": collections_inactive,
            "flows": flows_inactive,
        },
        "resolve_violations": {
            "available": false,
            "reason": "licence-violation resolution is not implemented in directus-rs; restore inactive-license collections/flows by setting their status back to active",
        },
    })
}

/// Count rows carrying `inactive-license` in one table; `None` when
/// the table/column is unreadable (unknown, not zero).
async fn count_inactive_license(state: &AppState, table: &str) -> Option<usize> {
    let quoted = state.db.dialect().quote_identifier(table);
    let rows = state
        .db
        .fetch_rows(&Sql::raw(format!("SELECT * FROM {quoted}")))
        .await
        .ok()?;
    // A table without a status column cannot evidence the count.
    if rows.iter().all(|row| !row.contains_key("status")) && !rows.is_empty() {
        return None;
    }
    Some(
        rows.iter()
            .filter(|row| row.get("status").and_then(Value::as_str) == Some(INACTIVE_LICENSE))
            .count(),
    )
}

/// `GET /license/status` — admin-only licence-status surface
/// (divergence-labelled; see module docs).
pub async fn license_status(State(state): State<AppState>, acc: Accountable) -> Response {
    let run = async {
        require_admin(&acc.0, "directus_settings")?;
        let collections = count_inactive_license(&state, "directus_collections").await;
        let flows = count_inactive_license(&state, "directus_flows").await;
        Ok::<_, DirectusError>(data(status_body(
            RsLicenseState::from_env(),
            collections,
            flows,
        )))
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_state_parses_fail_closed() {
        assert_eq!(
            RsLicenseState::parse(Some("active")),
            RsLicenseState::Active
        );
        assert_eq!(
            RsLicenseState::parse(Some("inactive-license")),
            RsLicenseState::InactiveLicense
        );
        for raw in [
            None,
            Some(""),
            Some("ACTIVE"),
            Some("valid"),
            Some("inactive"),
        ] {
            assert_eq!(
                RsLicenseState::parse(raw),
                RsLicenseState::Unknown,
                "{raw:?}"
            );
        }
    }

    #[test]
    fn observed_deactivation_outranks_declaration() {
        assert_eq!(
            resolve_status(RsLicenseState::Active, Some(1), Some(0)),
            RsLicenseState::InactiveLicense
        );
        assert_eq!(
            resolve_status(RsLicenseState::Unknown, Some(0), Some(2)),
            RsLicenseState::InactiveLicense
        );
        assert_eq!(
            resolve_status(RsLicenseState::Active, Some(0), Some(0)),
            RsLicenseState::Active
        );
        // Partial evidence never reports active.
        assert_eq!(
            resolve_status(RsLicenseState::Active, None, Some(0)),
            RsLicenseState::Unknown
        );
        assert_eq!(
            resolve_status(RsLicenseState::Unknown, None, None),
            RsLicenseState::Unknown
        );
    }

    #[test]
    fn body_is_divergence_labelled_and_key_free() {
        let body = status_body(RsLicenseState::Unknown, None, Some(0));
        assert_eq!(body["status"], "unknown");
        assert_eq!(body["source"], "directus-rs");
        assert_eq!(body["upstream_compatible"], false);
        assert_eq!(body["inactive_license"]["collections"], Value::Null);
        assert_eq!(body["resolve_violations"]["available"], false);
        let text = body.to_string();
        assert!(!text.contains("license_key"), "{text}");
        assert!(!text.contains("license_token"), "{text}");
    }
}
