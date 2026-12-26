//! `directus-permissions` — the gate every read/write path passes through.
//!
//! M0 scope: the variable vocabulary filters may reference, the accountability
//! a request carries, and the placeholder type that holds raw permission
//! filter JSON until the typed AST lands (M1 read engine / M4 policy engine).
//!
//! The eventual production wiring (policy caching, sealed permission tiers)
//! rides on the `daf-six` platform dependency — see
//! docs/PLATFORM_INTEGRATION.md.
//!
//! M1 scope (items-read engine): `policy` fetches the exact rows the fork
//! writes (`directus_access` → `directus_policies` → `directus_permissions`
//! with `$VARIABLE` substitution), `field_map` builds the processAst gate
//! input with the fork's flat-dotted-key + relation-hop semantics, `gate`
//! orchestrates existence/permission validation with byte-exact Forbidden
//! reasons. Field-level masking merges permission filters at the query engine
//! (M1 subset); the fork's per-row CASE/WHEN flag machinery (`inject-cases.ts`,
//! `get-cases.ts`) is the documented seam for per-item conditional masking and
//! lands with its first parity fixture that requires it.

pub mod field_map;
pub mod gate;
pub mod policy;

pub use directus_core::error::DirectusError;

use serde_json::{Map, Value};
use std::collections::BTreeSet;

/// The `$VARIABLE` kinds a permission filter may reference — upstream
/// `packages/utils` interpolates these inside filter JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Variable {
    /// `$CURRENT_USER` — the verified user id.
    CurrentUser,
    /// `$CURRENT_ROLE` — the starting role id.
    CurrentRole,
    /// `$CURRENT_ROLES` — the full role tree of the accountability.
    CurrentRoles,
    /// `$CURRENT_FIELD` — the special in-filter field variable.
    CurrentField,
}

impl Variable {
    /// Upstream wire spelling, e.g. `$CURRENT_USER`.
    pub const fn as_wire(&self) -> &'static str {
        match self {
            Self::CurrentUser => "$CURRENT_USER",
            Self::CurrentRole => "$CURRENT_ROLE",
            Self::CurrentRoles => "$CURRENT_ROLES",
            Self::CurrentField => "$CURRENT_FIELD",
        }
    }

    /// Parse from wire (exact case; `$current_user` is *not* this variable).
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw {
            "$CURRENT_USER" => Some(Self::CurrentUser),
            "$CURRENT_ROLE" => Some(Self::CurrentRole),
            "$CURRENT_ROLES" => Some(Self::CurrentRoles),
            "$CURRENT_FIELD" => Some(Self::CurrentField),
            _ => None,
        }
    }
}

/// Who a request is for, upstream `req.accountability`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accountability {
    /// `directus_users.id` — `None` for public requests.
    pub user: Option<String>,
    /// `directus_roles.id` — `None` for public requests.
    pub role: Option<String>,
    /// `fetchRolesTree` result — root-first role ids the request resolves into.
    pub roles: Vec<String>,
    /// Admin accountability: every permission check auto-passes.
    pub admin: bool,
    /// App-access accountability.
    pub app: bool,
    /// The request ip the fork's accountability carries.
    pub ip: String,
    /// Session token when the request rides a session JWT.
    pub session: Option<String>,
    /// Share id when the request rides a public share link. Share
    /// accountability is never admin/app (fork share posture).
    pub share: Option<String>,
}

impl Accountability {
    /// Fully public request (no token).
    pub fn public(ip: &str) -> Self {
        Self {
            user: None,
            role: None,
            roles: Vec::new(),
            admin: false,
            app: false,
            ip: ip.to_owned(),
            session: None,
            share: None,
        }
    }

    /// Internal admin accountability (`roles` from the resolved identity when
    /// available; empty here — internal flows have no policy rows to fetch).
    pub fn admin(user: &str, ip: &str) -> Self {
        Self {
            user: Some(user.to_owned()),
            role: None,
            roles: Vec::new(),
            admin: true,
            app: false,
            ip: ip.to_owned(),
            session: None,
            share: None,
        }
    }

    /// Full accountability from a verified identity (crates/auth mapping).
    // Identity fields are the verified-token record verbatim; a
    // parameter struct would just rename the same eight fields.
    #[allow(clippy::too_many_arguments)]
    pub fn from_identity(
        user: Option<String>,
        role: Option<String>,
        roles: Vec<String>,
        admin: bool,
        app: bool,
        session: Option<String>,
        share: Option<String>,
        ip: &str,
    ) -> Self {
        // Share sessions never carry admin/app, whatever the share
        // role's policies say (fork: app_access/admin_access false).
        let (admin, app) = if share.is_some() {
            (false, false)
        } else {
            (admin, app)
        };
        Self {
            user,
            role,
            roles,
            admin,
            app,
            ip: ip.to_owned(),
            session,
            share,
        }
    }

    /// `isAdmin` port (`api/src/middleware/is-admin.ts`): accountability null
    /// or admin flag true.
    pub fn is_admin(&self) -> bool {
        self.admin
    }
}

/// Raw permission-filter payload (upstream `directus_permissions.permissions`
/// / `validation` / `preset` JSON), typed as a placeholder until the M1/M4
/// engines define the filter AST.
///
/// The useful M0 operation is variable discovery: which `$VARIABLE`s does this
/// filter reference — needed before any filter evaluation to decide whether a
/// permission can even be compiled without an authenticated user.
#[derive(Debug, Clone, PartialEq)]
pub struct PermissionFilter(Value);

impl PermissionFilter {
    /// Adopts a raw permission JSON as the filter payload.
    pub fn from_json(value: Value) -> Self {
        Self(value)
    }

    /// The empty filter: an object with no keys, matching the fork's
    /// all-allowing empty permission value.
    pub fn empty() -> Self {
        Self(Value::Object(Map::new()))
    }

    /// The raw JSON, still upstream-shaped (keys like `_eq`, `_and`, …).
    pub fn raw(&self) -> &Value {
        &self.0
    }

    /// Every `$VARIABLE` kind referenced anywhere inside the filter,
    /// deduplicated, ordered by first appearance for stable diagnostics.
    pub fn referenced_variables(&self) -> Vec<Variable> {
        let mut found: BTreeSet<Variable> = BTreeSet::new();
        let mut order: Vec<Variable> = Vec::new();
        scan(&self.0, &mut found, &mut order);
        order
    }
}

fn scan(value: &Value, found: &mut BTreeSet<Variable>, order: &mut Vec<Variable>) {
    match value {
        Value::String(raw) => {
            if let Some(variable) = Variable::from_wire(raw)
                && found.insert(variable)
            {
                order.push(variable);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| scan(item, found, order)),
        Value::Object(map) => map.values().for_each(|item| scan(item, found, order)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn variable_wire_roundtrip() {
        for (raw, expected) in [
            ("$CURRENT_USER", Variable::CurrentUser),
            ("$CURRENT_ROLE", Variable::CurrentRole),
            ("$CURRENT_ROLES", Variable::CurrentRoles),
            ("$CURRENT_FIELD", Variable::CurrentField),
        ] {
            assert_eq!(Variable::from_wire(raw), Some(expected), "{raw}");
            assert_eq!(expected.as_wire(), raw);
        }
        assert_eq!(Variable::from_wire("$current_user"), None);
        assert_eq!(Variable::from_wire("CURRENT_USER"), None);
    }

    #[test]
    fn variables_are_discovered_in_first_appearance_order() {
        let filter = PermissionFilter::from_json(json!({
            "_and": [
                { "user_created": { "_eq": "$CURRENT_USER" } },
                { "_or": [
                    { "role": { "_eq": "$CURRENT_ROLE" } },
                    { "roles": { "_in": ["$CURRENT_ROLES", "0b1f"] } }
                ] }
            ]
        }));

        let variables = filter.referenced_variables();
        assert_eq!(
            variables,
            vec![
                Variable::CurrentUser,
                Variable::CurrentRole,
                Variable::CurrentRoles,
            ]
        );
    }

    #[test]
    fn empty_and_untouched_filters_report_no_variables() {
        assert!(PermissionFilter::empty().referenced_variables().is_empty());
        let scalar = PermissionFilter::from_json(json!(42));
        assert!(scalar.referenced_variables().is_empty());
    }

    #[test]
    fn accountability_helpers_capture_public_and_admin() {
        let public = Accountability::public("10.0.0.1");
        assert!(!public.admin);
        assert_eq!(public.user, None);

        let admin = Accountability::admin("0a1b", "10.0.0.1");
        assert!(admin.admin);
        assert_eq!(admin.user.as_deref(), Some("0a1b"));
    }
}
