//! Static system collection rows — the `@directus/system-data` port subset the
//! schema merge needs (`src/collections/collections.yaml`, fork `defaults` with
//! `system: true` on every row). Row order is the fork yaml's order.
//!
//! Only `collection` + `singleton` + `sort_field` + `accountability` + `note`
//! are materialized: the items-read engine never surfaces more of the static
//! meta (fields of system tables come from physical introspection in the
//! registry; deeper static fields land with their first consuming feature).
//!
//! Captured facts: 33 rows; `directus_settings` is the only singleton;
//! `directus_access` carries `sort_field: sort`; the rows with
//! `accountability: None` mirror the yaml `accountability: null` overrides.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
/// One pinned system collection: a `directus_collections` row's meta fields.
pub struct SystemCollectionRow {
    /// The system collection's name.
    pub collection: &'static str,
    /// Whether it is a singleton (the yaml `singleton: true` ones).
    pub singleton: bool,
    /// The yaml note, when one is pinned.
    pub note: Option<&'static str>,
    /// The pinned sort field, when any.
    pub sort_field: Option<&'static str>,
    /// The pinned accountability, or `None` for the yaml `accountability: null`
    /// overrides.
    pub accountability: Option<&'static str>,
}

/// The pinned system rows the registry overlays (contract-table backed).
pub fn system_collection_rows() -> &'static [SystemCollectionRow] {
    SYSTEM_ROWS
}

const SYSTEM_ROW_NAMES: &[&str] = &[
    "directus_access",
    "directus_activity",
    "directus_collections",
    "directus_comments",
    "directus_fields",
    "directus_files",
    "directus_folders",
    "directus_migrations",
    "directus_permissions",
    "directus_policies",
    "directus_presets",
    "directus_relations",
    "directus_revisions",
    "directus_roles",
    "directus_sessions",
    "directus_settings",
    "directus_users",
    "directus_dashboards",
    "directus_panels",
    "directus_notifications",
    "directus_shares",
    "directus_flows",
    "directus_operations",
    "directus_translations",
    "directus_versions",
    "directus_extensions",
    "directus_deployments",
    "directus_deployment_projects",
    "directus_deployment_runs",
    "directus_oauth_clients",
    "directus_oauth_codes",
    "directus_oauth_consents",
    "directus_oauth_tokens",
];

/// Mirrors `isSystemCollection` (`packages/system-data`): prefix check AND
/// exact membership.
pub fn is_system_collection(collection: &str) -> bool {
    collection.starts_with("directus_") && SYSTEM_ROW_NAMES.contains(&collection)
}

static SYSTEM_ROWS: &[SystemCollectionRow] = &[
    SystemCollectionRow {
        collection: "directus_access",
        singleton: false,
        note: Some("$t:directus_collection.directus_access"),
        sort_field: Some("sort"),
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_activity",
        singleton: false,
        note: Some("$t:directus_collection.directus_activity"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_collections",
        singleton: false,
        note: Some("$t:directus_collection.directus_collections"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_comments",
        singleton: false,
        note: Some("$t:directus_collection.directus_comments"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_fields",
        singleton: false,
        note: Some("$t:directus_collection.directus_fields"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_files",
        singleton: false,
        note: Some("$t:directus_collection.directus_files"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_folders",
        singleton: false,
        note: Some("$t:directus_collection.directus_folders"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_migrations",
        singleton: false,
        note: Some("$t:directus_collection.directus_migrations"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_permissions",
        singleton: false,
        note: Some("$t:directus_collection.directus_permissions"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_policies",
        singleton: false,
        note: Some("$t:directus_collection.directus_policies"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_presets",
        singleton: false,
        note: Some("$t:directus_collection.directus_presets"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_relations",
        singleton: false,
        note: Some("$t:directus_collection.directus_relations"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_revisions",
        singleton: false,
        note: Some("$t:directus_collection.directus_revisions"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_roles",
        singleton: false,
        note: Some("$t:directus_collection.directus_roles"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_sessions",
        singleton: false,
        note: Some("$t:directus_collection.directus_sessions"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_settings",
        singleton: true,
        note: Some("$t:directus_collection.directus_settings"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_users",
        singleton: false,
        note: Some("$t:directus_collection.directus_users"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_dashboards",
        singleton: false,
        note: Some("$t:directus_collection.directus_dashboards"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_panels",
        singleton: false,
        note: Some("$t:directus_collection.directus_panels"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_notifications",
        singleton: false,
        note: Some("$t:directus_collection.directus_notifications"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_shares",
        singleton: false,
        note: Some("$t:directus_collection.directus_shares"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_flows",
        singleton: false,
        note: Some("$t:directus_collection.directus_flows"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_operations",
        singleton: false,
        note: Some("$t:directus_collection.directus_operations"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_translations",
        singleton: false,
        note: Some("$t:directus_collection.directus_translations"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_versions",
        singleton: false,
        note: Some("$t:directus_collection.directus_versions"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_extensions",
        singleton: false,
        note: Some("$t:directus_collection.directus_extensions"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_deployments",
        singleton: false,
        note: Some("$t:directus_collection.directus_deployments"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_deployment_projects",
        singleton: false,
        note: Some("$t:directus_collection.directus_deployment_projects"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_deployment_runs",
        singleton: false,
        note: Some("$t:directus_collection.directus_deployment_runs"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_oauth_clients",
        singleton: false,
        note: Some("$t:directus_collection.directus_oauth_clients"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_oauth_codes",
        singleton: false,
        note: Some("$t:directus_collection.directus_oauth_codes"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_oauth_consents",
        singleton: false,
        note: Some("$t:directus_collection.directus_oauth_consents"),
        sort_field: None,
        accountability: None,
    },
    SystemCollectionRow {
        collection: "directus_oauth_tokens",
        singleton: false,
        note: Some("$t:directus_collection.directus_oauth_tokens"),
        sort_field: None,
        accountability: None,
    },
];
