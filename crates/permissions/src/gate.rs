//! The gate — the `processAst` subset for the items read/write paths
//! (`api/src/permissions/modules/process-ast/process-ast.ts`).
//!
//! Order of checks is fork-exact:
//! 1. build the field map (aggregate crash shape detected here),
//! 2. every traversed collection must be active (`assertCollectionActive`),
//! 3. admin/accountability-null → existence validation only,
//! 4. non-admin → policies + permissions fetch, existence validation, then
//!    per-path field permission validation with the byte-exact Forbidden
//!    reasons, and the permission rows returned for the engine's filter merge.
//!
//! Field-level masking deviates at M1 (see module docs in lib.rs): rows carry
//! their filter to the engine, which merges it into the query — the fork's
//! per-row CASE/WHEN flag machinery (`inject-cases`) is a documented seam.

use crate::field_map::{
    FieldMapOutcome, FieldMapQuery, RelationResolver, field_map_from_query,
    validate_path_existence, validate_path_permissions,
};
use crate::policy::{PermissionRow, fetch_permissions, fetch_policies};
use crate::{Accountability, DirectusError};
use std::collections::BTreeSet;

/// What the engine needs to proceed after a gate pass.
#[derive(Debug, Clone, Default)]
pub struct GateOutcome {
    /// Permission rows for the queried action — the engine merges their
    /// filters (admin flows get an empty vec: no gate applies).
    pub rows: Vec<PermissionRow>,
}

/// Parity mode for the fork's aggregate-crash quirk (orchestrator directive:
/// mode-flagged — golden bytes by default; correct aggregates behind the
/// `parity.crash_replication` config flag).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggregateParity {
    /// Replicate the fork byte-exact: aggregate-crash shapes → 500
    /// INTERNAL_SERVER_ERROR `fields is not iterable` (fork bytes).
    ReplicateForkBytes,
    /// Serve correct aggregates; the extractor tolerates the object shape.
    CorrectAggregate,
}

impl AggregateParity {
    /// Config parse: `parity.crash_replication` — `1/true/on` (default) keeps
    /// the fork byte-replication; `0/false/off` serves correct aggregates.
    pub fn from_config_flag(enabled: bool) -> Self {
        if enabled {
            Self::ReplicateForkBytes
        } else {
            Self::CorrectAggregate
        }
    }
}

/// Bundle of the schema-facing callbacks the gate needs, so `process_ast`
/// stays a two-argument call (fork passes a `Context` object likewise).
/// `Send + Sync` bounds keep the handler future shareable across tokio tasks.
pub struct GateContext<'a> {
    /// The relational hop resolver for filter/selection traversal.
    pub resolver: &'a (dyn RelationResolver + Sync),
    /// Registry lookup: active status per collection (`archived` = inactive).
    pub collection_status: &'a (dyn Fn(&str) -> Option<String> + Sync),
    /// Registry lookup: field names per collection.
    pub schema_fields: &'a (dyn Fn(&str) -> Option<BTreeSet<String>> + Sync),
}

/// The read/other-permission evaluation path: process the query AST through
/// the permission gate against `db` and `identity`, returning the outcome
/// typed by the [`GateOutcome`] contract.
pub async fn process_ast(
    db: &directus_db::Db,
    context: &GateContext<'_>,
    identity: &Accountability,
    action: &str,
    collection: &str,
    query: &FieldMapQuery,
    parity: AggregateParity,
) -> Result<GateOutcome, DirectusError> {
    let outcome = field_map_from_query(context.resolver, collection, query);

    let field_map = match outcome {
        FieldMapOutcome::Map(map) => map,
        FieldMapOutcome::ForkAggregateCrash => {
            if parity == AggregateParity::ReplicateForkBytes {
                return Err(DirectusError::Internal);
            }
            // Correct-aggregate mode: the extractor tolerates object shapes.
            field_map_from_query(
                context.resolver,
                collection,
                &FieldMapQuery {
                    selection: query.selection.clone(),
                    filter_paths: query.filter_paths.clone(),
                    sort_parts: query.sort_parts.clone(),
                    aggregate: None,
                    group: query.group.clone(),
                },
            )
            .map_outcome()?
        }
    };

    // Every traversed collection must be active, not just the one addressed.
    for traversed in field_map.collections() {
        assert_collection_active(&traversed, &(context.collection_status))?;
    }

    // Admin (or internal null accountability): existence validation only.
    if identity.admin {
        for (path, entry) in field_map.read.iter().chain(field_map.other.iter()) {
            validate_path_existence(
                path,
                path,
                &entry.collection,
                &entry.fields,
                context.schema_fields,
            )?;
        }

        return Ok(GateOutcome::default());
    }

    // Non-admin: policy rows + permission projection.
    let policies = fetch_policies(db, identity)
        .await
        .map_err(crate::policy::db_error_to_service)?;

    let collections: Vec<String> = field_map.collections().into_iter().collect();
    let permissions = fetch_permissions(db, identity, &policies, action, Some(&collections))
        .await
        .map_err(crate::policy::db_error_to_service)?;

    // Read action gates everything with the same rows; for other actions the
    // fork fetches explicit read rows too (readPermissions) — the M1 fixture
    // only exercises the read action (write paths valve at the service), so a
    // single fetch is equivalent here; revisit with M4 writes.
    let read_permissions = permissions.clone();

    // Validate field existence first (fork order).
    for (path, entry) in field_map.read.iter().chain(field_map.other.iter()) {
        validate_path_existence(
            path,
            path,
            &entry.collection,
            &entry.fields,
            context.schema_fields,
        )?;
    }

    // Then permissions per group.
    for (path, entry) in &field_map.other {
        validate_path_permissions(path, &entry.collection, &entry.fields, &permissions)?;
    }

    for (path, entry) in &field_map.read {
        validate_path_permissions(path, &entry.collection, &entry.fields, &read_permissions)?;
    }

    Ok(GateOutcome { rows: permissions })
}

trait MapOutcome {
    fn map_outcome(self) -> Result<crate::field_map::FieldMap, DirectusError>;
}

impl MapOutcome for FieldMapOutcome {
    fn map_outcome(self) -> Result<crate::field_map::FieldMap, DirectusError> {
        match self {
            FieldMapOutcome::Map(map) => Ok(map),
            FieldMapOutcome::ForkAggregateCrash => Err(DirectusError::Internal),
        }
    }
}

/// Collection statuses that refuse item access. Directus 12.8.0:
/// collections deactivated through licence resolution carry
/// `inactive-license` instead of `inactive` — both refuse, as does
/// the older `archived` spelling. Anything else (notably `active`)
/// passes; an unknown status is not invented into a refusal here.
pub fn collection_status_is_inactive(status: &str) -> bool {
    matches!(status, "archived" | "inactive" | "inactive-license")
}

/// `assertCollectionActive` subset: inactive collections error out. The fork's
/// admin branch raises `CollectionInactiveError`; the non-admin branch first
/// checks collection access and otherwise reports the Forbidden reason.
/// M1 fixture collections are all active; the branch is pinned by tests.
pub fn assert_collection_active<FS>(
    collection: &str,
    collection_status: &FS,
) -> Result<(), DirectusError>
where
    FS: Fn(&str) -> Option<String>,
{
    let status = collection_status(collection);

    match status.as_deref() {
        Some(status) if !collection_status_is_inactive(status) => Ok(()),
        Some(_) => Err(DirectusError::CollectionInactive {
            collection: collection.to_owned(),
        }),
        None => Err(crate::field_map::create_collection_forbidden_error(
            "", collection,
        )),
    }
}

#[cfg(test)]
mod inactive_status_tests {
    use super::*;

    /// 12.8.0: `inactive-license` refuses exactly like `inactive` /
    /// `archived`; `active` passes.
    #[test]
    fn inactive_license_status_refuses() {
        for status in ["archived", "inactive", "inactive-license"] {
            assert!(collection_status_is_inactive(status), "{status}");
            assert!(
                assert_collection_active("posts", &|_| Some(status.to_owned())).is_err(),
                "{status}"
            );
        }
        assert!(!collection_status_is_inactive("active"));
        assert!(assert_collection_active("posts", &|_| Some("active".to_owned())).is_ok());
    }
}
