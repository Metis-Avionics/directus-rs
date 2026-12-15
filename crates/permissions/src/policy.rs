//! Permission-row projection — the fork's `fetch-policies.ts` +
//! `fetch-raw-permissions.ts` (+ `process-permissions.ts` variable
//! substitution) reading the same rows the Node fork writes
//! (`directus_access`, `directus_policies`, `directus_permissions`).
//!
//! No re-derivation: the policy ids, their order and the permission payloads
//! are exactly what the DB carries.

use crate::{Accountability, Variable};
use directus_core::error::DirectusError;
use directus_db::SqlDialect;
use directus_db::{Db, DbError, RowMap};
use serde_json::Value;

/// One resolved permission (fork `Permission` subset the read gate uses).
#[derive(Debug, Clone, PartialEq)]
pub struct PermissionRow {
    /// `directus_policies.id` of the owning policy.
    pub policy: String,
    /// The collection the permission row guards.
    pub collection: String,
    /// `create | read | update | delete | share`.
    pub action: String,
    /// Allowed field projection; `None` inherits the collection (empty JSON).
    pub fields: Option<Vec<String>>,
    /// The permission filter to merge — variable-substituted (see
    /// [`substitute_variables`]).
    pub permissions: Option<Value>,
    /// The validation-filter variant, when the row carries one.
    pub validation: Option<Value>,
    /// Full raw row (key order preserved for fidelity).
    pub raw: RowMap,
}

/// `fetchPolicies` port: policy ids for an accountability, ip-filtered, in the
/// fork's sort order (user rows last, role rows by role-tree order).
pub async fn fetch_policies(db: &Db, identity: &Accountability) -> Result<Vec<String>, DbError> {
    let mut rows: Vec<RowMap> = Vec::new();

    // fork: roleFilter = roles.length ? { role: { _in: roles } }
    //                            : { _and: [{role: {null}}, {user: {null}}] }
    //         filter = user ? { _or: [{user: {user}}, roleFilter] } : roleFilter
    // directus_access.role/user and directus_policies.id are uuid columns; the
    // text binds cast per dialect (cast_suffix — knex's untyped driver params).
    // Identifiers quote per dialect (oracle rung: unquoted `user` case-folds
    // to a USER function-word miss against the stored quoted-lowercase
    // column; knex quotes every identifier on oracle — same posture as the
    // fetchGlobalAccess queries in directus-auth).
    let role_cast = directus_db::cast_suffix(db.dialect(), "uuid");
    let user_cast = directus_db::cast_suffix(db.dialect(), "uuid");
    let q = db.dialect();
    let qid = |name: &str| q.quote_identifier(name);

    for role in &identity.roles {
        let mut query = directus_db::Sql::raw(format!(
            "SELECT {}.{} AS {}, {}.{} AS {}, \
             {}.{} AS {} \
             FROM {} LEFT JOIN {} ON {}.{} = {}.{} \
             WHERE {}.{} = ",
            qid("directus_policies"),
            qid("id"),
            qid("policy_id"),
            qid("directus_policies"),
            qid("ip_access"),
            qid("ip_access"),
            qid("directus_access"),
            qid("role"),
            qid("role"),
            qid("directus_access"),
            qid("directus_policies"),
            qid("directus_policies"),
            qid("id"),
            qid("directus_access"),
            qid("policy"),
            qid("directus_access"),
            qid("role"),
        ));
        query.push_bind(serde_json::Value::String(role.clone()));
        query.text.push_str(&role_cast);
        rows.extend(db.fetch_rows(&query).await?);
    }

    if identity.roles.is_empty() {
        // Public rows: both role and user unset.
        let public_rows = db
            .fetch_rows(&directus_db::Sql::raw(format!(
                "SELECT {}.{} AS {}, {}.{} AS {}, \
                 {}.{} AS {} \
                 FROM {} LEFT JOIN {} ON {}.{} = {}.{} \
                 WHERE {}.{} IS NULL AND {}.{} IS NULL",
                qid("directus_policies"),
                qid("id"),
                qid("policy_id"),
                qid("directus_policies"),
                qid("ip_access"),
                qid("ip_access"),
                qid("directus_access"),
                qid("role"),
                qid("role"),
                qid("directus_access"),
                qid("directus_policies"),
                qid("directus_policies"),
                qid("id"),
                qid("directus_access"),
                qid("policy"),
                qid("directus_access"),
                qid("role"),
                qid("directus_access"),
                qid("user"),
            )))
            .await?;
        rows.extend(public_rows);
    }

    if let Some(user) = &identity.user {
        let mut query = directus_db::Sql::raw(format!(
            "SELECT {}.{} AS {}, {}.{} AS {}, \
             {}.{} AS {} \
             FROM {} LEFT JOIN {} ON {}.{} = {}.{} \
             WHERE {}.{} = ",
            qid("directus_policies"),
            qid("id"),
            qid("policy_id"),
            qid("directus_policies"),
            qid("ip_access"),
            qid("ip_access"),
            qid("directus_access"),
            qid("role"),
            qid("role"),
            qid("directus_access"),
            qid("directus_policies"),
            qid("directus_policies"),
            qid("id"),
            qid("directus_access"),
            qid("policy"),
            qid("directus_access"),
            qid("user"),
        ));
        query.push_bind(serde_json::Value::String(user.clone()));
        query.text.push_str(&user_cast);
        rows.extend(db.fetch_rows(&query).await?);
    }

    // filterPoliciesByIp: drop rows whose ip_access excludes our ip.
    let filtered: Vec<RowMap> = rows
        .into_iter()
        .filter(|row| {
            let ip_access = row
                .get("ip_access")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty());

            if identity.ip.is_empty() {
                return true;
            }

            match ip_access {
                Some(ip_access) => {
                    let networks: Vec<String> = ip_access
                        .split(',')
                        .map(|part| part.trim().to_owned())
                        .collect();
                    // fork: ipInNetworks — exact literal match subset for M1
                    // (see SESSION_NOTES for the CIDR deviation note).
                    networks.contains(&identity.ip)
                }
                None => true,
            }
        })
        .collect();

    // fork sort: user rows (role null) last; role rows ordered by roles index.
    let mut filtered = filtered;
    filtered.sort_by(|a, b| {
        let role_a = a.get("role").and_then(Value::as_str);
        let role_b = b.get("role").and_then(Value::as_str);

        match (role_a, role_b) {
            (None, None) => std::cmp::Ordering::Equal,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some(_), None) => std::cmp::Ordering::Less,
            (Some(a), Some(b)) => {
                let index_a = identity.roles.iter().position(|r| r == a).unwrap_or(0);
                let index_b = identity.roles.iter().position(|r| r == b).unwrap_or(0);
                index_a.cmp(&index_b)
            }
        }
    });

    Ok(filtered
        .into_iter()
        .filter_map(|row| {
            row.get("policy_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect())
}

/// `fetchRawPermissions` + `processPermissions` port: rows for the policy set
/// and (action, collections), ordered by policy order, with `$VARIABLE`s
/// substituted from the accountability.
pub async fn fetch_permissions(
    db: &Db,
    identity: &Accountability,
    policies: &[String],
    action: &str,
    collections: Option<&[String]>,
) -> Result<Vec<PermissionRow>, DbError> {
    if policies.is_empty() {
        return Ok(Vec::new());
    }

    let mut permissions = Vec::new();

    // fork reads one query with policy IN (...) and action = action; then sorts
    // by the policy order. We keep policy order per policy set (sqlite binds).
    // directus_permissions.policy is a uuid column — dialect cast suffix.
    let policy_cast = directus_db::cast_suffix(db.dialect(), "uuid");
    for policy in policies {
        let mut query = directus_db::Sql::raw("SELECT * FROM directus_permissions WHERE policy = ");
        query.push_bind(serde_json::Value::String(policy.clone()));
        query.text.push_str(&policy_cast);
        query.text.push_str(" AND action = ");
        query.push_bind(serde_json::Value::String(action.to_owned()));

        if let Some(collections) = collections {
            if collections.is_empty() {
                continue;
            }

            query.text.push_str(" AND collection IN (");
            for (index, collection) in collections.iter().enumerate() {
                if index > 0 {
                    query.text.push_str(", ");
                }
                query.push_bind(serde_json::Value::String(collection.clone()));
            }
            query.text.push(')');
        }

        let rows = db.fetch_rows(&query).await?;

        for row in rows {
            let raw_fields = row.get("fields").and_then(Value::as_str);
            let fields = raw_fields.and_then(|raw| {
                if raw.is_empty() {
                    None
                } else {
                    // directus_permissions.fields is a CSV string
                    Some(raw.split(',').map(str::trim).map(str::to_owned).collect())
                }
            });

            let raw_permissions = row.get("permissions").cloned().unwrap_or(Value::Null);
            let raw_validation = row.get("validation").cloned().unwrap_or(Value::Null);

            permissions.push(PermissionRow {
                policy: policy.clone(),
                collection: row
                    .get("collection")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                action: row
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                fields,
                // processPermissions: parseFilter(...) substitutes $VARIABLEs
                permissions: substitute_variables(raw_permissions, identity),
                validation: substitute_variables(raw_validation, identity),
                raw: row,
            });
        }
    }

    Ok(permissions)
}

/// `parseDynamicVariable` variable-substitution subset
/// (`packages/utils/shared/parse-filter.ts`): `$CURRENT_USER` →
/// accountability.user, `$CURRENT_ROLE` → role, `$CURRENT_ROLES` → roles
/// array. Unknown/null variables substitute to `null` — matching the fork's
/// behavior of resolving missing context to null inside filters.
pub fn substitute_variables(filter: Value, identity: &Accountability) -> Option<Value> {
    match filter {
        Value::Null => None,
        Value::String(text) => Some(match Variable::from_wire(&text) {
            Some(Variable::CurrentUser) => identity
                .user
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
            Some(Variable::CurrentRole) => identity
                .role
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
            Some(Variable::CurrentRoles) => {
                Value::Array(identity.roles.iter().cloned().map(Value::String).collect())
            }
            Some(Variable::CurrentField) => Value::Null,
            None => {
                // fork: 'true'/'false'/'null' coercion happens in deepMap
                match text.as_str() {
                    "true" => Value::Bool(true),
                    "false" => Value::Bool(false),
                    "null" | "NULL" => Value::Null,
                    _ => Value::String(text),
                }
            }
        }),
        Value::Array(items) => Some(Value::Array(
            items
                .into_iter()
                .map(|item| substitute_variables(item, identity).unwrap_or(Value::Null))
                .collect(),
        )),
        Value::Object(map) => Some(Value::Object(
            map.into_iter()
                .map(|(key, value)| match substitute_variables(value, identity) {
                    Some(substituted) => (key, substituted),
                    None => (key, Value::Null),
                })
                .collect(),
        )),
        other => Some(other),
    }
}

/// Maps a storage failure onto the fork's 503 `SERVICE_UNAVAILABLE` shape,
/// naming the database service and the error's own wording.
pub fn db_error_to_service(error: DbError) -> DirectusError {
    DirectusError::ServiceUnavailable {
        service: "database".into(),
        reason: error.to_string(),
    }
}

/// `withAppMinimalPermissions` seam — static app-minimal permission payloads
/// (`@directus/system-data` app-access-permissions) are out of the M1 read
/// fixture scope (admin/public flows only); the hook stays typed so M4 wires
/// the static table without moving callers.
pub fn with_app_minimal_permissions(
    _identity: &Accountability,
    rows: Vec<PermissionRow>,
) -> Vec<PermissionRow> {
    rows
}
