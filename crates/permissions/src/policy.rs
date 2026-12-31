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
    /// Allowed field projection; `None` grants NO fields (null/empty cell).
    /// Only an explicit `"*"` entry is the wildcard grant.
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
            // Fail closed: an unknown peer (empty ip) never satisfies a
            // restricted policy (dogfood 2026-12-18), and a present
            // non-string ip_access cell admits nobody (2026-12-19 sweep).
            directus_core::ip::ip_access_allows(row.get("ip_access"), &identity.ip)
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

/// Harden6b S2: keep only policies still linked to `identity` by a
/// live `directus_access` row whose `ip_access` admits the peer —
/// linkage rules mirror [`fetch_policies`] exactly (role rows for the
/// role tree, the user row, public rows only when the tree is empty).
async fn revalidate_policies(
    db: &Db,
    identity: &Accountability,
    policies: &[String],
) -> Result<Vec<String>, DbError> {
    let policy_cast = directus_db::cast_suffix(db.dialect(), "uuid");
    let q = db.dialect();
    let qid = |name: &str| q.quote_identifier(name);
    let mut live = Vec::new();
    for policy in policies {
        let mut query = directus_db::Sql::raw(format!(
            "SELECT {}.{} AS {}, {}.{} AS {}, {}.{} AS {} \
             FROM {} LEFT JOIN {} ON {}.{} = {}.{} \
             WHERE {}.{} = ",
            qid("directus_access"),
            qid("role"),
            qid("role"),
            qid("directus_access"),
            qid("user"),
            qid("user"),
            qid("directus_policies"),
            qid("ip_access"),
            qid("ip_access"),
            qid("directus_access"),
            qid("directus_policies"),
            qid("directus_policies"),
            qid("id"),
            qid("directus_access"),
            qid("policy"),
            qid("directus_access"),
            qid("policy"),
        ));
        query.push_bind(Value::String(policy.clone()));
        query.text.push_str(&policy_cast);
        let rows = db.fetch_rows(&query).await?;
        let linked = rows.iter().any(|row| {
            let role = row.get("role").and_then(Value::as_str);
            let user = row.get("user").and_then(Value::as_str);
            let linkage = role.is_some_and(|role| identity.roles.iter().any(|r| r == role))
                || (user.is_some() && user == identity.user.as_deref())
                || (identity.roles.is_empty() && role.is_none() && user.is_none());
            linkage && directus_core::ip::ip_access_allows(row.get("ip_access"), &identity.ip)
        });
        if linked {
            live.push(policy.clone());
        }
    }
    Ok(live)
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

    // Harden6b S2 (revocation mid-request): the policy list was read by
    // an earlier query (`fetch_policies`); a revocation landing between
    // the two — access row deleted, or ip_access tightened — must not
    // be honoured from the stale list. Re-prove, per policy, that an
    // access row still links it to this identity (same linkage rules
    // as `fetch_policies`) and that ip_access still admits the peer.
    let policies = revalidate_policies(db, identity, policies).await?;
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
            // Fail-closed field projection (2026-12-19 sweep): `fields`
            // rides as CSV text on every dialect; a JSON array cell is
            // honoured as the list it spells, and any other present
            // non-null shape grants NO fields — the previous
            // as_str()-or-None read turned type confusion into
            // inherit-the-whole-collection.
            let fields = match row.get("fields") {
                None | Some(Value::Null) => None,
                Some(Value::String(raw)) if raw.trim().is_empty() => None,
                Some(Value::String(raw)) => Some(
                    raw.split(',')
                        .map(str::trim)
                        .filter(|field| !field.is_empty())
                        .map(str::to_owned)
                        .collect(),
                ),
                Some(Value::Array(items)) => Some(
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect(),
                ),
                Some(_) => Some(Vec::new()),
            };

            let raw_permissions =
                parse_filter_cell(row.get("permissions").cloned().unwrap_or(Value::Null));
            let raw_validation =
                parse_filter_cell(row.get("validation").cloned().unwrap_or(Value::Null));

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

/// A permission/validation filter cell as stored: postgres jsonb and
/// mysql JSON arrive parsed, but sqlite (and text columns generally)
/// carry the JSON DOCUMENT AS TEXT. Parse a string cell that spells a
/// JSON object back into the object — without this, the engine's merge
/// skipped the non-object filter and the row-level restriction silently
/// vanished on sqlite (2026-12-19 fail-open sweep, HIGH). A string that
/// does not parse to an object rides through unchanged, so downstream
/// fail-closed checks refuse it loudly instead of dropping it.
fn parse_filter_cell(cell: Value) -> Value {
    match cell {
        Value::String(text) => {
            // Round-two interaction fix: a text cell spelling JSON `null`
            // (or empty) is the stored form of "no filter", exactly like
            // a SQL NULL. Round one left it a string, substitution turned
            // it into `Some(Null)`/`Some("")`, and the engine/validation
            // then refused EVERY read/create for that row — fail-closed
            // but wrong. Normalize to Null so it substitutes to None.
            if text.trim().is_empty() {
                return Value::Null;
            }
            match serde_json::from_str::<Value>(&text) {
                Ok(parsed @ Value::Object(_)) => parsed,
                Ok(Value::Null) => Value::Null,
                _ => Value::String(text),
            }
        }
        other => other,
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use directus_db::Sql;
    use serde_json::json;

    /// Fail-open sweep 2026-12-19 (HIGH): on sqlite the permission filter
    /// is JSON TEXT; it must arrive at the engine as the object it spells,
    /// and a type-confused `fields` cell must grant no fields.
    #[tokio::test]
    async fn sqlite_json_text_permission_filter_is_parsed_not_dropped() {
        let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
            .await
            .expect("sqlite");
        db.execute_in_transaction(&[
            Sql::raw("CREATE TABLE directus_policies (id TEXT PRIMARY KEY, ip_access TEXT)"),
            Sql::raw("CREATE TABLE directus_access (id TEXT PRIMARY KEY, role TEXT, user TEXT, policy TEXT)"),
            Sql::raw("INSERT INTO directus_policies VALUES ('p1', NULL)"),
            Sql::raw("INSERT INTO directus_access VALUES ('a1', NULL, NULL, 'p1')"),
            Sql::raw("CREATE TABLE directus_permissions (id INTEGER PRIMARY KEY, policy TEXT, collection TEXT, action TEXT, fields, permissions TEXT, validation TEXT)"),
            Sql::raw("INSERT INTO directus_permissions VALUES (1, 'p1', 'posts', 'read', 'id,title', '{\"status\":{\"_eq\":\"published\"}}', '{\"name\":{\"_eq\":\"ada\"}}')"),
            Sql::raw("INSERT INTO directus_permissions VALUES (2, 'p1', 'posts', 'read', 42, 'not-json', NULL)"),
        ])
        .await
        .expect("seed");
        let identity = Accountability::public("127.0.0.1");
        let rows = fetch_permissions(&db, &identity, &["p1".to_owned()], "read", None)
            .await
            .expect("fetch");
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0].permissions,
            Some(json!({"status": {"_eq": "published"}}))
        );
        assert_eq!(rows[0].validation, Some(json!({"name": {"_eq": "ada"}})));
        assert_eq!(
            rows[0].fields,
            Some(vec!["id".to_owned(), "title".to_owned()])
        );
        // Type-confused fields grant nothing; unparseable filter rides
        // through as a string so the engine refuses it (never dropped).
        assert_eq!(rows[1].fields, Some(Vec::new()));
        assert_eq!(rows[1].permissions, Some(json!("not-json")));
    }

    /// Round-two interaction: text cells spelling `null` / empty are
    /// "no filter" (None), not a refusal of every read/create.
    #[tokio::test]
    async fn null_text_filter_cells_mean_no_filter() {
        let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
            .await
            .expect("sqlite");
        db.execute_in_transaction(&[
            Sql::raw("CREATE TABLE directus_permissions (id INTEGER PRIMARY KEY, policy TEXT, collection TEXT, action TEXT, fields, permissions TEXT, validation TEXT)"),
            // Harden6b revalidation (merged): fetch_permissions re-proves
            // the policy is still linked to the identity, so the fixture
            // seeds the public access row fetch_policies would have used.
            Sql::raw("CREATE TABLE directus_policies (id TEXT PRIMARY KEY, ip_access TEXT)"),
            Sql::raw("CREATE TABLE directus_access (id TEXT PRIMARY KEY, role TEXT, user TEXT, policy TEXT)"),
            Sql::raw("INSERT INTO directus_policies VALUES ('p1', NULL)"),
            Sql::raw("INSERT INTO directus_access VALUES ('a1', NULL, NULL, 'p1')"),
            Sql::raw("INSERT INTO directus_permissions VALUES (1, 'p1', 'posts', 'read', 'id', 'null', '')"),
            Sql::raw("INSERT INTO directus_permissions VALUES (2, 'p1', 'posts', 'read', 'id', '', 'null')"),
        ])
        .await
        .expect("seed");
        let identity = Accountability::public("127.0.0.1");
        let rows = fetch_permissions(&db, &identity, &["p1".to_owned()], "read", None)
            .await
            .expect("fetch");
        assert_eq!(rows.len(), 2);
        for row in &rows {
            assert_eq!(row.permissions, None);
            assert_eq!(row.validation, None);
        }
    }
}
