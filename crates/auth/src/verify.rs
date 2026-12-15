//! Token verification — the fork's `authenticate.ts` + `get-accountability-for-token.ts`
//! read path (no login/refresh routes yet; password verification arrives with M4).
//!
//! Token → identity resolution, in the fork's exact order and error shapes:
//!
//! 1. *no token* → public accountability
//!    (`getAccountabilityForToken` returns the default unchanged),
//! 2. **JWT** (`isDirectusJWT`: decode, `iss === 'directus'`) →
//!    `verifyAccessJWT` (HS256 + issuer + required claims), then
//!    a `session` claim resolves through `directus_sessions`
//!    (`verifySessionJWT`: `token = <claim> AND expires >= now`,
//!    missing → `InvalidCredentials`),
//! 3. **static token** →
//!    `SELECT id, role FROM directus_users WHERE token = ? AND status = 'active'`,
//!    missing → `InvalidCredentials`,
//! 4. roles tree from `directus_roles.parent` (`fetchRolesTree`), and global
//!    admin/app access from `directus_access ⋈ directus_policies` with the
//!    fork's additive merge + ip_access restriction
//!    (`fetchGlobalAccessForQuery`).

use crate::jwt::{TokenClaims, is_directus_jwt, verify_access_jwt};
use directus_core::error::DirectusError;
use directus_db::{Db, DbError, RowMap, SqlDialect};
use serde_json::Value;

/// Dialect-aware identifier quoting (knex's per-dialect identifier quoting —
/// backticks on mysql2, double quotes on pg/sqlite). The fork's raw SQL reads
/// lower through knex compilers, so the port quotes the same names the same
/// way; mysql parses pg-style `"token"` as a string literal, never a column.
fn qid(db: &Db, identifier: &str) -> String {
    db.dialect().quote_identifier(identifier)
}

/// The identity a request carries after verification. Mirrors the fork's
/// `Accountability` subset the read engine consumes; `roles` is the
/// `fetchRolesTree` result (root → starting role order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdentity {
    /// `directus_users.id`, `None` for public.
    pub user: Option<String>,
    /// `directus_roles.id`, `None` for public.
    pub role: Option<String>,
    /// The `fetchRolesTree` walk (root first, as the permission engine consumes).
    pub roles: Vec<String>,
    /// Whether the role tree grants admin.
    pub admin: bool,
    /// Whether the role tree grants app access.
    pub app: bool,
    /// The share id when the request rides a share link.
    pub share: Option<String>,
    /// The session token id, when the verifier saw one.
    pub session: Option<String>,
    /// The request ip, as the fork's accountability records it.
    pub ip: String,
}

impl VerifiedIdentity {
    /// `createDefaultAccountability` — anonymous, no access.
    pub fn public(ip: impl Into<String>) -> Self {
        Self {
            user: None,
            role: None,
            roles: Vec::new(),
            admin: false,
            app: false,
            share: None,
            session: None,
            ip: ip.into(),
        }
    }
}

/// `getAccountabilityForToken` port.
///
/// `now_unix_ms` is injected: expiry checks stay pure (fork compares against
/// `new Date()` at query time).
pub async fn verify_token(
    db: &Db,
    token: Option<&str>,
    secret: &str,
    now_unix_ms: i64,
    ip: &str,
) -> Result<VerifiedIdentity, DirectusError> {
    let empty_secret = secret.is_empty();

    let Some(token) = token.filter(|token| !token.is_empty()) else {
        return Ok(VerifiedIdentity::public(ip));
    };

    if empty_secret {
        // The fork refuses to start without SECRET; a missing secret at verify
        // time is a service posture failure, not a client error.
        return Err(DirectusError::ServiceUnavailable {
            service: "jwt".into(),
            reason: "Couldn't verify token.".into(),
        });
    }

    if is_directus_jwt(token) {
        // isDirectusJWT only decodes — the fork swallows decode failures here
        // and falls through to the static-token branch.
        let payload = match verify_access_jwt(token, secret) {
            Ok(payload) => payload,
            Err(error) => {
                // fork: getAccountabilityForToken propagates the taxonomy
                // (InvalidToken 403 / TokenExpired 401 / ServiceUnavailable).
                return Err(error);
            }
        };

        let claims = TokenClaims::from_payload(&payload);

        // Session JWTs resolve through directus_sessions (verifySessionJWT).
        if let Some(session_token) = claims.session.as_deref() {
            verify_session_jwt(
                db,
                session_token,
                claims.id.as_deref(),
                claims.share.as_deref(),
                now_unix_ms,
            )
            .await?;
        }

        let roles = fetch_roles_tree(db, claims.role.as_deref())
            .await
            .map_err(db_error_to_service)?;
        let (admin, app) = fetch_global_access(db, claims.id.as_deref(), &roles, ip)
            .await
            .map_err(db_error_to_service)?;

        return Ok(VerifiedIdentity {
            user: claims.id,
            role: claims.role,
            roles,
            admin,
            app,
            share: claims.share,
            session: claims.session,
            ip: ip.to_owned(),
        });
    }

    // Static token branch: directus_users.token + active status. Identifiers
    // quote per dialect (mysql parses `"token"` as a string literal — knex's
    // mysql2 dialect emits backticks).
    let mut query = directus_db::Sql::raw(format!(
        "SELECT {}.{} AS {}, {}.{} AS {} FROM {} WHERE {} = ",
        qid(db, "directus_users"),
        qid(db, "id"),
        qid(db, "id"),
        qid(db, "directus_users"),
        qid(db, "role"),
        qid(db, "role"),
        qid(db, "directus_users"),
        qid(db, "token"),
    ));
    query.push_bind(Value::String(token.to_owned()));
    query.text.push_str(" AND ");
    query.text.push_str(&qid(db, "status"));
    query.text.push_str(" = ");
    query.push_bind(Value::String("active".into()));

    let rows = db.fetch_rows(&query).await.map_err(db_error_to_service)?;

    let Some(user) = rows.first() else {
        return Err(DirectusError::InvalidCredentials);
    };

    let user_id = user.get("id").and_then(Value::as_str).map(str::to_owned);
    let role = user.get("role").and_then(Value::as_str).map(str::to_owned);

    let roles = fetch_roles_tree(db, role.as_deref())
        .await
        .map_err(db_error_to_service)?;
    let (admin, app) = fetch_global_access(db, user_id.as_deref(), &roles, ip)
        .await
        .map_err(db_error_to_service)?;

    Ok(VerifiedIdentity {
        user: user_id,
        role,
        roles,
        admin,
        app,
        share: None,
        session: None,
        ip: ip.to_owned(),
    })
}

/// `verifySessionJWT` port: the session row must exist for the token id, match
/// the user/share claims, and not be expired. Expiry semantics: the fork
/// stores unix milliseconds and compares `expires >= new Date()`.
async fn verify_session_jwt(
    db: &Db,
    session_token: &str,
    user: Option<&str>,
    share: Option<&str>,
    now_unix_ms: i64,
) -> Result<(), DirectusError> {
    // Knex `.where({ token, user, share })` compiles null bindings to IS NULL.
    // uuid-family columns cast their text binds on postgres (`cast_suffix`:
    // knex's driver params are untyped and pg infers; sqlx declares TEXT). On
    // mysql the same columns are `char(36)` — the fork's uuid DDL there — so
    // text binds compare bare. Identifiers quote per dialect (mysql would
    // parse `"token"` as a string literal).
    let casts = directus_db::cast_suffix(db.dialect(), "uuid");
    let mut query = directus_db::Sql::raw(format!(
        "SELECT {}.{} AS {} FROM {} WHERE {} = ",
        qid(db, "directus_sessions"),
        qid(db, "oauth_client"),
        qid(db, "oauth_client"),
        qid(db, "directus_sessions"),
        qid(db, "token")
    ));
    query.push_bind(Value::String(session_token.to_owned()));

    match user {
        Some(user) => {
            query.text.push_str(" AND ");
            query.text.push_str(&qid(db, "user"));
            query.text.push_str(" = ");
            query.push_bind(Value::String(user.to_owned()));
            query.text.push_str(&casts);
        }
        None => {
            query.text.push_str(" AND ");
            query.text.push_str(&qid(db, "user"));
            query.text.push_str(" IS NULL");
        }
    }

    match share {
        Some(share) => {
            query.text.push_str(" AND ");
            query.text.push_str(&qid(db, "share"));
            query.text.push_str(" = ");
            query.push_bind(Value::String(share.to_owned()));
            query.text.push_str(&casts);
        }
        None => {
            query.text.push_str(" AND ");
            query.text.push_str(&qid(db, "share"));
            query.text.push_str(" IS NULL");
        }
    }

    query.text.push_str(" AND ");
    query.text.push_str(&qid(db, "expires"));
    query.text.push_str(" >= ");

    match db.dialect() {
        // The fork binds `new Date()`; on postgres the driver serializes it
        // straight into the timestamptz comparison, and on mysql the mysql2
        // driver renders it into the TIMESTAMP/DATETIME comparison. `now()` is
        // the same "not expired at request time" filter — evaluated server-side
        // at statement start, without a client-side timestamp seam.
        directus_db::Dialect::Postgres | directus_db::Dialect::MySql => {
            query.text.push_str("now()")
        }
        // mssql rides the fork's `useUTC:false` connection posture (the fork
        // merges it into the knex mssql config so datetime comparisons stay
        // server-local); GETDATE() is the same request-time evaluation.
        directus_db::Dialect::MsSql => query.text.push_str("GETDATE()"),
        // oracle rung (`CONTRACT.toml [rung.oracle]`): the fork's oracledb
        // posture is the same server-side request-time evaluation —
        // `SYSDATE`, the oracle spell of `now()` (the fork sessions carry
        // TIMESTAMP WITH LOCAL TIME ZONE columns; the session NLS merge sets
        // the ISO format only for serialization, not for comparison).
        directus_db::Dialect::Oracle => query.text.push_str("SYSDATE"),
        // The sqlite fixture stores unix milliseconds.
        _ => query.push_bind(Value::Number(now_unix_ms.into())),
    }

    let rows = db
        .fetch_rows(&query)
        .await
        .map_err(|error| DirectusError::ServiceUnavailable {
            service: "database".into(),
            reason: error.to_string(),
        })?;

    if rows.is_empty() {
        return Err(DirectusError::InvalidCredentials);
    }

    Ok(())
}

/// `fetchRolesTree` port: walks `directus_roles.parent` to the root, root-first
/// ordering, with the fork's cycle detection.
pub async fn fetch_roles_tree(db: &Db, start: Option<&str>) -> Result<Vec<String>, DbError> {
    let Some(start) = start else {
        return Ok(Vec::new());
    };

    let mut parent = Some(start.to_owned());
    let mut roles: Vec<String> = Vec::new();

    while let Some(id) = parent {
        let mut query = directus_db::Sql::raw(format!(
            "SELECT {}.{} AS {}, {}.{} AS {} FROM {} WHERE {}.{} = ",
            qid(db, "directus_roles"),
            qid(db, "id"),
            qid(db, "id"),
            qid(db, "directus_roles"),
            qid(db, "parent"),
            qid(db, "parent"),
            qid(db, "directus_roles"),
            qid(db, "directus_roles"),
            qid(db, "id"),
        ));
        query.push_bind(Value::String(id));
        // directus_roles.id is a uuid PK; the text bind casts per dialect.
        query
            .text
            .push_str(&directus_db::cast_suffix(db.dialect(), "uuid"));

        let rows = db.fetch_rows(&query).await?;
        let Some(row) = rows.first() else {
            break;
        };

        let role_id = row
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let next_parent = row.get("parent").and_then(Value::as_str).map(str::to_owned);

        roles.push(role_id.clone());

        // Prevent infinite recursion loops (fork-exact).
        if next_parent
            .as_ref()
            .is_some_and(|parent| roles.contains(parent))
        {
            roles.reverse();
            // fork throws with the formatted path — surfaced as an internal
            // failure when it reaches the wire.
            return Err(DbError::Configuration(format!(
                "Recursion encountered: role \"{}\" already exists in tree path {}",
                role_id,
                roles
                    .iter()
                    .map(|r| format!("\"{r}\""))
                    .collect::<Vec<_>>()
                    .join("->")
            )));
        }

        parent = next_parent;
    }

    roles.reverse();
    Ok(roles)
}

/// `fetchGlobalAccess` port: additive merge over `directus_access` ⋈
/// `directus_policies` for the user + role rows, respecting `ip_access`
/// restrictions.
pub async fn fetch_global_access(
    db: &Db,
    user: Option<&str>,
    roles: &[String],
    ip: &str,
) -> Result<(bool, bool), DbError> {
    let mut admin = false;
    let mut app = false;

    let mut rows: Vec<RowMap> = Vec::new();

    // Roles pass (fetchGlobalAccessForRoles): WHERE role IN (roles)
    let role_cast = directus_db::cast_suffix(db.dialect(), "uuid");
    let user_cast = directus_db::cast_suffix(db.dialect(), "uuid");
    // Identifiers quote per dialect: `USER` is a reserved T-SQL keyword even
    // qualified (`directus_access.user` fails with "Incorrect syntax near the
    // keyword 'user'" — mssql rung capture; pg parses it as a qualified
    // column), so the fork's knex lowering renders brackets/backticks per
    // dialect (same reason the mysql rung quotes every fork SQL identifier).
    // Identifiers quote per dialect: `user` is a reserved function-word on
    // oracle and unquoted identifiers case-fold to uppercase — the fork's
    // stored columns are quoted lowercase (`"directus_access"."user"`), so
    // the unqualified spelling resolves ORA-00904 on the runbook stack; the
    // decoded wire shape rides the AS aliases either way (fork: knex quotes
    // every identifier on oracle — knex core `wrapIdentifier`).
    let q = db.dialect();
    let qid = |name: &str| q.quote_identifier(name);

    for role in roles {
        let mut query = directus_db::Sql::raw(format!(
            "SELECT {}.{} AS {}, {}.{} AS {}, \
             {}.{} AS {} FROM {} \
             LEFT JOIN {} ON {}.{} = {}.{} \
             WHERE {}.{} = ",
            qid("directus_policies"),
            qid("admin_access"),
            qid("admin_access"),
            qid("directus_policies"),
            qid("app_access"),
            qid("app_access"),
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
            qid("role"),
        ));
        query.push_bind(Value::String(role.clone()));
        query.text.push_str(&role_cast);
        rows.extend(db.fetch_rows(&query).await?);
    }

    // User pass (fetchGlobalAccessForUser): WHERE user = user
    if let Some(user) = user {
        let mut query = directus_db::Sql::raw(format!(
            "SELECT {}.{} AS {}, {}.{} AS {}, \
             {}.{} AS {} FROM {} \
             LEFT JOIN {} ON {}.{} = {}.{} \
             WHERE {}.{} = ",
            qid("directus_policies"),
            qid("admin_access"),
            qid("admin_access"),
            qid("directus_policies"),
            qid("app_access"),
            qid("app_access"),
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
            qid("user"),
        ));
        query.push_bind(Value::String(user.to_owned()));
        query.text.push_str(&user_cast);
        rows.extend(db.fetch_rows(&query).await?);
    }

    for row in rows {
        let ip_access = row
            .get("ip_access")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty());

        if !ip.is_empty()
            && let Some(ip_access) = ip_access
        {
            let networks: Vec<&str> = ip_access.split(',').map(str::trim).collect();
            if !ip_in_networks(ip, &networks) {
                continue;
            }
        }

        let row_admin = to_boolean(row.get("admin_access"));
        let row_app = to_boolean(row.get("app_access"));

        admin = admin || row_admin;
        app = app || admin || row_app;

        if admin {
            break;
        }
    }

    Ok((admin, app))
}

fn to_boolean(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64() == Some(1),
        Some(Value::String(text)) => matches!(text.as_str(), "true" | "1"),
        _ => false,
    }
}

/// `ipInNetworks` port subset: exact address match, since the fixture and
/// capture matrix use literal IPs. CIDR ranges arrive with their first
/// consuming feature (documented deviation, see SESSION_NOTES).
fn ip_in_networks(ip: &str, networks: &[&str]) -> bool {
    networks.contains(&ip)
}

fn db_error_to_service(error: DbError) -> DirectusError {
    DirectusError::ServiceUnavailable {
        service: "database".into(),
        reason: error.to_string(),
    }
}
