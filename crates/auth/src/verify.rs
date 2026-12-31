//! Token verification — the fork's `authenticate.ts` + `get-accountability-for-token.ts`
//! read path. The mint side (login/refresh/logout, password hash/verify) is
//! [`crate::login`]; this module resolves tokens already riding a request.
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

/// Identity-recheck cache TTL (Leo decision 2026-12-25). The JWT
/// user-status/role/admin recheck (3+ queries) may be cached for
/// READ requests for at most this long. Revocation window, stated
/// plainly: suspension/deletion/demotion is effective immediately
/// for mutations and admin paths (they bypass the cache and refresh
/// it), and within ≤5 s for reads. 5 s balances the recheck cost
/// (per-request on every read) against a revocation delay shorter
/// than any human incident-response loop. Session-row verification
/// is never cached. `invalidate_identity_cache` clears immediately
/// where a mutation path knows the affected user.
pub const IDENTITY_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Clone)]
struct CachedIdentity {
    role: Option<String>,
    roles: Vec<String>,
    admin: bool,
    app: bool,
    expires: std::time::Instant,
}

/// Hard bound on cached identity rechecks (lane C 2026-12-25): many
/// distinct (user, ip) pairs must not grow the map for process
/// lifetime. When full of live entries, inserts are skipped —
/// no-cache means a fresh recheck, the fail-safe direction.
pub const IDENTITY_CACHE_MAX_ENTRIES: usize = 4096;

fn identity_cache_insert(
    cache: &mut std::collections::HashMap<(String, String), CachedIdentity>,
    key: (String, String),
    entry: CachedIdentity,
) {
    let now = std::time::Instant::now();
    cache.retain(|_, cached| cached.expires > now);
    if cache.len() >= IDENTITY_CACHE_MAX_ENTRIES && !cache.contains_key(&key) {
        return;
    }
    cache.insert(key, entry);
}

fn identity_cache()
-> &'static std::sync::Mutex<std::collections::HashMap<(String, String), CachedIdentity>> {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<(String, String), CachedIdentity>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Drop cached identity rechecks: one user, or all when `None`.
/// Mutation paths that change status/role/policy call this so the
/// next read rechecks immediately instead of waiting out the TTL.
pub fn invalidate_identity_cache(user: Option<&str>) {
    if let Ok(mut cache) = identity_cache().lock() {
        match user {
            Some(user) => cache.retain(|(cached_user, _), _| cached_user != user),
            None => cache.clear(),
        }
    }
}

/// `getAccountabilityForToken` port — always-fresh recheck
/// (mutations/admin paths; also refreshes the read cache).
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
    verify_token_mode(db, token, secret, now_unix_ms, ip, false).await
}

/// Read-path variant: JWT identity recheck may ride the ≤5 s cache
/// (see [`IDENTITY_CACHE_TTL`] for the revocation window).
pub async fn verify_token_cached_read(
    db: &Db,
    token: Option<&str>,
    secret: &str,
    now_unix_ms: i64,
    ip: &str,
) -> Result<VerifiedIdentity, DirectusError> {
    verify_token_mode(db, token, secret, now_unix_ms, ip, true).await
}

async fn verify_token_mode(
    db: &Db,
    token: Option<&str>,
    secret: &str,
    now_unix_ms: i64,
    ip: &str,
    use_cache: bool,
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

        // Harden6b S7 (stateless-JWT recheck posture): a user-claim JWT
        // rechecks the user row per request — existence, `active`
        // status, and the CURRENT role. Previously the claims were
        // trusted until `exp`: a suspended/deleted user, or a demoted
        // role, kept verifying (admin/app were already recomputed from
        // the DB, but from the STALE claimed role tree). Share JWTs
        // (no user claim) skip this — their session row above is the
        // authority. What remains trusted from claims: id, share,
        // session, exp/iss (signature-verified); admin/app claims are
        // ignored, recomputed below.
        // Read-path cache (≤5 s, see IDENTITY_CACHE_TTL): keyed by
        // (user, ip) because admin/app are ip_access-scoped. Fresh
        // mode (mutations) always rechecks and refreshes the entry,
        // so a demotion/suspension seen by any mutation is visible
        // to subsequent reads immediately.
        let cache_key = claims
            .id
            .as_ref()
            .map(|user_id| (user_id.clone(), ip.to_owned()));
        let cached = if use_cache {
            cache_key.as_ref().and_then(|key| {
                identity_cache().lock().ok().and_then(|cache| {
                    cache
                        .get(key)
                        .filter(|entry| entry.expires > std::time::Instant::now())
                        .cloned()
                })
            })
        } else {
            None
        };

        let (role, roles, admin, app) = if let Some(cached) = cached {
            (cached.role, cached.roles, cached.admin, cached.app)
        } else {
            let role = match claims.id.as_deref() {
                Some(user_id) => match recheck_jwt_user(db, user_id).await {
                    Ok(role) => role,
                    Err(error) => {
                        // A fresh refusal evicts any stale read-cache
                        // entry at once (suspended/deleted).
                        invalidate_identity_cache(Some(user_id));
                        return Err(error);
                    }
                },
                None => claims.role.clone(),
            };
            let roles = fetch_roles_tree(db, role.as_deref())
                .await
                .map_err(db_error_to_service)?;
            let (admin, app) = fetch_global_access(db, claims.id.as_deref(), &roles, ip)
                .await
                .map_err(db_error_to_service)?;
            if let Some(key) = cache_key
                && let Ok(mut cache) = identity_cache().lock()
            {
                identity_cache_insert(
                    &mut cache,
                    key,
                    CachedIdentity {
                        role: role.clone(),
                        roles: roles.clone(),
                        admin,
                        app,
                        expires: std::time::Instant::now() + IDENTITY_CACHE_TTL,
                    },
                );
            }
            (role, roles, admin, app)
        };

        return Ok(VerifiedIdentity {
            user: claims.id,
            role,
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

/// Harden6b S7: per-request user recheck for user-claim JWTs. The user
/// must exist and be `active` (the same gate the static-token branch
/// applies); returns the user's CURRENT role (revocation/demotion is
/// effective on the next request, not at token expiry).
async fn recheck_jwt_user(db: &Db, user_id: &str) -> Result<Option<String>, DirectusError> {
    let mut query = directus_db::Sql::raw(format!(
        "SELECT {}.{} AS {}, {}.{} AS {} FROM {} WHERE {}.{} = ",
        qid(db, "directus_users"),
        qid(db, "status"),
        qid(db, "status"),
        qid(db, "directus_users"),
        qid(db, "role"),
        qid(db, "role"),
        qid(db, "directus_users"),
        qid(db, "directus_users"),
        qid(db, "id"),
    ));
    query.push_bind(Value::String(user_id.to_owned()));
    query
        .text
        .push_str(&directus_db::cast_suffix(db.dialect(), "uuid"));
    let rows = db.fetch_rows(&query).await.map_err(db_error_to_service)?;
    let Some(user) = rows.first() else {
        return Err(DirectusError::InvalidCredentials);
    };
    if user.get("status").and_then(Value::as_str) != Some("active") {
        return Err(DirectusError::InvalidCredentials);
    }
    Ok(user.get("role").and_then(Value::as_str).map(str::to_owned))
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
    // G1 (2026-12-25): upstream directus_sessions has no oauth_client
    // column; select the token under the same alias there. The value is
    // not inspected — row existence is the verdict — so semantics hold
    // on both schemas.
    let has_oauth = crate::login::sessions_has_oauth_client(db)
        .await
        .map_err(|error| DirectusError::ServiceUnavailable {
            service: "database".into(),
            reason: error.to_string(),
        })?;
    let selected = if has_oauth { "oauth_client" } else { "token" };
    let mut query = directus_db::Sql::raw(format!(
        "SELECT {}.{} AS {} FROM {} WHERE {} = ",
        qid(db, "directus_sessions"),
        qid(db, selected),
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
        // Fail closed: an unknown peer (empty ip) never satisfies a
        // restricted policy (dogfood 2026-12-18), and a present
        // non-string ip_access cell admits nobody (2026-12-19 sweep).
        if !directus_core::ip::ip_access_allows(row.get("ip_access"), ip) {
            continue;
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

fn db_error_to_service(error: DbError) -> DirectusError {
    DirectusError::ServiceUnavailable {
        service: "database".into(),
        reason: error.to_string(),
    }
}

#[cfg(test)]
mod identity_cache_bound_tests {
    use super::*;

    fn entry(expires: std::time::Instant) -> CachedIdentity {
        CachedIdentity {
            role: None,
            roles: Vec::new(),
            admin: false,
            app: false,
            expires,
        }
    }

    #[test]
    fn identity_cache_insert_is_bounded_and_skips_when_full() {
        let mut cache = std::collections::HashMap::new();
        let live = std::time::Instant::now() + IDENTITY_CACHE_TTL;
        for i in 0..IDENTITY_CACHE_MAX_ENTRIES {
            identity_cache_insert(
                &mut cache,
                (format!("u{i}"), "127.0.0.1".into()),
                entry(live),
            );
        }
        assert_eq!(cache.len(), IDENTITY_CACHE_MAX_ENTRIES);
        // Full of live entries: a new key is skipped, never evicting live.
        identity_cache_insert(&mut cache, ("new".into(), "127.0.0.1".into()), entry(live));
        assert_eq!(cache.len(), IDENTITY_CACHE_MAX_ENTRIES);
        assert!(!cache.contains_key(&("new".to_owned(), "127.0.0.1".to_owned())));
        // Expired entries are swept, freeing room.
        let past = std::time::Instant::now() - std::time::Duration::from_secs(1);
        cache.remove(&("u0".to_owned(), "127.0.0.1".to_owned()));
        cache.insert(("stale".into(), "127.0.0.1".into()), entry(past));
        identity_cache_insert(&mut cache, ("new".into(), "127.0.0.1".into()), entry(live));
        assert!(cache.contains_key(&("new".to_owned(), "127.0.0.1".to_owned())));
        assert!(!cache.contains_key(&("stale".to_owned(), "127.0.0.1".to_owned())));
    }
}
