//! Schema snapshot / diff / apply completion rung (2026-12-25).
//!
//! Oracle (Node Directus 11.17.4, loopback probes in the pack):
//! `GET /schema/snapshot` admin-only, user collections + fields +
//! systemFields trio + relations; `POST /schema/diff` admin-only,
//! version must be `[1]`, vendor must match unless `?force=true`,
//! identical snapshot → 204, otherwise `{data:{hash,diff}}` with
//! deep-diff entries (`kind` N/D/E, `path`, `lhs`/`rhs`) keyed by
//! collection / (collection,field); `POST /schema/apply` takes that
//! `{hash,diff}` body, 204 on success, empty body and missing hash
//! refuse typed. Plain/anon refuse generic FORBIDDEN on all three.
//!
//! Fail-closed hardening over the oracle, ledgered in the pack: the
//! oracle requires `hash` present but does not verify it (wrong hash
//! and tampered diff both reached execution in probes); rs verifies
//! `hash` against the current snapshot and cross-checks every diff
//! entry against current state before any DDL. `directus_`-prefixed
//! collection create/delete/update refuses typed (oracle diffs it as
//! a plain create). Field schema-shape changes (type/nullable/…)
//! and systemFields changes refuse typed rather than half-applying;
//! meta changes apply. Everything rides ONE transaction; the schema
//! registry invalidates after commit.

use crate::items::{Accountable, error_response};
use crate::management::{fetch_all, pick, shaped};
use crate::state::AppState;
use crate::translate::translate_db_error;
use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use directus_core::error::DirectusError;
use directus_db::ddl::{
    CreateTablePlan, ForeignKeyPlan, IndexKind, add_foreign_key_statement, index_name,
    quote_ddl_identifier, quote_ddl_literal,
};
use directus_db::{Dialect, Sql, SqlDialect};
use serde_json::{Map, Value};
use std::collections::HashMap;

fn invalid(reason: String) -> DirectusError {
    DirectusError::InvalidPayload { reason }
}

fn require_admin(acc: &directus_permissions::Accountability) -> Result<(), DirectusError> {
    if acc.admin {
        Ok(())
    } else {
        // Oracle bytes: generic forbidden, no collection reason.
        Err(DirectusError::Forbidden { reason: None })
    }
}

fn vendor(state: &AppState) -> &'static str {
    match state.db.dialect() {
        Dialect::Postgres | Dialect::CockroachDb => "postgres",
        Dialect::MySql => "mysql",
        Dialect::MsSql => "mssql",
        _ => "sqlite",
    }
}

fn strip_id(meta: &mut Value) {
    if let Value::Object(map) = meta {
        map.remove("id");
    }
}

/// Current snapshot in oracle shape. Field `schema` is approximated
/// from the registry (data_type/max_length/nullable/pk/default);
/// unique/indexed/generated/fk-column facts the registry does not
/// carry render false/null — ledgered, and the diff normaliser only
/// compares the subset rs can state honestly.
async fn build_snapshot(state: &AppState) -> Result<Value, DirectusError> {
    let (registry, _) = state.schema.schema();
    let collection_rows = fetch_all(state, "directus_collections").await?;
    let field_rows = fetch_all(state, "directus_fields").await?;
    let relation_rows = fetch_all(state, "directus_relations").await?;

    let mut collections: Vec<Value> = Vec::new();
    let mut user_collections: Vec<String> = Vec::new();
    for row in collection_rows {
        let name = row
            .get("collection")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if name.starts_with("directus_") || name.is_empty() {
            continue;
        }
        user_collections.push(name.clone());
        let meta = shaped(state, "directus_collections", row);
        let schema = if registry.collection(&name).is_some() {
            serde_json::json!({ "name": name })
        } else {
            Value::Null
        };
        collections.push(serde_json::json!({
            "collection": name, "meta": meta, "schema": schema,
        }));
    }
    collections.sort_by(|a, b| a["collection"].as_str().cmp(&b["collection"].as_str()));

    let mut fields: Vec<Value> = Vec::new();
    for row in field_rows {
        let collection = row
            .get("collection")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if !user_collections.contains(&collection) {
            continue;
        }
        let field = row
            .get("field")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let mut meta = shaped(state, "directus_fields", row);
        strip_id(&mut meta);
        let reg_collection = registry.collection(&collection);
        let reg_field = reg_collection.and_then(|c| c.fields.get(&field));
        let node_type = reg_field
            .map(|f| f.r#type.clone())
            .unwrap_or_else(|| "unknown".into());
        let (data_type, max_length) = match reg_field.and_then(|f| f.db_type.as_deref()) {
            Some(db_type) => {
                let base = db_type
                    .split('(')
                    .next()
                    .unwrap_or(db_type)
                    .trim()
                    .to_lowercase();
                let len = db_type
                    .split('(')
                    .nth(1)
                    .and_then(|rest| rest.trim_end_matches(')').parse::<u64>().ok());
                (
                    Value::String(base),
                    len.map(Value::from).unwrap_or(Value::Null),
                )
            }
            None => (Value::Null, Value::Null),
        };
        let is_pk = reg_collection.is_some_and(|c| c.primary == field);
        let fk = registry
            .relations
            .iter()
            .find(|r| r.collection == collection && r.field == field);
        fields.push(serde_json::json!({
            "collection": collection,
            "field": field,
            "type": node_type,
            "meta": meta,
            "schema": {
                "name": field,
                "table": collection,
                "data_type": data_type,
                "default_value": match reg_field.map(|f| f.default_value.clone()) {
                    Some(Value::String(text)) if text == "null" => Value::Null,
                    Some(value) => value,
                    None => Value::Null,
                },
                "max_length": max_length,
                "numeric_precision": Value::Null,
                "numeric_scale": Value::Null,
                "is_nullable": reg_field.map(|f| f.nullable).unwrap_or(true),
                "is_unique": false,
                "is_indexed": false,
                "is_primary_key": is_pk,
                "is_generated": reg_field.map(|f| f.generated).unwrap_or(false),
                "generation_expression": Value::Null,
                "has_auto_increment": is_pk && matches!(node_type.as_str(), "integer" | "bigInteger"),
                "foreign_key_table": fk.map(|r| Value::String(r.related_collection.clone())).unwrap_or(Value::Null),
                "foreign_key_column": fk.map(|r| {
                    let primary = registry.collection(&r.related_collection)
                        .map(|c| c.primary.clone()).unwrap_or_else(|| "id".into());
                    Value::String(primary)
                }).unwrap_or(Value::Null),
            },
        }));
    }
    fields.sort_by(|a, b| {
        let key = |f: &Value| {
            (
                f["collection"].as_str().unwrap_or_default().to_owned(),
                f["meta"]["sort"].as_i64().unwrap_or(i64::MAX),
                f["field"].as_str().unwrap_or_default().to_owned(),
            )
        };
        key(a).cmp(&key(b))
    });

    // FK on_delete introspection (oracle renders the real action):
    // sqlite PRAGMA, postgres information_schema; other dialects
    // render NO ACTION — ledgered.
    let mut fk_actions: HashMap<(String, String), String> = HashMap::new();
    if matches!(state.db.dialect(), Dialect::Postgres | Dialect::CockroachDb) {
        let sql = Sql::raw(
            "SELECT tc.table_name AS tbl, kcu.column_name AS col, rc.delete_rule AS on_delete \
             FROM information_schema.table_constraints tc \
             JOIN information_schema.key_column_usage kcu \
               ON tc.constraint_name = kcu.constraint_name \
              AND tc.table_schema = kcu.table_schema \
             JOIN information_schema.referential_constraints rc \
               ON tc.constraint_name = rc.constraint_name \
              AND tc.table_schema = rc.constraint_schema \
             WHERE tc.constraint_type = 'FOREIGN KEY'",
        );
        if let Ok(rows) = state.db.fetch_rows(&sql).await {
            for row in rows {
                if let (Some(tbl), Some(col), Some(on_delete)) = (
                    row.get("tbl").and_then(Value::as_str),
                    row.get("col").and_then(Value::as_str),
                    row.get("on_delete").and_then(Value::as_str),
                ) {
                    fk_actions.insert((tbl.to_owned(), col.to_owned()), on_delete.to_owned());
                }
            }
        }
    }
    if state.db.dialect() == Dialect::Sqlite {
        for name in &user_collections {
            let sql = Sql::raw(format!(
                "PRAGMA foreign_key_list({})",
                state.db.dialect().quote_identifier(name)
            ));
            if let Ok(rows) = state.db.fetch_rows(&sql).await {
                for row in rows {
                    if let (Some(from), Some(on_delete)) = (
                        row.get("from").and_then(Value::as_str),
                        row.get("on_delete").and_then(Value::as_str),
                    ) {
                        fk_actions.insert((name.clone(), from.to_owned()), on_delete.to_owned());
                    }
                }
            }
        }
    }

    let mut relations: Vec<Value> = Vec::new();
    for row in relation_rows {
        let many_collection = row
            .get("many_collection")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let many_field = row
            .get("many_field")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if many_collection.starts_with("directus_") {
            continue;
        }
        let one_collection = row.get("one_collection").cloned().unwrap_or(Value::Null);
        let mut meta = shaped(state, "directus_relations", row);
        strip_id(&mut meta);
        let on_delete = fk_actions
            .get(&(many_collection.clone(), many_field.clone()))
            .cloned()
            .unwrap_or_else(|| "NO ACTION".into());
        relations.push(serde_json::json!({
            "collection": many_collection,
            "field": many_field,
            "related_collection": one_collection,
            "meta": meta,
            "schema": {
                "table": many_collection,
                "column": many_field,
                "foreign_key_table": one_collection,
                "foreign_key_column": one_collection.as_str()
                    .and_then(|c| registry.collection(c))
                    .map(|c| Value::String(c.primary.clone()))
                    .unwrap_or(Value::Null),
                "constraint_name": Value::Null,
                "on_update": "NO ACTION",
                "on_delete": on_delete,
            },
        }));
    }
    relations.sort_by(|a, b| {
        (a["collection"].as_str(), a["field"].as_str())
            .cmp(&(b["collection"].as_str(), b["field"].as_str()))
    });

    Ok(serde_json::json!({
        "version": 1,
        "directus": "11.17.4",
        "vendor": vendor(state),
        "collections": collections,
        "fields": fields,
        "systemFields": [
            {"collection": "directus_activity", "field": "timestamp", "schema": {"is_indexed": true}},
            {"collection": "directus_revisions", "field": "activity", "schema": {"is_indexed": true}},
            {"collection": "directus_revisions", "field": "parent", "schema": {"is_indexed": true}}
        ],
        "relations": relations,
    }))
}

/// `GET /schema/snapshot` — admin-only oracle-shaped snapshot.
pub async fn schema_snapshot(State(state): State<AppState>, acc: Accountable) -> Response {
    let run = async {
        require_admin(&acc.0)?;
        Ok(Json(serde_json::json!({ "data": build_snapshot(&state).await? })).into_response())
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

// ── canonical hash (SHA-1, oracle-shaped 40 hex) ─────────────────────

fn canonical(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for key in keys {
                out.insert(key.clone(), canonical(&map[key]));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical).collect()),
        other => other.clone(),
    }
}

fn snapshot_hash(snapshot: &Value) -> String {
    sha1_hex(canonical(snapshot).to_string().as_bytes())
}

/// Minimal SHA-1 (FIPS 180-1) — hash shape parity with the oracle's
/// 40-hex snapshot hash without a new dependency for one digest.
fn sha1_hex(data: &[u8]) -> String {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    h.iter().map(|word| format!("{word:08x}")).collect()
}

// ── diff ─────────────────────────────────────────────────────────────

/// Normalise one snapshot entry for comparison: meta `id` is
/// instance-local (oracle snapshot strips it; hand-posted snapshots
/// may carry null), field schema compares only the subset rs states
/// honestly, relation schema likewise.
fn normalize_entry(kind: &str, entry: &Value) -> Value {
    let mut entry = entry.clone();
    if let Some(meta) = entry.get_mut("meta") {
        strip_id(meta);
    }
    if kind == "fields"
        && let Some(schema) = entry.get_mut("schema").and_then(Value::as_object_mut)
    {
        let keep = [
            "name",
            "table",
            "data_type",
            "default_value",
            "max_length",
            "is_nullable",
            "is_primary_key",
            "has_auto_increment",
        ];
        schema.retain(|key, _| keep.contains(&key.as_str()));
        // Auto-increment sequence defaults are instance-local
        // (nextval('<table>_id_seq')) — not a schema change.
        if schema.get("has_auto_increment").and_then(Value::as_bool) == Some(true) {
            schema.remove("default_value");
        }
        // data_type family spellings across vendors/introspection.
        if let Some(data_type) = schema.get_mut("data_type")
            && let Some(text) = data_type.as_str()
        {
            let lowered = text.to_lowercase();
            let family = match lowered.as_str() {
                "int" | "int4" => "integer".to_owned(),
                "int8" => "bigint".to_owned(),
                "bool" => "boolean".to_owned(),
                "character varying" => "varchar".to_owned(),
                "double precision" => "double".to_owned(),
                other => other.to_owned(),
            };
            *data_type = Value::String(family);
        }
    }
    if kind == "relations"
        && let Some(schema) = entry.get_mut("schema").and_then(Value::as_object_mut)
    {
        let keep = [
            "table",
            "column",
            "foreign_key_table",
            "foreign_key_column",
            "on_delete",
        ];
        schema.retain(|key, _| keep.contains(&key.as_str()));
    }
    entry
}

fn values_equal(lhs: &Value, rhs: &Value) -> bool {
    match (lhs, rhs) {
        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
        (Value::Bool(a), Value::Number(b)) => b.as_i64() == Some(i64::from(*a)),
        (Value::Number(a), Value::Bool(b)) => a.as_i64() == Some(i64::from(*b)),
        _ => lhs == rhs,
    }
}

/// Recursive deep-diff subset (oracle `deep-diff` kinds N/D/E).
/// Missing-vs-null is not a change (meta shapes vary by producer);
/// arrays compare whole.
fn deep_diff(lhs: &Value, rhs: &Value, path: &mut Vec<Value>, out: &mut Vec<Value>) {
    match (lhs, rhs) {
        (Value::Object(l), Value::Object(r)) => {
            let mut keys: Vec<&String> = l.keys().chain(r.keys()).collect();
            keys.sort();
            keys.dedup();
            for key in keys {
                let lv = l.get(key);
                let rv = r.get(key);
                match (lv, rv) {
                    (Some(a), Some(b)) => {
                        path.push(Value::String(key.clone()));
                        deep_diff(a, b, path, out);
                        path.pop();
                    }
                    (Some(a), None) if !a.is_null() => {
                        let mut p = path.clone();
                        p.push(Value::String(key.clone()));
                        out.push(serde_json::json!({"kind": "D", "path": p, "lhs": a}));
                    }
                    (None, Some(b)) if !b.is_null() => {
                        let mut p = path.clone();
                        p.push(Value::String(key.clone()));
                        out.push(serde_json::json!({"kind": "N", "path": p, "rhs": b}));
                    }
                    _ => {}
                }
            }
        }
        _ => {
            if !values_equal(lhs, rhs) {
                out.push(serde_json::json!({
                    "kind": "E", "path": path.clone(), "lhs": lhs, "rhs": rhs,
                }));
            }
        }
    }
}

fn entry_key(kind: &str, entry: &Value) -> (String, String) {
    let collection = entry["collection"].as_str().unwrap_or_default().to_owned();
    let field = if kind == "collections" {
        String::new()
    } else {
        entry["field"].as_str().unwrap_or_default().to_owned()
    };
    (collection, field)
}

fn diff_section(kind: &str, current: &[Value], posted: &[Value]) -> Vec<Value> {
    let current_map: HashMap<(String, String), Value> = current
        .iter()
        .map(|e| (entry_key(kind, e), normalize_entry(kind, e)))
        .collect();
    let posted_map: HashMap<(String, String), Value> = posted
        .iter()
        .map(|e| (entry_key(kind, e), normalize_entry(kind, e)))
        .collect();
    let mut keys: Vec<&(String, String)> = current_map.keys().chain(posted_map.keys()).collect();
    keys.sort();
    keys.dedup();
    let mut out = Vec::new();
    for key in keys {
        let mut entry = Map::new();
        entry.insert("collection".into(), Value::String(key.0.clone()));
        if kind != "collections" {
            entry.insert("field".into(), Value::String(key.1.clone()));
        }
        match (current_map.get(key), posted_map.get(key)) {
            (None, Some(rhs)) => {
                entry.insert(
                    "diff".into(),
                    serde_json::json!([{"kind": "N", "rhs": rhs}]),
                );
                out.push(Value::Object(entry));
            }
            (Some(lhs), None) => {
                entry.insert(
                    "diff".into(),
                    serde_json::json!([{"kind": "D", "lhs": lhs}]),
                );
                out.push(Value::Object(entry));
            }
            (Some(lhs), Some(rhs)) => {
                let mut changes = Vec::new();
                deep_diff(lhs, rhs, &mut Vec::new(), &mut changes);
                if !changes.is_empty() {
                    entry.insert("diff".into(), Value::Array(changes));
                    out.push(Value::Object(entry));
                }
            }
            (None, None) => {}
        }
    }
    out
}

fn section<'a>(snapshot: &'a Value, kind: &str) -> &'a [Value] {
    snapshot
        .get(kind)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn compute_diff(current: &Value, posted: &Value) -> Value {
    serde_json::json!({
        "collections": diff_section("collections", section(current, "collections"), section(posted, "collections")),
        "fields": diff_section("fields", section(current, "fields"), section(posted, "fields")),
        "systemFields": diff_section("systemFields", section(current, "systemFields"), section(posted, "systemFields")),
        "relations": diff_section("relations", section(current, "relations"), section(posted, "relations")),
    })
}

fn diff_is_empty(diff: &Value) -> bool {
    ["collections", "fields", "systemFields", "relations"]
        .iter()
        .all(|kind| section(diff, kind).is_empty())
}

/// `POST /schema/diff` — admin-only; 204 when identical.
pub async fn schema_diff(
    State(state): State<AppState>,
    acc: Accountable,
    Query(params): Query<HashMap<String, String>>,
    raw: axum::body::Bytes,
) -> Response {
    let run = async {
        require_admin(&acc.0)?;
        let body = crate::body::strict_json_body(&raw)?;
        let Some(version) = body.get("version") else {
            return Err(invalid("\"version\" is required".into()));
        };
        if version.as_i64() != Some(1) {
            return Err(invalid("\"version\" must be [1]".into()));
        }
        let force = params.get("force").is_some_and(|v| v == "true");
        if let Some(posted_vendor) = body.get("vendor").and_then(Value::as_str)
            && posted_vendor != vendor(&state)
            && !force
        {
            return Err(invalid(format!(
                "Provided snapshot's vendor {posted_vendor} does not match the current instance's vendor {}. You can bypass this check by passing the \"force\" query parameter",
                vendor(&state)
            )));
        }
        for kind in ["collections", "fields", "relations"] {
            if !body.get(kind).is_some_and(Value::is_array) {
                return Err(invalid(format!("\"{kind}\" must be an array")));
            }
        }
        let current = build_snapshot(&state).await?;
        let diff = compute_diff(&current, &body);
        if diff_is_empty(&diff) {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        Ok(Json(serde_json::json!({
            "data": { "hash": snapshot_hash(&current), "diff": diff }
        }))
        .into_response())
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

// ── apply ────────────────────────────────────────────────────────────

fn valid_identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn check_collection_name(name: &str) -> Result<(), DirectusError> {
    if name.starts_with("directus_") {
        // Oracle apply reason bytes.
        return Err(invalid("Collections can't start with \"directus_\"".into()));
    }
    if !valid_identifier(name) {
        return Err(invalid(format!(
            "\"collection\" \"{name}\" is not a valid identifier"
        )));
    }
    Ok(())
}

#[derive(Default)]
struct Plan {
    collection_create: Vec<Value>,
    collection_delete: Vec<String>,
    collection_update: Vec<(String, Map<String, Value>)>,
    field_create: Vec<Value>,
    field_delete: Vec<(String, String)>,
    field_update: Vec<(String, String, Map<String, Value>)>,
    relation_create: Vec<Value>,
    relation_delete: Vec<(String, String)>,
    relation_update: Vec<(String, String, Map<String, Value>)>,
}

/// Parse + cross-check the posted diff against current state. Any
/// entry that does not line up with reality refuses the whole apply
/// before DDL (fail-closed; oracle executes and errors mid-way).
fn parse_plan(diff: &Value, current: &Value) -> Result<Plan, DirectusError> {
    if !section(diff, "systemFields").is_empty() {
        return Err(invalid(
            "systemFields changes are not supported by schema apply".into(),
        ));
    }
    let current_keys = |kind: &str| -> Vec<(String, String)> {
        section(current, kind)
            .iter()
            .map(|e| entry_key(kind, e))
            .collect()
    };
    let mut plan = Plan::default();
    for kind in ["collections", "fields", "relations"] {
        let existing = current_keys(kind);
        for entry in section(diff, kind) {
            let (collection, field) = entry_key(kind, entry);
            check_collection_name(&collection)?;
            if kind != "collections" && !valid_identifier(&field) {
                return Err(invalid(format!(
                    "\"field\" \"{field}\" is not a valid identifier"
                )));
            }
            let changes = entry
                .get("diff")
                .and_then(Value::as_array)
                .ok_or_else(|| invalid(format!("\"{kind}\" diff entry is missing \"diff\"")))?;
            let is_create =
                changes.len() == 1 && changes[0]["kind"] == "N" && changes[0].get("path").is_none();
            let is_delete =
                changes.len() == 1 && changes[0]["kind"] == "D" && changes[0].get("path").is_none();
            let key = (collection.clone(), field.clone());
            if is_create {
                if existing.contains(&key) {
                    return Err(invalid(format!(
                        "Provided diff is trying to create {kind} \"{collection}{}\" but it already exists. Please generate a new diff and try again",
                        if field.is_empty() {
                            String::new()
                        } else {
                            format!(".{field}")
                        }
                    )));
                }
                let rhs = changes[0].get("rhs").cloned().unwrap_or(Value::Null);
                match kind {
                    "collections" => plan.collection_create.push(rhs),
                    "fields" => plan.field_create.push(rhs),
                    _ => plan.relation_create.push(rhs),
                }
            } else if is_delete {
                if !existing.contains(&key) {
                    return Err(invalid(format!(
                        "Provided diff is trying to delete {kind} \"{collection}{}\" but it does not exist. Please generate a new diff and try again",
                        if field.is_empty() {
                            String::new()
                        } else {
                            format!(".{field}")
                        }
                    )));
                }
                match kind {
                    "collections" => plan.collection_delete.push(collection),
                    "fields" => plan.field_delete.push((collection, field)),
                    _ => plan.relation_delete.push((collection, field)),
                }
            } else {
                if !existing.contains(&key) {
                    return Err(invalid(format!(
                        "Provided diff is trying to update {kind} \"{collection}{}\" but it does not exist. Please generate a new diff and try again",
                        if field.is_empty() {
                            String::new()
                        } else {
                            format!(".{field}")
                        }
                    )));
                }
                // Updates: meta.* paths only; anything else (type,
                // schema shape, related_collection) refuses typed.
                let mut meta_updates = Map::new();
                for change in changes {
                    let path: Vec<&str> = change
                        .get("path")
                        .and_then(Value::as_array)
                        .map(|p| p.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default();
                    if path.len() == 2 && path[0] == "meta" {
                        let value = match change["kind"].as_str() {
                            Some("E") | Some("N") => {
                                change.get("rhs").cloned().unwrap_or(Value::Null)
                            }
                            Some("D") => Value::Null,
                            _ => {
                                return Err(invalid(format!(
                                    "Unsupported diff kind in {kind} update for \"{collection}\""
                                )));
                            }
                        };
                        meta_updates.insert(path[1].to_owned(), value);
                    } else {
                        return Err(invalid(format!(
                            "Schema-shape changes in {kind} \"{collection}{}\" are not supported by schema apply; only meta changes apply",
                            if field.is_empty() {
                                String::new()
                            } else {
                                format!(".{field}")
                            }
                        )));
                    }
                }
                match kind {
                    "collections" => plan.collection_update.push((collection, meta_updates)),
                    "fields" => plan.field_update.push((collection, field, meta_updates)),
                    _ => plan.relation_update.push((collection, field, meta_updates)),
                }
            }
        }
    }
    Ok(plan)
}

fn meta_payload(entry: &Value, collection: &str, field: Option<&str>) -> Value {
    let mut payload = entry
        .get("meta")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    payload.remove("id");
    payload.insert("collection".into(), Value::String(collection.to_owned()));
    if let Some(field) = field {
        payload.insert("field".into(), Value::String(field.to_owned()));
    }
    Value::Object(payload)
}

fn add_column_sql(
    state: &AppState,
    collection: &str,
    field_entry: &Value,
) -> Result<Vec<Sql>, DirectusError> {
    let dialect = state.db.dialect();
    let column = crate::collections::ddl_column(field_entry)?;
    let pg = matches!(dialect, Dialect::Postgres | Dialect::CockroachDb);
    let node_type = field_entry["type"].as_str().unwrap_or_default();
    let max_length = field_entry["schema"]["max_length"].as_u64().unwrap_or(255);
    let type_sql = match node_type {
        "string" | "hash" => format!("varchar({max_length})"),
        "text" | "csv" => "text".into(),
        "integer" => "integer".into(),
        "bigInteger" => "bigint".into(),
        "float" => {
            if pg {
                "double precision".into()
            } else {
                "real".into()
            }
        }
        "decimal" => {
            let p = field_entry["schema"]["numeric_precision"]
                .as_u64()
                .unwrap_or(10);
            let s = field_entry["schema"]["numeric_scale"].as_u64().unwrap_or(5);
            format!("numeric({p},{s})")
        }
        "boolean" => "boolean".into(),
        "date" => "date".into(),
        "dateTime" => {
            if pg {
                "timestamp".into()
            } else {
                "datetime".into()
            }
        }
        "timestamp" => {
            if pg {
                "timestamptz".into()
            } else {
                "timestamp".into()
            }
        }
        "time" => "time".into(),
        "json" => {
            if pg {
                "jsonb".into()
            } else {
                "json".into()
            }
        }
        "uuid" => {
            if pg {
                "uuid".into()
            } else {
                "varchar(36)".into()
            }
        }
        "binary" => {
            if pg {
                "bytea".into()
            } else {
                "blob".into()
            }
        }
        other => {
            return Err(invalid(format!("Illegal type passed: \"{other}\"")));
        }
    };
    if !column.nullable && column.default_value.is_none() {
        return Err(invalid(format!(
            "Refusing to add non-nullable field \"{}\" to existing collection \"{collection}\" without a default value",
            column.name
        )));
    }
    let mut sql = format!(
        "ALTER TABLE {} ADD COLUMN {} {}",
        quote_ddl_identifier(dialect, collection),
        quote_ddl_identifier(dialect, &column.name),
        type_sql
    );
    if let Some(default) = &column.default_value {
        sql.push_str(&format!(" DEFAULT {}", quote_ddl_literal(dialect, default)));
    }
    if !column.nullable {
        sql.push_str(" NOT NULL");
    }
    let mut statements = vec![Sql::raw(sql)];
    let schema = &field_entry["schema"];
    if schema["is_unique"].as_bool() == Some(true) {
        statements.push(Sql::raw(format!(
            "CREATE UNIQUE INDEX {} ON {} ({})",
            quote_ddl_identifier(
                dialect,
                &index_name(IndexKind::Unique, collection, &column.name)
            ),
            quote_ddl_identifier(dialect, collection),
            quote_ddl_identifier(dialect, &column.name)
        )));
    }
    if schema["is_indexed"].as_bool() == Some(true) {
        statements.push(Sql::raw(format!(
            "CREATE INDEX {} ON {} ({})",
            quote_ddl_identifier(
                dialect,
                &index_name(IndexKind::Index, collection, &column.name)
            ),
            quote_ddl_identifier(dialect, collection),
            quote_ddl_identifier(dialect, &column.name)
        )));
    }
    Ok(statements)
}

fn meta_update_sql(
    state: &AppState,
    table: &str,
    updates: &Map<String, Value>,
    where_clause: &[(&str, &str)],
) -> Result<Option<Sql>, DirectusError> {
    if updates.is_empty() {
        return Ok(None);
    }
    let fields = pick(state, table, updates)?;
    let d = state.db.dialect();
    let (registry, _) = state.schema.schema();
    let sets: Vec<String> = fields
        .iter()
        .map(|(k, _)| {
            // Postgres typed columns reject untyped text binds for
            // json/uuid/timestamp families (management bind_cast).
            let cast = if matches!(d, Dialect::Postgres | Dialect::CockroachDb) {
                match registry
                    .collection(table)
                    .and_then(|t| t.fields.get(k))
                    .map(|f| f.r#type.as_str())
                {
                    Some("uuid") => "::uuid",
                    Some("json") => "::jsonb",
                    Some("timestamp") => "::timestamptz",
                    Some("dateTime") => "::timestamp",
                    _ => "",
                }
            } else {
                ""
            };
            format!("{} = ?{cast}", d.quote_identifier(k))
        })
        .collect();
    let wheres: Vec<String> = where_clause
        .iter()
        .map(|(k, _)| format!("{} = ?", d.quote_identifier(k)))
        .collect();
    let mut sql = Sql::raw(format!(
        "UPDATE {} SET {} WHERE {}",
        d.quote_identifier(table),
        sets.join(", "),
        wheres.join(" AND ")
    ));
    sql.binds = fields.into_iter().map(|(_, v)| v).collect();
    for (_, value) in where_clause {
        sql.binds.push(Value::String((*value).to_owned()));
    }
    Ok(Some(sql))
}

fn delete_meta_sql(table: &str, dialect: Dialect, where_clause: &[(&str, &str)]) -> Sql {
    let wheres: Vec<String> = where_clause
        .iter()
        .map(|(k, _)| format!("{} = ?", dialect.quote_identifier(k)))
        .collect();
    let mut sql = Sql::raw(format!(
        "DELETE FROM {} WHERE {}",
        dialect.quote_identifier(table),
        wheres.join(" AND ")
    ));
    for (_, value) in where_clause {
        sql.binds.push(Value::String((*value).to_owned()));
    }
    sql
}

/// `POST /schema/apply` — admin-only; hash-verified, one transaction.
pub async fn schema_apply(
    State(state): State<AppState>,
    acc: Accountable,
    raw: axum::body::Bytes,
) -> Response {
    let run = async {
        require_admin(&acc.0)?;
        let body = crate::body::strict_json_body(&raw)?;
        let Some(body_map) = body.as_object() else {
            return Err(invalid("No data was included in the body".into()));
        };
        if body_map.is_empty() {
            return Err(invalid("No data was included in the body".into()));
        }
        let Some(hash) = body.get("hash").and_then(Value::as_str) else {
            return Err(invalid("\"hash\" is required".into()));
        };
        let Some(diff) = body.get("diff").filter(|d| d.is_object()) else {
            return Err(invalid("\"diff\" is required".into()));
        };
        let current = build_snapshot(&state).await?;
        // Hardening over oracle: hash must name the current snapshot.
        if hash != snapshot_hash(&current) {
            return Err(invalid(
                "Provided diff hash does not match the current schema. Please generate a new diff and try again".into(),
            ));
        }
        let plan = parse_plan(diff, &current)?;
        apply_plan(&state, &plan).await?;
        state
            .schema
            .invalidate(&state.db)
            .await
            .map_err(translate_db_error)?;
        Ok(StatusCode::NO_CONTENT.into_response())
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

async fn apply_plan(state: &AppState, plan: &Plan) -> Result<(), DirectusError> {
    let dialect = state.db.dialect();
    let (registry, _) = state.schema.schema();
    let mut statements: Vec<Sql> = Vec::new();
    let deleted_collections: Vec<&str> =
        plan.collection_delete.iter().map(String::as_str).collect();
    let created_collections: Vec<String> = plan
        .collection_create
        .iter()
        .filter_map(|c| c["collection"].as_str().map(str::to_owned))
        .collect();

    // Relation deletes: meta row; FK constraint drop on pg, typed
    // refusal on sqlite (rebuild-removal not built — never orphan).
    for (collection, field) in &plan.relation_delete {
        if deleted_collections.contains(&collection.as_str()) {
            continue;
        }
        match dialect {
            Dialect::Postgres | Dialect::CockroachDb => {
                statements.push(Sql::raw(format!(
                    "ALTER TABLE {} DROP CONSTRAINT IF EXISTS {}",
                    quote_ddl_identifier(dialect, collection),
                    quote_ddl_identifier(
                        dialect,
                        &index_name(IndexKind::Foreign, collection, field)
                    )
                )));
            }
            Dialect::Sqlite => {
                return Err(invalid(format!(
                    "Deleting relation \"{collection}.{field}\" on sqlite is not supported by schema apply (foreign-key rebuild removal)"
                )));
            }
            _ => {}
        }
        statements.push(delete_meta_sql(
            "directus_relations",
            dialect,
            &[("many_collection", collection), ("many_field", field)],
        ));
    }

    // Field deletes on surviving collections: drop column + meta.
    for (collection, field) in &plan.field_delete {
        if deleted_collections.contains(&collection.as_str()) {
            continue;
        }
        let is_pk = registry
            .collection(collection)
            .is_some_and(|c| c.primary == *field);
        if is_pk {
            return Err(invalid(format!(
                "Refusing to delete primary key field \"{field}\" of collection \"{collection}\""
            )));
        }
        let alias = registry
            .collection(collection)
            .and_then(|c| c.fields.get(field))
            .is_some_and(|f| f.alias);
        if !alias {
            statements.push(Sql::raw(format!(
                "ALTER TABLE {} DROP COLUMN {}",
                quote_ddl_identifier(dialect, collection),
                quote_ddl_identifier(dialect, field)
            )));
        }
        statements.push(delete_meta_sql(
            "directus_fields",
            dialect,
            &[("collection", collection), ("field", field)],
        ));
    }

    // Collection deletes: table + all meta.
    for collection in &plan.collection_delete {
        statements.push(Sql::raw(format!(
            "DROP TABLE {}",
            quote_ddl_identifier(dialect, collection)
        )));
        statements.push(delete_meta_sql(
            "directus_fields",
            dialect,
            &[("collection", collection)],
        ));
        statements.push(delete_meta_sql(
            "directus_relations",
            dialect,
            &[("many_collection", collection)],
        ));
        statements.push(delete_meta_sql(
            "directus_relations",
            dialect,
            &[("one_collection", collection)],
        ));
        statements.push(delete_meta_sql(
            "directus_collections",
            dialect,
            &[("collection", collection)],
        ));
    }

    // Collection creates: table from its field-create entries.
    for entry in &plan.collection_create {
        let collection = entry["collection"].as_str().unwrap_or_default();
        let fields: Vec<&Value> = plan
            .field_create
            .iter()
            .filter(|f| f["collection"].as_str() == Some(collection))
            .collect();
        let mut table_plan = CreateTablePlan {
            collection: collection.to_owned(),
            columns: Vec::new(),
            unique_constraints: Vec::new(),
            indexes: Vec::new(),
        };
        for field in &fields {
            if crate::collections::is_alias(field) {
                continue;
            }
            table_plan
                .columns
                .push(crate::collections::ddl_column(field)?);
            let field_name = field["field"].as_str().unwrap_or_default();
            if field["schema"]["is_unique"].as_bool() == Some(true) {
                table_plan.unique_constraints.push((
                    index_name(IndexKind::Unique, collection, field_name),
                    vec![field_name.to_owned()],
                ));
            }
            if field["schema"]["is_indexed"].as_bool() == Some(true) {
                table_plan.indexes.push((
                    index_name(IndexKind::Index, collection, field_name),
                    vec![field_name.to_owned()],
                ));
            }
        }
        if table_plan.columns.is_empty() {
            return Err(invalid(format!(
                "Refusing to create collection \"{collection}\" without physical fields"
            )));
        }
        if !table_plan.columns.iter().any(|c| c.is_primary_key) {
            return Err(invalid(format!(
                "Refusing to create collection \"{collection}\" without a primary key field"
            )));
        }
        statements.extend(table_plan.statements(dialect).map_err(translate_db_error)?);
        statements.push(crate::collections::meta_row_insert(
            dialect,
            "directus_collections",
            &meta_payload(entry, collection, None),
            &registry,
        )?);
    }

    // Field creates: add column on existing collections; meta rows
    // for every created field.
    for field in &plan.field_create {
        let collection = field["collection"].as_str().unwrap_or_default();
        let field_name = field["field"].as_str().unwrap_or_default();
        check_collection_name(collection)?;
        if !created_collections.iter().any(|c| c == collection)
            && !crate::collections::is_alias(field)
        {
            if registry.collection(collection).is_none() {
                return Err(invalid(format!(
                    "Collection \"{collection}\" doesn't exist"
                )));
            }
            statements.extend(add_column_sql(state, collection, field)?);
        }
        statements.push(crate::collections::meta_row_insert(
            dialect,
            "directus_fields",
            &meta_payload(field, collection, Some(field_name)),
            &registry,
        )?);
    }

    // Meta updates.
    for (collection, updates) in &plan.collection_update {
        if let Some(sql) = meta_update_sql(
            state,
            "directus_collections",
            updates,
            &[("collection", collection)],
        )? {
            statements.push(sql);
        }
    }
    for (collection, field, updates) in &plan.field_update {
        let mut updates = updates.clone();
        if let Some(Value::Array(items)) = updates.get("special") {
            let csv = items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(",");
            updates.insert("special".into(), Value::String(csv));
        }
        if let Some(sql) = meta_update_sql(
            state,
            "directus_fields",
            &updates,
            &[("collection", collection), ("field", field)],
        )? {
            statements.push(sql);
        }
    }
    for (collection, field, updates) in &plan.relation_update {
        if let Some(sql) = meta_update_sql(
            state,
            "directus_relations",
            updates,
            &[("many_collection", collection), ("many_field", field)],
        )? {
            statements.push(sql);
        }
    }

    // Relation creates last (FK targets must exist): meta row, then
    // FK constraint — pg ALTER, sqlite rebuild inside the tx below.
    let mut relation_fk: Vec<(ForeignKeyPlan, Sql)> = Vec::new();
    for entry in &plan.relation_create {
        let collection = entry["collection"].as_str().unwrap_or_default();
        let field = entry["field"].as_str().unwrap_or_default();
        let related = entry["related_collection"].as_str();
        let mut payload = entry
            .get("meta")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        payload.remove("id");
        payload.insert(
            "many_collection".into(),
            Value::String(collection.to_owned()),
        );
        payload.insert("many_field".into(), Value::String(field.to_owned()));
        payload.insert(
            "one_collection".into(),
            related
                .map(|r| Value::String(r.to_owned()))
                .unwrap_or(Value::Null),
        );
        let meta_insert = crate::collections::meta_row_insert(
            dialect,
            "directus_relations",
            &Value::Object(payload),
            &registry,
        )?;
        if let Some(related) = related {
            check_collection_name(related)?;
            let related_primary = registry
                .collection(related)
                .map(|c| c.primary.clone())
                .or_else(|| {
                    plan.field_create
                        .iter()
                        .find(|f| {
                            f["collection"].as_str() == Some(related)
                                && f["schema"]["is_primary_key"].as_bool() == Some(true)
                        })
                        .and_then(|f| f["field"].as_str().map(str::to_owned))
                })
                .ok_or_else(|| invalid(format!("Collection \"{related}\" doesn't exist")))?;
            let on_delete = entry["schema"]["on_delete"].as_str().map(str::to_owned);
            if let Some(action) = &on_delete
                && !matches!(
                    action.as_str(),
                    "NO ACTION" | "SET NULL" | "SET DEFAULT" | "CASCADE" | "RESTRICT"
                )
            {
                return Err(invalid(format!(
                    "\"schema.on_delete\" must be one of [NO ACTION, SET NULL, SET DEFAULT, CASCADE, RESTRICT] (was \"{action}\")"
                )));
            }
            relation_fk.push((
                ForeignKeyPlan {
                    collection: collection.to_owned(),
                    field: field.to_owned(),
                    constraint_name: index_name(IndexKind::Foreign, collection, field),
                    related_collection: related.to_owned(),
                    related_primary,
                    on_delete,
                    on_update: entry["schema"]["on_update"].as_str().map(str::to_owned),
                },
                meta_insert,
            ));
        } else {
            statements.push(meta_insert);
        }
    }

    let mut tx = state
        .db
        .begin_transaction()
        .await
        .map_err(translate_db_error)?;
    for statement in &statements {
        if let Err(error) = tx.execute(statement).await {
            // Loud degradation: name the failing statement shape
            // (never bind values) before rolling the whole apply back.
            tracing::warn!(
                statement = %statement.text,
                error = %error,
                "schema apply statement failed; rolling back"
            );
            tx.rollback().await;
            return Err(translate_db_error(error));
        }
    }
    for (fk_plan, meta_insert) in &relation_fk {
        let fk_result: Result<(), DirectusError> = async {
            match dialect {
                Dialect::Sqlite => {
                    let rebuild =
                        crate::relations::sqlite_rebuild_from_tx(&mut tx, fk_plan).await?;
                    for statement in &rebuild {
                        tx.execute(statement).await.map_err(translate_db_error)?;
                    }
                    let violations = tx
                        .fetch_rows(&Sql::raw("PRAGMA foreign_key_check"))
                        .await
                        .map_err(translate_db_error)?;
                    if !violations.is_empty() {
                        return Err(DirectusError::InvalidForeignKey {
                            collection: Some(fk_plan.collection.clone()),
                            field: Some(fk_plan.field.clone()),
                            value: None,
                            constraint: Some(fk_plan.constraint_name.clone()),
                        });
                    }
                }
                Dialect::Postgres | Dialect::CockroachDb | Dialect::MySql | Dialect::MsSql => {
                    let statement =
                        add_foreign_key_statement(dialect, fk_plan).map_err(translate_db_error)?;
                    tx.execute(&statement).await.map_err(translate_db_error)?;
                }
                _ => {}
            }
            tx.execute(meta_insert).await.map_err(translate_db_error)?;
            Ok(())
        }
        .await;
        if let Err(error) = fk_result {
            tx.rollback().await;
            return Err(error);
        }
    }
    tx.commit().await.map_err(translate_db_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_known_vector() {
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    }

    #[test]
    fn deep_diff_edit_new_delete() {
        let lhs = serde_json::json!({"meta": {"note": "a", "icon": "x", "gone": 1}});
        let rhs = serde_json::json!({"meta": {"note": "b", "icon": "x", "fresh": true}});
        let mut out = Vec::new();
        deep_diff(&lhs, &rhs, &mut Vec::new(), &mut out);
        assert_eq!(out.len(), 3);
        assert!(
            out.iter()
                .any(|c| c["kind"] == "E" && c["path"][1] == "note")
        );
        assert!(
            out.iter()
                .any(|c| c["kind"] == "N" && c["path"][1] == "fresh")
        );
        assert!(
            out.iter()
                .any(|c| c["kind"] == "D" && c["path"][1] == "gone")
        );
    }

    #[test]
    fn missing_vs_null_is_not_a_change() {
        let lhs = serde_json::json!({"meta": {"note": null}});
        let rhs = serde_json::json!({"meta": {}});
        let mut out = Vec::new();
        deep_diff(&lhs, &rhs, &mut Vec::new(), &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn identifier_validation_fail_closed() {
        assert!(valid_identifier("authors_2"));
        assert!(!valid_identifier("2authors"));
        assert!(!valid_identifier("authors; DROP TABLE x"));
        assert!(!valid_identifier(""));
        assert!(check_collection_name("directus_users").is_err());
        assert!(check_collection_name("authors").is_ok());
    }

    #[test]
    fn plan_refuses_system_collection_and_stale_entries() {
        let current = serde_json::json!({
            "collections": [{"collection": "authors", "meta": {}, "schema": {"name": "authors"}}],
            "fields": [], "systemFields": [], "relations": []
        });
        let evil = serde_json::json!({
            "collections": [{"collection": "directus_evil", "diff": [{"kind": "N", "rhs": {"collection": "directus_evil"}}]}],
            "fields": [], "systemFields": [], "relations": []
        });
        assert!(parse_plan(&evil, &current).is_err());
        let stale_create = serde_json::json!({
            "collections": [{"collection": "authors", "diff": [{"kind": "N", "rhs": {"collection": "authors"}}]}],
            "fields": [], "systemFields": [], "relations": []
        });
        assert!(parse_plan(&stale_create, &current).is_err());
        let schema_shape = serde_json::json!({
            "collections": [],
            "fields": [{"collection": "authors", "field": "name", "diff": [
                {"kind": "E", "path": ["type"], "lhs": "string", "rhs": "text"}]}],
            "systemFields": [], "relations": []
        });
        // field does not exist in current -> stale refusal either way
        assert!(parse_plan(&schema_shape, &current).is_err());
    }
}
