//! Import/export + utils rung (2026-12-25).
//!
//! Oracle: Node Directus 11.17.4 loopback capture (lane probe logs).
//! Shapes pinned from that capture, not docs:
//!
//! * `GET /utils/random/string` — open to anon/plain/admin; `length`
//!   default 32, 1..=500, typed `INVALID_QUERY` reasons.
//! * `POST /utils/hash/generate|verify` — open to anon/plain/admin
//!   (11.17.4; removed in 12.8.0, ledgered delta), argon2id PHC.
//! * `POST /utils/cache/clear` — admin only, 200 empty body.
//! * `POST /utils/sort/{collection}` — update-gated reorder, 200 empty.
//! * `POST /utils/export/{collection}` — 204 always after sync checks
//!   (unknown collection 403, missing `format` 400); delivery to the
//!   file library is best-effort and failures are swallowed by the
//!   oracle (bogus format / plain / anon / writer-without-files-create
//!   all 204 with no file). Replicated: delivery only for admin
//!   (files-create posture of the management rung), every other
//!   failure 204 + no file, never a leaked error or partial file.
//! * `POST /utils/import/{collection}` — multipart `file` part,
//!   JSON array or CSV; create-gated per row field, upsert by primary
//!   key, admin unknown fields dropped, 200 empty body. All rows
//!   validate before any write and the batch lands in one
//!   transaction (fail-closed; oracle partial-import state unprobed).
//! * `POST /utils/revert/{id}` — valve: plain `FORBIDDEN` for every
//!   actor (oracle admin bogus-id shape); revision revert substrate
//!   absent, never faked.
//!
//! Bounds fail closed: import/export size, row and column caps;
//! relational/nested import values refuse typed (valve).

use crate::files::{boundary_of, parse_multipart, sanitise_download_name};
use crate::items::{
    Accountable, CREATE_ACTION, READ_ACTION, UPDATE_ACTION, acquire_item_writer,
    assert_collection_active, assert_not_system, collection_exists, create_gate_query,
    enforce_validation_filter, error_response, expand_query_fields, mask_default_selection,
    run_gate,
};
use crate::management::{columns, insert_row, pick};
use crate::state::AppState;
use crate::translate::translate_db_error;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use directus_core::error::DirectusError;
use directus_db::{Dialect, Sql, SqlDialect};
use directus_permissions::Accountability;
use directus_query::params::{QueryLimits, sanitize_query};
use directus_query::qs::parse_qs;
use serde_json::{Map, Value};

const MAX_IMPORT_ROWS: usize = 100_000;
const MAX_IMPORT_COLS: usize = 256;
const MAX_EXPORT_ROWS: usize = 100_000;
const MAX_HASH_STRING: usize = 4096;

fn invalid(reason: impl Into<String>) -> DirectusError {
    DirectusError::InvalidPayload {
        reason: reason.into(),
    }
}

fn data(value: Value) -> Response {
    Json(serde_json::json!({ "data": value })).into_response()
}

fn empty_ok() -> Response {
    StatusCode::OK.into_response()
}

// ── random/string ────────────────────────────────────────────────────

const NANOID_ALPHABET: &[u8] = b"ModuleSymbhasOwnPr-0123456789ABCDEFGHNRVfgctiUvz_KqYTJkLxpZXIjQW";

fn random_string(length: usize) -> String {
    use std::io::Read;
    let mut out = String::with_capacity(length);
    while out.len() < length {
        let mut bytes = [0u8; 64];
        let mut urandom = std::fs::File::open("/dev/urandom").expect("entropy /dev/urandom opens");
        urandom.read_exact(&mut bytes).expect("64 random bytes");
        for byte in bytes {
            if out.len() >= length {
                break;
            }
            out.push(NANOID_ALPHABET[(byte & 63) as usize] as char);
        }
    }
    out
}

/// `GET /utils/random/string?length=` — oracle-open (anon included).
pub async fn random_string_handler(RawQuery(raw): RawQuery) -> Response {
    let query = parse_qs(raw.as_deref().unwrap_or(""));
    let length = match query.get("length") {
        None => 32usize,
        Some(Value::String(text)) => match text.parse::<i64>() {
            Ok(n) if n < 1 => {
                return error_response(&DirectusError::InvalidQuery {
                    reason: "\"length\" must be greater than or equal to 1".into(),
                });
            }
            Ok(n) if n > 500 => {
                return error_response(&DirectusError::InvalidQuery {
                    reason: "\"length\" must be less than or equal to 500".into(),
                });
            }
            Ok(n) => n as usize,
            Err(_) => {
                return error_response(&DirectusError::InvalidQuery {
                    reason: "\"length\" must be a number".into(),
                });
            }
        },
        Some(Value::Number(n)) => match n.as_i64() {
            Some(n) if (1..=500).contains(&n) => n as usize,
            Some(n) if n < 1 => {
                return error_response(&DirectusError::InvalidQuery {
                    reason: "\"length\" must be greater than or equal to 1".into(),
                });
            }
            _ => {
                return error_response(&DirectusError::InvalidQuery {
                    reason: "\"length\" must be less than or equal to 500".into(),
                });
            }
        },
        Some(_) => {
            return error_response(&DirectusError::InvalidQuery {
                reason: "\"length\" must be a number".into(),
            });
        }
    };
    data(Value::String(random_string(length)))
}

// ── hash generate/verify ─────────────────────────────────────────────

fn body_object(raw: &[u8]) -> Result<Map<String, Value>, DirectusError> {
    match crate::body::strict_json_body(raw)? {
        Value::Object(map) => Ok(map),
        _ => Err(invalid("No data was provided")),
    }
}

fn required_string(body: &Map<String, Value>, key: &str) -> Result<String, DirectusError> {
    match body.get(key) {
        None => Err(invalid(format!("\"{key}\" is required"))),
        Some(Value::String(text)) => {
            if text.len() > MAX_HASH_STRING {
                Err(invalid(format!("\"{key}\" is too long")))
            } else {
                Ok(text.clone())
            }
        }
        Some(_) => Err(invalid(format!("\"{key}\" must be a string"))),
    }
}

/// `POST /utils/hash/generate` — oracle-open in 11.17.4.
pub async fn hash_generate(raw: Bytes) -> Response {
    let run = || -> Result<Response, DirectusError> {
        let body = body_object(&raw)?;
        let text = required_string(&body, "string")?;
        if text.is_empty() {
            // Oracle: empty string is "required" (Joi), 400.
            return Err(invalid("\"string\" is required"));
        }
        let hashed = directus_auth::hash_password(&text)?;
        Ok(data(Value::String(hashed)))
    };
    run().unwrap_or_else(|e| error_response(&e))
}

/// `POST /utils/hash/verify` — oracle-open in 11.17.4.
pub async fn hash_verify(raw: Bytes) -> Response {
    let run = || -> Result<Response, DirectusError> {
        let body = body_object(&raw)?;
        let text = required_string(&body, "string")?;
        let hash = required_string(&body, "hash")?;
        if !hash.starts_with("$argon2") {
            return Err(invalid("Invalid \"hash\" or \"string\""));
        }
        let ok = directus_auth::verify_password(&text, &hash).is_ok();
        Ok(data(Value::Bool(ok)))
    };
    run().unwrap_or_else(|e| error_response(&e))
}

// ── cache/clear + revert valve ───────────────────────────────────────

/// `POST /utils/cache/clear` — admin only; clears the identity
/// recheck cache (the cache substrate this binary actually has).
pub async fn cache_clear(acc: Accountable) -> Response {
    if !acc.0.admin {
        return error_response(&DirectusError::Forbidden { reason: None });
    }
    directus_auth::invalidate_identity_cache(None);
    empty_ok()
}

/// `POST /utils/revert/{id}` — valve, oracle bogus-id shape for all.
pub async fn revert(Path(_id): Path<String>) -> Response {
    error_response(&DirectusError::Forbidden { reason: None })
}

// ── sort ─────────────────────────────────────────────────────────────

/// `POST /utils/sort/{collection}` `{item, to}` — update-gated.
pub async fn sort_collection(
    State(state): State<AppState>,
    Path(collection): Path<String>,
    acc: Accountable,
    raw: Bytes,
) -> Response {
    sort_impl(&state, &collection, &acc.0, &raw)
        .await
        .unwrap_or_else(|e| error_response(&e))
}

async fn sort_impl(
    state: &AppState,
    collection: &str,
    acc: &Accountability,
    raw: &[u8],
) -> Result<Response, DirectusError> {
    let (registry, _) = state.schema.schema();
    collection_exists(collection, &registry)?;
    assert_collection_active(collection, &registry)?;
    assert_not_system(collection)?;
    let body = body_object(raw)?;
    let item = body
        .get("item")
        .ok_or_else(|| invalid("\"item\" is required"))?
        .clone();
    let to = body
        .get("to")
        .ok_or_else(|| invalid("\"to\" is required"))?
        .clone();
    let meta = registry
        .collection(collection)
        .ok_or_else(|| invalid("Collection does not exist"))?;
    let Some(sort_field) = meta.sort_field.clone() else {
        return Err(invalid(format!(
            "Collection \"{collection}\" doesn't have a sort field"
        )));
    };
    // Update gate on the sort field; oracle plain shape is the
    // collection-level update refusal.
    let mut gate_payload = Map::new();
    gate_payload.insert(sort_field.clone(), Value::Null);
    if run_gate(
        state,
        &registry,
        collection,
        acc,
        UPDATE_ACTION,
        &create_gate_query(&gate_payload),
    )
    .await
    .is_err()
    {
        return Err(DirectusError::Forbidden {
            reason: Some(format!(
                "You don't have permission to perform \"update\" for collection \"{collection}\" or it does not exist."
            )),
        });
    }
    let primary = meta.primary.clone();
    let d = state.db.dialect();
    let rows = state
        .db
        .fetch_rows(&Sql::raw(format!(
            "SELECT {}, {} FROM {} ORDER BY {} ASC, {} ASC",
            d.quote_identifier(&primary),
            d.quote_identifier(&sort_field),
            d.quote_identifier(collection),
            d.quote_identifier(&sort_field),
            d.quote_identifier(&primary),
        )))
        .await
        .map_err(translate_db_error)?;
    let item_key = crate::items::key_to_string(&item)
        .ok_or_else(|| invalid("\"item\" must be a string or number"))?;
    let mut keys: Vec<Value> = rows
        .iter()
        .filter_map(|row| row.get(&primary).cloned())
        .collect();
    let Some(pos) = keys
        .iter()
        .position(|k| crate::items::key_to_string(k).as_deref() == Some(item_key.as_str()))
    else {
        return Err(DirectusError::Forbidden { reason: None });
    };
    // Oracle semantics: `to` is the primary key of the item the
    // moved item lands BEFORE (capture: item3->item1 then
    // item2->item1 yields Gamma,Beta,Alpha).
    let to_key = crate::items::key_to_string(&to)
        .ok_or_else(|| invalid("\"to\" must be a string or number"))?;
    if to_key == item_key {
        return Ok(empty_ok());
    }
    let moved = keys.remove(pos);
    let Some(insert_at) = keys
        .iter()
        .position(|k| crate::items::key_to_string(k).as_deref() == Some(to_key.as_str()))
    else {
        return Err(DirectusError::Forbidden { reason: None });
    };
    keys.insert(insert_at, moved);
    let _permit = acquire_item_writer().await?;
    let mut statements = Vec::new();
    for (index, key) in keys.iter().enumerate() {
        let mut sql = Sql::raw(format!(
            "UPDATE {} SET {} = ? WHERE {} = ?",
            d.quote_identifier(collection),
            d.quote_identifier(&sort_field),
            d.quote_identifier(&primary),
        ));
        sql.binds = vec![Value::Number(((index + 1) as i64).into()), key.clone()];
        statements.push(sql);
    }
    state
        .db
        .execute_in_transaction(&statements)
        .await
        .map_err(translate_db_error)?;
    Ok(empty_ok())
}

// ── export ───────────────────────────────────────────────────────────

fn now_parts() -> (i64, u32, u32, u32, u32, u32) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (
        y,
        m as u32,
        d as u32,
        (rem / 3600) as u32,
        ((rem % 3600) / 60) as u32,
        (rem % 60) as u32,
    )
}

fn now_iso() -> String {
    let (y, m, d, hh, mm, ss) = now_parts();
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.000Z")
}

fn scalar_text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn csv_escape(text: &str) -> String {
    format!("\"{}\"", text.replace('"', "\"\""))
}

/// Oracle CSV: quoted header + quoted strings, bare numbers, LF joins,
/// no trailing newline.
pub(crate) fn to_csv(rows: &[Value], fields: &[String]) -> String {
    let mut out = fields
        .iter()
        .map(|f| csv_escape(f))
        .collect::<Vec<_>>()
        .join(",");
    for row in rows {
        out.push('\n');
        let cells: Vec<String> = fields
            .iter()
            .map(|f| {
                let value = row.get(f).cloned().unwrap_or(Value::Null);
                match &value {
                    Value::String(s) => csv_escape(s),
                    Value::Null => String::new(),
                    other => scalar_text(other),
                }
            })
            .collect();
        out.push_str(&cells.join(","));
    }
    out
}

/// Oracle JSON: tab-indented pretty array.
pub(crate) fn to_json_export(rows: &[Value]) -> String {
    if rows.is_empty() {
        return "[]".to_owned();
    }
    let mut out = String::from("[\n");
    for (i, row) in rows.iter().enumerate() {
        out.push_str("\t{\n");
        if let Value::Object(map) = row {
            let entries: Vec<String> = map
                .iter()
                .map(|(k, v)| {
                    format!(
                        "\t\t{}: {}",
                        serde_json::to_string(k).unwrap_or_else(|_| "\"\"".into()),
                        serde_json::to_string(v).unwrap_or_else(|_| "null".into())
                    )
                })
                .collect();
            out.push_str(&entries.join(",\n"));
            out.push('\n');
        }
        out.push_str("\t}");
        if i + 1 < rows.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push(']');
    out
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Oracle XML: `<data>` root, one `<data>` per row, 4-space indent.
pub(crate) fn to_xml(rows: &[Value], fields: &[String]) -> String {
    let mut out = String::from("<?xml version='1.0'?>\n<data>");
    for row in rows {
        out.push_str("\n    <data>");
        for field in fields {
            let value = row.get(field).cloned().unwrap_or(Value::Null);
            out.push_str(&format!(
                "\n        <{field}>{}</{field}>",
                xml_escape(&scalar_text(&value))
            ));
        }
        out.push_str("\n    </data>");
    }
    out.push_str("\n</data>");
    out
}

/// Oracle YAML: `- key: value` rows, plain scalars.
pub(crate) fn to_yaml(rows: &[Value], fields: &[String]) -> String {
    let mut out = String::new();
    for row in rows {
        for (i, field) in fields.iter().enumerate() {
            let value = row.get(field).cloned().unwrap_or(Value::Null);
            let prefix = if i == 0 { "- " } else { "  " };
            let text = match &value {
                Value::Null => "null".to_owned(),
                Value::String(s) if s.is_empty() => "''".to_owned(),
                other => scalar_text(other),
            };
            out.push_str(&format!("{prefix}{field}: {text}\n"));
        }
    }
    out
}

/// `POST /utils/export/{collection}` — sync validation, then 204;
/// delivery best-effort (oracle async swallow replicated).
pub async fn export_collection(
    State(state): State<AppState>,
    Path(collection): Path<String>,
    acc: Accountable,
    raw: Bytes,
) -> Response {
    let run = async {
        let (registry, _) = state.schema.schema();
        collection_exists(&collection, &registry)?;
        assert_collection_active(&collection, &registry)?;
        assert_not_system(&collection)?;
        let body = body_object(&raw)?;
        let format = match body.get("format") {
            None => return Err(invalid("\"format\" is required")),
            Some(Value::String(f)) => f.clone(),
            Some(_) => return Err(invalid("\"format\" must be a string")),
        };
        // Delivery failures after this point are swallowed (204, no
        // file) exactly as the oracle's async export behaves.
        let _ = deliver_export(&state, &collection, &acc.0, &body, &format).await;
        Ok::<_, DirectusError>(StatusCode::NO_CONTENT.into_response())
    };
    run.await.unwrap_or_else(|e| error_response(&e))
}

async fn deliver_export(
    state: &AppState,
    collection: &str,
    acc: &Accountability,
    body: &Map<String, Value>,
    format: &str,
) -> Result<(), DirectusError> {
    let (ext, mime) = match format {
        "json" => ("json", "application/json"),
        "csv" => ("csv", "text/csv"),
        "xml" => ("xml", "text/xml"),
        "yaml" => ("yaml", "text/yaml"),
        _ => return Err(invalid("Illegal export type")),
    };
    // File-library delivery requires files-create; our posture is
    // admin-only (management rung divergence, ledgered). Writer /
    // plain / anon oracle exports create no file.
    if !acc.admin {
        return Err(DirectusError::Forbidden { reason: None });
    }
    let (registry, _) = state.schema.schema();
    let query_value = body
        .get("query")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    let Value::Object(query_map) = query_value else {
        return Err(invalid("\"query\" must be an object"));
    };
    let mut query = sanitize_query(&query_map, &QueryLimits::default())?;
    if query.limit.is_none() {
        query.limit = Some(-1);
    }
    let default_selection = query.fields.is_none();
    let query = if query.fields.is_some() {
        expand_query_fields(&registry, collection, query)?
    } else {
        let mut defaulted = query;
        defaulted.fields = Some(vec!["*".to_owned()]);
        expand_query_fields(&registry, collection, defaulted)?
    };
    let query = if default_selection {
        mask_default_selection(state, &registry, collection, acc, query).await
    } else {
        query
    };
    let fields: Vec<String> = query
        .fields
        .clone()
        .unwrap_or_default()
        .into_iter()
        .filter(|f| !f.contains('.'))
        .collect();
    let gate = run_gate(state, &registry, collection, acc, READ_ACTION, &query).await?;
    let engine = directus_query::engine::Engine {
        db: &state.db,
        schema: &registry,
        gate_rows: gate.rows,
    };
    let selection = directus_query::parse_selection(&registry, collection, &query)?
        .ok_or_else(|| invalid("Aggregate query without selections"))?;
    let rows = engine
        .read_by_query_with_selection(collection, &query, &selection)
        .await?;
    if rows.len() > MAX_EXPORT_ROWS {
        return Err(DirectusError::ContentTooLarge);
    }
    let content = match format {
        "json" => to_json_export(&rows),
        "csv" => to_csv(&rows, &fields),
        "xml" => to_xml(&rows, &fields),
        _ => to_yaml(&rows, &fields),
    };
    let (y, m, d, hh, mm, ss) = now_parts();
    let filename = format!("export-{collection}-{y:04}{m:02}{d:02}-{hh:02}{mm:02}{ss:02}.{ext}");
    let id = uuid::Uuid::new_v4().to_string();
    let filename_disk = format!("{id}.{ext}");
    let root = std::path::PathBuf::from(&state.config.storage_local_root);
    std::fs::create_dir_all(&root).map_err(|_| DirectusError::NotImplemented)?;
    let tmp = root.join(format!(".export-{id}.tmp"));
    std::fs::write(&tmp, content.as_bytes()).map_err(|_| DirectusError::NotImplemented)?;
    if std::fs::rename(&tmp, root.join(&filename_disk)).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(DirectusError::NotImplemented);
    }
    let mut payload = Map::new();
    if let Some(Value::Object(file)) = body.get("file") {
        for (k, v) in file {
            payload.insert(k.clone(), v.clone());
        }
    }
    payload.insert("id".into(), Value::String(id.clone()));
    payload.insert(
        "storage".into(),
        Value::String(
            state
                .config
                .storage_locations
                .first()
                .map(|l| l.name.clone())
                .unwrap_or_else(|| "local".into()),
        ),
    );
    payload.insert("filename_disk".into(), Value::String(filename_disk));
    payload.insert("filename_download".into(), Value::String(filename.clone()));
    payload
        .entry("title".to_owned())
        .or_insert_with(|| Value::String(filename.trim_end_matches(&format!(".{ext}")).to_owned()));
    payload.insert("type".into(), Value::String(mime.into()));
    payload.insert(
        "filesize".into(),
        Value::Number((content.len() as i64).into()),
    );
    if let Some(user) = &acc.user {
        payload.insert("uploaded_by".into(), Value::String(user.clone()));
    }
    payload.insert("uploaded_on".into(), Value::String(now_iso()));
    let cols = columns(state, "directus_files");
    payload.retain(|k, _| cols.contains(k));
    let fields = pick(state, "directus_files", &payload)?;
    if let Err(e) = insert_row(state, "directus_files", fields).await {
        let _ = std::fs::remove_file(root.join(format!("{id}.{ext}")));
        return Err(e);
    }
    Ok(())
}

// ── import ───────────────────────────────────────────────────────────

/// Minimal RFC4180 CSV: quoted cells, doubled quotes, CRLF/LF rows.
/// Lenient on an unclosed final quote (oracle imports it, 200).
pub(crate) fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut cell = String::new();
    let mut chars = text.chars().peekable();
    let mut in_quotes = false;
    let mut cell_started = false;
    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    cell.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                cell.push(ch);
            }
        } else if ch == '"' && !cell_started {
            in_quotes = true;
            cell_started = true;
        } else if ch == ',' {
            row.push(std::mem::take(&mut cell));
            cell_started = false;
        } else if ch == '\n' || ch == '\r' {
            if ch == '\r' && chars.peek() == Some(&'\n') {
                chars.next();
            }
            row.push(std::mem::take(&mut cell));
            cell_started = false;
            if row.iter().any(|c| !c.is_empty()) {
                rows.push(std::mem::take(&mut row));
            } else {
                row.clear();
            }
        } else {
            cell.push(ch);
            cell_started = true;
        }
    }
    if cell_started || !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        if row.iter().any(|c| !c.is_empty()) {
            rows.push(row);
        }
    }
    rows
}

fn coerce_csv_value(field_type: &str, raw: &str) -> Value {
    if raw.is_empty() {
        return Value::Null;
    }
    match field_type {
        "integer" | "bigInteger" => raw
            .parse::<i64>()
            .map(|n| Value::Number(n.into()))
            .unwrap_or_else(|_| Value::String(raw.to_owned())),
        "float" | "decimal" => raw
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(raw.to_owned())),
        "boolean" => match raw {
            "true" | "1" => Value::Bool(true),
            "false" | "0" => Value::Bool(false),
            _ => Value::String(raw.to_owned()),
        },
        "json" => serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_owned())),
        _ => Value::String(raw.to_owned()),
    }
}

fn bind_cast_for(state: &AppState, field_type: &str) -> &'static str {
    if !matches!(state.db.dialect(), Dialect::Postgres | Dialect::CockroachDb) {
        return "";
    }
    match field_type {
        "uuid" => "::uuid",
        "boolean" => "::boolean",
        "json" => "::jsonb",
        "timestamp" => "::timestamptz",
        "dateTime" => "::timestamp",
        _ => "",
    }
}

/// `POST /utils/import/{collection}` — multipart file, JSON/CSV.
pub async fn import_collection(
    State(state): State<AppState>,
    Path(collection): Path<String>,
    acc: Accountable,
    headers: HeaderMap,
    raw: Bytes,
) -> Response {
    import_impl(&state, &collection, &acc.0, &headers, &raw)
        .await
        .unwrap_or_else(|e| error_response(&e))
}

async fn import_impl(
    state: &AppState,
    collection: &str,
    acc: &Accountability,
    headers: &HeaderMap,
    raw: &[u8],
) -> Result<Response, DirectusError> {
    let (registry, _) = state.schema.schema();
    collection_exists(collection, &registry)?;
    assert_collection_active(collection, &registry)?;
    assert_not_system(collection)?;
    let Some(boundary) = boundary_of(headers) else {
        let media = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_owned();
        return Err(DirectusError::UnsupportedMediaType {
            media_type: media,
            where_: "Content-Type header".into(),
        });
    };
    if raw.len() as u64 > state.config.files_max_upload_bytes {
        return Err(DirectusError::ContentTooLarge);
    }
    let parts = parse_multipart(raw, &boundary)?;
    let file = parts
        .into_iter()
        .find(|p| p.filename.is_some())
        .ok_or_else(|| invalid("No file was provided"))?;
    let filename = sanitise_download_name(file.filename.as_deref().unwrap_or(""))?;
    let declared = file
        .content_type
        .clone()
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let is_json =
        declared == "application/json" || filename.to_ascii_lowercase().ends_with(".json");
    let is_csv = declared == "text/csv"
        || declared == "application/csv"
        || filename.to_ascii_lowercase().ends_with(".csv");
    if !is_json && !is_csv {
        return Err(DirectusError::UnsupportedMediaType {
            media_type: declared,
            where_: "file import".into(),
        });
    }
    let meta = registry
        .collection(collection)
        .ok_or_else(|| invalid("Collection does not exist"))?;
    let text = String::from_utf8(file.body)
        .map_err(|_| invalid("Parser cannot parse input: invalid utf-8"))?;
    let mut rows: Vec<Map<String, Value>> = Vec::new();
    if is_json {
        let parsed: Value = serde_json::from_str(&text).map_err(|e| {
            let reason = if e.is_syntax() {
                "Parser cannot parse input: expected a value".to_owned()
            } else {
                format!("Parser cannot parse input: {e}")
            };
            invalid(reason)
        })?;
        match parsed {
            Value::Array(items) => {
                for item in items {
                    match item {
                        Value::Object(map) => rows.push(map),
                        _ => return Err(invalid("Top-level object should be an array.")),
                    }
                }
            }
            Value::Object(_) => {
                return Err(invalid("Top-level object should be an array."));
            }
            _ => return Err(invalid("Top-level object should be an array.")),
        }
    } else {
        let table = parse_csv(&text);
        if let Some((head, body_rows)) = table.split_first() {
            if head.len() > MAX_IMPORT_COLS {
                return Err(DirectusError::ContentTooLarge);
            }
            for cells in body_rows {
                let mut map = Map::new();
                for (index, field) in head.iter().enumerate() {
                    let raw_cell = cells.get(index).map(String::as_str).unwrap_or("");
                    let field_type = meta
                        .fields
                        .get(field)
                        .map(|f| f.r#type.as_str())
                        .unwrap_or("string");
                    map.insert(field.clone(), coerce_csv_value(field_type, raw_cell));
                }
                rows.push(map);
            }
        }
    }
    if rows.len() > MAX_IMPORT_ROWS {
        return Err(DirectusError::ContentTooLarge);
    }
    // Validate every row before any write (all-or-nothing).
    let primary = meta.primary.clone();
    let mut prepared: Vec<Map<String, Value>> = Vec::new();
    for row in rows {
        if row.len() > MAX_IMPORT_COLS {
            return Err(DirectusError::ContentTooLarge);
        }
        // Admin unknown fields drop silently (oracle); nested values
        // refuse typed (relational import valve).
        let mut cleaned = Map::new();
        for (key, value) in row {
            let known = meta.fields.get(&key).is_some_and(|f| !f.alias);
            if !known {
                if acc.admin {
                    continue;
                }
                cleaned.insert(key, value);
                continue;
            }
            if (value.is_object() || value.is_array())
                && meta.fields.get(&key).map(|f| f.r#type.as_str()) != Some("json")
            {
                return Err(invalid(format!(
                    "Field \"{key}\" does not accept nested values in import"
                )));
            }
            cleaned.insert(key, value);
        }
        // Create gate per row (field-level); oracle plain shape is
        // the collection-level create refusal, writer ungranted-field
        // shape is the field-access refusal — the gate renders the
        // latter; map a bare collection refusal to the former.
        let gate = run_gate(
            state,
            &registry,
            collection,
            acc,
            CREATE_ACTION,
            &create_gate_query(&cleaned),
        )
        .await;
        let gate = match gate {
            Ok(g) => g,
            Err(e) => {
                if matches!(&e, DirectusError::Forbidden { reason: Some(r) } if r.contains("access field"))
                {
                    return Err(e);
                }
                return Err(DirectusError::Forbidden {
                    reason: Some(format!(
                        "You don't have permission to perform \"create\" for collection \"{collection}\" or it does not exist."
                    )),
                });
            }
        };
        for grow in &gate.rows {
            if let Some(validation) = &grow.validation
                && !validation.is_null()
            {
                enforce_validation_filter(validation, &cleaned)?;
            }
        }
        prepared.push(cleaned);
    }
    let _permit = acquire_item_writer().await?;
    let d = state.db.dialect();
    let mut statements: Vec<Sql> = Vec::new();
    for row in &prepared {
        let fields: Vec<(String, Value)> = row
            .iter()
            .filter(|(k, _)| meta.fields.get(*k).is_some_and(|f| !f.alias))
            .map(|(k, v)| {
                let stored = match v {
                    Value::Bool(b) if !matches!(d, Dialect::Postgres | Dialect::CockroachDb) => {
                        Value::Number((*b as i64).into())
                    }
                    Value::Array(_) | Value::Object(_) => Value::String(v.to_string()),
                    other => other.clone(),
                };
                (k.clone(), stored)
            })
            .collect();
        if fields.is_empty() {
            continue;
        }
        let has_primary = row.get(&primary).is_some_and(|v| !v.is_null());
        if has_primary {
            // Upsert by primary key (oracle import existing id updates).
            let updates: Vec<&(String, Value)> =
                fields.iter().filter(|(k, _)| k != &primary).collect();
            if updates.is_empty() {
                continue;
            }
            let sets: Vec<String> = updates
                .iter()
                .map(|(k, _)| {
                    let ft = meta.fields.get(k).map(|f| f.r#type.as_str()).unwrap_or("");
                    format!("{} = ?{}", d.quote_identifier(k), bind_cast_for(state, ft))
                })
                .collect();
            // UPDATE first; INSERT when no row matched is handled by
            // a preceding existence probe per row below.
            let mut probe = Sql::raw(format!(
                "SELECT {} FROM {} WHERE {} = ?",
                d.quote_identifier(&primary),
                d.quote_identifier(collection),
                d.quote_identifier(&primary),
            ));
            probe.binds = vec![row.get(&primary).cloned().unwrap_or(Value::Null)];
            let exists = !state
                .db
                .fetch_rows(&probe)
                .await
                .map_err(translate_db_error)?
                .is_empty();
            if exists {
                let mut sql = Sql::raw(format!(
                    "UPDATE {} SET {} WHERE {} = ?",
                    d.quote_identifier(collection),
                    sets.join(", "),
                    d.quote_identifier(&primary),
                ));
                sql.binds = updates.iter().map(|(_, v)| v.clone()).collect();
                sql.binds
                    .push(row.get(&primary).cloned().unwrap_or(Value::Null));
                statements.push(sql);
                continue;
            }
        }
        let names: Vec<String> = fields.iter().map(|(k, _)| d.quote_identifier(k)).collect();
        let marks: Vec<String> = fields
            .iter()
            .map(|(k, _)| {
                let ft = meta.fields.get(k).map(|f| f.r#type.as_str()).unwrap_or("");
                format!("?{}", bind_cast_for(state, ft))
            })
            .collect();
        let mut sql = Sql::raw(format!(
            "INSERT INTO {} ({}) VALUES ({})",
            d.quote_identifier(collection),
            names.join(", "),
            marks.join(", "),
        ));
        sql.binds = fields.into_iter().map(|(_, v)| v).collect();
        statements.push(sql);
    }
    if !statements.is_empty() {
        state
            .db
            .execute_in_transaction(&statements)
            .await
            .map_err(translate_db_error)?;
    }
    Ok(empty_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_round_trip_shape() {
        let rows = vec![
            serde_json::json!({"id": 1, "title": "Alpha", "views": 10}),
            serde_json::json!({"id": 2, "title": "Be,ta", "views": null}),
        ];
        let fields = vec!["id".into(), "title".into(), "views".into()];
        assert_eq!(
            to_csv(&rows, &fields),
            "\"id\",\"title\",\"views\"\n1,\"Alpha\",10\n2,\"Be,ta\","
        );
        let parsed = parse_csv("title,views\n\"Be,ta\",20\nGamma,30\n");
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[1], vec!["Be,ta".to_owned(), "20".to_owned()]);
    }

    #[test]
    fn export_serializers_match_oracle_shapes() {
        let rows = vec![serde_json::json!({"id": 1, "title": "Alpha", "views": 10})];
        let fields = vec!["id".into(), "title".into(), "views".into()];
        assert_eq!(
            to_json_export(&rows),
            "[\n\t{\n\t\t\"id\": 1,\n\t\t\"title\": \"Alpha\",\n\t\t\"views\": 10\n\t}\n]"
        );
        assert_eq!(
            to_xml(&rows, &fields),
            "<?xml version='1.0'?>\n<data>\n    <data>\n        <id>1</id>\n        <title>Alpha</title>\n        <views>10</views>\n    </data>\n</data>"
        );
        assert_eq!(
            to_yaml(&rows, &fields),
            "- id: 1\n  title: Alpha\n  views: 10\n"
        );
    }

    #[test]
    fn random_string_length_bounds() {
        assert_eq!(random_string(32).len(), 32);
        assert_eq!(random_string(500).len(), 500);
        assert_eq!(random_string(1).len(), 1);
    }
}
