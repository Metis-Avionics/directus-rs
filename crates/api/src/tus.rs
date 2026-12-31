//! tus resumable uploads rung (2026-12-25).
//!
//! Oracle posture (Node 11.17.4 capture): tus is **off by default**
//! (`POST /files/tus` → `ROUTE_NOT_FOUND` 404) and mounts only with
//! `TUS_ENABLED=true`. Enabled oracle shapes captured: `OPTIONS`
//! body `POST` (disabled: `GET,HEAD,PATCH,DELETE`), missing
//! `Tus-Resumable` → 412 plain text, missing length → 400 plain
//! text, unknown HEAD id → 404 plain text, plain/writer/anon create
//! → 403 create-field refusal on `directus_files`, `GET /files/tus`
//! → plain `FORBIDDEN`.
//!
//! Unresolved oracle cell: every probed admin create metadata shape
//! (standard tus `filename`/`type`, file-field keys, JSON values,
//! id-bearing variants — lane probe logs) returned 400
//! `INVALID_METADATA` on 11.17.4. This implementation follows the
//! tus 1.0.0 protocol instead of replicating that refusal; the
//! differential ledgers the cell, no parity claimed there.
//!
//! Fail-closed: admin-only legs (files-create posture; app-access
//! without a files grant refuses with the oracle field shape),
//! length capped by `FILES_MAX_UPLOAD_SIZE`, offset must match
//! exactly (409), partials confined under `<storage>/.tus/`,
//! completion inserts the `directus_files` row only after bytes are
//! whole. Expiry/cleanup and checksum/concatenation extensions are
//! absent (ledgered), never faked.

use crate::files::{sanitise_download_name, sniff_type};
use crate::items::{Accountable, error_response};
use crate::management::{columns, insert_row, pick};
use crate::state::AppState;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use directus_core::envelope::ErrorEnvelope;
use directus_core::error::DirectusError;
use serde_json::{Map, Value};
use std::path::PathBuf;

const METADATA_INVALID: &str = "Upload-Metadata is invalid. It MUST consist of one or more comma-separated key-value pairs. The key and value MUST be separated by a space. The key MUST NOT contain spaces and commas and MUST NOT be empty. The key SHOULD be ASCII encoded and the value MUST be Base64 encoded. All keys MUST be unique";

fn tus_text(status: StatusCode, body: &str) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/plain;charset=UTF-8"),
            (header::HeaderName::from_static("tus-resumable"), "1.0.0"),
        ],
        body.to_owned(),
    )
        .into_response()
}

fn route_not_found(path: &str) -> Response {
    let error = DirectusError::RouteNotFound {
        path: path.to_owned(),
    };
    let status = StatusCode::from_u16(error.status()).unwrap_or(StatusCode::NOT_FOUND);
    (status, axum::Json(ErrorEnvelope::single(&error))).into_response()
}

fn check_resumable(headers: &HeaderMap) -> Result<(), Response> {
    match headers.get("tus-resumable").and_then(|v| v.to_str().ok()) {
        Some("1.0.0") => Ok(()),
        _ => Err(tus_text(
            StatusCode::PRECONDITION_FAILED,
            "Tus-Resumable Required\n",
        )),
    }
}

/// Parse `Upload-Metadata`: comma-separated `key base64` pairs.
fn base64_decode(input: &str) -> Result<Vec<u8>, ()> {
    fn val(c: u8) -> Result<u32, ()> {
        match c {
            b'A'..=b'Z' => Ok(u32::from(c - b'A')),
            b'a'..=b'z' => Ok(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Ok(u32::from(c - b'0') + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(()),
        }
    }
    let bytes: Vec<u8> = input.bytes().filter(|b| *b != b'=').collect();
    if bytes.len() % 4 == 1 {
        return Err(());
    }
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut acc: u32 = 0;
        for (i, c) in chunk.iter().enumerate() {
            acc |= val(*c)? << (18 - 6 * i);
        }
        out.push((acc >> 16) as u8);
        if chunk.len() > 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(acc as u8);
        }
    }
    Ok(out)
}

pub(crate) fn parse_metadata(raw: &str) -> Result<Map<String, Value>, ()> {
    let mut out = Map::new();
    for pair in raw.split(',') {
        let pair = pair.trim();
        if pair.is_empty() {
            return Err(());
        }
        let (key, value) = match pair.split_once(' ') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => (pair, ""),
        };
        if key.is_empty() || key.contains([' ', ',']) || out.contains_key(key) {
            return Err(());
        }
        let decoded = if value.is_empty() {
            String::new()
        } else {
            let bytes = base64_decode(value)?;
            String::from_utf8(bytes).map_err(|_| ())?
        };
        // Directus metadata values may be JSON-encoded scalars.
        let parsed = serde_json::from_str::<Value>(&decoded)
            .ok()
            .filter(|v| !v.is_object() && !v.is_array())
            .unwrap_or(Value::String(decoded));
        out.insert(key.to_owned(), parsed);
    }
    if out.is_empty() {
        return Err(());
    }
    Ok(out)
}

fn tus_dir(state: &AppState) -> PathBuf {
    PathBuf::from(&state.config.storage_local_root).join(".tus")
}

fn valid_id(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok()
}

#[derive(serde::Serialize, serde::Deserialize)]
struct TusMeta {
    filename: String,
    #[serde(rename = "type")]
    mime: String,
    length: Option<u64>,
    metadata: Map<String, Value>,
}

fn load_meta(state: &AppState, id: &str) -> Option<(TusMeta, u64)> {
    if !valid_id(id) {
        return None;
    }
    let dir = tus_dir(state);
    let raw = std::fs::read_to_string(dir.join(format!("{id}.json"))).ok()?;
    let meta: TusMeta = serde_json::from_str(&raw).ok()?;
    let offset = std::fs::metadata(dir.join(format!("{id}.part")))
        .map(|m| m.len())
        .unwrap_or(0);
    Some((meta, offset))
}

fn require_admin(
    state: &AppState,
    acc: &directus_permissions::Accountability,
    meta: &Map<String, Value>,
) -> Result<(), Response> {
    if acc.admin {
        return Ok(());
    }
    let cols = columns(state, "directus_files");
    let fields: Vec<String> = meta.keys().filter(|k| cols.contains(k)).cloned().collect();
    let fields = if fields.is_empty() {
        "type".to_owned()
    } else {
        fields.join(", ")
    };
    Err(error_response(&DirectusError::Forbidden {
        reason: Some(format!(
            "You don't have permissions to perform \"create\" for the field(s) \"{fields}\" in collection \"directus_files\" or it does not exist."
        )),
    }))
}

/// `OPTIONS /files/tus` — oracle method-list body.
pub async fn tus_options(State(state): State<AppState>) -> Response {
    let body = if state.config.tus_enabled {
        "POST"
    } else {
        "GET,HEAD,PATCH,DELETE"
    };
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        body,
    )
        .into_response()
}

/// `GET /files/tus` — oracle plain FORBIDDEN when enabled.
pub async fn tus_get(State(state): State<AppState>) -> Response {
    if !state.config.tus_enabled {
        return route_not_found("/files/tus");
    }
    error_response(&DirectusError::Forbidden { reason: None })
}

/// `POST /files/tus` — creation (+ creation-with-upload).
pub async fn tus_create(
    State(state): State<AppState>,
    acc: Accountable,
    headers: HeaderMap,
    raw: Bytes,
) -> Response {
    if !state.config.tus_enabled {
        return route_not_found("/files/tus");
    }
    if let Err(r) = check_resumable(&headers) {
        return r;
    }
    let length = headers
        .get("upload-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    let deferred = headers
        .get("upload-defer-length")
        .and_then(|v| v.to_str().ok())
        == Some("1");
    if length.is_none() && !deferred {
        return tus_text(
            StatusCode::BAD_REQUEST,
            "Upload-Length or Upload-Defer-Length header required\n",
        );
    }
    if let Some(len) = length
        && len > state.config.files_max_upload_bytes
    {
        return error_response(&DirectusError::ContentTooLarge);
    }
    let metadata_raw = headers
        .get("upload-metadata")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let metadata = match parse_metadata(metadata_raw) {
        Ok(m) => m,
        Err(()) => return tus_text(StatusCode::BAD_REQUEST, METADATA_INVALID),
    };
    if let Err(r) = require_admin(&state, &acc.0, &metadata) {
        return r;
    }
    let filename = metadata
        .get("filename")
        .or_else(|| metadata.get("filename_download"))
        .and_then(Value::as_str)
        .and_then(|n| sanitise_download_name(n).ok())
        .unwrap_or_else(|| "file".to_owned());
    let mime = metadata
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("application/octet-stream")
        .to_owned();
    if raw.len() as u64 > length.unwrap_or(u64::MAX) {
        return tus_text(
            StatusCode::BAD_REQUEST,
            "Upload-Offset exceeds Upload-Length\n",
        );
    }
    let id = uuid::Uuid::new_v4().to_string();
    let dir = tus_dir(&state);
    if std::fs::create_dir_all(&dir).is_err() {
        return error_response(&DirectusError::NotImplemented);
    }
    let meta = TusMeta {
        filename,
        mime,
        length,
        metadata,
    };
    let meta_json = serde_json::to_string(&meta).unwrap_or_default();
    if std::fs::write(dir.join(format!("{id}.json")), meta_json).is_err()
        || std::fs::write(dir.join(format!("{id}.part")), &raw).is_err()
    {
        return error_response(&DirectusError::NotImplemented);
    }
    let mut response = StatusCode::CREATED.into_response();
    let headers_out = response.headers_mut();
    headers_out.insert(
        header::LOCATION,
        header::HeaderValue::from_str(&format!("/files/tus/{id}"))
            .unwrap_or_else(|_| header::HeaderValue::from_static("/files/tus")),
    );
    headers_out.insert(
        header::HeaderName::from_static("tus-resumable"),
        header::HeaderValue::from_static("1.0.0"),
    );
    if !raw.is_empty() {
        headers_out.insert(
            header::HeaderName::from_static("upload-offset"),
            header::HeaderValue::from_str(&raw.len().to_string())
                .unwrap_or_else(|_| header::HeaderValue::from_static("0")),
        );
    }
    // Creation-with-upload that is already whole finalizes now.
    if length == Some(raw.len() as u64) && !raw.is_empty() {
        let _ = finalize(&state, &acc.0, &id).await;
    }
    response
}

async fn finalize(
    state: &AppState,
    acc: &directus_permissions::Accountability,
    id: &str,
) -> Result<(), DirectusError> {
    let Some((meta, offset)) = load_meta(state, id) else {
        return Err(DirectusError::NotImplemented);
    };
    let dir = tus_dir(state);
    let part = dir.join(format!("{id}.part"));
    let bytes = std::fs::read(&part).map_err(|_| DirectusError::NotImplemented)?;
    let ext = meta
        .filename
        .rsplit_once('.')
        .map(|(_, e)| {
            e.chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .take(10)
                .collect::<String>()
                .to_ascii_lowercase()
        })
        .unwrap_or_default();
    let file_id = uuid::Uuid::new_v4().to_string();
    let filename_disk = if ext.is_empty() {
        file_id.clone()
    } else {
        format!("{file_id}.{ext}")
    };
    let root = PathBuf::from(&state.config.storage_local_root);
    std::fs::create_dir_all(&root).map_err(|_| DirectusError::NotImplemented)?;
    std::fs::rename(&part, root.join(&filename_disk)).map_err(|_| DirectusError::NotImplemented)?;
    let mime = sniff_type(&bytes)
        .map(str::to_owned)
        .unwrap_or_else(|| meta.mime.clone());
    let stem = meta
        .filename
        .rsplit_once('.')
        .map(|(s, _)| s.to_owned())
        .unwrap_or_else(|| meta.filename.clone());
    let mut chars = stem.chars();
    let title = match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => stem,
    };
    let mut payload = Map::new();
    for (k, v) in &meta.metadata {
        payload.insert(k.clone(), v.clone());
    }
    payload.remove("filename");
    payload.insert("id".into(), Value::String(file_id.clone()));
    payload.insert("storage".into(), Value::String("local".into()));
    payload.insert("filename_disk".into(), Value::String(filename_disk.clone()));
    payload.insert(
        "filename_download".into(),
        Value::String(meta.filename.clone()),
    );
    payload
        .entry("title".to_owned())
        .or_insert(Value::String(title));
    payload.insert("type".into(), Value::String(mime));
    payload.insert("filesize".into(), Value::Number((offset as i64).into()));
    if let Some(user) = &acc.user {
        payload.insert("uploaded_by".into(), Value::String(user.clone()));
    }
    let cols = columns(state, "directus_files");
    payload.retain(|k, _| cols.contains(k));
    let fields = pick(state, "directus_files", &payload)?;
    if let Err(e) = insert_row(state, "directus_files", fields).await {
        let _ = std::fs::remove_file(root.join(&filename_disk));
        return Err(e);
    }
    let _ = std::fs::remove_file(dir.join(format!("{id}.json")));
    Ok(())
}

/// `HEAD /files/tus/{id}` — offset/length probe.
pub async fn tus_head(
    State(state): State<AppState>,
    Path(id): Path<String>,
    acc: Accountable,
    headers: HeaderMap,
) -> Response {
    if !state.config.tus_enabled {
        return route_not_found(&format!("/files/tus/{id}"));
    }
    if let Err(r) = check_resumable(&headers) {
        return r;
    }
    let Some((meta, offset)) = load_meta(&state, &id) else {
        return tus_text(StatusCode::NOT_FOUND, "");
    };
    if let Err(r) = require_admin(&state, &acc.0, &meta.metadata) {
        return r;
    }
    let mut response = StatusCode::OK.into_response();
    let h = response.headers_mut();
    h.insert(
        header::HeaderName::from_static("tus-resumable"),
        header::HeaderValue::from_static("1.0.0"),
    );
    h.insert(
        header::HeaderName::from_static("upload-offset"),
        header::HeaderValue::from_str(&offset.to_string())
            .unwrap_or_else(|_| header::HeaderValue::from_static("0")),
    );
    if let Some(length) = meta.length {
        h.insert(
            header::HeaderName::from_static("upload-length"),
            header::HeaderValue::from_str(&length.to_string())
                .unwrap_or_else(|_| header::HeaderValue::from_static("0")),
        );
    }
    h.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

/// `PATCH /files/tus/{id}` — append at exact offset.
pub async fn tus_patch(
    State(state): State<AppState>,
    Path(id): Path<String>,
    acc: Accountable,
    headers: HeaderMap,
    raw: Bytes,
) -> Response {
    if !state.config.tus_enabled {
        return route_not_found(&format!("/files/tus/{id}"));
    }
    if let Err(r) = check_resumable(&headers) {
        return r;
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    if content_type != "application/offset+octet-stream" {
        return tus_text(StatusCode::UNSUPPORTED_MEDIA_TYPE, "");
    }
    let Some((meta, offset)) = load_meta(&state, &id) else {
        return tus_text(StatusCode::NOT_FOUND, "");
    };
    if let Err(r) = require_admin(&state, &acc.0, &meta.metadata) {
        return r;
    }
    let claimed = headers
        .get("upload-offset")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if claimed != Some(offset) {
        return tus_text(StatusCode::CONFLICT, "");
    }
    let new_offset = offset + raw.len() as u64;
    if new_offset > state.config.files_max_upload_bytes
        || meta.length.is_some_and(|len| new_offset > len)
    {
        return tus_text(
            StatusCode::BAD_REQUEST,
            "Upload-Offset exceeds Upload-Length\n",
        );
    }
    // Deferred length may be declared on a PATCH.
    let declared = headers
        .get("upload-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    let length = meta.length.or(declared);
    let dir = tus_dir(&state);
    use std::io::Write;
    let appended = std::fs::OpenOptions::new()
        .append(true)
        .open(dir.join(format!("{id}.part")))
        .and_then(|mut f| f.write_all(&raw));
    if appended.is_err() {
        return error_response(&DirectusError::NotImplemented);
    }
    if length != meta.length {
        let updated = TusMeta { length, ..meta };
        let _ = std::fs::write(
            dir.join(format!("{id}.json")),
            serde_json::to_string(&updated).unwrap_or_default(),
        );
    }
    if length == Some(new_offset)
        && let Err(e) = finalize(&state, &acc.0, &id).await
    {
        return error_response(&e);
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    let h = response.headers_mut();
    h.insert(
        header::HeaderName::from_static("tus-resumable"),
        header::HeaderValue::from_static("1.0.0"),
    );
    h.insert(
        header::HeaderName::from_static("upload-offset"),
        header::HeaderValue::from_str(&new_offset.to_string())
            .unwrap_or_else(|_| header::HeaderValue::from_static("0")),
    );
    response
}

/// `DELETE /files/tus/{id}` — termination.
pub async fn tus_delete(
    State(state): State<AppState>,
    Path(id): Path<String>,
    acc: Accountable,
    headers: HeaderMap,
) -> Response {
    if !state.config.tus_enabled {
        return route_not_found(&format!("/files/tus/{id}"));
    }
    if let Err(r) = check_resumable(&headers) {
        return r;
    }
    let Some((meta, _)) = load_meta(&state, &id) else {
        return tus_text(StatusCode::NOT_FOUND, "");
    };
    if let Err(r) = require_admin(&state, &acc.0, &meta.metadata) {
        return r;
    }
    let dir = tus_dir(&state);
    let _ = std::fs::remove_file(dir.join(format!("{id}.part")));
    let _ = std::fs::remove_file(dir.join(format!("{id}.json")));
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        header::HeaderName::from_static("tus-resumable"),
        header::HeaderValue::from_static("1.0.0"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_parses_standard_pairs() {
        // "tus.txt" / "text/plain" / "1" / "2" base64 literals.
        let enc = |s: &str| match s {
            "tus.txt" => "dHVzLnR4dA==".to_owned(),
            "text/plain" => "dGV4dC9wbGFpbg==".to_owned(),
            "1" => "MQ==".to_owned(),
            _ => "Mg==".to_owned(),
        };
        let meta = parse_metadata(&format!(
            "filename {}, type {}",
            enc("tus.txt"),
            enc("text/plain")
        ))
        .expect("metadata");
        assert_eq!(meta["filename"], Value::String("tus.txt".into()));
        assert_eq!(meta["type"], Value::String("text/plain".into()));
        assert!(parse_metadata("").is_err());
        assert!(parse_metadata("filename !!!not-base64!!!").is_err());
        assert!(parse_metadata(&format!("a {}, a {}", enc("1"), enc("2"))).is_err());
    }
}
