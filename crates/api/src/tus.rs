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
//! Metadata shape RESOLVED 2026-12-26 (fresh-fixture black-box
//! capture, lane `tus-probe*.log`): pairs are joined by `,` with
//! NO following space (comma-tab also accepted); `, ` is refused
//! 400 with the JSON `INVALID_METADATA` envelope. That separator
//! quirk — not the key set — caused every earlier probe failure
//! (all used `, `). `filename_download` is required: missing it
//! (incl. `filename`-only) is 400 plain-text `INVALID_METADATA`.
//! Canonical client metadata is `{filename_download, type}` raw
//! string values, base64 per pair. Location is
//! `//files/tus/<32-hex>`; wrong offset is 409
//! `Upload-Offset conflict`; unknown PATCH/DELETE id is 404
//! `The file for this url was not found`; HEAD after completion
//! 404. Intentional divergences, ledgered: `id`/`replace_id`
//! metadata never replaces an existing row (fresh row always —
//! the 11.17.4 replace path carries a known cross-user overwrite
//! advisory), and a non-local/unconfigured `storage` metadata
//! value valves typed where the oracle accepts creation.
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

/// Why metadata parsing refused, in oracle shape: comma-space
/// separator → JSON envelope; everything else → plain text.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MetadataRefusal {
    /// `, ` separator (oracle pre-validation, JSON envelope).
    CommaSpace,
    /// Any other invalid shape (plain-text tus refusal).
    Plain,
}

pub(crate) fn parse_metadata(raw: &str) -> Result<Map<String, Value>, MetadataRefusal> {
    let mut out = Map::new();
    for (index, pair) in raw.split(',').enumerate() {
        // Oracle quirk (captured): a space after the comma refuses
        // the whole header; a tab is accepted.
        if index > 0 && pair.starts_with(' ') {
            return Err(MetadataRefusal::CommaSpace);
        }
        let pair = pair.trim();
        if pair.is_empty() {
            return Err(MetadataRefusal::Plain);
        }
        let (key, value) = match pair.split_once(' ') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => (pair, ""),
        };
        if key.is_empty() || key.contains([' ', ',']) || out.contains_key(key) {
            return Err(MetadataRefusal::Plain);
        }
        let decoded = if value.is_empty() {
            String::new()
        } else {
            let bytes = base64_decode(value).map_err(|_| MetadataRefusal::Plain)?;
            String::from_utf8(bytes).map_err(|_| MetadataRefusal::Plain)?
        };
        // Directus metadata values may be JSON-encoded scalars.
        let parsed = serde_json::from_str::<Value>(&decoded)
            .ok()
            .filter(|v| !v.is_object() && !v.is_array())
            .unwrap_or(Value::String(decoded));
        out.insert(key.to_owned(), parsed);
    }
    if out.is_empty() {
        return Err(MetadataRefusal::Plain);
    }
    Ok(out)
}

fn tus_dir(state: &AppState) -> PathBuf {
    PathBuf::from(&state.config.storage_local_root).join(".tus")
}

fn valid_id(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok()
        || (id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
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
    let mut fields: Vec<String> = meta.keys().filter(|k| cols.contains(k)).cloned().collect();
    fields.sort();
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
        Err(MetadataRefusal::CommaSpace) => {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({"errors": [{
                    "message": METADATA_INVALID,
                    "extensions": {"code": "INVALID_METADATA"}
                }]})),
            )
                .into_response();
        }
        Err(MetadataRefusal::Plain) => {
            return tus_text(StatusCode::BAD_REQUEST, METADATA_INVALID);
        }
    };
    // filename_download is required (captured): filename-only,
    // type-only, id-only all refuse plain-text INVALID_METADATA.
    if !metadata
        .get("filename_download")
        .is_some_and(|v| v.as_str().is_some_and(|n| !n.is_empty()))
    {
        return tus_text(StatusCode::BAD_REQUEST, METADATA_INVALID);
    }
    if let Err(r) = require_admin(&state, &acc.0, &metadata) {
        return r;
    }
    // Storage-driver valve: metadata naming a non-local or
    // unconfigured location refuses typed at creation, never
    // silently lands on local disk (see crate::storage). Advisory
    // note: id/replace_id metadata keys are NOT honoured as a
    // replace target here — completion always creates a fresh row
    // (the 11.17.4 replace path carries a known cross-user
    // overwrite advisory; byte-parity must not inherit it).
    if let Err(valve) = crate::storage::check_tus_location(
        &state.config.storage_locations,
        metadata.get("storage").and_then(Value::as_str),
    ) {
        return error_response(&DirectusError::InvalidPayload { reason: valve });
    }
    let filename = metadata
        .get("filename_download")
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
    // Oracle upload id shape: 32 lowercase hex, no dashes.
    let id = uuid::Uuid::new_v4().simple().to_string();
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
    let mut response = (
        StatusCode::CREATED,
        [(header::CONTENT_TYPE, "text/plain;charset=UTF-8")],
        "",
    )
        .into_response();
    let headers_out = response.headers_mut();
    headers_out.insert(
        header::LOCATION,
        // Oracle Location carries a double slash (captured).
        header::HeaderValue::from_str(&format!("//files/tus/{id}"))
            .unwrap_or_else(|_| header::HeaderValue::from_static("//files/tus")),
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
    // Oracle title derivation (captured): capitalise the first
    // character of filename_download whole ("tus.text" ->
    // "Tus.text"), extension included.
    let mut chars = meta.filename.chars();
    let title = match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => meta.filename.clone(),
    };
    let mut payload = Map::new();
    for (k, v) in &meta.metadata {
        payload.insert(k.clone(), v.clone());
    }
    payload.remove("filename");
    payload.remove("id");
    payload.remove("replace_id");
    payload.insert("id".into(), Value::String(file_id.clone()));
    payload.insert(
        "storage".into(),
        Value::String(
            crate::storage::check_upload_location(
                &state.config.storage_locations,
                meta.metadata.get("storage").and_then(Value::as_str),
            )
            .unwrap_or_else(|_| "local".into()),
        ),
    );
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
        return tus_text(
            StatusCode::NOT_FOUND,
            "The file for this url was not found\n",
        );
    };
    if let Err(r) = require_admin(&state, &acc.0, &meta.metadata) {
        return r;
    }
    let claimed = headers
        .get("upload-offset")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if claimed != Some(offset) {
        return tus_text(StatusCode::CONFLICT, "Upload-Offset conflict\n");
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
        return tus_text(
            StatusCode::NOT_FOUND,
            "The file for this url was not found\n",
        );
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
        // Canonical oracle shape: comma, NO space.
        let meta = parse_metadata(&format!(
            "filename_download {},type {}",
            enc("tus.txt"),
            enc("text/plain")
        ))
        .expect("metadata");
        assert_eq!(meta["filename_download"], Value::String("tus.txt".into()));
        assert_eq!(meta["type"], Value::String("text/plain".into()));
        // Comma-tab accepted; comma-space is the JSON-envelope refusal.
        assert!(
            parse_metadata(&format!(
                "filename_download {},\ttype {}",
                enc("tus.txt"),
                enc("text/plain")
            ))
            .is_ok()
        );
        assert_eq!(
            parse_metadata(&format!(
                "filename_download {}, type {}",
                enc("tus.txt"),
                enc("text/plain")
            )),
            Err(MetadataRefusal::CommaSpace)
        );
        assert!(parse_metadata("").is_err());
        assert!(parse_metadata("filename_download !!!not-base64!!!").is_err());
        assert!(parse_metadata(&format!("a {},a {}", enc("1"), enc("2"))).is_err());
    }
}
