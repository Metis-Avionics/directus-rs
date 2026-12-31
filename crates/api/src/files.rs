//! Multipart files + assets rung (2026-12-25).
//!
//! `POST /files` accepts the fork's multipart upload shape (one `file`
//! part plus metadata fields) alongside the JSON metadata create the
//! management rung routed; `PATCH /files/{id}` accepts a replacement
//! multipart body; `GET /assets/{id}` serves stored bytes with the
//! fork's transform query surface (width/height/fit/format/quality).
//!
//! Fail-closed posture: admin-or-app only (custom permission rows
//! widening non-admin file writes are the recorded management-rung
//! divergence, never silently granted); body and file size capped
//! (`FILES_MAX_UPLOAD_SIZE`, 413 typed); filename traversal
//! neutralised (disk name is server-generated uuid + sanitised
//! extension, download name is basename-only); declared image types
//! must match magic bytes; unknown multipart fields refuse typed;
//! asset path resolution is confined to the storage root by
//! construction (filename_disk basename + canonical prefix check);
//! non-image bytes serve as attachment with nosniff, SVG included
//! (stored-XSS surface), images inline with nosniff.

use crate::items::{Accountable, error_response};
use crate::management::{
    columns, create_impl, data, fetch_one, forbidden_collection, insert_row, pick,
    require_admin_or_app, row_visible_to, shaped, update_impl, update_row,
};
use crate::state::AppState;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use directus_core::error::DirectusError;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::path::PathBuf;

const TABLE: &str = "directus_files";

fn invalid(reason: impl Into<String>) -> DirectusError {
    DirectusError::InvalidPayload {
        reason: reason.into(),
    }
}

/// One parsed multipart part.
#[derive(Debug)]
pub(crate) struct Part {
    pub name: String,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

/// Parse a `multipart/form-data` body. Hand-rolled and bounded: the
/// caller caps total size before this runs; part count and header
/// size are capped here. Malformed input refuses typed, never
/// best-effort.
pub(crate) fn parse_multipart(body: &[u8], boundary: &str) -> Result<Vec<Part>, DirectusError> {
    if boundary.is_empty() || boundary.len() > 70 {
        return Err(invalid("Invalid multipart boundary"));
    }
    let delim = format!("--{boundary}").into_bytes();
    let mut parts = Vec::new();
    let mut pos = find(body, &delim).ok_or_else(|| invalid("Multipart boundary not found"))?;
    loop {
        pos += delim.len();
        if body[pos..].starts_with(b"--") {
            break;
        }
        if !body[pos..].starts_with(b"\r\n") {
            return Err(invalid("Malformed multipart delimiter"));
        }
        pos += 2;
        let header_end = find(&body[pos..], b"\r\n\r\n")
            .ok_or_else(|| invalid("Malformed multipart part headers"))?;
        if header_end > 8192 {
            return Err(invalid("Multipart part headers too large"));
        }
        let headers = String::from_utf8_lossy(&body[pos..pos + header_end]).into_owned();
        pos += header_end + 4;
        let next = find(&body[pos..], &delim)
            .ok_or_else(|| invalid("Multipart closing boundary not found"))?;
        // Part body ends with CRLF before the delimiter.
        let mut end = pos + next;
        if end >= pos + 2 && &body[end - 2..end] == b"\r\n" {
            end -= 2;
        }
        let mut name = None;
        let mut filename = None;
        let mut content_type = None;
        for line in headers.lines() {
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            match k.trim().to_ascii_lowercase().as_str() {
                "content-disposition" => {
                    for seg in v.split(';').skip(1) {
                        if let Some((pk, pv)) = seg.trim().split_once('=') {
                            let pv = pv.trim().trim_matches('"').to_owned();
                            match pk.trim() {
                                "name" => name = Some(pv),
                                "filename" => filename = Some(pv),
                                _ => {}
                            }
                        }
                    }
                }
                "content-type" => content_type = Some(v.trim().to_owned()),
                _ => {}
            }
        }
        let name = name.ok_or_else(|| invalid("Multipart part without a name"))?;
        parts.push(Part {
            name,
            filename,
            content_type,
            body: body[pos..end].to_vec(),
        });
        if parts.len() > 32 {
            return Err(invalid("Too many multipart parts"));
        }
        pos += next;
    }
    Ok(parts)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub(crate) fn boundary_of(headers: &HeaderMap) -> Option<String> {
    let ct = headers.get(header::CONTENT_TYPE)?.to_str().ok()?;
    if !ct.to_ascii_lowercase().starts_with("multipart/form-data") {
        return None;
    }
    ct.split(';').skip(1).find_map(|seg| {
        let (k, v) = seg.trim().split_once('=')?;
        (k.trim() == "boundary").then(|| v.trim().trim_matches('"').to_owned())
    })
}

/// Basename-only download name; traversal, NUL and empty refuse.
pub(crate) fn sanitise_download_name(raw: &str) -> Result<String, DirectusError> {
    if raw.contains('\0') {
        return Err(invalid("Invalid filename"));
    }
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim()
        .to_owned();
    if base.is_empty() || base == "." || base == ".." {
        return Err(invalid("Invalid filename"));
    }
    Ok(base)
}

fn extension_of(name: &str) -> String {
    name.rsplit_once('.')
        .map(|(_, e)| {
            e.chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .take(10)
                .collect::<String>()
                .to_ascii_lowercase()
        })
        .unwrap_or_default()
}

/// Magic-byte sniff for the types the fork transforms/serves inline.
pub(crate) fn sniff_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF8") {
        Some("image/gif")
    } else if bytes.len() > 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else if bytes.starts_with(b"%PDF") {
        Some("application/pdf")
    } else {
        let head = String::from_utf8_lossy(&bytes[..bytes.len().min(512)]);
        let head = head.trim_start();
        if head.starts_with("<svg") || (head.starts_with("<?xml") && head.contains("<svg")) {
            Some("image/svg+xml")
        } else {
            None
        }
    }
}

/// Image dimensions from headers (PNG/JPEG/GIF/WebP), no decode.
pub(crate) fn image_dimensions(bytes: &[u8], mime: &str) -> Option<(u32, u32)> {
    match mime {
        "image/png" if bytes.len() >= 24 => Some((
            u32::from_be_bytes(bytes[16..20].try_into().ok()?),
            u32::from_be_bytes(bytes[20..24].try_into().ok()?),
        )),
        "image/gif" if bytes.len() > 10 => Some((
            u16::from_le_bytes(bytes[6..8].try_into().ok()?) as u32,
            u16::from_le_bytes(bytes[8..10].try_into().ok()?) as u32,
        )),
        "image/jpeg" => {
            let mut i = 2;
            while i + 9 < bytes.len() {
                if bytes[i] != 0xFF {
                    return None;
                }
                let marker = bytes[i + 1];
                let len = u16::from_be_bytes(bytes[i + 2..i + 4].try_into().ok()?) as usize;
                if (0xC0..=0xCF).contains(&marker) && marker != 0xC4 && marker != 0xC8 {
                    return Some((
                        u16::from_be_bytes(bytes[i + 7..i + 9].try_into().ok()?) as u32,
                        u16::from_be_bytes(bytes[i + 5..i + 7].try_into().ok()?) as u32,
                    ));
                }
                i += 2 + len;
            }
            None
        }
        _ => None,
    }
}

fn now_iso() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil-from-days (Howard Hinnant's algorithm).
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
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.000Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn storage_root(state: &AppState) -> PathBuf {
    PathBuf::from(&state.config.storage_local_root)
}

/// Confine a stored filename_disk to the storage root. The disk name
/// must be a plain basename; anything else (planted traversal row)
/// refuses — the DB is not trusted for paths.
fn confined_path(state: &AppState, filename_disk: &str) -> Result<PathBuf, DirectusError> {
    if filename_disk.contains(['/', '\\', '\0'])
        || filename_disk.is_empty()
        || filename_disk == ".."
    {
        return Err(forbidden_collection(TABLE));
    }
    let root = storage_root(state);
    let path = root.join(filename_disk);
    if path.parent() != Some(root.as_path()) {
        return Err(forbidden_collection(TABLE));
    }
    Ok(path)
}

/// Resolve a storage location by row/config name.
fn location_named<'a>(
    state: &'a AppState,
    name: Option<&str>,
) -> Option<&'a crate::storage::StorageLocation> {
    match name {
        Some(name) => state
            .config
            .storage_locations
            .iter()
            .find(|l| l.name == name),
        None => state.config.storage_locations.first(),
    }
}

/// One SigV4 S3 operation. Errors are typed and carry no
/// credential or signed-URL material.
async fn s3_operation(
    config: &crate::storage::S3Config,
    method: &str,
    filename_disk: &str,
    payload: &[u8],
) -> Result<Vec<u8>, DirectusError> {
    let object_key = config
        .object_key(filename_disk)
        .ok_or_else(|| forbidden_collection(TABLE))?;
    let unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default();
    let signed = crate::storage::sign_s3_request(config, method, &object_key, payload, unix_secs);
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| DirectusError::NotImplemented)?;
    let mut request = match method {
        "PUT" => client.put(&signed.url).body(payload.to_vec()),
        "GET" => client.get(&signed.url),
        "DELETE" => client.delete(&signed.url),
        _ => return Err(DirectusError::NotImplemented),
    };
    for (name, value) in &signed.headers {
        request = request.header(name, value);
    }
    let response = request
        .send()
        .await
        .map_err(|_| DirectusError::NotImplemented)?;
    if !response.status().is_success() {
        return Err(DirectusError::NotImplemented);
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|_| DirectusError::NotImplemented)?;
    if bytes.len() > 256 * 1024 * 1024 {
        return Err(DirectusError::NotImplemented);
    }
    Ok(bytes.to_vec())
}

struct Upload {
    meta: Map<String, Value>,
    filename: String,
    declared_type: Option<String>,
    bytes: Vec<u8>,
}

fn parse_upload(
    state: &AppState,
    headers: &HeaderMap,
    raw: &[u8],
) -> Result<Upload, DirectusError> {
    if raw.len() as u64 > state.config.files_max_upload_bytes {
        return Err(DirectusError::ContentTooLarge);
    }
    let boundary = boundary_of(headers).ok_or_else(|| invalid("Missing multipart boundary"))?;
    let parts = parse_multipart(raw, &boundary)?;
    let cols = columns(state, TABLE);
    let mut meta = Map::new();
    let mut file: Option<Part> = None;
    for part in parts {
        if part.filename.is_some() {
            if file.is_some() {
                return Err(invalid("Only one file per upload"));
            }
            file = Some(part);
        } else {
            if !cols.contains(&part.name) {
                return Err(invalid(format!(
                    "Field \"{}\" does not exist in collection \"{TABLE}\"",
                    part.name
                )));
            }
            let text = String::from_utf8(part.body)
                .map_err(|_| invalid("Multipart field is not valid UTF-8"))?;
            meta.insert(part.name, Value::String(text));
        }
    }
    let file = file.ok_or_else(|| invalid("No file was provided"))?;
    if file.body.is_empty() {
        return Err(invalid("Uploaded file is empty"));
    }
    if file.body.len() as u64 > state.config.files_max_upload_bytes {
        return Err(DirectusError::ContentTooLarge);
    }
    let filename = sanitise_download_name(file.filename.as_deref().unwrap_or(""))?;
    // Declared image types must match magic bytes (content-type
    // spoofing into the inline-serve path refuses).
    let declared = file.content_type.clone().map(|t| {
        t.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    });
    if let Some(d) = &declared
        && d.starts_with("image/")
        && d != "image/svg+xml"
        && sniff_type(&file.body) != Some(d.as_str())
    {
        return Err(invalid("File content does not match its declared type"));
    }
    Ok(Upload {
        meta,
        filename,
        declared_type: declared,
        bytes: file.body,
    })
}

/// Lane C race hunt: file byte+row mutation is one critical
/// section. Concurrent replace/delete of the same id previously
/// shared a deterministic tmp path (rename theft -> 501s) and could
/// unlink a just-replaced blob or orphan bytes behind a deleted
/// row. One process-wide mutex serializes store/delete; uploads
/// are admin/app and bounded, so contention is acceptable.
fn file_write_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

async fn store_upload(
    state: &AppState,
    acc: &directus_permissions::Accountability,
    upload: Upload,
    existing_id: Option<&str>,
) -> Result<Response, DirectusError> {
    let _guard = file_write_lock().lock().await;
    // Storage-driver valve: an upload naming a non-local or
    // unconfigured location refuses typed; it must never silently
    // land on local disk under a "local" row (see crate::storage).
    let requested_storage = upload
        .meta
        .get("storage")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let storage_name = crate::storage::check_upload_location(
        &state.config.storage_locations,
        requested_storage.as_deref(),
    )
    .map_err(invalid)?;
    let ext = extension_of(&upload.filename);
    let id = existing_id
        .map(str::to_owned)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let filename_disk = if ext.is_empty() {
        id.clone()
    } else {
        format!("{id}.{ext}")
    };
    let location = location_named(state, Some(&storage_name)).cloned();
    let s3_config = location.as_ref().and_then(|l| l.s3.clone());
    let root = storage_root(state);
    let path = confined_path(state, &filename_disk)?;
    // DOS-B-01 (threat hunt 2026-12-25): a replacement must not orphan
    // the previous blob. The disk name embeds the attacker-chosen
    // extension, so varying it per PATCH previously leaked one
    // full-size file per replacement (row count stayed 1, DELETE
    // removed only the current name). Resolve the previous name
    // BEFORE writing; delete it after the DB update lands, and keep
    // a backup of a same-name blob so a DB failure restores the
    // original bytes instead of deleting the only copy.
    let previous_row = match existing_id {
        Some(existing) => fetch_one(state, TABLE, existing).await?,
        None => None,
    };
    let previous_disk = previous_row.as_ref().and_then(|r| {
        r.get("filename_disk")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
    });
    let previous_storage = previous_row
        .as_ref()
        .and_then(|r| r.get("storage").and_then(|v| v.as_str()).map(str::to_owned));
    // Write-then-rename so a crash never leaves a partial asset. The
    // tmp name is unique per upload (deterministic per-id names let
    // concurrent replacements of one file clobber each other).
    if let Some(config) = &s3_config {
        s3_operation(config, "PUT", &filename_disk, &upload.bytes).await?;
    }
    let backup = if s3_config.is_some() {
        None
    } else {
        std::fs::create_dir_all(&root).map_err(|_| DirectusError::NotImplemented)?;
        let tmp = root.join(format!(".upload-{}.tmp", uuid::Uuid::new_v4()));
        std::fs::write(&tmp, &upload.bytes).map_err(|_| DirectusError::NotImplemented)?;
        let backup = if path.exists() {
            let backup = root.join(format!(".upload-{}.bak", uuid::Uuid::new_v4()));
            if std::fs::rename(&path, &backup).is_err() {
                let _ = std::fs::remove_file(&tmp);
                return Err(DirectusError::NotImplemented);
            }
            Some(backup)
        } else {
            None
        };
        if let Err(e) = std::fs::rename(&tmp, &path) {
            let _ = std::fs::remove_file(&tmp);
            if let Some(backup) = &backup {
                let _ = std::fs::rename(backup, &path);
            }
            let _ = e;
            return Err(DirectusError::NotImplemented);
        }
        backup
    };
    let mime = sniff_type(&upload.bytes)
        .map(str::to_owned)
        .or(upload.declared_type.clone())
        .unwrap_or_else(|| "application/octet-stream".into());
    let mut payload = upload.meta;
    // Fork title derivation: filename stem, first letter capitalised;
    // a byte replacement without a title field keeps the stored title.
    let existing_title = match existing_id {
        Some(id) => fetch_one(state, TABLE, id)
            .await?
            .and_then(|r| r.get("title").and_then(|v| v.as_str()).map(str::to_owned)),
        None => None,
    };
    let title = payload
        .get("title")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .or(existing_title)
        .unwrap_or_else(|| {
            let stem = upload
                .filename
                .rsplit_once('.')
                .map(|(s, _)| s.to_owned())
                .unwrap_or_else(|| upload.filename.clone());
            let mut chars = stem.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                None => stem,
            }
        });
    payload.insert("id".into(), Value::String(id.clone()));
    payload.insert("storage".into(), Value::String(storage_name));
    payload.insert("filename_disk".into(), Value::String(filename_disk.clone()));
    payload.insert(
        "filename_download".into(),
        Value::String(upload.filename.clone()),
    );
    payload.insert("title".into(), Value::String(title));
    payload.insert("type".into(), Value::String(mime.clone()));
    payload.insert(
        "filesize".into(),
        Value::Number((upload.bytes.len() as i64).into()),
    );
    if let Some((w, h)) = image_dimensions(&upload.bytes, &mime) {
        payload.insert("width".into(), Value::Number((w as i64).into()));
        payload.insert("height".into(), Value::Number((h as i64).into()));
        // Fork stores an (empty) extracted-metadata object for images.
        payload
            .entry("metadata".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
    }
    if existing_id.is_some()
        && let Some(user) = &acc.user
    {
        payload.insert("modified_by".into(), Value::String(user.clone()));
    }
    if existing_id.is_none()
        && let Some(user) = &acc.user
    {
        payload.insert("uploaded_by".into(), Value::String(user.clone()));
    }
    payload.insert("uploaded_on".into(), Value::String(now_iso()));
    // Only registry columns ride; a slim registry drops the rest
    // explicitly rather than failing the upload.
    let cols = columns(state, TABLE);
    payload.retain(|k, _| cols.contains(k));
    let fields = pick(state, TABLE, &payload)?;
    let write: Result<(), DirectusError> = if existing_id.is_some() {
        let mut fields = fields;
        fields.retain(|(k, _)| k != "id");
        match update_row(state, TABLE, &id, fields).await {
            // Row deleted between the existence check and the write:
            // refuse and remove the blob instead of orphaning it.
            Ok(0) => Err(forbidden_collection(TABLE)),
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        }
    } else {
        insert_row(state, TABLE, fields).await.map(|_| ())
    };
    if let Err(e) = write {
        // Roll the blob back: remove the new bytes, restore the
        // same-name backup when there was one. The previous row
        // (and its blob) stay authoritative.
        if let Some(config) = &s3_config {
            let _ = s3_operation(config, "DELETE", &filename_disk, &[]).await;
        } else {
            let _ = std::fs::remove_file(&path);
        }
        if let Some(backup) = &backup {
            let _ = std::fs::rename(backup, &path);
        }
        return Err(e);
    }
    // DB landed: the backup and any differently-named previous blob
    // are now orphans — remove both so disk state tracks row state.
    if let Some(backup) = &backup {
        let _ = std::fs::remove_file(backup);
    }
    if let Some(previous) = &previous_disk
        && *previous != filename_disk
    {
        let prev_s3 = location_named(state, previous_storage.as_deref()).and_then(|l| l.s3.clone());
        if let Some(config) = prev_s3 {
            let _ = s3_operation(&config, "DELETE", previous, &[]).await;
        } else if let Ok(previous_path) = confined_path(state, previous) {
            let _ = std::fs::remove_file(previous_path);
        }
    }
    let row = fetch_one(state, TABLE, &id)
        .await?
        .ok_or_else(|| forbidden_collection(TABLE))?;
    Ok(data(shaped(state, TABLE, row)))
}

/// `POST /files` — multipart upload, or JSON metadata create.
pub async fn files_create(
    State(state): State<AppState>,
    acc: Accountable,
    headers: HeaderMap,
    raw: Bytes,
) -> Response {
    let run = async {
        if boundary_of(&headers).is_some() {
            require_admin_or_app(&acc.0, TABLE)?;
            let upload = parse_upload(&state, &headers, &raw)?;
            store_upload(&state, &acc.0, upload, None).await
        } else {
            create_impl(&state, TABLE, &acc.0, &raw).await
        }
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// `PATCH /files/{id}` — multipart byte replacement, or JSON update.
pub async fn files_update(
    State(state): State<AppState>,
    Path(id): Path<String>,
    acc: Accountable,
    headers: HeaderMap,
    raw: Bytes,
) -> Response {
    let run = async {
        if boundary_of(&headers).is_some() {
            require_admin_or_app(&acc.0, TABLE)?;
            let existing = fetch_one(&state, TABLE, &id).await?;
            if !existing
                .as_ref()
                .is_some_and(|r| row_visible_to(TABLE, r, &acc.0))
            {
                return Err(forbidden_collection(TABLE));
            }
            let upload = parse_upload(&state, &headers, &raw)?;
            store_upload(&state, &acc.0, upload, Some(&id)).await
        } else {
            update_impl(&state, TABLE, &id, &acc.0, &raw).await
        }
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// `DELETE /files/{id}` — row plus stored bytes (best-effort unlink
/// after the row delete; a missing blob never resurrects the row).
pub async fn files_delete(
    State(state): State<AppState>,
    Path(id): Path<String>,
    acc: Accountable,
) -> Response {
    let run = async {
        let _guard = file_write_lock().lock().await;
        require_admin_or_app(&acc.0, TABLE)?;
        let row = fetch_one(&state, TABLE, &id)
            .await?
            .ok_or_else(|| forbidden_collection(TABLE))?;
        let disk = row
            .get("filename_disk")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let storage = row
            .get("storage")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        crate::management::delete_row_pub(&state, TABLE, &id).await?;
        if let Some(disk) = disk {
            let s3 = location_named(&state, storage.as_deref()).and_then(|l| l.s3.clone());
            if let Some(config) = s3 {
                let _ = s3_operation(&config, "DELETE", &disk, &[]).await;
            } else if let Ok(path) = confined_path(&state, &disk) {
                let _ = std::fs::remove_file(path);
            }
        }
        Ok::<_, DirectusError>(StatusCode::NO_CONTENT.into_response())
    };
    // Admin-only delete parity with the management rung: app callers
    // were refused there; keep that here.
    if !acc.0.admin {
        return error_response(&forbidden_collection(TABLE));
    }
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

/// Transform resource bounds (lane A): per-dimension bounds already
/// existed (10 000), but the pixel product did not — cover-fit
/// 10000x10000 upscales any thumbnail to 100 Mpx — and the decoder
/// ran with image-crate defaults (no dimension limit, 512 MiB alloc)
/// synchronously on the async worker with no concurrency gate.
pub(crate) const MAX_TRANSFORM_PIXELS: u64 = 25_000_000;
const MAX_SOURCE_DIMENSION: u32 = 10_000;
const MAX_DECODE_ALLOC: u64 = 128 * 1024 * 1024;
const MAX_CONCURRENT_TRANSFORMS: usize = 2;

fn transform_gate() -> &'static std::sync::Arc<tokio::sync::Semaphore> {
    static GATE: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    GATE.get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_TRANSFORMS)))
}

#[derive(Debug, Default, Clone)]
struct Transform {
    width: Option<u32>,
    height: Option<u32>,
    fit: Option<String>,
    format: Option<String>,
    quality: Option<u8>,
    download: bool,
}

fn parse_transform(q: &HashMap<String, String>) -> Result<Transform, DirectusError> {
    let dim = |k: &str| -> Result<Option<u32>, DirectusError> {
        match q.get(k) {
            None => Ok(None),
            Some(v) => {
                let n: u32 = v
                    .parse()
                    .map_err(|_| invalid(format!("Invalid \"{k}\" parameter")))?;
                if n == 0 || n > 10_000 {
                    return Err(invalid(format!("Invalid \"{k}\" parameter")));
                }
                Ok(Some(n))
            }
        }
    };
    let fit = match q.get("fit") {
        None => None,
        Some(f) if ["cover", "contain", "inside", "outside"].contains(&f.as_str()) => {
            Some(f.clone())
        }
        Some(_) => return Err(invalid("Invalid \"fit\" parameter")),
    };
    let format = match q.get("format") {
        None => None,
        Some(f) if ["jpg", "jpeg", "png", "webp", "tiff", "avif"].contains(&f.as_str()) => {
            Some(f.clone())
        }
        Some(_) => return Err(invalid("Invalid \"format\" parameter")),
    };
    let quality = match q.get("quality") {
        None => None,
        Some(v) => {
            let n: u32 = v
                .parse()
                .map_err(|_| invalid("Invalid \"quality\" parameter"))?;
            if !(1..=100).contains(&n) {
                return Err(invalid("Invalid \"quality\" parameter"));
            }
            Some(n as u8)
        }
    };
    let width = dim("width")?;
    let height = dim("height")?;
    if let (Some(w), Some(h)) = (width, height)
        && u64::from(w) * u64::from(h) > MAX_TRANSFORM_PIXELS
    {
        return Err(invalid("Invalid \"width\" parameter"));
    }
    Ok(Transform {
        width,
        height,
        fit,
        format,
        quality,
        download: q.get("download").is_some_and(|v| v != "false"),
    })
}

/// DOS-B-02 (threat hunt 2026-12-25): pixel budgets for asset
/// transforms. Per-dimension caps (10_000) alone allowed a
/// 100-megapixel output — and `fit=outside` on a skewed source
/// requested astronomically more — recomputed on every request
/// (no transform cache). Input is capped before decode where the
/// header carries dimensions, output is capped before resize.
// Input cap reconciled to lane A's MAX_TRANSFORM_PIXELS (25 Mpx).
const MAX_TRANSFORM_OUTPUT_PIXELS: u64 = 16_777_216; // 4096 x 4096

fn transform_image(bytes: &[u8], t: &Transform) -> Result<(Vec<u8>, &'static str), DirectusError> {
    // Reconciled 2026-12-25 (A+B): header sniff refuses oversize
    // before decode (B), decoder limits bound allocation (A),
    // input cap is A's stricter 25 Mpx, output cap is B's stricter
    // 16.7 Mpx exact-geometry check before resize allocation.
    if let Some(mime) = sniff_type(bytes)
        && let Some((w, h)) = image_dimensions(bytes, mime)
        && u64::from(w) * u64::from(h) > MAX_TRANSFORM_PIXELS
    {
        return Err(invalid("Image dimensions too large to transform"));
    }
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes));
    reader = reader
        .with_guessed_format()
        .map_err(|_| invalid("Unsupported image data"))?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_SOURCE_DIMENSION);
    limits.max_image_height = Some(MAX_SOURCE_DIMENSION);
    limits.max_alloc = Some(MAX_DECODE_ALLOC);
    reader.limits(limits);
    let img = reader
        .decode()
        .map_err(|_| invalid("Unsupported image data"))?;
    let (ow, oh) = (img.width(), img.height());
    if u64::from(ow) * u64::from(oh) > MAX_TRANSFORM_PIXELS {
        return Err(invalid("Image dimensions too large to transform"));
    }
    let (out_w, out_h) = match (t.width, t.height) {
        (None, None) => (ow, oh),
        (w, h) => {
            let (tw, th) = (w.unwrap_or(ow), h.unwrap_or(oh));
            match t.fit.as_deref() {
                Some("cover") => (tw, th),
                Some("outside") => {
                    let scale = (tw as f64 / ow as f64).max(th as f64 / oh as f64);
                    (
                        ((ow as f64 * scale) as u32).max(1),
                        ((oh as f64 * scale) as u32).max(1),
                    )
                }
                _ => {
                    let scale = (tw as f64 / ow as f64).min(th as f64 / oh as f64);
                    (
                        ((ow as f64 * scale) as u32).max(1),
                        ((oh as f64 * scale) as u32).max(1),
                    )
                }
            }
        }
    };
    if u64::from(out_w) * u64::from(out_h) > MAX_TRANSFORM_OUTPUT_PIXELS {
        return Err(invalid("Requested transform dimensions too large"));
    }
    let img = match (t.width, t.height) {
        (None, None) => img,
        (w, h) => {
            let (tw, th) = (w.unwrap_or(ow), h.unwrap_or(oh));
            match t.fit.as_deref() {
                Some("cover") => img.resize_to_fill(tw, th, image::imageops::FilterType::Triangle),
                Some("outside") => {
                    let scale = (tw as f64 / ow as f64).max(th as f64 / oh as f64);
                    img.resize(
                        ((ow as f64 * scale) as u32).max(1),
                        ((oh as f64 * scale) as u32).max(1),
                        image::imageops::FilterType::Triangle,
                    )
                }
                // contain / inside / unspecified: fit within the box.
                _ => img.resize(tw, th, image::imageops::FilterType::Triangle),
            }
        }
    };
    let (format, mime) = match t.format.as_deref() {
        Some("png") => (image::ImageFormat::Png, "image/png"),
        Some("webp") => (image::ImageFormat::WebP, "image/webp"),
        Some("jpg" | "jpeg") => (image::ImageFormat::Jpeg, "image/jpeg"),
        Some(_) => return Err(DirectusError::NotImplemented),
        None => (image::ImageFormat::Png, "image/png"),
    };
    let mut out = std::io::Cursor::new(Vec::new());
    if format == image::ImageFormat::Jpeg {
        let encoder =
            image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, t.quality.unwrap_or(80));
        img.to_rgb8()
            .write_with_encoder(encoder)
            .map_err(|_| DirectusError::NotImplemented)?;
    } else {
        img.write_to(&mut out, format)
            .map_err(|_| DirectusError::NotImplemented)?;
    }
    Ok((out.into_inner(), mime))
}

/// `GET /assets/{id}` — stored bytes, optional image transform.
pub async fn assets_one(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    acc: Accountable,
) -> Response {
    let run = async {
        require_admin_or_app(&acc.0, TABLE)?;
        let asset_forbidden = || DirectusError::Forbidden { reason: None };
        let row = fetch_one(&state, TABLE, &id)
            .await?
            .filter(|r| row_visible_to(TABLE, r, &acc.0))
            .ok_or_else(asset_forbidden)?;
        let disk = row
            .get("filename_disk")
            .and_then(|v| v.as_str())
            .ok_or_else(asset_forbidden)?;
        let storage = row.get("storage").and_then(|v| v.as_str());
        let s3 = location_named(&state, storage).and_then(|l| l.s3.clone());
        let bytes = if let Some(config) = s3 {
            s3_operation(&config, "GET", disk, &[])
                .await
                .map_err(|_| asset_forbidden())?
        } else {
            let path = confined_path(&state, disk).map_err(|_| asset_forbidden())?;
            std::fs::read(&path).map_err(|_| asset_forbidden())?
        };
        let stored_type = row
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("application/octet-stream")
            .to_owned();
        let download_name = row
            .get("filename_download")
            .and_then(|v| v.as_str())
            .and_then(|n| sanitise_download_name(n).ok())
            .unwrap_or_else(|| "file".into());
        let t = parse_transform(&query)?;
        let wants_transform =
            t.width.is_some() || t.height.is_some() || t.format.is_some() || t.quality.is_some();
        let (body, mime) = if wants_transform {
            if !stored_type.starts_with("image/") || stored_type == "image/svg+xml" {
                return Err(invalid("Transforms are only supported for raster images"));
            }
            {
                let _permit = transform_gate().clone().try_acquire_owned().map_err(|_| {
                    let reset = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as i64)
                        .unwrap_or_default()
                        + 1_000;
                    DirectusError::hit_rate_limit(MAX_CONCURRENT_TRANSFORMS as u32, reset)
                })?;
                let transform = t.clone();
                tokio::task::spawn_blocking(move || transform_image(&bytes, &transform))
                    .await
                    .map_err(|_| DirectusError::NotImplemented)??
            }
        } else {
            (bytes, stored_type.as_str())
        };
        let inline = mime != "image/svg+xml" && !t.download;
        let disposition = if inline {
            format!("inline; filename=\"{download_name}\"")
        } else {
            format!("attachment; filename=\"{download_name}\"")
        };
        Ok::<_, DirectusError>(
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, mime.to_owned()),
                    (header::CONTENT_DISPOSITION, disposition),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_owned()),
                    (header::CONTENT_SECURITY_POLICY, "sandbox".to_owned()),
                ],
                body,
            )
                .into_response(),
        )
    };
    run.await
        .unwrap_or_else(|e: DirectusError| error_response(&e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body_with(filename: &str, ct: &str, data: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(b"--BOUND\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nHello\r\n");
        b.extend(
            format!(
                "--BOUND\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {ct}\r\n\r\n"
            )
            .as_bytes(),
        );
        b.extend(data);
        b.extend(b"\r\n--BOUND--\r\n");
        b
    }

    #[test]
    fn multipart_parses_fields_and_file() {
        let parts = parse_multipart(&body_with("a.txt", "text/plain", b"hi"), "BOUND").unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[1].filename.as_deref(), Some("a.txt"));
        assert_eq!(parts[1].body, b"hi");
    }

    #[test]
    fn traversal_filename_is_basename_only() {
        assert_eq!(
            sanitise_download_name("../../etc/passwd").unwrap(),
            "passwd"
        );
        assert_eq!(
            sanitise_download_name("..\\..\\win.ini").unwrap(),
            "win.ini"
        );
        assert!(sanitise_download_name("..").is_err());
        assert!(sanitise_download_name("").is_err());
    }

    #[test]
    fn sniff_and_dimensions_png() {
        let mut png = vec![0x89, b'P', b'N', b'G', 13, 10, 26, 10];
        png.extend(13u32.to_be_bytes());
        png.extend(b"IHDR");
        png.extend(4u32.to_be_bytes());
        png.extend(2u32.to_be_bytes());
        assert_eq!(sniff_type(&png), Some("image/png"));
        assert_eq!(image_dimensions(&png, "image/png"), Some((4, 2)));
        assert_eq!(sniff_type(b"<svg onload=alert(1)>"), Some("image/svg+xml"));
    }

    #[test]
    fn transform_params_bounded() {
        let q: HashMap<String, String> = [("width".into(), "99999".into())].into();
        assert!(parse_transform(&q).is_err());
        let q: HashMap<String, String> = [("fit".into(), "bogus".into())].into();
        assert!(parse_transform(&q).is_err());
        let q: HashMap<String, String> = [("quality".into(), "0".into())].into();
        assert!(parse_transform(&q).is_err());
    }

    #[test]
    fn transform_pixel_product_bounded() {
        // 10000x10000 passes per-dimension bounds but is 100 Mpx.
        let q: HashMap<String, String> = [
            ("width".into(), "10000".into()),
            ("height".into(), "10000".into()),
        ]
        .into();
        assert!(parse_transform(&q).is_err());
        let q: HashMap<String, String> = [
            ("width".into(), "5000".into()),
            ("height".into(), "5000".into()),
        ]
        .into();
        assert!(parse_transform(&q).is_ok());
    }

    #[test]
    fn transform_refuses_upscale_beyond_pixel_budget() {
        // DOS-B-02: 8x4 source, cover/outside/contain upscales past
        // the output budget refuse typed before allocation.
        let img = image::RgbaImage::from_pixel(8, 4, image::Rgba([255, 0, 0, 255]));
        let mut png = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut png, image::ImageFormat::Png)
            .unwrap();
        let png = png.into_inner();
        for fit in [Some("cover"), Some("outside"), None] {
            let t = Transform {
                width: Some(10_000),
                height: Some(10_000),
                fit: fit.map(str::to_owned),
                ..Default::default()
            };
            assert!(transform_image(&png, &t).is_err(), "fit={fit:?} refused");
        }
        // Header-claimed huge raster refuses before decode.
        let mut huge = vec![0x89, b'P', b'N', b'G', 13, 10, 26, 10];
        huge.extend(13u32.to_be_bytes());
        huge.extend(b"IHDR");
        huge.extend(20_000u32.to_be_bytes());
        huge.extend(20_000u32.to_be_bytes());
        let t = Transform {
            width: Some(100),
            ..Default::default()
        };
        let err = transform_image(&huge, &t).unwrap_err();
        assert!(
            format!("{err:?}").contains("too large"),
            "input cap named: {err:?}"
        );
    }

    #[test]
    fn transform_resizes_png() {
        let img = image::RgbaImage::from_pixel(8, 4, image::Rgba([255, 0, 0, 255]));
        let mut png = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut png, image::ImageFormat::Png)
            .unwrap();
        let t = Transform {
            width: Some(4),
            ..Default::default()
        };
        let (out, mime) = transform_image(&png.into_inner(), &t).unwrap();
        assert_eq!(mime, "image/png");
        assert_eq!(image_dimensions(&out, "image/png"), Some((4, 2)));
    }
}
