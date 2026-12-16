//! The fork's chain-reject error rows — the byte convention the flows chain
//! carries when an operation throws an error class.
//!
//! Two source shapes (fork `api/src/flows.ts:613-633` classification: `error
//! instanceof Error` → `data = error`, the error instance itself riding the
//! keyed data):
//!
//! * fork `@directus/errors` classes (createError subclasses): the instance
//!   carries own-enumerable fields in class-field order — `name`
//!   (`'DirectusError'`), `extensions`, `code`, `status` — with `message`
//!   *non-enumerable* (`JSON.stringify(new Error(...)` never carries it) and
//!   `stack` deleted right in the catch (`delete error.stack`). The chain's
//!   reject row therefore serializes the enumerable fields; the ENGINE CONVENTION
//!   (the same one the throw-error pins, `ops/basic.rs`) carries `message` in
//!   front of `code` so downstream `{{ $last.message }}` templating survives —
//!   row key order: `name`, `message`, `code`, `status`, `extensions`.
//! * plain `new Error(...)` throws (no own-enumerable fields at all: name and
//!   message both live on the prototype / are non-enumerable — Node probe
//!   `JSON.stringify({a: new Error('x')})` → `{"a":{}}`): the fork chain would
//!   carry an EMPTY row. The engine convention rides `{name, message}` (the
//!   ivm `{name, message}` classification the exec faults use) so the reject
//!   still names why it failed — recorded engine convention, not fork bytes,
//!   ledgered in CONTRACT.toml `[ops.divergences]` `plain_error_rows`.

use directus_core::error::DirectusError;
use serde_json::{Map, Value as Json};

/// The reject row for a fork `@directus/errors` class instance:
/// `{name: "DirectusError", message, code, status, extensions}` — the
/// enumerable instance fields in the fork's class-field order, `message`
/// fronted per the engine convention, `extensions` carried only when the
/// fork's construction carries one (`void`-constructed errors leave
/// `extensions === undefined`, which `JSON.stringify` drops).
pub fn directus_error_row(error: &DirectusError) -> Json {
    let mut row = Map::new();
    row.insert("name".into(), Json::String("DirectusError".into()));
    row.insert("message".into(), Json::String(error.message()));
    row.insert("code".into(), Json::String(error.code().into()));
    row.insert("status".into(), Json::Number(error.status().into()));

    let extensions = error.extensions();
    if !extensions.is_empty() {
        row.insert("extensions".into(), Json::Object(extensions));
    }

    Json::Object(row)
}

/// The engine-convention row for a plain `new Error(...)` throw:
/// `{name, message}` (the fork's chain carries an empty row there — the node
/// probe pins `{"a":{}}` — recorded in `[ops.divergences]`
/// `plain_error_rows`; the convention keeps the failure nameable).
pub fn plain_error_row(name: &str, message: &str) -> Json {
    let mut row = Map::new();
    row.insert("name".into(), Json::String(name.into()));
    row.insert("message".into(), Json::String(message.into()));
    Json::Object(row)
}

/// The [`invalid_payload_row`] — the fork's
/// `InvalidPayloadError({reason})` row bytes: message
/// `Invalid payload. {reason}.` (the fork's messageConstructor), code
/// `INVALID_PAYLOAD`, status 400, `extensions: {reason}`.
pub fn invalid_payload_row(reason: impl Into<String>) -> Json {
    let reason = reason.into();
    let mut row = Map::new();
    row.insert("name".into(), Json::String("DirectusError".into()));
    row.insert(
        "message".into(),
        Json::String(format!("Invalid payload. {reason}.")),
    );
    row.insert("code".into(), Json::String("INVALID_PAYLOAD".into()));
    row.insert("status".into(), Json::Number(400u64.into()));
    row.insert("extensions".into(), serde_json::json!({ "reason": reason }));
    Json::Object(row)
}

/// The fork's `ForbiddenError({reason})` row: `FORBIDDEN`, 403, message ==
/// the reason when carried, else the bare `You don't have permission to
/// access this.` default (`void` construction → no `extensions` key).
pub fn forbidden_row(reason: Option<&str>) -> Json {
    let message = match reason {
        Some(reason) => reason.to_string(),
        None => "You don't have permission to access this.".to_string(),
    };
    let mut row = Map::new();
    row.insert("name".into(), Json::String("DirectusError".into()));
    row.insert("message".into(), Json::String(message));
    row.insert("code".into(), Json::String("FORBIDDEN".into()));
    row.insert("status".into(), Json::Number(403u64.into()));

    if let Some(reason) = reason {
        row.insert("extensions".into(), serde_json::json!({ "reason": reason }));
    }

    Json::Object(row)
}

/// The fork's `ServiceUnavailableError({service, reason})` row: `503`,
/// message `Service "{service}" is unavailable. {reason}.`
/// (`errors/src/errors/service-unavailable.ts`).
pub fn service_unavailable_row(service: &str, reason: &str) -> Json {
    let mut row = Map::new();
    row.insert("name".into(), Json::String("DirectusError".into()));
    row.insert(
        "message".into(),
        Json::String(format!("Service \"{service}\" is unavailable. {reason}.")),
    );
    row.insert("code".into(), Json::String("SERVICE_UNAVAILABLE".into()));
    row.insert("status".into(), Json::Number(503u64.into()));
    row.insert(
        "extensions".into(),
        serde_json::json!({ "service": service, "reason": reason }),
    );
    Json::Object(row)
}

/// The [`crate::error::OperationError`] a thrown fork `@directus/errors` instance folds
/// into — the reject data IS the class row ([`directus_error_row`]).
pub fn directus_error_fault(error: DirectusError) -> crate::error::OperationError {
    crate::error::OperationError::Fault {
        kind: "directus_error".into(),
        message: error.message(),
        data: directus_error_row(&error),
    }
}

/// The fork's `InvalidPayloadError(formattedIssues)` row plus the
/// [`OperationError`][crate::error::OperationError] the op throws from it
/// (the reject data IS the row).
pub fn invalid_payload_fault(reason: impl Into<String>) -> crate::error::OperationError {
    let reason = reason.into();
    crate::error::OperationError::Fault {
        kind: "invalid_payload".into(),
        message: format!("Invalid payload. {reason}."),
        data: invalid_payload_row(reason),
    }
}

/// A row-carrying fault (the ops' typed surfaces that carry OUR bytes —
/// ledgered rows); the message fronts the row's own `message` when it has
/// one, else a generic fault line.
pub fn fault_row(kind: impl Into<String>, data: Json) -> crate::error::OperationError {
    let message = data
        .get("message")
        .and_then(Json::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| "flow operation fault".to_owned());
    crate::error::OperationError::Fault {
        kind: kind.into(),
        message,
        data,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use directus_core::error::DirectusError;
    use serde_json::json;

    #[test]
    fn directus_error_rows_carry_the_pinned_convention() {
        let reason = "Invalid payload. \"model\" must look like \"provider:model-id\".";
        let row = directus_error_row(&DirectusError::InvalidPayload {
            reason: "\"model\" must look like \"provider:model-id\"".into(),
        });

        assert_eq!(row["name"], json!("DirectusError"));
        assert_eq!(row["message"], json!(reason));
        assert_eq!(row["code"], json!("INVALID_PAYLOAD"));
        assert_eq!(row["status"], json!(400));
        assert_eq!(
            row["extensions"],
            json!({"reason": "\"model\" must look like \"provider:model-id\""})
        );
    }

    #[test]
    fn void_constructed_rows_omit_extensions() {
        let row = directus_error_row(&DirectusError::Forbidden { reason: None });
        assert!(
            row.get("extensions").is_none(),
            "void construction drops the key"
        );
        assert_eq!(
            row["message"],
            json!("You don't have permission to access this.")
        );
    }

    #[test]
    fn invalid_payload_row_matches_the_message_constructor() {
        assert_eq!(
            invalid_payload_row("\"prompt\" is required"),
            json!({
                "name": "DirectusError",
                "message": "Invalid payload. \"prompt\" is required.",
                "code": "INVALID_PAYLOAD",
                "status": 400,
                "extensions": {"reason": "\"prompt\" is required"}
            })
        );
    }

    #[test]
    fn forbidden_row_default_carries_no_extensions() {
        assert_eq!(
            forbidden_row(None),
            json!({
                "name": "DirectusError",
                "message": "You don't have permission to access this.",
                "code": "FORBIDDEN",
                "status": 403
            })
        );
        assert_eq!(
            forbidden_row(Some("r"))["extensions"],
            json!({"reason": "r"})
        );
    }

    #[test]
    fn service_unavailable_row_is_the_ai_off_bytes() {
        // Fork: assertAIEnabled() with AI_ENABLED off — the exact reason text.
        let row = service_unavailable_row(
            "ai",
            "AI is turned off on this server (AI_ENABLED is false)",
        );
        assert_eq!(
            row["message"],
            json!(
                "Service \"ai\" is unavailable. AI is turned off on this server (AI_ENABLED is false)."
            )
        );
        assert_eq!(row["status"], json!(503));
    }
}
