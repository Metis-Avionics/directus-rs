//! Wire envelopes for the Directus API.
//!
//! Failures travel as `{ "errors": [{ "message": …, "extensions": { …, "code": … } }] }`
//! with the HTTP status chosen per [`DirectusError::response_status`]; success
//! payloads travel as `{ "data": … }` (fork: `api/src/middleware/respond.ts`
//! sets `res.locals['payload'] = { data }`).
//!
//! Key order is part of the wire contract we hold byte-exact in golden diffs:
//! Node emits `message` before `extensions`, extension fields at their
//! interface order, and `code` last (inserted after spreading the extensions).
//! `serde_json` is pinned with `preserve_order` in the workspace so object key
//! insertion order is honored end-to-end.
//!
//! [`ErrorEnvelope::from_wire`] is the decode side used by the proxy rung and
//! the shadow-diff harness to read **Node's** error bodies.

use crate::error::DirectusError;
use serde::Serialize;
use serde_json::{Map, Value};

/// One entry of the failure envelope: `message` + `extensions` (`code` last).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ErrorEntry {
    /// The human message (the `errors[0].message` field).
    pub message: String,
    /// The extension map; `code` is the key the encoder appends last.
    pub extensions: Map<String, Value>,
}

impl ErrorEntry {
    /// Build the wire entry for an exception: extension fields at their
    /// upstream insertion position, `code` appended last.
    pub fn from_directus(error: &DirectusError) -> Self {
        let mut extensions = error.extensions();
        extensions.insert("code".into(), Value::String(error.code().into()));
        Self {
            message: error.message(),
            extensions,
        }
    }
}

/// The failure envelope `{ "errors": [ … ] }`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ErrorEnvelope {
    /// The one-or-more failure entries, in the order the fork would emit them.
    pub errors: Vec<ErrorEntry>,
}

impl ErrorEnvelope {
    /// A one-entry envelope, as a single `DirectusError` puts on the wire.
    pub fn single(error: &DirectusError) -> Self {
        Self {
            errors: vec![ErrorEntry::from_directus(error)],
        }
    }

    /// Batch envelope for middleware chains that can emit multiple errors
    /// (fork: `errorHandler` pushes one entry per received error).
    pub fn many<'a, I: IntoIterator<Item = &'a DirectusError>>(errors: I) -> Self {
        Self {
            errors: errors.into_iter().map(ErrorEntry::from_directus).collect(),
        }
    }

    /// HTTP status for this envelope, per the fork's middleware logic.
    pub fn response_status(errors: &[DirectusError]) -> u16 {
        DirectusError::response_status(errors)
    }
}

/// Decode-side error of [`ErrorEnvelope::from_wire`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeDecodeError {
    #[error("`errors` must be an array")]
    /// The body's `errors` member was not an array.
    NotAnArray,
    #[error("error entry [{index}] is not an object")]
    /// The array entry at `index` is not a JSON object.
    NotAnObject {
        /// The array position that is not an object.
        index: usize,
    },
    #[error("error entry [{index}] is missing `extensions.code`")]
    /// The array entry at `index` lacks the mandatory `extensions.code`.
    MissingCode {
        /// The array position missing its `code`.
        index: usize,
    },
}

impl ErrorEnvelope {
    /// Parse a response body that follows the failure shape. Only the pieces
    /// both rungs agree on (`message`, `extensions.code`) are validated;
    /// unknown extension fields pass through untouched for shadow-diffing.
    pub fn from_wire(body: &Value) -> Result<Self, EnvelopeDecodeError> {
        let entries = body
            .get("errors")
            .and_then(Value::as_array)
            .ok_or(EnvelopeDecodeError::NotAnArray)?;

        let mut errors = Vec::with_capacity(entries.len());
        for (index, entry) in entries.iter().enumerate() {
            let object = entry
                .as_object()
                .ok_or(EnvelopeDecodeError::NotAnObject { index })?;

            let extensions_value = object
                .get("extensions")
                .cloned()
                .unwrap_or_else(|| Value::Object(Map::new()));
            let mut extensions = extensions_value
                .as_object()
                .ok_or(EnvelopeDecodeError::MissingCode { index })?
                .clone();
            let code = extensions
                .get("code")
                .and_then(Value::as_str)
                .ok_or(EnvelopeDecodeError::MissingCode { index })?
                .to_owned();

            // Canonicalize: every field except `code`, then `code` appended last.
            extensions.remove("code");
            extensions.insert("code".into(), Value::String(code.clone()));

            errors.push(ErrorEntry {
                message: object
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                extensions,
            });
        }

        Ok(Self { errors })
    }
}

/// The success envelope `{ "data": … }` produced by the `respond` middleware.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct DataEnvelope<T> {
    /// The `data` member the respond middleware emits.
    pub data: T,
}

impl<T> DataEnvelope<T> {
    /// Wraps `data` in the success envelope shape.
    pub fn new(data: T) -> Self {
        Self { data }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn wire_roundtrip_from_node_shape() {
        // Shape Node actually sends (code last inside extensions).
        let body = json!({
            "errors": [
                {
                    "message": "Invalid query. Unknown field \"oops\".",
                    "extensions": { "reason": "Unknown field \"oops\"", "code": "INVALID_QUERY" }
                }
            ]
        });

        let envelope = ErrorEnvelope::from_wire(&body).unwrap();
        assert_eq!(envelope.errors.len(), 1);
        let entry = &envelope.errors[0];
        assert_eq!(entry.message, "Invalid query. Unknown field \"oops\".");
        assert_eq!(entry.extensions["code"], json!("INVALID_QUERY"));
        assert_eq!(entry.extensions["reason"], json!("Unknown field \"oops\""));

        // Re-serializing must keep the canonical order (code last).
        let reserialized = serde_json::to_value(entry).unwrap()["extensions"].clone();
        assert_eq!(
            reserialized,
            json!({ "reason": "Unknown field \"oops\"", "code": "INVALID_QUERY" })
        );
    }

    #[test]
    fn decode_rejects_malformed_bodies() {
        assert_eq!(
            ErrorEnvelope::from_wire(&json!({ "errors": "no" })),
            Err(EnvelopeDecodeError::NotAnArray)
        );
        assert_eq!(
            ErrorEnvelope::from_wire(&json!({ "errors": [7] })),
            Err(EnvelopeDecodeError::NotAnObject { index: 0 })
        );
        assert_eq!(
            ErrorEnvelope::from_wire(&json!({ "errors": [{ "message": "x" }] })),
            Err(EnvelopeDecodeError::MissingCode { index: 0 })
        );
    }

    #[test]
    fn data_envelope_shape() {
        let payload = DataEnvelope::new(json!({ "project_name": "Directus" }));
        assert_eq!(
            serde_json::to_string(&payload).unwrap(),
            r#"{"data":{"project_name":"Directus"}}"#
        );
    }
}
