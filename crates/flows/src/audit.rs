//! The flow-run audit — the fork's activity/revision rows
//! (`flows.ts:490-531`) wired through DataAccess, plus the `redactObject`
//! port the fork's optionData pass and revision payloads ride.
//!
//! Fork semantics, byte-verified:
//! * activity rows fire when `flow.accountability !== null`: Action `run` on
//!   `directus_flows`, the accountability's user/ip/userAgent/origin, the
//!   flow id as item;
//! * revision rows fire when accountability === `'all'`: `{activity,
//!   collection: 'directus_flows', item, data: {steps, data}}` where the
//!   steps render with the env VALUES redacted and the keyed data with the
//!   FLOW_SECRET_KEYS paths + env values redacted;
//! * write failures THROW out of executeFlow — the hooks report loud
//!   ([`crate::engine::FlowWalkError::Audit`]).
//!
//! [`redact_object`] is the fork's `api/src/utils/redact-object.ts` port:
//! the replacer pass swaps any string CONTAINING an env value for
//! `--redacted:<ENV_KEY>--` (substring semantics — one env value may hide
//! inside a longer string), then the keys traverse swaps FLOW_SECRET_KEYS
//! paths (with `*` / `**` wildcards) for `--redacted--`.

use async_trait::async_trait;
use serde_json::{Map, Value as Json};
use std::sync::Arc;

use crate::engine::{FlowAudit, FlowRun, FlowStep, OperationContext};

/// The fork's FLOW_SECRET_KEYS (api/src/constants.ts) — the redacted key
/// paths of the revision keyed-data.
pub const FLOW_SECRET_KEYS: &[&[&str]] = &[
    &["**", "headers", "authorization"],
    &["**", "headers", "cookie"],
    &["**", "query", "access_token"],
    &["**", "payload", "**", "password"],
    &["**", "payload", "**", "token"],
    &["**", "payload", "**", "tfa_secret"],
    &["**", "payload", "**", "external_identifier"],
    &["**", "payload", "**", "auth_data"],
    &["**", "payload", "**", "credentials"],
    &["**", "payload", "**", "ai_openai_api_key"],
];

/// The replacement text (`getRedactedString()`) for PATH redactions.
pub const REDACTED_TEXT: &str = "--redacted--";

/// fork `getRedactedString(key)`: the env-value form names its key.
fn redacted_with(key: &str) -> String {
    if key.is_empty() {
        REDACTED_TEXT.to_string()
    } else {
        format!("--redacted:{key}--")
    }
}

/// fork `finalValue.replace(new RegExp(escapeRegexString(valueToRedact), 'g'),
/// replacement(key))` — the per-needle helper (hoisted into a function so the
/// regex construction never rides the loop body's compiled-closure surface).
fn replace_substring_value(text: &str, needle: &str, replacement: &str) -> String {
    match regex::Regex::new(&regex::escape(needle)) {
        Ok(pattern) => pattern.replace_all(text, replacement).to_string(),
        // The env needle escaped... regex::escape never fails on a &str; a
        // failed compile falls back to the plain substring swap.
        Err(_) => text.replace(needle, replacement),
    }
}

/// fork `redactObject(input, { keys, values }, getRedactedString)`:
/// 1. the replacer pass: every string value containing a (non-empty, string)
///    env value swaps occurrences for `--redacted:<KEY>--`;
/// 2. the keys traverse: path-matched values become `--redacted--`
///    (`*` = one level, `**` = deep).
pub fn redact_object(
    input: &Json,
    secret_keys: &[&[&str]],
    env_values: &[(String, String)],
) -> Json {
    let cloned = replace_values(input, env_values);
    let mut paths: Vec<Vec<String>> = secret_keys
        .iter()
        .map(|path| path.iter().map(|segment| (*segment).to_string()).collect())
        .collect();
    let mut root = match cloned {
        Json::Object(map) => map,
        other => return other,
    };
    traverse(&mut root, &mut paths);
    Json::Object(root)
}

/// The env values list for the replacer pass (fork `values: this.envs` — the
/// allow-list pick, string-typed non-empty entries only).
pub fn env_values(context: &OperationContext) -> Vec<(String, String)> {
    let Json::Object(entries) = &context.env else {
        return Vec::new();
    };
    entries
        .iter()
        .filter_map(|(key, value)| match value {
            Json::String(text) if !text.is_empty() => Some((key.clone(), text.clone())),
            _ => None,
        })
        .collect()
}

/// The replacer pass — fork `getReplacer(replacement, values)`: objects clone
/// recursively; strings swap env-value substrings for the key-named redact
/// text (fork `escapeRegexString` guards the needle).
fn replace_values(input: &Json, env_values: &[(String, String)]) -> Json {
    match input {
        Json::Object(entries) => {
            let mut map = Map::new();
            for (key, value) in entries {
                map.insert(key.clone(), replace_values(value, env_values));
            }
            Json::Object(map)
        }
        Json::Array(items) => Json::Array(
            items
                .iter()
                .map(|item| replace_values(item, env_values))
                .collect(),
        ),
        Json::String(text) => {
            let mut final_value = text.clone();
            for (redact_key, needle) in env_values {
                if final_value.contains(needle.as_str()) {
                    final_value =
                        replace_substring_value(&final_value, needle, &redacted_with(redact_key));
                }
            }
            Json::String(final_value)
        }
        other => other.clone(),
    }
}

/// fork `traverse(object, checkKeyPaths)` — the keys walk (backward consume,
/// `*` single-level, `**` deep-wildcard per the fork's case table).
fn traverse(object: &mut Map<String, Json>, check_keys: &mut Vec<Vec<String>>) {
    if check_keys.is_empty() {
        return;
    }
    let mut global_paths: Vec<Vec<String>> = Vec::new();
    let keys: Vec<String> = object.keys().cloned().collect();
    for key in keys {
        let mut local_paths: Vec<Vec<String>> = Vec::new();
        let escaped_key = if key == "*" || key == "**" {
            format!("\\{key}")
        } else {
            key.clone()
        };
        let mut index = check_keys.len();
        while index > 0 {
            index -= 1;
            let path = &check_keys[index];
            let (current, remaining) = match path.split_first() {
                Some((head, tail)) => (head.as_str(), tail.to_vec()),
                None => {
                    index += 1;
                    continue;
                }
            };
            if current == escaped_key {
                if remaining.is_empty() {
                    object.insert(key.clone(), Json::String(REDACTED_TEXT.to_string()));
                    check_keys.remove(index);
                } else {
                    local_paths.push(remaining);
                }
            } else if current == "*" {
                if remaining.is_empty() {
                    object.insert(key.clone(), Json::String(REDACTED_TEXT.to_string()));
                } else {
                    global_paths.push(remaining);
                    check_keys.remove(index);
                }
            } else if current == "**" {
                if remaining.is_empty() {
                    object.insert(key.clone(), Json::String(REDACTED_TEXT.to_string()));
                } else {
                    let next = remaining.first().cloned().unwrap_or_default();
                    if next == escaped_key {
                        if remaining.len() == 1 {
                            object.insert(key.clone(), Json::String(REDACTED_TEXT.to_string()));
                        } else {
                            local_paths.push(remaining.clone().into_iter().skip(1).collect());
                        }
                    } else if next == "*" || next == "**" {
                        local_paths.push(remaining.clone());
                    } else {
                        local_paths.push(path.clone());
                    }
                }
            }
        }
        // fork: `traverse(object[key], [...globalCheckPaths, ...localCheckPaths])`
        if let Some(member) = object.get_mut(&key) {
            if let Json::Object(nested) = member {
                let mut paths = global_paths.clone();
                paths.extend(local_paths.iter().cloned());
                traverse(nested, &mut paths);
            }
            // Arrays: the fork traverses each item, but our redact runs over
            // the revision data — array-valued secret holders ride the
            // fork's per-item walk, ported by visiting object items.
            if let Json::Array(items) = &mut *member {
                for (item_index, item) in items.iter_mut().enumerate() {
                    if let Json::Object(item_map) = item {
                        let _ = item_index;
                        let mut paths = global_paths.clone();
                        paths.extend(local_paths.iter().cloned());
                        traverse(item_map, &mut paths);
                    }
                }
            }
        }
    }
}

/// The DataAccess-backed flow audit: `writeActivityRow` / `writeRevisionRow`
/// (the fork's ActivityService/RevisionsService rows) as persisted records.
///
/// Rows land as records under `directus_activity` / `directus_revisions`
/// with minted ids (the fork's server-side uuid pks ride `createOne` — the
/// mint is ours, ledgered in CONTRACT [ops.divergences] `audit_ids`).
/// NotImplemented rides the ladder (the M0 store posture).
pub struct DataAccessFlowAudit {
    access: Arc<dyn directus_store::DataAccess + Send + Sync>,
}

impl std::fmt::Debug for DataAccessFlowAudit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataAccessFlowAudit").finish()
    }
}

impl DataAccessFlowAudit {
    /// Binds the store seam.
    pub fn new(access: Arc<dyn directus_store::DataAccess + Send + Sync>) -> Self {
        Self { access }
    }

    fn caller(context: &OperationContext) -> directus_store::store_identity::Caller {
        directus_store::store_identity::Caller {
            accountability_json: context
                .accountability
                .as_ref()
                .map(Json::to_string)
                .unwrap_or_else(|| "null".to_string()),
        }
    }

    fn persist(
        &self,
        collection: &str,
        payload: &Json,
        context: &OperationContext,
    ) -> Result<(), directus_core::error::DirectusError> {
        let id = uuid::Uuid::new_v4().to_string();
        let record = directus_store::RecordRef::new(collection, &id);
        let bytes = serde_json::to_vec(payload)
            .map_err(|_| directus_core::error::DirectusError::Internal)?;
        self.access
            .persist(&Self::caller(context), &record, &bytes)?;
        Ok(())
    }
}

/// The accountability's user pick (fork `accountability?.user ?? null`).
fn accountability_user(context: &OperationContext) -> Json {
    context
        .accountability
        .as_ref()
        .and_then(|accountability| accountability.get("user"))
        .cloned()
        .unwrap_or(Json::Null)
}

/// The fork's accountability field pick (`?.field ?? null`).
fn accountability_field(context: &OperationContext, field: &str) -> Json {
    context
        .accountability
        .as_ref()
        .and_then(|accountability| accountability.get(field))
        .cloned()
        .unwrap_or(Json::Null)
}

#[async_trait]
impl FlowAudit for DataAccessFlowAudit {
    /// fork `ActivityService.createOne` — Action RUN on directus_flows.
    async fn record_activity(
        &self,
        event: &FlowRun,
        context: &OperationContext,
    ) -> Result<(), directus_core::error::DirectusError> {
        let mut row = Map::new();
        row.insert("action".into(), Json::String("run".to_string()));
        row.insert("user".into(), accountability_user(context));
        row.insert(
            "collection".into(),
            Json::String("directus_flows".to_string()),
        );
        row.insert("ip".into(), accountability_field(context, "ip"));
        row.insert(
            "user_agent".into(),
            accountability_field(context, "userAgent"),
        );
        row.insert("origin".into(), accountability_field(context, "origin"));
        row.insert("item".into(), Json::String(event.flow_id.clone()));
        self.persist("directus_activity", &Json::Object(row), context)
    }

    /// fork `RevisionsService.createOne` — accountability === 'all'.
    async fn record_revision(
        &self,
        event: &FlowRun,
        context: &OperationContext,
    ) -> Result<(), directus_core::error::DirectusError> {
        // steps: redactObject(step, { values: this.envs }, getRedactedString)
        let envs = env_values(context);
        let steps: Vec<Json> = event
            .steps
            .iter()
            .map(|step| step_json(step, &envs))
            .collect();
        // data: redactObject(keyedData, { keys: FLOW_SECRET_KEYS, values: this.envs }, ...)
        let keyed_data = redact_object(
            &Json::Object(event.keyed_data.clone()),
            FLOW_SECRET_KEYS,
            &envs,
        );
        let mut data = Map::new();
        data.insert("steps".into(), Json::Array(steps));
        data.insert("data".into(), keyed_data);
        let mut row = Map::new();
        row.insert("activity".into(), Json::String(event.flow_id.clone()));
        row.insert(
            "collection".into(),
            Json::String("directus_flows".to_string()),
        );
        row.insert("item".into(), Json::String(event.flow_id.clone()));
        row.insert("data".into(), Json::Object(data));
        self.persist("directus_revisions", &Json::Object(row), context)
    }
}

/// The step record (fork steps[] shape; env-value redaction rides the
/// replacer pass only — fork redactObject(step, { values })).
fn step_json(step: &FlowStep, envs: &[(String, String)]) -> Json {
    let mut record = Map::new();
    record.insert("operation".into(), Json::String(step.operation.clone()));
    record.insert("key".into(), Json::String(step.key.clone()));
    record.insert(
        "status".into(),
        Json::String(
            match step.status {
                crate::engine::OpStatus::Resolve => "resolve",
                crate::engine::OpStatus::Reject => "reject",
                crate::engine::OpStatus::Unknown => "unknown",
            }
            .to_string(),
        ),
    );
    record.insert("options".into(), replace_values(&step.options, envs));
    Json::Object(record)
}
