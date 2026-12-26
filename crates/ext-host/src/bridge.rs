//! The ops:bridge — the governed seam from the sandbox to the flows
//! engine's operation registry, with the mission's exact posture:
//! **allow-listed op ids, typed payloads**.
//!
//! Doctrine cites (binding):
//! * The allow-list is **exactly the 17 registry operations the flows
//!   engine exposes** — `directus_flows::ops::FORK_OPERATION_TYPES` (the
//!   fork's own op inventory, `api/src/operations/*`, mirrored 1:1 in the
//!   flows crate). ONE authority: the bridge table references the flows
//!   table; ids fall out of either side's registry and the bridge fails
//!   loud on anything else ([`BridgeError::UnknownOp`]).
//! * Typed payloads: every op's options object is validated against the
//!   fork's own `type Options` shape (per-op table below, each field cited
//!   to its fork oracle file). The bridge validates STRUCTURE only; the
//!   deeper semantics (filters, enums, templating) stay with the op
//!   implementations — the bridge is the gate, not a second engine.
//! * Granting: [`crate::capability::Capability::OpsBridge`] gates the hop
//!   (capability layer, W2) and the per-op rows scope it (policy); unknown
//!   payloads are a fail-closed rejection, never a pass-through.
//!
//! Purity: this module compiles ALWAYS (no V8, no async runtime) — it is
//! the pure-logic half of the bridge so CI gates it without an engine
//! build. Execution is a typed SEAM ([`ApprovedBridgeCall`], consumed by
//! the host-gated engine executor).

use std::collections::BTreeMap;
use std::fmt;

use serde_json::Value;

use crate::capability::{CapabilityRefusal, CapabilitySet};

/// The flows engine's registry — THE single authority for the
/// allow-list (`directus_flows::ops`, mirrored from the fork's
/// `api/src/operations/*`): 17 ids, `exec` included (doctrine Q7=B).
pub const FLOW_OP_IDS: &[&str] = &directus_flows::ops::FORK_OPERATION_TYPES;

/// The bridge's platform specifier (the `directus:*` namespace is OURS —
/// the W1 vendor-only import policy resolves `directus:api` for the fork-
/// parity module; this module is the Rust-native W2 surface and is imported
/// only through a granted bridge, which the engine's loader enforces).
pub const OPS_MODULE_SPECIFIER: &str = "directus:ops";

/// The payload classes the bridge validates against the fork's option
/// shapes. Coarse structural classes (the op implementations own the
/// deeper semantics — filters, enum literals, templating).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadClass {
    /// Any JSON value (fork `unknown` fields — e.g. `log.message`).
    Any,
    /// A JSON string.
    Str,
    /// A JSON number.
    Number,
    /// A JSON boolean.
    Bool,
    /// String | number (`sleep.milliseconds` — the fork accepts stringed
    /// templated values too).
    StrNumber,
    /// String | object (`transform.json`).
    StrObject,
    /// String | object | null (the item/trigger payload shapes).
    StrObjectOrNull,
    /// String | object | array-of-objects | null (`trigger.payload`).
    StrObjectArrayOrNull,
    /// A JSON object (strictly not null — `condition.filter`).
    Object,
    /// Object | null (`json-web-token.payload`, `ai-text.schema`).
    ObjectOrNull,
    /// String | null (`ai-text.system`, `json-web-token.token`).
    StrOrNull,
    /// Number | null (`ai-text.maxOutputTokens`, `ai-image.count`).
    NumberOrNull,
    /// Array | null (`request.headers` — the per-entry `{header, value}`
    /// shape stays with the op implementation, as in the fork).
    ArrayOrNull,
}

impl PayloadClass {
    /// The class name in refusal texts (deterministic grammar).
    pub const fn as_str(self) -> &'static str {
        match self {
            PayloadClass::Any => "any json value",
            PayloadClass::Str => "string",
            PayloadClass::Number => "number",
            PayloadClass::Bool => "boolean",
            PayloadClass::StrNumber => "string|number",
            PayloadClass::StrObject => "string|object",
            PayloadClass::StrObjectOrNull => "string|object|null",
            PayloadClass::StrObjectArrayOrNull => "string|object[]|null",
            PayloadClass::Object => "object",
            PayloadClass::ObjectOrNull => "object|null",
            PayloadClass::StrOrNull => "string|null",
            PayloadClass::NumberOrNull => "number|null",
            PayloadClass::ArrayOrNull => "array|null",
        }
    }

    /// Whether `value` satisfies the class (the structural check).
    pub fn allows(self, value: &Value) -> bool {
        match self {
            PayloadClass::Any => true,
            PayloadClass::Str => value.is_string(),
            PayloadClass::Number => value.is_number(),
            PayloadClass::Bool => value.is_boolean(),
            PayloadClass::StrNumber => value.is_string() || value.is_number(),
            PayloadClass::StrObject => value.is_string() || value.is_object(),
            PayloadClass::StrObjectOrNull => {
                value.is_null() || value.is_string() || value.is_object()
            }
            PayloadClass::StrObjectArrayOrNull => {
                value.is_null()
                    || value.is_string()
                    || value
                        .as_array()
                        .is_some_and(|rows| rows.iter().all(Value::is_object))
            }
            PayloadClass::Object => value.is_object(),
            PayloadClass::ObjectOrNull => value.is_null() || value.is_object(),
            PayloadClass::StrOrNull => value.is_null() || value.is_string(),
            PayloadClass::NumberOrNull => value.is_null() || value.is_number(),
            PayloadClass::ArrayOrNull => value.is_null() || value.is_array(),
        }
    }
}

impl std::fmt::Display for PayloadClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One declared option field: the fork's exact field name, its payload
/// class, and the fork oracle cite (path in the reference clone).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldSpec {
    /// The fork's option field name (verbatim TS spelling — camelCase).
    pub field: &'static str,
    /// The structural class.
    pub class: PayloadClass,
    /// The fork oracle (file in /home/mint/directus).
    pub cite: &'static str,
}

/// `const`-build a field spec (concise table rows).
const fn field(field: &'static str, class: PayloadClass, cite: &'static str) -> FieldSpec {
    FieldSpec { field, class, cite }
}

/// One op's typed payload: required + optional fields, each cited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpPayloadSpec {
    /// The registry op id this spec covers (a `FLOW_OP_IDS` member).
    pub op: &'static str,
    /// Required fields (absence is a typed payload error).
    pub required: &'static [FieldSpec],
    /// Optional fields (presence must satisfy the class).
    pub optional: &'static [FieldSpec],
}

/// The typed-payload table — ALL 17 registry ops, each field's shape from
/// the fork's own `type Options` declaration (`api/src/operations/*/index.ts`).
/// The bridge contract is an ALLOW-LIST on option fields too: a field the
/// fork declares is accepted, anything else is fail-closed-rejected (the
/// fork passes unknown fields through templating untouched — the bridge is
/// deliberately stricter, and that divergence is the permission posture, W2).
pub const OP_PAYLOAD_SPECS: &[OpPayloadSpec] = &[
    OpPayloadSpec {
        op: "ai-image",
        required: &[field(
            "model",
            PayloadClass::Str,
            "operations/ai-image/index.ts",
        )],
        optional: &[
            field("prompt", PayloadClass::Any, "operations/ai-image/index.ts"),
            field(
                "referenceImages",
                PayloadClass::Any,
                "operations/ai-image/index.ts",
            ),
            field(
                "aspectRatio",
                PayloadClass::StrOrNull,
                "operations/ai-image/index.ts",
            ),
            field(
                "count",
                PayloadClass::NumberOrNull,
                "operations/ai-image/index.ts",
            ),
            field(
                "quality",
                PayloadClass::StrOrNull,
                "operations/ai-image/index.ts",
            ),
        ],
    },
    OpPayloadSpec {
        op: "ai-text",
        required: &[
            field("model", PayloadClass::Str, "operations/ai-text/index.ts"),
            field("prompt", PayloadClass::Any, "operations/ai-text/index.ts"),
        ],
        optional: &[
            field(
                "system",
                PayloadClass::StrOrNull,
                "operations/ai-text/index.ts",
            ),
            field("files", PayloadClass::Any, "operations/ai-text/index.ts"),
            field("output", PayloadClass::Str, "operations/ai-text/index.ts"),
            field(
                "schema",
                PayloadClass::ObjectOrNull,
                "operations/ai-text/index.ts",
            ),
            field(
                "maxOutputTokens",
                PayloadClass::NumberOrNull,
                "operations/ai-text/index.ts",
            ),
            field(
                "permissions",
                PayloadClass::Str,
                "operations/ai-text/index.ts",
            ),
        ],
    },
    OpPayloadSpec {
        op: "condition",
        required: &[field(
            "filter",
            PayloadClass::Object,
            "operations/condition/index.ts",
        )],
        optional: &[],
    },
    OpPayloadSpec {
        op: "exec",
        required: &[field("code", PayloadClass::Str, "operations/exec/index.ts")],
        optional: &[],
    },
    OpPayloadSpec {
        op: "item-create",
        required: &[
            field(
                "collection",
                PayloadClass::Str,
                "operations/item-create/index.ts",
            ),
            field(
                "emitEvents",
                PayloadClass::Bool,
                "operations/item-create/index.ts",
            ),
            field(
                "permissions",
                PayloadClass::Str,
                "operations/item-create/index.ts",
            ),
        ],
        optional: &[field(
            "payload",
            PayloadClass::StrObjectOrNull,
            "operations/item-create/index.ts",
        )],
    },
    OpPayloadSpec {
        op: "item-delete",
        required: &[
            field(
                "collection",
                PayloadClass::Str,
                "operations/item-delete/index.ts",
            ),
            field(
                "emitEvents",
                PayloadClass::Bool,
                "operations/item-delete/index.ts",
            ),
            field(
                "permissions",
                PayloadClass::Str,
                "operations/item-delete/index.ts",
            ),
        ],
        optional: &[
            field("key", PayloadClass::Any, "operations/item-delete/index.ts"),
            field(
                "query",
                PayloadClass::StrObjectOrNull,
                "operations/item-delete/index.ts",
            ),
        ],
    },
    OpPayloadSpec {
        op: "item-read",
        required: &[
            field(
                "collection",
                PayloadClass::Str,
                "operations/item-read/index.ts",
            ),
            field(
                "emitEvents",
                PayloadClass::Bool,
                "operations/item-read/index.ts",
            ),
            field(
                "permissions",
                PayloadClass::Str,
                "operations/item-read/index.ts",
            ),
        ],
        optional: &[
            field("key", PayloadClass::Any, "operations/item-read/index.ts"),
            field(
                "query",
                PayloadClass::StrObjectOrNull,
                "operations/item-read/index.ts",
            ),
        ],
    },
    OpPayloadSpec {
        op: "item-update",
        required: &[
            field(
                "collection",
                PayloadClass::Str,
                "operations/item-update/index.ts",
            ),
            field(
                "emitEvents",
                PayloadClass::Bool,
                "operations/item-update/index.ts",
            ),
            field(
                "permissions",
                PayloadClass::Str,
                "operations/item-update/index.ts",
            ),
        ],
        optional: &[
            field("key", PayloadClass::Any, "operations/item-update/index.ts"),
            field(
                "payload",
                PayloadClass::StrObjectOrNull,
                "operations/item-update/index.ts",
            ),
            field(
                "query",
                PayloadClass::StrObjectOrNull,
                "operations/item-update/index.ts",
            ),
        ],
    },
    OpPayloadSpec {
        op: "json-web-token",
        required: &[field(
            "operation",
            PayloadClass::Str,
            "operations/json-web-token/index.ts",
        )],
        optional: &[
            field(
                "payload",
                PayloadClass::ObjectOrNull,
                "operations/json-web-token/index.ts",
            ),
            field(
                "token",
                PayloadClass::StrOrNull,
                "operations/json-web-token/index.ts",
            ),
            field(
                "secret",
                PayloadClass::Any,
                "operations/json-web-token/index.ts",
            ),
            field(
                "options",
                PayloadClass::ObjectOrNull,
                "operations/json-web-token/index.ts",
            ),
        ],
    },
    OpPayloadSpec {
        op: "log",
        required: &[field(
            "message",
            PayloadClass::Any,
            "operations/log/index.ts",
        )],
        optional: &[],
    },
    OpPayloadSpec {
        op: "mail",
        required: &[
            field("to", PayloadClass::Str, "operations/mail/index.ts"),
            field("type", PayloadClass::Str, "operations/mail/index.ts"),
            field("subject", PayloadClass::Str, "operations/mail/index.ts"),
        ],
        optional: &[
            field("fromName", PayloadClass::Str, "operations/mail/index.ts"),
            field("body", PayloadClass::Str, "operations/mail/index.ts"),
            field("template", PayloadClass::Str, "operations/mail/index.ts"),
            field(
                "data",
                PayloadClass::ObjectOrNull,
                "operations/mail/index.ts",
            ),
            field("cc", PayloadClass::Str, "operations/mail/index.ts"),
            field("bcc", PayloadClass::Str, "operations/mail/index.ts"),
            field("replyTo", PayloadClass::Str, "operations/mail/index.ts"),
        ],
    },
    OpPayloadSpec {
        op: "notification",
        required: &[
            field(
                "recipient",
                PayloadClass::Str,
                "operations/notification/index.ts",
            ),
            field(
                "subject",
                PayloadClass::Str,
                "operations/notification/index.ts",
            ),
            field(
                "permissions",
                PayloadClass::Str,
                "operations/notification/index.ts",
            ),
        ],
        optional: &[
            field(
                "message",
                PayloadClass::Any,
                "operations/notification/index.ts",
            ),
            field(
                "collection",
                PayloadClass::Str,
                "operations/notification/index.ts",
            ),
            field(
                "item",
                PayloadClass::Str,
                "operations/notification/index.ts",
            ),
        ],
    },
    OpPayloadSpec {
        op: "request",
        required: &[
            field("url", PayloadClass::Str, "operations/request/index.ts"),
            field("method", PayloadClass::Str, "operations/request/index.ts"),
            field(
                "body",
                PayloadClass::StrObjectOrNull,
                "operations/request/index.ts",
            ),
        ],
        optional: &[field(
            "headers",
            PayloadClass::ArrayOrNull,
            "operations/request/index.ts",
        )],
    },
    OpPayloadSpec {
        op: "sleep",
        required: &[field(
            "milliseconds",
            PayloadClass::StrNumber,
            "operations/sleep/index.ts",
        )],
        optional: &[],
    },
    OpPayloadSpec {
        op: "throw-error",
        required: &[
            field("code", PayloadClass::Str, "operations/throw-error/index.ts"),
            field(
                "status",
                PayloadClass::Str,
                "operations/throw-error/index.ts",
            ),
            field(
                "message",
                PayloadClass::Str,
                "operations/throw-error/index.ts",
            ),
        ],
        optional: &[],
    },
    OpPayloadSpec {
        op: "transform",
        required: &[field(
            "json",
            PayloadClass::StrObject,
            "operations/transform/index.ts",
        )],
        optional: &[],
    },
    OpPayloadSpec {
        op: "trigger",
        required: &[field(
            "flow",
            PayloadClass::Str,
            "operations/trigger/index.ts",
        )],
        optional: &[
            field(
                "payload",
                PayloadClass::StrObjectArrayOrNull,
                "operations/trigger/index.ts",
            ),
            field(
                "iterationMode",
                PayloadClass::Str,
                "operations/trigger/index.ts",
            ),
            field(
                "batchSize",
                PayloadClass::Number,
                "operations/trigger/index.ts",
            ),
        ],
    },
];

/// The typed-payload failure — loud, naming op, field, expectation, kind.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BridgeError {
    /// The op id is outside the registry allow-list (exactly the 17).
    #[error(
        "operation id \"{op}\" is not in the flows engine registry — the ops:bridge allow-list is exactly the 17 registry ops"
    )]
    UnknownOp {
        /// The refused op id.
        op: String,
    },
    /// The capability layer refused the hop (grant or per-op row).
    #[error("ops:bridge refusal: {refusal}")]
    NotGranted {
        /// The capability refusal (already loud — carried verbatim).
        refusal: CapabilityRefusal,
    },
    /// The options object failed the op's typed-payload spec.
    #[error("payload invalid for op \"{op}\": {reason}")]
    PayloadInvalid {
        /// The op the payload belongs to.
        op: String,
        /// The loud, field-precise reason.
        reason: String,
    },
}

/// The bridge call as submitted to an executor: the approved hand-off.
#[derive(Debug, Clone, PartialEq)]
pub struct ApprovedBridgeCall {
    /// The registry op id.
    pub op: String,
    /// The validated options payload.
    pub options: Value,
    /// The keyed-data payload handed alongside (bridge bytes, v1 seam —
    /// the flows adapter decides the engine-side keyed-data wiring).
    pub data: Value,
}

/// A bridge request as the sandbox side submits it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BridgeRequest<'a> {
    /// The registry op id (validated against the allow-list).
    pub op: &'a str,
    /// The options payload.
    pub options: &'a Value,
    /// The keyed-data payload.
    pub data: &'a Value,
}

/// The pure-logic gate: capability grant + registry allow-list + typed
/// payload validation. COMPILES ALWAYS; the executor seam rides the
/// approved call out of this layer ([`ApprovedBridgeCall`]).
#[derive(Debug, Clone)]
pub struct OpsBridge {
    capabilities: CapabilitySet,
}

impl OpsBridge {
    /// Build over the extension's capability set (the policy loader's
    /// per-extension view — grant + per-op rows).
    pub fn new(capabilities: CapabilitySet) -> Self {
        Self { capabilities }
    }

    /// The hop's validation half: all three gates, in a FIXED order —
    /// (1) registry allow-list, (2) capability grant + op rows, (3) typed
    /// payload. Determinism over cleverness: the same request always
    /// resolves the same way.
    ///
    /// # Errors
    /// [`BridgeError`] — the typed, loud bridge refusal.
    pub fn approve(&self, request: BridgeRequest<'_>) -> Result<ApprovedBridgeCall, BridgeError> {
        // (1) The registry allow-list: exactly the 17 the flows engine
        // exposes. An id the engine does not own never crosses — the fork's
        // "unknown op" quirk (warn + status unknown) is a FLOW-CHAIN
        // semantic, NOT a bridge semantic: the bridge is an authority
        // boundary, so unknown ids are hard refusals here.
        if !FLOW_OP_IDS.contains(&request.op) {
            return Err(BridgeError::UnknownOp {
                op: request.op.to_string(),
            });
        }
        // (2) The capability layer: grant + op rows (+ valved refusal),
        // then sub-scope PRESENCE for effectful ops (recommendation D —
        // an effect with no bounding rows refuses pre-template on both
        // sides; destination checks proper run post-template in the
        // bound executor).
        self.capabilities
            .check_bridge_op(request.op)
            .map_err(|refusal| BridgeError::NotGranted { refusal })?;
        self.capabilities
            .check_bridge_subscope_presence(request.op)
            .map_err(|refusal| BridgeError::NotGranted { refusal })?;
        // (3) The typed payload.
        Self::validate_payload(request.op, request.options)?;
        Ok(ApprovedBridgeCall {
            op: request.op.to_string(),
            options: request.options.clone(),
            data: request.data.clone(),
        })
    }

    /// The typed-payload half, standalone (the engine repeats it per hop —
    /// the ops are the authority; this is the pure logic they share).
    ///
    /// # Errors
    /// [`BridgeError::PayloadInvalid`] — field-precise, loud.
    pub fn validate_payload(op: &str, options: &Value) -> Result<(), BridgeError> {
        let Some(spec) = OP_PAYLOAD_SPECS.iter().find(|spec| spec.op == op) else {
            // The registry allow-list already ran; this arm is
            // defense-in-depth (the table and the registry drift apart if
            // someone edits either — LOUD, never a silent pass).
            return Err(BridgeError::PayloadInvalid {
                op: op.to_string(),
                reason: format!(
                    "op id is in the registry but has NO payload spec row — bridge table drift, refusing (registry: {op})"
                ),
            });
        };
        let options = options
            .as_object()
            .ok_or_else(|| BridgeError::PayloadInvalid {
                op: op.to_string(),
                reason: "options must be a JSON object".to_string(),
            })?;
        // Required fields: presence + class (deterministic walk order).
        let mut missing = Vec::new();
        for required_field in spec.required {
            match options.get(required_field.field) {
                Some(value) if required_field.class.allows(value) => {}
                Some(value) => {
                    return Err(BridgeError::PayloadInvalid {
                        op: op.to_string(),
                        reason: format!(
                            "field \"{}\" must be {}; got {}",
                            required_field.field,
                            required_field.class,
                            kind_of(value)
                        ),
                    });
                }
                None => missing.push(required_field.field),
            }
        }
        if !missing.is_empty() {
            return Err(BridgeError::PayloadInvalid {
                op: op.to_string(),
                reason: format!("missing required field(s): {}", missing.join(", ")),
            });
        }
        // Unknown-field tolerance closed (2026-12-19 sweep): the bridge is
        // an authority boundary, so an option field outside the spec is a
        // refusal, never silently carried into the op (a smuggled field
        // the destination checks never inspected).
        for field in options.keys() {
            let known = spec
                .required
                .iter()
                .chain(spec.optional.iter())
                .any(|spec_field| spec_field.field == field);
            if !known {
                return Err(BridgeError::PayloadInvalid {
                    op: op.to_string(),
                    reason: format!("field \"{field}\" is not declared for op \"{op}\""),
                });
            }
        }
        // Optional fields: class when present.
        for optional_field in spec.optional {
            if let Some(value) = options.get(optional_field.field)
                && !optional_field.class.allows(value)
            {
                return Err(BridgeError::PayloadInvalid {
                    op: op.to_string(),
                    reason: format!(
                        "field \"{}\" must be {}; got {}",
                        optional_field.field,
                        optional_field.class,
                        kind_of(value)
                    ),
                });
            }
        }
        // Unknown fields: fail closed (the bridge allow-lists the fork's
        // declared shapes; policy posture W2 — documented divergence from
        // the fork's pass-through).
        for (name, _) in options {
            let declared = spec
                .required
                .iter()
                .chain(spec.optional.iter())
                .any(|row| row.field == *name);
            if !declared {
                return Err(BridgeError::PayloadInvalid {
                    op: op.to_string(),
                    reason: format!("field \"{name}\" is not declared for op \"{op}\""),
                });
            }
        }
        Ok(())
    }

    /// Every registry op owns exactly one spec row (the table-consistency
    /// invariant; unit-pinned here and in tests/bridge_allowlist.rs).
    pub fn payload_specs() -> BTreeMap<&'static str, &'static OpPayloadSpec> {
        OP_PAYLOAD_SPECS
            .iter()
            .map(|spec| (spec.op, spec))
            .collect()
    }
}

/// The ops:bridge execution seam — the host-gated, ENGINE-side hand-off.
/// The PURE gate ([`OpsBridge`]) lives above it; what an executor does is
/// the async execution across into the flows engine's registry. Unbound =
/// typed loud rejection at the op (the engine ships no executor of its
/// own); the flows-engine adapter ([`crate::bound_executor::BoundBridgeExecutor`],
/// W4) is the production binding. `#[async_trait(?Send)]`: the futures are
/// local (the V8 world).
#[async_trait::async_trait(?Send)]
pub trait BridgeExecutor: fmt::Debug {
    /// Execute one approved bridge call.
    ///
    /// # Errors
    /// A loud reason string on engine-side failure (the pure gate has
    /// already run; this is execution only).
    async fn execute_bridge(&self, call: ApprovedBridgeCall) -> Result<serde_json::Value, String>;
}

/// The JSON kind of a value, for loud refusal texts.
pub(crate) fn kind_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use serde_json::json;

    fn granted(ops: &[&str]) -> OpsBridge {
        let rows: BTreeSet<String> = ops.iter().map(|op| op.to_string()).collect();
        OpsBridge::new(
            CapabilitySet::builder()
                .grant(
                    crate::capability::Capability::OpsBridge,
                    crate::capability::GrantState::Allow,
                )
                .bridge_refinement(rows)
                .bridge_subscopes(crate::capability::BridgeSubScopes {
                    mail_recipients: vec!["*@b.c".to_string()],
                    mail_rate: Some(crate::capability::MailRate {
                        max_sends: 10,
                        window_secs: 3600,
                    }),
                    trigger_flows: BTreeSet::from(["f".to_string()]),
                    notification_recipients: vec!["u".to_string()],
                    notification_permissions: BTreeSet::from(["$full".to_string()]),
                    ..Default::default()
                })
                .grant(
                    crate::capability::Capability::NetworkFetch,
                    crate::capability::GrantState::Allow,
                )
                .fetch_refinement(
                    vec![crate::scope::UrlScope::new("https://acme.example/**")],
                    vec![crate::scope::RequestMethod::Get],
                )
                .grant(
                    crate::capability::Capability::Time,
                    crate::capability::GrantState::Allow,
                )
                .build(),
        )
    }

    #[test]
    fn the_allow_list_is_exactly_the_flows_registry() {
        assert_eq!(FLOW_OP_IDS.len(), 17, "the 17 registry ops");
        assert_eq!(
            FLOW_OP_IDS,
            directus_flows::ops::FORK_OPERATION_TYPES,
            "ONE authority: the flow registry itself"
        );
        // The table covers exactly the registry, once each.
        let specs = OpsBridge::payload_specs();
        assert_eq!(specs.len(), 17, "one payload spec per registry op");
        for op in FLOW_OP_IDS {
            assert!(specs.contains_key(*op), "missing spec for {op}");
        }
    }

    #[test]
    fn unknown_ops_are_hard_refusals() {
        let bridge = granted(&["log", "transform"]);
        for made_up in ["made-up-op", "item-patch", "", "LOG"] {
            assert!(
                matches!(
                    bridge.approve(BridgeRequest {
                        op: made_up,
                        options: &json!({}),
                        data: &json!({}),
                    }),
                    Err(BridgeError::UnknownOp { .. })
                ),
                "{made_up:?} never crosses"
            );
        }
    }

    #[test]
    fn ops_not_bridged_by_policy_are_refused_by_the_capability_layer() {
        let bridge = granted(&["log"]);
        let err = bridge
            .approve(BridgeRequest {
                op: "mail",
                options: &json!({"to": "a@b.c", "type": "markdown", "subject": "s"}),
                data: &json!({}),
            })
            .expect_err("mail is in the registry but not bridged");
        assert!(
            matches!(err, BridgeError::NotGranted { .. }),
            "the refusal is the capability layer's: {err:?}"
        );
        assert!(
            err.to_string().contains("not in the bridge op rows"),
            "loud: {err}"
        );
    }

    #[test]
    fn every_registry_op_passes_its_canonical_payload() {
        // The canonical minimal payload per op (fork field names).
        let canonical: Vec<(&str, Value)> = vec![
            (
                "ai-image",
                json!({"model": "openai:dall-e-3", "prompt": "x"}),
            ),
            ("ai-text", json!({"model": "openai:gpt", "prompt": "x"})),
            ("condition", json!({"filter": {"field": {"_eq": 1}}})),
            ("exec", json!({"code": "return 1"})),
            (
                "item-create",
                json!({"collection": "posts", "emitEvents": true, "permissions": "$full", "payload": {"a": 1}}),
            ),
            (
                "item-delete",
                json!({"collection": "posts", "emitEvents": false, "permissions": "$full"}),
            ),
            (
                "item-read",
                json!({"collection": "posts", "emitEvents": false, "permissions": "$full"}),
            ),
            (
                "item-update",
                json!({"collection": "posts", "emitEvents": false, "permissions": "$full"}),
            ),
            ("json-web-token", json!({"operation": "sign"})),
            ("log", json!({"message": "hi"})),
            (
                "mail",
                json!({"to": "a@b.c", "type": "markdown", "subject": "s"}),
            ),
            (
                "notification",
                json!({"recipient": "u", "subject": "s", "permissions": "$full"}),
            ),
            (
                "request",
                json!({"url": "https://acme.example/", "method": "GET", "body": null}),
            ),
            ("sleep", json!({"milliseconds": 150})),
            (
                "throw-error",
                json!({"code": "E", "status": "500", "message": "m"}),
            ),
            ("transform", json!({"json": "{\"a\":1}"})),
            ("trigger", json!({"flow": "f"})),
        ];
        for (op, options) in canonical {
            // Payload shape validates for every registry op…
            OpsBridge::validate_payload(op, &options).unwrap_or_else(|error| {
                panic!("canonical payload for {op} must validate: {error}")
            });
            let bridge = granted(&[op]);
            let outcome = bridge.approve(BridgeRequest {
                op,
                options: &options,
                data: &json!({}),
            });
            if directus_flows::ops::VALVED_OPERATION_TYPES.contains(&op) {
                // …but valved ops refuse at the gate (recommendation D:
                // no silent pre-authorisation of unported semantics).
                assert!(
                    matches!(outcome, Err(BridgeError::NotGranted { .. })),
                    "valved {op} must refuse: {outcome:?}"
                );
            } else {
                outcome.unwrap_or_else(|error| {
                    panic!("canonical payload for {op} must pass: {error}")
                });
            }
        }
    }

    #[test]
    fn payload_faults_are_field_precise_and_loud() {
        // Required missing.
        let no_collection = json!({"emitEvents": true, "permissions": "$full"});
        match OpsBridge::validate_payload("item-create", &no_collection) {
            Err(BridgeError::PayloadInvalid { reason, .. }) => {
                assert!(reason.contains("missing required field"), "{reason}");
                assert!(reason.contains("collection"), "{reason}");
            }
            other => panic!("expected payload invalid, got {other:?}"),
        }
        // Wrong class.
        let bad_sleep = json!({"milliseconds": true});
        match OpsBridge::validate_payload("sleep", &bad_sleep) {
            Err(BridgeError::PayloadInvalid { reason, .. }) => {
                assert!(reason.contains("string|number"), "{reason}");
                assert!(reason.contains("boolean"), "{reason}");
            }
            other => panic!("expected payload invalid, got {other:?}"),
        }
        // Unknown field (fail closed).
        let extra = json!({"message": "hi", "smuggle": true});
        match OpsBridge::validate_payload("log", &extra) {
            Err(BridgeError::PayloadInvalid { reason, .. }) => {
                assert!(reason.contains("smuggle"), "{reason}");
            }
            other => panic!("expected payload invalid, got {other:?}"),
        }
        // Non-object options.
        match OpsBridge::validate_payload("log", &json!(3)) {
            Err(BridgeError::PayloadInvalid { reason, .. }) => {
                assert!(reason.contains("must be a JSON object"), "{reason}");
            }
            other => panic!("expected payload invalid, got {other:?}"),
        }
    }

    #[test]
    fn approved_calls_carry_the_validated_bytes() {
        let bridge = granted(&["transform"]);
        let options = json!({"json": "{\"a\":1}"});
        let data = json!({"trigger": 1});
        let approved = bridge
            .approve(BridgeRequest {
                op: "transform",
                options: &options,
                data: &data,
            })
            .expect("approved");
        assert_eq!(approved.op, "transform");
        assert_eq!(approved.options, options);
        assert_eq!(approved.data, data);
    }

    #[test]
    fn the_default_deny_set_refuses_every_op() {
        let bridge = OpsBridge::new(CapabilitySet::deny_all());
        let err = bridge
            .approve(BridgeRequest {
                op: "log",
                options: &json!({"message": "hi"}),
                data: &json!({}),
            })
            .expect_err("default deny");
        assert!(err.to_string().contains("default-DENY"), "loud: {err}");
    }
}
