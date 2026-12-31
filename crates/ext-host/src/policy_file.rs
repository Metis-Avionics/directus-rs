//! The capability policy file — format + parser. DETERMINISTIC, FAIL-CLOSED.
//!
//! The committed spec lives beside this module: `POLICY_SPEC.md` (grammar,
//! examples, every fail-closed rule with its reason). The parser here is a
//! hand-rolled, ordered walk over a `toml::Value` tree — no serde magic, no
//! unknown-key tolerance, no default grants anywhere. Every branch either
//! accepts a well-formed row or returns one loud typed error
//! ([`PolicyParseError`]); identical input always yields an identical
//! outcome (proptest-pinned, `tests/policy_parse.rs` — the fuzz-lite
//! battery).
//!
//! Fail-closed rules (each machine-checked by the tests):
//! * The `schema` literal must be exactly `ext-host.policy.v1`.
//! * Unknown top-level keys, unknown extension-row keys, unknown
//!   capability names: LOUD errors (never skipped, never defaulted).
//! * Grant literals are exactly `allow` / `deny` / `ask`; a table row MUST
//!   carry its `grant` field.
//! * `ops:bridge` op rows must be in the flows registry (the same 17-op
//!   authority the bridge enforces — `crate::bridge::FLOW_OP_IDS`).
//! * `fs:scoped` path rows re-validate through
//!   [`crate::capability::FsCapPattern`] (traversal refused).
//! * An extension absent from the file (or the file absent entirely) has
//!   NO grants — the [`CapabilitySet`] default-DENY is the only default.
//!
//! The parse layer uses the workspace `toml` pin (`=1.2.3`, parse feature)
//! — the house format (CONTRACT.toml / living.toml are TOML); the
//! deterministic walk lives on top.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use toml::Value as Toml;

use crate::bridge::FLOW_OP_IDS;
use crate::capability::{
    BridgeSubScopes, Capability, CapabilitySet, CapabilitySetBuilder, FsCapPattern, FsPatternError,
    GrantState, MailRate, validate_env_key,
};
use crate::scope::{RequestMethod, UrlScope};

/// The only schema literal this parser accepts (version-skew is LOUD — a
/// policy written for a different parser version refuses to parse rather
/// than silently half-apply).
pub const POLICY_SCHEMA: &str = "ext-host.policy.v1";

/// One capability row after the semantic pass.
#[derive(Debug, Clone, PartialEq)]
pub struct CapabilityRow {
    /// The grant state (parsed from the strict literal).
    pub grant: GrantState,
    /// The scoping refinement, when the row carries one.
    pub refinement: Option<Refinement>,
}

/// A scope refinement row (typed per capability).
#[derive(Debug, Clone, PartialEq)]
pub enum Refinement {
    /// url/method rows — the W1 scope shapes.
    Fetch {
        /// URL scope patterns.
        urls: Vec<UrlScope>,
        /// Granted methods.
        methods: Vec<RequestMethod>,
    },
    /// Path rows + the explicit write flag.
    Fs {
        /// Path scope patterns (validated).
        paths: Vec<FsCapPattern>,
        /// Write flag (default false).
        write: bool,
    },
    /// Key rows.
    Env {
        /// Key allow-list (validated).
        keys: BTreeSet<String>,
    },
    /// op-id rows (registry-validated, valved ids refused) + the
    /// effect sub-scope rows (recommendation D).
    Bridge {
        /// Bridged op ids.
        ops: BTreeSet<String>,
        /// Deny-by-default effect sub-scopes.
        subscopes: BridgeSubScopes,
    },
}

/// One extension (or the defaults profile) row.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ExtensionRow {
    /// The capability rows; an UNLISTED capability is denied upstream
    /// (the set builder only grants listed rows).
    pub capabilities: BTreeMap<Capability, CapabilityRow>,
}

/// A parsed policy — a defaults profile plus per-extension rows.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PolicyFile {
    /// The fallback profile (applied under every extension row for
    /// capabilities the extension row does not name).
    pub defaults: Option<ExtensionRow>,
    /// Per-extension rows, keyed by extension name (deterministic order).
    pub extensions: BTreeMap<String, ExtensionRow>,
}

/// The typed, loud parse failure. Every variant names the location
/// (`extension.acme-hook.capabilities`-style path) and the offense.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyParseError {
    /// The document is not parseable TOML.
    #[error("policy is not valid TOML: {message}")]
    Syntax {
        /// The parser's message.
        message: String,
    },
    /// The document is missing entirely (empty or whitespace-only) —
    /// nothing is here, no grants ride anything.
    #[error(
        "policy file is empty — a policy must be a TOML document with a schema row (no grants ride an empty file)"
    )]
    NotATable,
    /// A key was where a string was required.
    #[error("at {path}: expected a TOML string, found {found}")]
    ExpectedString {
        /// Where the value sat (dotted path).
        path: String,
        /// How the value was malformed.
        found: String,
    },
    /// A key was where a table/array was required.
    #[error("at {path}: expected {expected}, found {found}")]
    WrongKind {
        /// Where the value sat (dotted path).
        path: String,
        /// What the grammar requires there.
        expected: &'static str,
        /// How the value was malformed.
        found: String,
    },
    /// The `schema` literal rejected (version skew is loud).
    #[error(
        "schema \"{found}\" is not this policy format (expected \"{expected}\") — refusing to parse"
    )]
    SchemaMismatch {
        /// The literal found.
        found: String,
        /// The accepted literal (constant).
        expected: String,
    },
    /// A capability the model does not declare.
    #[error(
        "at {path}: unknown capability \"{name}\" — the model declares exactly network:fetch, fs:scoped, env:read, time, ops:bridge"
    )]
    UnknownCapability {
        /// Where the row sat.
        path: String,
        /// The unknown name.
        name: String,
    },
    /// A grant literal outside the strict triple.
    #[error("at {path}: grant \"{found}\" is not one of allow|deny|ask")]
    BadGrant {
        /// Where the row sat.
        path: String,
        /// The literal found.
        found: String,
    },
    /// A table row without its `grant` field.
    #[error("at {path}: the table form requires a \"grant\" field (allow|deny|ask)")]
    MissingGrant {
        /// Where the row sat.
        path: String,
    },
    /// An op id outside the 17-op registry.
    #[error(
        "at {path}: op id \"{op}\" is not in the flows engine registry (allow-list: exactly the 17 registry ops)"
    )]
    BadOp {
        /// Where the row sat.
        path: String,
        /// The refused op id.
        op: String,
    },
    /// An op id that is in the registry but VALVED (not natively
    /// ported): rows for it are refused at parse time (recommendation
    /// D — no silent pre-authorisation of unported semantics; the row
    /// lands with the port and its sub-scope rows, not before).
    #[error(
        "at {path}: op id \"{op}\" is valved (not natively ported) — bridge rows for valved ops are refused until the port lands with its sub-scope rows"
    )]
    ValvedOp {
        /// Where the row sat.
        path: String,
        /// The refused op id.
        op: String,
    },
    /// A bridge sub-scope row that did not parse.
    #[error("at {path}: invalid bridge sub-scope row: {reason}")]
    BadBridgeScope {
        /// Where the row sat.
        path: String,
        /// The loud reason.
        reason: String,
    },
    /// A fs pattern rejected by the model's fail-closed grammar.
    #[error("at {path}: invalid fs scope pattern: {reason}")]
    BadFsPattern {
        /// Where the row sat.
        path: String,
        /// The model's reason (traversal, absolute, backslash, empty).
        reason: FsPatternError,
    },
    /// A url/method scope row that did not parse.
    #[error("at {path}: invalid fetch scope row: {reason}")]
    BadFetchScope {
        /// Where the row sat.
        path: String,
        /// The loud reason.
        reason: String,
    },
    /// An env key rejected by the name grammar.
    #[error("at {path}: invalid env key: {reason}")]
    BadEnvKey {
        /// Where the row sat.
        path: String,
        /// The loud reason ((key, why) tuple from the model grammar).
        reason: String,
    },
    /// An unknown KEY the grammar does not declare (fail closed at every
    /// level; the row names the level).
    #[error(
        "at {path}: unknown key \"{name}\" — this policy grammar declares its keys exhaustively"
    )]
    UnknownKey {
        /// Where the row sat.
        path: String,
        /// The unknown key.
        name: String,
    },
}

/// The dotted path prefix used in error locations (deterministic texts).
pub(crate) fn join(path: &str, segment: &str) -> String {
    if path.is_empty() {
        segment.to_string()
    } else {
        format!("{path}.{segment}")
    }
}

impl PolicyFile {
    /// Parse a policy document. Total function — never panics; the
    /// deterministic walk accepts only well-formed, granted-shaped rows
    /// and otherwise returns the FIRST failure in walk order.
    ///
    /// The parse entry is the DOCUMENT level (`toml::from_str` — table
    /// headers are the format's spine); an empty/whitespace-only file is
    /// its own loud rejection (`NotATable`: nothing is here, no grants
    /// ride nothing).
    ///
    /// # Errors
    /// [`PolicyParseError`] — the typed, loud rejection vocabulary.
    pub fn parse(text: &str) -> Result<Self, PolicyParseError> {
        if text.trim().is_empty() {
            // An empty file holds no grants — and is not a table (loud,
            // its own class: there is nothing here at all).
            return Err(PolicyParseError::NotATable);
        }
        // The DOCUMENT deserializer (headers + rows); a bare value or any
        // other non-document input is a loud Syntax rejection.
        let document = toml::from_str::<Toml>(text).map_err(|error| PolicyParseError::Syntax {
            message: error.message().to_string(),
        })?;
        let table = match document.as_table() {
            Some(table) => table,
            // Defense-in-depth: the document deserializer always yields a
            // table root, so this arm is unreachable unless the toml crate's
            // entry ever widens — LOUD if it does (a bare value is not a
            // policy: fail closed, never walk a non-table).
            None => return Err(PolicyParseError::NotATable),
        };
        // Top-level keys: exactly {schema, defaults, extension}.
        const TOP_LEVEL_KEYS: [&str; 3] = ["schema", "defaults", "extension"];
        for (name, _) in table {
            if !TOP_LEVEL_KEYS.contains(&name.as_str()) {
                return Err(PolicyParseError::UnknownKey {
                    path: String::new(),
                    name: name.clone(),
                });
            }
        }
        let schema = table
            .get("schema")
            .ok_or(PolicyParseError::SchemaMismatch {
                found: String::from("<missing>"),
                expected: POLICY_SCHEMA.to_string(),
            })?;
        let schema = schema
            .as_str()
            .ok_or_else(|| PolicyParseError::ExpectedString {
                path: "schema".to_string(),
                found: descriptor(schema),
            })?
            .to_string();
        if schema != POLICY_SCHEMA {
            return Err(PolicyParseError::SchemaMismatch {
                found: schema,
                expected: POLICY_SCHEMA.to_string(),
            });
        }

        let defaults = match table.get("defaults") {
            None => None,
            Some(value) => {
                let row = Self::parse_extension_row("defaults", value)?;
                Some(row)
            }
        };

        let mut extensions = BTreeMap::new();
        if let Some(extensions_table) = table.get("extension") {
            let extensions_table =
                extensions_table
                    .as_table()
                    .ok_or_else(|| PolicyParseError::WrongKind {
                        path: "extension".to_string(),
                        expected: "a table of extension rows",
                        found: descriptor(extensions_table),
                    })?;
            for (name, value) in extensions_table {
                let row = Self::parse_extension_row(&join("extension", name), value)?;
                extensions.insert(name.clone(), row);
            }
        }

        Ok(Self {
            defaults,
            extensions,
        })
    }

    /// One extension-row (or defaults-row) grammar:
    /// `{ capabilities = { "<capability>" = <grant row> } }` — and nothing
    /// else (unknown keys fail loud).
    fn parse_extension_row(path: &str, value: &Toml) -> Result<ExtensionRow, PolicyParseError> {
        let table = value
            .as_table()
            .ok_or_else(|| PolicyParseError::WrongKind {
                path: path.to_string(),
                expected: "a table",
                found: descriptor(value),
            })?;
        const ROW_KEYS: [&str; 1] = ["capabilities"];
        for (name, _) in table {
            if !ROW_KEYS.contains(&name.as_str()) {
                return Err(PolicyParseError::UnknownKey {
                    path: path.to_string(),
                    name: name.clone(),
                });
            }
        }
        let mut row = ExtensionRow::default();
        if let Some(capabilities) = table.get("capabilities") {
            let capabilities =
                capabilities
                    .as_table()
                    .ok_or_else(|| PolicyParseError::WrongKind {
                        path: join(path, "capabilities"),
                        expected: "a table of capability rows",
                        found: descriptor(capabilities),
                    })?;
            for (name, value) in capabilities {
                let capability = Capability::from_doctrine_name(name).ok_or_else(|| {
                    PolicyParseError::UnknownCapability {
                        path: join(path, "capabilities"),
                        name: name.clone(),
                    }
                })?;
                let parsed = Self::parse_capability_row(
                    &join(&join(path, "capabilities"), name),
                    capability,
                    value,
                )?;
                row.capabilities.insert(capability, parsed);
            }
        }
        Ok(row)
    }

    /// One capability row: a bare `"allow"|"deny"|"ask"` string, or a table
    /// `{ grant = <literal>, <refinement fields…> }`.
    fn parse_capability_row(
        path: &str,
        capability: Capability,
        value: &Toml,
    ) -> Result<CapabilityRow, PolicyParseError> {
        if let Some(literal) = value.as_str() {
            let grant = GrantState::parse(literal).ok_or_else(|| PolicyParseError::BadGrant {
                path: path.to_string(),
                found: literal.to_string(),
            })?;
            // A bare grant with NO refinement: for the scoped capabilities
            // a refinement is expected in the policy (the model still
            // fail-closes empty rows at check time; the acceptance here is
            // loud-by-contract: the row means "allow the namespace").
            return Ok(CapabilityRow {
                grant,
                refinement: None,
            });
        }
        let table = value
            .as_table()
            .ok_or_else(|| PolicyParseError::WrongKind {
                path: path.to_string(),
                expected: "a grant literal or a table",
                found: descriptor(value),
            })?;
        let grant_literal = table.get("grant").ok_or(PolicyParseError::MissingGrant {
            path: path.to_string(),
        })?;
        let grant_literal =
            grant_literal
                .as_str()
                .ok_or_else(|| PolicyParseError::ExpectedString {
                    path: join(path, "grant"),
                    found: descriptor(grant_literal),
                })?;
        let grant = GrantState::parse(grant_literal).ok_or_else(|| PolicyParseError::BadGrant {
            path: join(path, "grant"),
            found: grant_literal.to_string(),
        })?;
        let refinement = Self::parse_refinement(path, capability, table)?;
        Ok(CapabilityRow { grant, refinement })
    }

    /// The refinement half of a table row (typed per capability; unknown
    /// keys fail loud BEFORE any refinement value is validated).
    fn parse_refinement(
        path: &str,
        capability: Capability,
        table: &toml::Table,
    ) -> Result<Option<Refinement>, PolicyParseError> {
        match capability {
            Capability::NetworkFetch => {
                const KEYS: [&str; 3] = ["grant", "fetch-urls", "fetch-methods"];
                for (name, _) in table {
                    if !KEYS.contains(&name.as_str()) {
                        return Err(PolicyParseError::UnknownKey {
                            path: path.to_string(),
                            name: name.clone(),
                        });
                    }
                }
                let urls = match table.get("fetch-urls") {
                    None => Vec::new(),
                    Some(value) => Self::parse_url_rows(path, value)?,
                };
                let methods = match table.get("fetch-methods") {
                    None => Vec::new(),
                    Some(value) => Self::parse_method_rows(path, value)?,
                };
                if urls.is_empty() && methods.is_empty() {
                    return Ok(None);
                }
                Ok(Some(Refinement::Fetch { urls, methods }))
            }
            Capability::FsScoped => {
                const KEYS: [&str; 3] = ["grant", "paths", "write"];
                for (name, _) in table {
                    if !KEYS.contains(&name.as_str()) {
                        return Err(PolicyParseError::UnknownKey {
                            path: path.to_string(),
                            name: name.clone(),
                        });
                    }
                }
                let mut paths = Vec::new();
                if let Some(value) = table.get("paths") {
                    let rows = value
                        .as_array()
                        .ok_or_else(|| PolicyParseError::WrongKind {
                            path: join(path, "paths"),
                            expected: "an array of path patterns",
                            found: descriptor(value),
                        })?;
                    for (index, row) in rows.iter().enumerate() {
                        let pattern =
                            row.as_str()
                                .ok_or_else(|| PolicyParseError::ExpectedString {
                                    path: format!("{}[{}]", join(path, "paths"), index),
                                    found: descriptor(row),
                                })?;
                        let parsed = FsCapPattern::parse(pattern).map_err(|reason| {
                            PolicyParseError::BadFsPattern {
                                path: format!("{}[{}]", join(path, "paths"), index),
                                reason,
                            }
                        })?;
                        paths.push(parsed);
                    }
                }
                let write = match table.get("write") {
                    None => false,
                    Some(value) => match value.as_bool() {
                        Some(flag) => flag,
                        None => {
                            return Err(PolicyParseError::WrongKind {
                                path: join(path, "write"),
                                expected: "a boolean",
                                found: descriptor(value),
                            });
                        }
                    },
                };
                if paths.is_empty() && !write {
                    return Ok(None);
                }
                Ok(Some(Refinement::Fs { paths, write }))
            }
            Capability::EnvRead => {
                const KEYS: [&str; 2] = ["grant", "keys"];
                for (name, _) in table {
                    if !KEYS.contains(&name.as_str()) {
                        return Err(PolicyParseError::UnknownKey {
                            path: path.to_string(),
                            name: name.clone(),
                        });
                    }
                }
                let mut keys = BTreeSet::new();
                if let Some(value) = table.get("keys") {
                    let rows = value
                        .as_array()
                        .ok_or_else(|| PolicyParseError::WrongKind {
                            path: join(path, "keys"),
                            expected: "an array of env keys",
                            found: descriptor(value),
                        })?;
                    for (index, row) in rows.iter().enumerate() {
                        let key = row
                            .as_str()
                            .ok_or_else(|| PolicyParseError::ExpectedString {
                                path: format!("{}[{}]", join(path, "keys"), index),
                                found: descriptor(row),
                            })?;
                        validate_env_key(key).map_err(|(bad, why)| {
                            PolicyParseError::BadEnvKey {
                                path: format!("{}[{}]", join(path, "keys"), index),
                                reason: format!("{bad:?}: {why}"),
                            }
                        })?;
                        keys.insert(key.to_string());
                    }
                }
                if keys.is_empty() {
                    return Ok(None);
                }
                Ok(Some(Refinement::Env { keys }))
            }
            Capability::Time => {
                const KEYS: [&str; 1] = ["grant"];
                for (name, _) in table {
                    if !KEYS.contains(&name.as_str()) {
                        return Err(PolicyParseError::UnknownKey {
                            path: path.to_string(),
                            name: name.clone(),
                        });
                    }
                }
                Ok(None)
            }
            Capability::OpsBridge => {
                // Additive sub-scope keys under ext-host.policy.v1
                // (recommendation D): the op rows are reachability;
                // effect bounds ride these rows, empty = deny.
                const KEYS: [&str; 10] = [
                    "grant",
                    "ops",
                    "mail-recipients",
                    "mail-templates",
                    "mail-from-names",
                    "mail-reply-to",
                    "mail-rate-max",
                    "mail-rate-window-secs",
                    "trigger-flows",
                    "notification-recipients",
                ];
                const KEYS2: [&str; 1] = ["notification-permissions"];
                for (name, _) in table {
                    if !KEYS.contains(&name.as_str()) && !KEYS2.contains(&name.as_str()) {
                        return Err(PolicyParseError::UnknownKey {
                            path: path.to_string(),
                            name: name.clone(),
                        });
                    }
                }
                let mut ops = BTreeSet::new();
                if let Some(value) = table.get("ops") {
                    let rows = value
                        .as_array()
                        .ok_or_else(|| PolicyParseError::WrongKind {
                            path: join(path, "ops"),
                            expected: "an array of registry op ids",
                            found: descriptor(value),
                        })?;
                    for (index, row) in rows.iter().enumerate() {
                        let op = row
                            .as_str()
                            .ok_or_else(|| PolicyParseError::ExpectedString {
                                path: format!("{}[{}]", join(path, "ops"), index),
                                found: descriptor(row),
                            })?;
                        if !FLOW_OP_IDS.contains(&op) {
                            return Err(PolicyParseError::BadOp {
                                path: format!("{}[{}]", join(path, "ops"), index),
                                op: op.to_string(),
                            });
                        }
                        if directus_flows::ops::VALVED_OPERATION_TYPES.contains(&op) {
                            return Err(PolicyParseError::ValvedOp {
                                path: format!("{}[{}]", join(path, "ops"), index),
                                op: op.to_string(),
                            });
                        }
                        ops.insert(op.to_string());
                    }
                }
                let subscopes = Self::parse_bridge_subscopes(path, table)?;
                if ops.is_empty() && subscopes.is_empty() {
                    return Ok(None);
                }
                Ok(Some(Refinement::Bridge { ops, subscopes }))
            }
        }
    }

    /// The `ops:bridge` effect sub-scope rows (recommendation D):
    /// recipient/template/from-name/reply-to/rate/trigger/notification
    /// bounds. Every row validates loud; rate rows are both-or-neither
    /// and positive.
    fn parse_bridge_subscopes(
        path: &str,
        table: &toml::Table,
    ) -> Result<BridgeSubScopes, PolicyParseError> {
        let string_rows = |key: &str| -> Result<Vec<String>, PolicyParseError> {
            let Some(value) = table.get(key) else {
                return Ok(Vec::new());
            };
            let rows = value
                .as_array()
                .ok_or_else(|| PolicyParseError::WrongKind {
                    path: join(path, key),
                    expected: "an array of strings",
                    found: descriptor(value),
                })?;
            let mut out = Vec::with_capacity(rows.len());
            for (index, row) in rows.iter().enumerate() {
                let text = row
                    .as_str()
                    .ok_or_else(|| PolicyParseError::ExpectedString {
                        path: format!("{}[{}]", join(path, key), index),
                        found: descriptor(row),
                    })?;
                if text.trim().is_empty() {
                    return Err(PolicyParseError::BadBridgeScope {
                        path: format!("{}[{}]", join(path, key), index),
                        reason: "empty row".to_string(),
                    });
                }
                out.push(text.to_string());
            }
            Ok(out)
        };
        let recipient_rows = |key: &str| -> Result<Vec<String>, PolicyParseError> {
            let rows = string_rows(key)?;
            for (index, row) in rows.iter().enumerate() {
                if !row.contains('@') {
                    return Err(PolicyParseError::BadBridgeScope {
                        path: format!("{}[{}]", join(path, key), index),
                        reason: format!(
                            "recipient pattern {row:?} carries no '@' (address-shaped patterns only)"
                        ),
                    });
                }
            }
            Ok(rows)
        };
        let mail_rate = match (
            table.get("mail-rate-max"),
            table.get("mail-rate-window-secs"),
        ) {
            (None, None) => None,
            (Some(max), Some(window)) => {
                let positive = |value: &Toml, key: &str| -> Result<u64, PolicyParseError> {
                    match value.as_integer() {
                        Some(n) if n >= 1 => Ok(n as u64),
                        _ => Err(PolicyParseError::BadBridgeScope {
                            path: join(path, key),
                            reason: "must be a positive integer".to_string(),
                        }),
                    }
                };
                Some(MailRate {
                    max_sends: u32::try_from(positive(max, "mail-rate-max")?).map_err(|_| {
                        PolicyParseError::BadBridgeScope {
                            path: join(path, "mail-rate-max"),
                            reason: "out of range".to_string(),
                        }
                    })?,
                    window_secs: positive(window, "mail-rate-window-secs")?,
                })
            }
            _ => {
                return Err(PolicyParseError::BadBridgeScope {
                    path: path.to_string(),
                    reason:
                        "mail rate rows are both-or-neither (mail-rate-max + mail-rate-window-secs)"
                            .to_string(),
                });
            }
        };
        Ok(BridgeSubScopes {
            mail_recipients: recipient_rows("mail-recipients")?,
            mail_templates: string_rows("mail-templates")?.into_iter().collect(),
            mail_from_names: string_rows("mail-from-names")?.into_iter().collect(),
            mail_reply_to: recipient_rows("mail-reply-to")?,
            mail_rate,
            trigger_flows: string_rows("trigger-flows")?.into_iter().collect(),
            notification_recipients: string_rows("notification-recipients")?,
            notification_permissions: string_rows("notification-permissions")?
                .into_iter()
                .collect(),
            ..BridgeSubScopes::default()
        })
    }

    /// fetch-urls rows: non-empty pattern strings (the W1 url-scope
    /// language); the parse gate rejects empties loudly.
    fn parse_url_rows(path: &str, value: &Toml) -> Result<Vec<UrlScope>, PolicyParseError> {
        let rows = value
            .as_array()
            .ok_or_else(|| PolicyParseError::WrongKind {
                path: join(path, "fetch-urls"),
                expected: "an array of url scope patterns",
                found: descriptor(value),
            })?;
        let mut urls = Vec::with_capacity(rows.len());
        for (index, row) in rows.iter().enumerate() {
            let pattern = row
                .as_str()
                .ok_or_else(|| PolicyParseError::ExpectedString {
                    path: format!("{}[{}]", join(path, "fetch-urls"), index),
                    found: descriptor(row),
                })?;
            if pattern.is_empty() {
                return Err(PolicyParseError::BadFetchScope {
                    path: format!("{}[{}]", join(path, "fetch-urls"), index),
                    reason: "empty url pattern".to_string(),
                });
            }
            urls.push(UrlScope::new(pattern));
        }
        Ok(urls)
    }

    /// fetch-methods rows: the five wire spellings, case-insensitive (the
    /// W1 grammar); anything else is loud.
    fn parse_method_rows(path: &str, value: &Toml) -> Result<Vec<RequestMethod>, PolicyParseError> {
        let rows = value
            .as_array()
            .ok_or_else(|| PolicyParseError::WrongKind {
                path: join(path, "fetch-methods"),
                expected: "an array of methods (GET|POST|PATCH|PUT|DELETE)",
                found: descriptor(value),
            })?;
        let mut methods = Vec::with_capacity(rows.len());
        for (index, row) in rows.iter().enumerate() {
            let literal = row
                .as_str()
                .ok_or_else(|| PolicyParseError::ExpectedString {
                    path: format!("{}[{}]", join(path, "fetch-methods"), index),
                    found: descriptor(row),
                })?;
            let method =
                RequestMethod::parse(literal).ok_or_else(|| PolicyParseError::BadFetchScope {
                    path: format!("{}[{}]", join(path, "fetch-methods"), index),
                    reason: format!("method {literal:?} is not one of GET|POST|PATCH|PUT|DELETE"),
                })?;
            methods.push(method);
        }
        Ok(methods)
    }

    /// The CapabilitySet an extension receives: defaults under, extension
    /// rows over (`extension` wins per capability; an unknown extension —
    /// `None`-named call or a name not in the file — gets the defaults
    /// view, and with no defaults the deny-all set: NEVER a default grant).
    pub fn capability_set(&self, extension: Option<&str>) -> CapabilitySet {
        let defaults = if let Some(defaults) = &self.defaults {
            Self::apply_row(CapabilitySet::builder(), defaults)
        } else {
            CapabilitySet::builder()
        };
        let builder = if let Some(name) = extension {
            match self.extensions.get(name) {
                Some(row) => Self::apply_row(defaults, row),
                None => defaults,
            }
        } else {
            defaults
        };
        builder.build()
    }

    /// Apply one row's grants onto the builder (overlay semantics; the
    /// builder's methods are consuming — one row, one chain, returned).
    fn apply_row(mut builder: CapabilitySetBuilder, row: &ExtensionRow) -> CapabilitySetBuilder {
        for (capability, capability_row) in &row.capabilities {
            builder = builder.grant(*capability, capability_row.grant);
            match &capability_row.refinement {
                // Overlay ruling (recommendation D, sub-ruling 2): a
                // named row WINS per capability — a bare row CLEARS
                // the defaults refinement instead of inheriting it.
                None => {
                    builder = builder.clear_refinement(*capability);
                }
                Some(Refinement::Fetch { urls, methods }) => {
                    builder = builder.fetch_refinement(urls.to_vec(), methods.to_vec());
                }
                Some(Refinement::Fs { paths, write }) => {
                    builder = builder.fs_refinement(paths.clone(), *write);
                }
                Some(Refinement::Env { keys }) => {
                    builder = builder.env_refinement(keys.clone());
                }
                Some(Refinement::Bridge { ops, subscopes }) => {
                    builder = builder
                        .bridge_refinement(ops.clone())
                        .bridge_subscopes(subscopes.clone());
                }
            }
        }
        builder
    }
}

/// How a value was malformed (deterministic descriptor for error texts).
fn descriptor(value: &Toml) -> String {
    match value {
        Toml::String(_) => "a string".to_string(),
        Toml::Integer(_) => "an integer".to_string(),
        Toml::Float(_) => "a float".to_string(),
        Toml::Boolean(_) => "a boolean".to_string(),
        Toml::Datetime(_) => "a datetime".to_string(),
        Toml::Array(_) => "an array".to_string(),
        Toml::Table(_) => "a table".to_string(),
    }
}

impl fmt::Display for PolicyFile {
    /// A deterministic summary (diagnostics/tests; the parse is the
    /// authority, this is the operator-facing echo).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let defaults = if self.defaults.is_some() { 1 } else { 0 };
        write!(
            f,
            "ext-host policy: schema \"{POLICY_SCHEMA}\", {defaults} defaults row, {} extension rows",
            self.extensions.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::CapabilityRefusal;

    /// The spec document's example (kept in sync with POLICY_SPEC.md — the
    /// spec file itself is include_str!'d by tests/policy_parse.rs).
    #[test]
    fn the_spec_example_parses() {
        let policy = PolicyFile::parse(
            r#"
schema = "ext-host.policy.v1"

[defaults.capabilities]
"time" = "ask"

[extension.acme-hook.capabilities]
"network:fetch" = { grant = "allow", fetch-urls = ["https://acme.example/**"], fetch-methods = ["GET", "POST"] }
"fs:scoped" = { grant = "allow", paths = ["acme/data/**"], write = true }
"env:read" = { grant = "allow", keys = ["LOG_LEVEL", "TRACE_ID"] }
"time" = "allow"
"ops:bridge" = { grant = "allow", ops = ["log", "transform"] }
"#,
        )
        .expect("the spec example parses");
        assert_eq!(policy.extensions.len(), 1);
        let set = policy.capability_set(Some("acme-hook"));
        assert!(set.check_bridge_op("log").is_ok());
        assert!(set.check_bridge_op("mail").is_err(), "not bridged");
        assert!(set.check_env_key("LOG_LEVEL").is_ok());
        assert!(set.check_fs_read("acme/data/a.txt").is_ok());
        assert!(
            set.check_fs_write("acme/data/out.csv").is_ok(),
            "write granted"
        );
        assert!(set.check_fs_write("other/x").is_err());
        assert!(
            set.check_network_fetch("https://acme.example/x", RequestMethod::Get)
                .is_ok()
        );
        assert!(
            set.check_network_fetch("https://acme.example/x", RequestMethod::Delete)
                .is_err()
        );
        // defaults under: the extension does not override... it grants; the
        // DEFAULTS-only view (unknown extension) sees the defaults row.
        let unknown = policy.capability_set(Some("ghost-ext"));
        assert!(
            unknown.check_time().is_err(),
            "ask with no prompter is refused (fail closed)"
        );
    }

    #[test]
    fn defaults_overlay_under_extension_rows() {
        // Defaults allow time; acme denies it; ghost sees the defaults row.
        let policy = PolicyFile::parse(
            r#"
schema = "ext-host.policy.v1"
[defaults.capabilities]
"time" = "allow"
[extension.acme.capabilities]
"time" = "deny"
"#,
        )
        .expect("parses");
        assert!(
            matches!(
                policy.capability_set(Some("acme")).check_time(),
                Err(CapabilityRefusal::Denied {
                    why: "denied by policy row",
                    ..
                })
            ),
            "the extension row WINS over the defaults row"
        );
        assert!(
            policy.capability_set(Some("ghost")).check_time().is_ok(),
            "an unknown extension falls through to the defaults profile"
        );

        // Defaults deny by omission; the extension row grants.
        let policy = PolicyFile::parse(
            r#"
schema = "ext-host.policy.v1"
[extension.acme.capabilities]
"fs:scoped" = { grant = "allow", paths = ["acme/**"] }
"#,
        )
        .expect("parses");
        let set = policy.capability_set(Some("acme"));
        assert!(set.check_fs_read("acme/a.txt").is_ok());
        assert!(
            set.check_fs_read("other/a.txt").is_err(),
            "fs rows name only acme/** — everything else stays refused"
        );
    }

    #[test]
    fn schema_literal_is_strict() {
        // Missing.
        assert!(matches!(
            PolicyFile::parse("[extension.acme.capabilities]\n\"time\" = \"allow\""),
            Err(PolicyParseError::SchemaMismatch { .. })
        ));
        // Wrong literal.
        assert!(matches!(
            PolicyFile::parse("schema = \"ext-host.policy.v2\""),
            Err(PolicyParseError::SchemaMismatch { .. })
        ));
        // Wrong type.
        assert!(matches!(
            PolicyFile::parse("schema = 3"),
            Err(PolicyParseError::ExpectedString { .. })
        ));
    }

    #[test]
    fn unknown_keys_fail_at_every_level() {
        // Top level.
        assert!(
            matches!(
                PolicyFile::parse("schema = \"ext-host.policy.v1\"\nsneaky = true"),
                Err(PolicyParseError::UnknownKey { name, .. }) if name == "sneaky"
            ),
            "top level"
        );
        // Extension row level.
        assert!(
            PolicyFile::parse("schema = \"ext-host.policy.v1\"\n[extension.acme]\nsneaky = 1",)
                .is_err(),
            "extension row level"
        );
        // Capability row level (table form).
        assert!(
            matches!(
                PolicyFile::parse(
                    "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"time\" = { grant = \"allow\", sneak = 1 }",
                ),
                Err(PolicyParseError::UnknownKey { name, .. }) if name == "sneak"
            ),
            "capability row level"
        );
    }

    #[test]
    fn unknown_capabilities_fail_loud() {
        assert!(
            matches!(
                PolicyFile::parse(
                    "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"fs\" = \"allow\"",
                ),
                Err(PolicyParseError::UnknownCapability { name, .. }) if name == "fs"
            ),
            "fs is NOT a capability; the doctrine name is fs:scoped"
        );
    }

    #[test]
    fn grant_literals_are_strict() {
        for bad in ["Allow", "DENY", "allow ", "allow-all", ""] {
            assert!(
                matches!(
                    PolicyFile::parse(&format!(
                        "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"time\" = {bad:?}",
                    )),
                    Err(PolicyParseError::BadGrant { .. })
                ),
                "{bad:?} must fail"
            );
        }
        // Table form without grant.
        assert!(
            matches!(
                PolicyFile::parse(
                    "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"time\" = {}",
                ),
                Err(PolicyParseError::MissingGrant { .. })
            ),
            "table form requires grant"
        );
        // Table form with a wrong grant literal.
        assert!(
            matches!(
                PolicyFile::parse(
                    "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"time\" = { grant = \"maybe\" }",
                ),
                Err(PolicyParseError::BadGrant { .. })
            ),
            "table form requires grant"
        );
    }

    #[test]
    fn ops_rows_must_be_in_the_registry() {
        assert!(
            matches!(
                PolicyFile::parse(
                    "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"ops:bridge\" = { grant = \"allow\", ops = [\"made-up\"] }",
                ),
                Err(PolicyParseError::BadOp { op, .. }) if op == "made-up"
            ),
            "the parser enforces the 17-op registry"
        );
        // The ported ops parse; valved rows refuse at parse time
        // (recommendation D — no silent pre-authorisation).
        let ported: Vec<String> = FLOW_OP_IDS
            .iter()
            .filter(|op| !directus_flows::ops::VALVED_OPERATION_TYPES.contains(op))
            .map(|op| format!("{op:?}"))
            .collect();
        let document = format!(
            "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"ops:bridge\" = {{ grant = \"allow\", ops = [{}] }}",
            ported.join(", ")
        );
        assert!(PolicyFile::parse(&document).is_ok(), "the ported ops parse");
        for valved in directus_flows::ops::VALVED_OPERATION_TYPES {
            assert!(
                matches!(
                    PolicyFile::parse(&format!(
                        "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"ops:bridge\" = {{ grant = \"allow\", ops = [{valved:?}] }}",
                    )),
                    Err(PolicyParseError::ValvedOp { op, .. }) if op == valved
                ),
                "valved {valved} refused at parse"
            );
        }
    }

    #[test]
    fn fs_pattern_rows_revalidate_through_the_model() {
        assert!(
            matches!(
                PolicyFile::parse(
                    "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"fs:scoped\" = { grant = \"allow\", paths = [\"a/../b\"] }",
                ),
                Err(PolicyParseError::BadFsPattern { reason, .. }) if reason == FsPatternError::Traversal { pattern: "a/../b".to_string() },
            ),
            "traversal refused at parse time"
        );
        assert!(
            matches!(
                PolicyFile::parse(
                    "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"fs:scoped\" = { grant = \"allow\", paths = [\"/etc/passwd\"] }",
                ),
                Err(PolicyParseError::BadFsPattern { reason, .. }) if reason == FsPatternError::Absolute
            ),
            "absolute paths refused"
        );
    }

    #[test]
    fn env_key_rows_revalidate_through_the_model() {
        assert!(
            matches!(
                PolicyFile::parse(
                    "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"env:read\" = { grant = \"allow\", keys = [\"BAD KEY\"] }",
                ),
                Err(PolicyParseError::BadEnvKey { path, reason }) if path.contains("[0]") && reason.contains("whitespace")
            ),
            "the env grammar is the model's"
        );
    }

    #[test]
    fn fetch_scope_rows_revalidate_through_the_model() {
        assert!(
            matches!(
                PolicyFile::parse(
                    "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"network:fetch\" = { grant = \"allow\", fetch-methods = [\"TRACE\"] }",
                ),
                Err(PolicyParseError::BadFetchScope { reason, .. }) if reason.contains("TRACE")
            ),
            "the fork's five-method set only"
        );
        assert!(
            matches!(
                PolicyFile::parse(
                    "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"network:fetch\" = { grant = \"allow\", fetch-urls = [\"\"] }",
                ),
                Err(PolicyParseError::BadFetchScope { reason, .. }) if reason.contains("empty")
            ),
            "empty url patterns refused"
        );
    }

    #[test]
    fn deterministic_parse_is_idempotent() {
        let document = "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"time\" = \"allow\"\n\"ops:bridge\" = { grant = \"deny\", ops = [\"log\"] }";
        let first = PolicyFile::parse(document).expect("parses");
        let second = PolicyFile::parse(document).expect("parses");
        assert_eq!(first, second, "identical input, identical output");
        // And re-serializing the same doc parses identically (key order
        // does not matter to the walk).
        let reordered = "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"ops:bridge\" = { grant = \"deny\", ops = [\"log\"] }\n\"time\" = \"allow\"";
        assert_eq!(
            PolicyFile::parse(reordered),
            Ok(first),
            "capability-row order is not semantic"
        );
    }

    #[test]
    fn deny_rows_are_explicitly_representable() {
        // A deny row in table form (no refinement fields for time) parses;
        // the refusal then distinguishes the explicit row from absence.
        let policy = PolicyFile::parse(
            "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"time\" = { grant = \"deny\" }",
        )
        .expect("deny rows parse in table form too");
        let row = &policy
            .extensions
            .get("acme")
            .expect("row")
            .capabilities
            .get(&Capability::Time)
            .expect("row");
        assert_eq!(row.grant, GrantState::Deny);
    }

    #[test]
    fn time_takes_no_refinement_keys() {
        assert!(
            matches!(
                PolicyFile::parse(
                    "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"time\" = { grant = \"allow\", ops = [\"log\"] }",
                ),
                Err(PolicyParseError::UnknownKey { name, .. }) if name == "ops"
            ),
            "time is state-only"
        );
    }

    #[test]
    fn empty_and_bare_documents_fail_closed() {
        assert!(
            matches!(PolicyFile::parse(""), Err(PolicyParseError::NotATable)),
            "an empty file holds no grants"
        );
        assert!(
            matches!(
                PolicyFile::parse("   \n   "),
                Err(PolicyParseError::NotATable)
            ),
            "whitespace-only files hold no grants"
        );
        assert!(
            matches!(
                PolicyFile::parse("42"),
                Err(PolicyParseError::Syntax { .. })
            ),
            "a bare value is not a TOML document (loud)"
        );
        assert!(
            matches!(
                PolicyFile::parse("[]"),
                Err(PolicyParseError::Syntax { .. })
            ),
            "array documents fail"
        );
    }

    #[test]
    fn unknown_extensions_get_the_defaults_view_never_grants() {
        let policy = PolicyFile::parse(
            "schema = \"ext-host.policy.v1\"\n[extension.acme.capabilities]\n\"time\" = \"allow\"",
        )
        .expect("parses");
        let ghost = policy.capability_set(Some("ghost"));
        assert!(
            ghost.check_time().is_err(),
            "no rows, no grants (default-DENY)"
        );
        assert!(
            PolicyFile::default()
                .capability_set(Some("ghost"))
                .check_time()
                .is_err(),
            "an empty policy denies everything"
        );
    }
}
