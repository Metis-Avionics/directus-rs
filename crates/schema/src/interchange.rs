//! Hypergraph interchange emitter — `mitred.interchange.v1`.
//!
//! The engine side of the program's Hypergraph data-movement domain row:
//! the schema registry emits a hypergraph interchange that mitred's
//! fail-closed consumers (e.g. `mitred report attack-surface`, the
//! mitred-graph tiers) re-validate on ingest. The contract is defined and
//! machine-checked mitred-side (`mitred-matchgorithm/src/interchange.rs`,
//! fixture `fixtures/interchange/v1.json`); this module is the emitter
//! half. Producers validate, consumers reject.
//!
//! ## The mapping (registry → interchange)
//!
//! - **Nodes**: `collection` for every resolved collection, `field` for
//!   every non-alias field (registry-resolved alias types — `o2m`, `m2o`,
//!   `group`, … — are represented by their relation node instead), and
//!   `relation` for every schema-relation row. `policy`, `permission`
//!   and `agent` nodes ride in from [`GovernanceMetadata`] (the policy/
//!   permission/agent metadata available to the schema registry's owners).
//!   Id scheme (the contract's): `col:<name>`, `fld:<collection>.<field>`,
//!   `rel:<collection>-<field>`, `pol:<policy-id>`, `perm:<permission-id>`,
//!   `agent:<agent-id>`; labels derive from those ids (policy:
//!   `"<id> role policy"`, permission: `"<collection> <action> by <policy>"`
//!   — the shapes the contract fixture fixes).
//! - **Edges** (each carries its two terminals, `from`/`to`): `fan-out`
//!   collection → its field + relation nodes; `fan-in` relation →
//!   referenced collection; `policy-coverage` permission → policy and
//!   policy → governed collection. Multi-terminal hyperedges (junction
//!   tables, o2m fan-outs, policy bindings) are the pairwise edges the
//!   registry resolves — a junction contributes one relation node per
//!   side, each fanning in to its target collection.
//! - **tactics/cwes**: exposure-affinity metadata the mapping consumes.
//!   The schema registry has no exposure analysis yet, so these arrive
//!   through [`GovernanceMetadata::surface_tags`] keyed by node id and are
//!   carried through verbatim (format-checked); everything else emits
//!   empty arrays. Recorded in the report as the mitred-side contract gap:
//!   the registry cannot self-rate surfaces yet.
//!
//! ## Governance (the no-secrets rule)
//!
//! The interchange carries **structure and ids only**. Policy content
//! beyond ids/labels derived from them, permission filter JSON, user
//! values, and any secret-bearing material that lives in the
//! `SchemaOverview` `meta`/`schema` maps never serialize: the emitter's
//! input vocabulary ([`PolicyNode`]/[`PermissionNode`]/[`AgentNode`]) has
//! no value-bearing fields, and the emitted envelope is pinned to the
//! contract's key set (enforced by `sensitive_schema_values_never_leave
//! _the_registry` via a key-envelope walk plus sentinel-absence on a
//! sensitive-shape snapshot).
//!
//! ## Determinism and fail-closed bounds
//!
//! [`emit_hypergraph`] is pure: ordering is canonical (collections in map
//! order, fields alphabetically, relations/policies/permissions/agents
//! sorted by their keys regardless of Vec arrival order; edges deduped and
//! sorted), so the same snapshot + `generated_by` yields byte-identical
//! JSON (golden test in `tests/interchange.rs`). Fan-in/fan-out are checked
//! against [`ContractLimits`] (mirroring mitred.toml
//! `[contracts.interchange]`: 12 in / 10 out) and an over-coupled graph
//! fails this run with a typed error rather than producing a document the
//! consumer would refuse — [`validate_hypergraph`] mirrors the contract
//! rules locally as the fast pre-check; the **authoritative gate** is the
//! flag-gated round trip through the built mitred binary
//! (`MITRED_VALIDATOR_BIN`, test `tests/interchange.rs`).

use crate::overview::{FieldType, SchemaOverview};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The contract discriminator every emitted document carries verbatim.
pub const INTERCHANGE_CONTRACT: &str = "mitred.interchange.v1";

/// The open-methodology license line the interchange carries (mirrors the
/// contract fixture; the mapping lineage is deliberately open).
pub const INTERCHANGE_LICENSE: &str = "MIT — see docs/MATCHGOITHM.md (open methodology)";

/// Node kinds of the interchange surface vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InterchangeNodeKind {
    /// A collection node (table-level interchange).
    Collection,
    /// A field node.
    Field,
    /// A relation node (m2o/o2m/m2m).
    Relation,
    /// A policy node.
    Policy,
    /// A permission node (per-action row).
    Permission,
    /// An agent node.
    Agent,
}

impl InterchangeNodeKind {
    /// The contract's kind string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Collection => "collection",
            Self::Field => "field",
            Self::Relation => "relation",
            Self::Policy => "policy",
            Self::Permission => "permission",
            Self::Agent => "agent",
        }
    }
}

/// Edge kinds of the interchange (each edge names both terminals). Order
/// defines the canonical edge sort (`fan-out`, `fan-in`,
/// `policy-coverage`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InterchangeEdgeKind {
    /// Collection → its field/relation children.
    FanOut,
    /// Relation → the collection it references.
    FanIn,
    /// Permission → policy, or policy → governed collection.
    PolicyCoverage,
}

impl InterchangeEdgeKind {
    /// The contract's kind string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FanOut => "fan-out",
            Self::FanIn => "fan-in",
            Self::PolicyCoverage => "policy-coverage",
        }
    }
}

/// One surface node of the emitted hypergraph (field order mirrors the
/// contract fixture's JSON key order).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InterchangeNode {
    /// Stable node id, e.g. `col:blog_posts`, `fld:users.password_hash`.
    pub id: String,
    /// The surface kind.
    pub kind: InterchangeNodeKind,
    /// Human label (id-derived, or caller-supplied for agents).
    pub label: String,
    /// Owning collection (field/relation nodes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Referenced collection (relation nodes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Governing policy (permission nodes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// Governed collection (permission nodes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection: Option<String>,
    /// Permission action (permission nodes): create/read/update/delete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// ATT&CK tactic ids this surface is rated open to (exposure input;
    /// registry-carried via surface tags).
    #[serde(default)]
    pub tactics: Vec<String>,
    /// CWE ids this surface's schema can embody (exposure input).
    #[serde(default)]
    pub cwes: Vec<String>,
}

/// One edge of the emitted hypergraph — `from`/`to` are its terminals.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InterchangeEdge {
    /// Source node id (must exist).
    pub from: String,
    /// Target node id (must exist).
    pub to: String,
    /// The edge kind.
    pub kind: InterchangeEdgeKind,
}

/// The emitted interchange document (field order mirrors the contract
/// fixture's JSON key order; serde defaults mirror the mitred parser's
/// tolerance).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InterchangeDocument {
    /// Contract discriminator — always [`INTERCHANGE_CONTRACT`].
    pub contract: String,
    /// Who generated the graph (run identity; part of the document).
    #[serde(default)]
    pub generated_by: String,
    /// Open-methodology license line ([`INTERCHANGE_LICENSE`]).
    #[serde(default)]
    pub license: String,
    /// Surface + support nodes, canonical order.
    #[serde(default)]
    pub nodes: Vec<InterchangeNode>,
    /// Edges, canonical order.
    #[serde(default)]
    pub edges: Vec<InterchangeEdge>,
}

/// Fan bounds mirroring mitred.toml `[contracts.interchange]` (defaults
/// share the mitred `[gates]` blast-radius/coupling bounds the validator
/// enforces).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractLimits {
    /// Highest acceptable fan-in on any node.
    pub max_fan_in: u32,
    /// Highest acceptable fan-out on any node.
    pub max_fan_out: u32,
}

impl Default for ContractLimits {
    fn default() -> Self {
        Self {
            max_fan_in: 12,
            max_fan_out: 10,
        }
    }
}

/// One policy from the governance metadata. Id-only by design: policy
/// content (ip_access, descriptions, flags) never rides the interchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyNode {
    /// The policy id (becomes `pol:<id>`).
    pub id: String,
}

/// One permission row from the governance metadata — ids and the action
/// verb only; filter/field JSON stays out of the interchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionNode {
    /// The permission id (becomes `perm:<id>`).
    pub id: String,
    /// Governing policy id (must resolve to a policy).
    pub policy: String,
    /// Governed collection name (must resolve to a collection).
    pub collection: String,
    /// Action verb: create/read/update/delete.
    pub action: String,
}

/// One automation agent (mitred surface vocabulary). The engine has no
/// agent registry yet — the label is caller-supplied; callers derive it
/// from the agent id, never from credential-bearing material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentNode {
    /// The agent id (becomes `agent:<id>`).
    pub id: String,
    /// Human label.
    pub label: String,
}

/// Exposure-affinity tags for one surface node (mapping input).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SurfaceTags {
    /// ATT&CK tactic ids (`TA####`).
    pub tactics: Vec<String>,
    /// CWE ids (`CWE-*`).
    pub cwes: Vec<String>,
}

/// The policy/permission/agent metadata the schema registry's owners hand
/// the emitter. Default: no governance surface (structure-only document).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GovernanceMetadata {
    /// Policies — ids only (the no-secrets rule, module docs).
    pub policies: Vec<PolicyNode>,
    /// Permission rows — id/policy/collection/action only.
    pub permissions: Vec<PermissionNode>,
    /// Automation agents.
    pub agents: Vec<AgentNode>,
    /// Exposure-affinity tags keyed by emitted node id (e.g.
    /// `fld:users.password_hash`). Unknown keys are rejected; formats are
    /// contract-checked (tactic `TA####`, cwe `CWE-*`).
    pub surface_tags: BTreeMap<String, SurfaceTags>,
}

/// Typed emitter/validator failures — the fail-closed classes the mitred
/// validator enforces (module docs), never silent skips.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterchangeError {
    /// A node id repeats (governance rows, conflicting relation paths, or
    /// documents parsed from bytes).
    DuplicateNodeId(String),
    /// A document carries an empty node id (validator rule 2).
    EmptyNodeId,
    /// Re-ingested bytes are not valid interchange JSON, or the document
    /// carries the wrong contract discriminator — producers validate,
    /// consumers reject, and this is the emitter's own ingest guard.
    MalformedJson(String),
    /// A `parent`/`target`/`policy`/`collection`/edge-terminal reference
    /// does not resolve to an emitted node.
    UnresolvedReference {
        /// The referencing node.
        node: String,
        /// Which reference slot failed.
        role: &'static str,
        /// The unresolvable value.
        reference: String,
    },
    /// A surface-tag tactic is not `TA####`.
    MalformedTactic {
        /// The tagged node.
        node: String,
        /// The offending tactic id.
        tactic: String,
    },
    /// A surface-tag cwe is not `CWE-*`.
    MalformedCwe {
        /// The tagged node.
        node: String,
        /// The offending cwe id.
        cwe: String,
    },
    /// A surface tag names a node the emitter did not emit.
    UnknownTaggedNode(String),
    /// A node's fan-out would exceed the configured bound — emit fails
    /// its own run rather than writing a document consumers refuse.
    FanOutExceeded {
        /// The over-coupled node.
        node: String,
        /// Its fan-out.
        count: u32,
        /// The bound.
        limit: u32,
    },
    /// A node's fan-in would exceed the configured bound.
    FanInExceeded {
        /// The over-blasted node.
        node: String,
        /// Its fan-in.
        count: u32,
        /// The bound.
        limit: u32,
    },
    /// Document size beyond the contract's bounded-parse caps.
    DocumentTooLarge {
        /// Node count.
        nodes: usize,
        /// Edge count.
        edges: usize,
    },
}

impl std::fmt::Display for InterchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateNodeId(id) => write!(f, "interchange: duplicate node id {id}"),
            Self::EmptyNodeId => write!(f, "interchange: node has an empty id"),
            Self::MalformedJson(detail) => {
                write!(f, "interchange: invalid document ({detail})")
            }
            Self::UnresolvedReference {
                node,
                role,
                reference,
            } => {
                write!(
                    f,
                    "interchange: node {node} {role} {reference} does not resolve"
                )
            }
            Self::MalformedTactic { node, tactic } => {
                write!(
                    f,
                    "interchange: node {node} carries malformed tactic id {tactic:?}"
                )
            }
            Self::MalformedCwe { node, cwe } => {
                write!(
                    f,
                    "interchange: node {node} carries malformed cwe id {cwe:?}"
                )
            }
            Self::UnknownTaggedNode(id) => {
                write!(f, "interchange: surface tag targets unknown node {id}")
            }
            Self::FanOutExceeded { node, count, limit } => {
                write!(
                    f,
                    "interchange: node {node} fan-out {count} exceeds limit {limit}"
                )
            }
            Self::FanInExceeded { node, count, limit } => {
                write!(
                    f,
                    "interchange: node {node} fan-in {count} exceeds limit {limit}"
                )
            }
            Self::DocumentTooLarge { nodes, edges } => {
                write!(
                    f,
                    "interchange: document size nodes {nodes} / edges {edges} exceeds the bounded-parse caps"
                )
            }
        }
    }
}

impl std::error::Error for InterchangeError {}

/// Bounded-parse caps mirrored from the mitred parser itself.
const MAX_NODES: usize = 10_000;
const MAX_EDGES: usize = 100_000;

/// Emit the schema + governance snapshot as the interchange JSON v1
/// document (pretty-printed, byte-stable). Pure and deterministic: the
/// ordering/canonicalization rules live in the module docs.
///
/// Errors are the fail-closed classes mirroring the mitred validator:
/// duplicate ids, unresolvable references (including schema-relation rows
/// whose field/collection the snapshot does not carry), malformed surface
/// tags, and fan bounds beyond [`ContractLimits`].
pub fn emit_hypergraph(
    schema: &SchemaOverview,
    governance: &GovernanceMetadata,
    generated_by: &str,
    limits: ContractLimits,
) -> Result<String, InterchangeError> {
    let document = build_document(schema, governance, generated_by)?;
    validate_hypergraph(&document, &limits)?;
    serde_json::to_string_pretty(&document).map_err(|_| InterchangeError::DocumentTooLarge {
        nodes: document.nodes.len(),
        edges: document.edges.len(),
    })
}

/// The fast pre-check mirror of the mitred validator's contract rules:
/// non-empty unique ids, resolvable references, well-formed tactic/cwe
/// ids on carried tags, edge endpoints that exist, fan bounds, and the
/// bounded-parse size caps. The round trip through the mitred binary is
/// the authoritative gate; this is the same rule set enforced locally.
pub fn validate_hypergraph(
    document: &InterchangeDocument,
    limits: &ContractLimits,
) -> Result<(), InterchangeError> {
    if document.nodes.len() > MAX_NODES || document.edges.len() > MAX_EDGES {
        return Err(InterchangeError::DocumentTooLarge {
            nodes: document.nodes.len(),
            edges: document.edges.len(),
        });
    }
    let mut by_id: BTreeMap<&str, &InterchangeNode> = BTreeMap::new();
    for node in &document.nodes {
        if node.id.is_empty() {
            return Err(InterchangeError::EmptyNodeId);
        }
        if by_id.insert(node.id.as_str(), node).is_some() {
            return Err(InterchangeError::DuplicateNodeId(node.id.clone()));
        }
    }
    for node in &document.nodes {
        check_reference(&by_id, &node.id, node.parent.as_deref(), "parent")?;
        check_reference(&by_id, &node.id, node.target.as_deref(), "target")?;
        check_reference(&by_id, &node.id, node.policy.as_deref(), "policy")?;
        check_reference(&by_id, &node.id, node.collection.as_deref(), "collection")?;
        for tactic in &node.tactics {
            if !tactic.starts_with("TA") || tactic.len() != 6 {
                return Err(InterchangeError::MalformedTactic {
                    node: node.id.clone(),
                    tactic: tactic.clone(),
                });
            }
        }
        for cwe in &node.cwes {
            if !cwe.starts_with("CWE-") {
                return Err(InterchangeError::MalformedCwe {
                    node: node.id.clone(),
                    cwe: cwe.clone(),
                });
            }
        }
    }
    let mut fan_out: BTreeMap<&str, u32> = BTreeMap::new();
    let mut fan_in: BTreeMap<&str, u32> = BTreeMap::new();
    for edge in &document.edges {
        for (role, endpoint) in [("from", &edge.from), ("to", &edge.to)] {
            if !by_id.contains_key(endpoint.as_str()) {
                return Err(InterchangeError::UnresolvedReference {
                    node: edge.from.clone(),
                    role,
                    reference: endpoint.clone(),
                });
            }
        }
        *fan_out.entry(edge.from.as_str()).or_insert(0) += 1;
        *fan_in.entry(edge.to.as_str()).or_insert(0) += 1;
    }
    for (node, count) in &fan_out {
        if *count > limits.max_fan_out {
            return Err(InterchangeError::FanOutExceeded {
                node: (*node).to_owned(),
                count: *count,
                limit: limits.max_fan_out,
            });
        }
    }
    for (node, count) in &fan_in {
        if *count > limits.max_fan_in {
            return Err(InterchangeError::FanInExceeded {
                node: (*node).to_owned(),
                count: *count,
                limit: limits.max_fan_in,
            });
        }
    }
    Ok(())
}

/// Parse an interchange JSON document (trust boundary on re-ingest of
/// emitted bytes) — the contract discriminator is checked, node kinds are
/// deserialized against the vocabulary, and the bounded-parse caps hold.
pub fn parse_hypergraph(text: &str) -> Result<InterchangeDocument, InterchangeError> {
    let document: InterchangeDocument = serde_json::from_str(text)
        .map_err(|error| InterchangeError::MalformedJson(error.to_string()))?;
    if document.contract != INTERCHANGE_CONTRACT {
        return Err(InterchangeError::MalformedJson(format!(
            "contract {:?} is not {:?}",
            document.contract, INTERCHANGE_CONTRACT
        )));
    }
    Ok(document)
}

/// One optional-reference check (mirrors the contract rule: references
/// resolve to existing nodes or are absent).
fn check_reference(
    by_id: &BTreeMap<&str, &InterchangeNode>,
    node_id: &str,
    reference: Option<&str>,
    role: &'static str,
) -> Result<(), InterchangeError> {
    if let Some(target) = reference
        && !by_id.contains_key(target)
    {
        return Err(InterchangeError::UnresolvedReference {
            node: node_id.to_owned(),
            role,
            reference: target.to_owned(),
        });
    }
    Ok(())
}

/// Canonicalize the snapshot into the document (ordering rules in module
/// docs). No rule-checking here — [`validate_hypergraph`] owns it.
fn build_document(
    schema: &SchemaOverview,
    governance: &GovernanceMetadata,
    generated_by: &str,
) -> Result<InterchangeDocument, InterchangeError> {
    let mut nodes: Vec<InterchangeNode> = Vec::new();

    // 1. Collections (map order) — id `col:<name>`, label the name.
    for name in schema.collections.keys() {
        nodes.push(collection_node(name));
    }

    // 2. Fields (alphabetically within each collection in map order).
    //    Registry-resolved alias types are relational/UI pointers — the
    //    relation node represents them (module docs).
    for (collection, entry) in &schema.collections {
        for (field_name, field) in &entry.fields {
            if matches!(field.field_type, FieldType::Alias(_)) {
                continue;
            }
            nodes.push(field_node(collection, field_name));
        }
    }

    // 3. Relations — keyed by the many-side path; sorted by it (Vec
    //    arrival order never leaks). A conflicting second row for one
    //    path collides on the node id and fails loudly. Rows without a
    //    resolved `related_collection` (fork o2m alias pointers whose m2o
    //    twin is its own row) contribute no relation surface: the
    //    contract's fan-in carries an existing target or nothing.
    let mut relation_paths: BTreeMap<(&str, &str), &str> = BTreeMap::new();
    for row in schema.relations.iter().filter_map(|relation| {
        relation
            .related_collection
            .as_deref()
            .map(|related| (relation, related))
    }) {
        let (relation, related) = row;
        let inserted = relation_paths.insert(
            (relation.collection.as_str(), relation.field.as_str()),
            related,
        );
        if let Some(existing) = inserted
            && existing != related
        {
            return Err(InterchangeError::DuplicateNodeId(format!(
                "rel:{}-{}",
                relation.collection, relation.field
            )));
        }
    }
    for ((collection, field), related) in &relation_paths {
        let owner = schema.collections.get(*collection).ok_or_else(|| {
            InterchangeError::UnresolvedReference {
                node: relation_node_id(collection, field),
                role: "parent",
                reference: collection_node(collection).id,
            }
        })?;
        if !owner.fields.contains_key(*field) {
            return Err(InterchangeError::UnresolvedReference {
                node: relation_node_id(collection, field),
                role: "field",
                reference: field_node(collection, field).id,
            });
        }
        if !schema.collections.contains_key(*related) {
            return Err(InterchangeError::UnresolvedReference {
                node: relation_node_id(collection, field),
                role: "target",
                reference: related_node_id(related),
            });
        }
        nodes.push(InterchangeNode {
            id: relation_node_id(collection, field),
            kind: InterchangeNodeKind::Relation,
            label: format!("{collection}.{field}"),
            parent: Some(collection_node(collection).id),
            target: Some(related_node_id(related)),
            policy: None,
            collection: None,
            action: None,
            tactics: Vec::new(),
            cwes: Vec::new(),
        });
    }

    // 4. Policies — sorted by id, label derived from it (contract fixture
    //    shape `<id> role policy`). Duplicate ids are NOT silently
    //    deduped: validate_hypergraph refuses them the way the contract
    //    validator does (producers never emit an invalid document).
    let mut policies: Vec<&PolicyNode> = governance.policies.iter().collect();
    policies.sort_by(|a, b| a.id.cmp(&b.id));
    for policy in policies {
        nodes.push(InterchangeNode {
            id: format!("pol:{}", policy.id),
            kind: InterchangeNodeKind::Policy,
            label: format!("{} role policy", policy.id),
            parent: None,
            target: None,
            policy: None,
            collection: None,
            action: None,
            tactics: Vec::new(),
            cwes: Vec::new(),
        });
    }

    // 5. Permissions — sorted by permission id, the coverage pair edges
    //    (permission → policy, policy → governed collection) deduped by
    //    the edge set below.
    let mut permissions = governance.permissions.clone();
    permissions.sort_by(|a, b| a.id.cmp(&b.id));
    for permission in &permissions {
        nodes.push(InterchangeNode {
            id: format!("perm:{}", permission.id),
            kind: InterchangeNodeKind::Permission,
            label: format!(
                "{} {} by {}",
                permission.collection, permission.action, permission.policy
            ),
            parent: None,
            target: None,
            policy: Some(format!("pol:{}", permission.policy)),
            collection: Some(collection_node(&permission.collection).id),
            action: Some(permission.action.clone()),
            tactics: Vec::new(),
            cwes: Vec::new(),
        });
    }

    // 6. Agents — sorted by id, caller-supplied labels ride through.
    let mut agents = governance.agents.clone();
    agents.sort_by(|a, b| a.id.cmp(&b.id));
    for agent in &agents {
        nodes.push(InterchangeNode {
            id: format!("agent:{}", agent.id),
            kind: InterchangeNodeKind::Agent,
            label: agent.label.clone(),
            parent: None,
            target: None,
            policy: None,
            collection: None,
            action: None,
            tactics: Vec::new(),
            cwes: Vec::new(),
        });
    }

    // 7. Surface tags — keyed by emitted node id; unknown keys and
    //    malformed ids are the typed failures the validator enforces.
    for (node_id, tags) in &governance.surface_tags {
        let Some(node) = nodes.iter_mut().find(|node| node.id == *node_id) else {
            return Err(InterchangeError::UnknownTaggedNode(node_id.clone()));
        };
        for tactic in &tags.tactics {
            if !tactic.starts_with("TA") || tactic.len() != 6 {
                return Err(InterchangeError::MalformedTactic {
                    node: node_id.clone(),
                    tactic: tactic.clone(),
                });
            }
        }
        for cwe in &tags.cwes {
            if !cwe.starts_with("CWE-") {
                return Err(InterchangeError::MalformedCwe {
                    node: node_id.clone(),
                    cwe: cwe.clone(),
                });
            }
        }
        node.tactics = tags.tactics.clone();
        node.cwes = tags.cwes.clone();
    }

    // 8. Edges — deduped and canonically sorted set of terminal pairs.
    let mut edges: BTreeSet<(InterchangeEdgeKind, String, String)> = BTreeSet::new();
    for node in &nodes {
        if (node.kind == InterchangeNodeKind::Field || node.kind == InterchangeNodeKind::Relation)
            && let Some(parent) = &node.parent
        {
            edges.insert((InterchangeEdgeKind::FanOut, parent.clone(), node.id.clone()));
        }
        if node.kind == InterchangeNodeKind::Relation
            && let Some(target) = &node.target
        {
            edges.insert((InterchangeEdgeKind::FanIn, node.id.clone(), target.clone()));
        }
    }
    for permission in &permissions {
        edges.insert((
            InterchangeEdgeKind::PolicyCoverage,
            format!("perm:{}", permission.id),
            format!("pol:{}", permission.policy),
        ));
        edges.insert((
            InterchangeEdgeKind::PolicyCoverage,
            format!("pol:{}", permission.policy),
            collection_node(&permission.collection).id,
        ));
    }

    Ok(InterchangeDocument {
        contract: INTERCHANGE_CONTRACT.to_owned(),
        generated_by: generated_by.to_owned(),
        license: INTERCHANGE_LICENSE.to_owned(),
        nodes,
        edges: edges
            .into_iter()
            .map(|(kind, from, to)| InterchangeEdge { from, to, kind })
            .collect(),
    })
}

/// One collection node (`col:<name>`, label the collection name).
fn collection_node(name: &str) -> InterchangeNode {
    InterchangeNode {
        id: format!("col:{name}"),
        kind: InterchangeNodeKind::Collection,
        label: name.to_owned(),
        parent: None,
        target: None,
        policy: None,
        collection: None,
        action: None,
        tactics: Vec::new(),
        cwes: Vec::new(),
    }
}

/// One field node (`fld:<collection>.<field>`, fork label shape).
fn field_node(collection: &str, field: &str) -> InterchangeNode {
    InterchangeNode {
        id: format!("fld:{collection}.{field}"),
        kind: InterchangeNodeKind::Field,
        label: format!("{collection}.{field}"),
        parent: Some(format!("col:{collection}")),
        target: None,
        policy: None,
        collection: None,
        action: None,
        tactics: Vec::new(),
        cwes: Vec::new(),
    }
}

/// The relation node id (`rel:<collection>-<field>` — contract fixture).
fn relation_node_id(collection: &str, field: &str) -> String {
    format!("rel:{collection}-{field}")
}

/// The collection node id for a relation target.
fn related_node_id(collection: &str) -> String {
    format!("col:{collection}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overview::{AliasType, Collection, Field, FieldType, KnownType, Relation};
    use serde_json::{Map, Value};
    use std::collections::BTreeMap;

    /// An empty resolved snapshot (the contract's empty-graph case).
    fn empty_schema() -> SchemaOverview {
        SchemaOverview {
            collections: BTreeMap::new(),
            relations: Vec::new(),
        }
    }

    /// Hand-snapshot helpers — the exact types a registry build
    /// produces, without a database.
    fn field(collection: &str, name: &str, field_type: FieldType) -> Field {
        Field {
            collection: collection.to_owned(),
            field: name.to_owned(),
            field_type,
            meta: None,
            schema: None,
        }
    }

    fn collection(name: &str, fields: &[(&str, FieldType)]) -> (String, Collection) {
        (
            name.to_owned(),
            Collection {
                collection: name.to_owned(),
                meta: None,
                schema: None,
                fields: fields
                    .iter()
                    .map(|(field_name, field_type)| {
                        (
                            field_name.to_string(),
                            field(name, field_name, field_type.clone()),
                        )
                    })
                    .collect(),
            },
        )
    }

    fn relation(collection: &str, field: &str, related_collection: &str) -> Relation {
        Relation {
            collection: collection.to_owned(),
            field: field.to_owned(),
            related_collection: Some(related_collection.to_owned()),
            meta: None,
            schema: None,
        }
    }

    /// The contract fixture's shape (mitred `fixtures/interchange/v1.json`,
    /// node id by node id) as the registry + governance inputs that must
    /// produce it.
    fn contract_fixture_input() -> (SchemaOverview, GovernanceMetadata) {
        let schema = SchemaOverview {
            collections: [
                collection(
                    "users",
                    &[("password_hash", FieldType::Known(KnownType::String))],
                ),
                collection(
                    "messages",
                    // The registry resolves the m2o pointer to an alias
                    // type (special = m2o) — the relation node is the
                    // surface, matching the contract fixture's node set.
                    &[("author", FieldType::Alias(AliasType::ManyToOne))],
                ),
            ]
            .into_iter()
            .collect(),
            relations: vec![relation("messages", "author", "users")],
        };
        let tags: [(&str, &[&str], &[&str]); 6] = [
            ("col:messages", &["TA0011"], &[]),
            ("col:users", &["TA0001"], &["CWE-916"]),
            ("fld:users.password_hash", &["TA0006"], &["CWE-916"]),
            ("rel:messages-author", &["TA0002"], &[]),
            ("pol:content-admin", &["TA0043"], &[]),
            ("agent:sync-worker", &["TA0003"], &["CWE-22"]),
        ];
        let governance = GovernanceMetadata {
            policies: vec![PolicyNode {
                id: "content-admin".to_owned(),
            }],
            permissions: vec![PermissionNode {
                id: "messages-editor".to_owned(),
                policy: "content-admin".to_owned(),
                collection: "messages".to_owned(),
                action: "update".to_owned(),
            }],
            agents: vec![AgentNode {
                id: "sync-worker".to_owned(),
                label: "message-sync automation agent".to_owned(),
            }],
            surface_tags: tags
                .iter()
                .map(|(id, tactics, cwes)| {
                    (
                        id.to_string(),
                        SurfaceTags {
                            tactics: tactics.iter().map(|id| id.to_string()).collect(),
                            cwes: cwes.iter().map(|id| id.to_string()).collect(),
                        },
                    )
                })
                .collect(),
        };
        (schema, governance)
    }

    #[test]
    fn emitted_fixture_graph_matches_the_contract_document_node_by_node() {
        let (schema, governance) = contract_fixture_input();
        let text = emit_hypergraph(&schema, &governance, "test run", ContractLimits::default())
            .expect("emit");
        let document = parse_hypergraph(&text).expect("re-parses");
        validate_hypergraph(&document, &ContractLimits::default()).expect("contract-valid");

        let nodes: BTreeMap<&str, &InterchangeNode> = document
            .nodes
            .iter()
            .map(|node| (node.id.as_str(), node))
            .collect();
        let expected_nodes: &[(&str, InterchangeNodeKind, &str)] = &[
            ("col:messages", InterchangeNodeKind::Collection, "messages"),
            ("col:users", InterchangeNodeKind::Collection, "users"),
            (
                "fld:users.password_hash",
                InterchangeNodeKind::Field,
                "users.password_hash",
            ),
            (
                "rel:messages-author",
                InterchangeNodeKind::Relation,
                "messages.author",
            ),
            (
                "pol:content-admin",
                InterchangeNodeKind::Policy,
                "content-admin role policy",
            ),
            (
                "perm:messages-editor",
                InterchangeNodeKind::Permission,
                "messages update by content-admin",
            ),
            (
                "agent:sync-worker",
                InterchangeNodeKind::Agent,
                "message-sync automation agent",
            ),
        ];
        assert_eq!(nodes.len(), expected_nodes.len());
        for (id, kind, label) in expected_nodes {
            let node = nodes.get(id).unwrap_or_else(|| panic!("node {id} emitted"));
            assert_eq!(node.kind.as_str(), kind.as_str(), "kind of {id}");
            assert_eq!(node.label, *label, "label of {id}");
        }
        // The contract fixture's carried references + tags.
        assert_eq!(
            nodes["fld:users.password_hash"].parent.as_deref(),
            Some("col:users")
        );
        assert_eq!(
            nodes["rel:messages-author"].target.as_deref(),
            Some("col:users")
        );
        assert_eq!(
            nodes["perm:messages-editor"].policy.as_deref(),
            Some("pol:content-admin")
        );
        assert_eq!(
            nodes["perm:messages-editor"].collection.as_deref(),
            Some("col:messages")
        );
        assert_eq!(
            nodes["perm:messages-editor"].action.as_deref(),
            Some("update")
        );
        assert_eq!(nodes["col:users"].tactics, ["TA0001"]);
        assert_eq!(nodes["col:users"].cwes, ["CWE-916"]);
        assert_eq!(nodes["agent:sync-worker"].cwes, ["CWE-22"]);
        assert!(
            nodes["fld:users.password_hash"]
                .cwes
                .contains(&"CWE-916".to_owned())
        );

        let expected_edges: &[(&str, InterchangeEdgeKind, &str)] = &[
            (
                "col:users",
                InterchangeEdgeKind::FanOut,
                "fld:users.password_hash",
            ),
            (
                "col:messages",
                InterchangeEdgeKind::FanOut,
                "rel:messages-author",
            ),
            (
                "rel:messages-author",
                InterchangeEdgeKind::FanIn,
                "col:users",
            ),
            (
                "perm:messages-editor",
                InterchangeEdgeKind::PolicyCoverage,
                "pol:content-admin",
            ),
            (
                "pol:content-admin",
                InterchangeEdgeKind::PolicyCoverage,
                "col:messages",
            ),
        ];
        // Kind-last on both sides for the tuple comparison.
        let expected: BTreeSet<(&str, &str, &str)> = expected_edges
            .iter()
            .map(|(from, kind, to)| (*from, kind.as_str(), *to))
            .collect();
        let actual: BTreeSet<(&str, &str, &str)> = document
            .edges
            .iter()
            .map(|edge| (edge.from.as_str(), edge.kind.as_str(), edge.to.as_str()))
            .collect();
        assert_eq!(actual, expected, "exact terminal set of the fixture");
    }

    #[test]
    fn full_vocabulary_document_carries_every_surface_and_edge_kind() {
        let (schema, governance) = contract_fixture_input();
        let text = emit_hypergraph(&schema, &governance, "test run", ContractLimits::default())
            .expect("emit");
        let document = parse_hypergraph(&text).expect("parses");
        for kind in [
            InterchangeNodeKind::Collection,
            InterchangeNodeKind::Field,
            InterchangeNodeKind::Relation,
            InterchangeNodeKind::Policy,
            InterchangeNodeKind::Permission,
            InterchangeNodeKind::Agent,
        ] {
            assert!(
                document.nodes.iter().any(|node| node.kind == kind),
                "kind {} present",
                kind.as_str()
            );
        }
        for kind in [
            InterchangeEdgeKind::FanOut,
            InterchangeEdgeKind::FanIn,
            InterchangeEdgeKind::PolicyCoverage,
        ] {
            assert!(
                document.edges.iter().any(|edge| edge.kind == kind),
                "edge kind {} present",
                kind.as_str()
            );
        }
    }

    #[test]
    fn determinism_same_snapshot_byte_identical_regardless_of_input_order() {
        let (schema, governance) = contract_fixture_input();
        let first = emit_hypergraph(&schema, &governance, "run-1", ContractLimits::default())
            .expect("emit");
        let again = emit_hypergraph(&schema, &governance, "run-1", ContractLimits::default())
            .expect("emit");
        assert_eq!(first, again);

        // Arrival-order independence: reversed Vec-shaped inputs, same bytes.
        let mut shuffled_schema = schema.clone();
        shuffled_schema.relations.reverse();
        let mut shuffled_governance = governance.clone();
        for tags in shuffled_governance.surface_tags.values_mut() {
            tags.tactics.reverse();
            tags.cwes.reverse();
        }
        let shuffled = emit_hypergraph(
            &shuffled_schema,
            &shuffled_governance,
            "run-1",
            ContractLimits::default(),
        )
        .expect("emit");
        assert_eq!(first, shuffled, "Vec order never leaks into the document");

        // The run identity is part of the document by design.
        let other_run = emit_hypergraph(&schema, &governance, "run-2", ContractLimits::default())
            .expect("emit");
        assert_ne!(first, other_run);
    }

    #[test]
    fn alias_typed_fields_surface_only_through_their_relation_node() {
        // A fork-shaped m2o override: registry marks the field `m2o`, the
        // relation row carries the surface — no duplicate field node. An
        // o2m-style row with no resolved target contributes nothing (its
        // m2o twin is its own row).
        let mut collections: BTreeMap<String, Collection> = BTreeMap::new();
        collections.insert(
            "blog_posts".to_owned(),
            Collection {
                collection: "blog_posts".to_owned(),
                meta: None,
                schema: None,
                fields: [
                    (
                        "author".to_owned(),
                        field(
                            "blog_posts",
                            "author",
                            FieldType::Alias(AliasType::ManyToOne),
                        ),
                    ),
                    (
                        "id".to_owned(),
                        field("blog_posts", "id", FieldType::Known(KnownType::Integer)),
                    ),
                ]
                .into_iter()
                .collect(),
            },
        );
        collections.insert(
            "authors".to_owned(),
            collection("authors", &[("id", FieldType::Known(KnownType::Integer))]).1,
        );
        let mut unresolved_target = relation("blog_posts", "author", "authors");
        unresolved_target.related_collection = None;
        let schema = SchemaOverview {
            collections,
            relations: vec![
                relation("blog_posts", "author", "authors"),
                unresolved_target,
            ],
        };
        let document = parse_hypergraph(
            &emit_hypergraph(
                &schema,
                &GovernanceMetadata::default(),
                "run",
                ContractLimits::default(),
            )
            .expect("emit"),
        )
        .expect("parses");

        let ids: Vec<&str> = document.nodes.iter().map(|node| node.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "col:authors",
                "col:blog_posts",
                "fld:authors.id",
                "fld:blog_posts.id",
                "rel:blog_posts-author"
            ]
        );
    }

    #[test]
    fn sensitive_schema_values_never_leave_the_registry() {
        // A deliberately sensitive snapshot: secret-bearing values ride in
        // the free-form meta/schema maps (exactly where the fork stores
        // note/default/ip-access-shaped material); none of it may escape.
        const SECRET: &str = "super-secret-test-key-0123456789abc";

        let mut sensitive_meta: Map<String, Value> = Map::new();
        sensitive_meta.insert("note".to_owned(), Value::from(SECRET));
        sensitive_meta.insert("ip_access".to_owned(), Value::from("192.168.0.0/24"));
        let mut sensitive_field_meta: Map<String, Value> = Map::new();
        sensitive_field_meta.insert("default_value".to_owned(), Value::from("$CURRENT_ROLE"));
        let mut users = collection(
            "users",
            &[("password_hash", FieldType::Known(KnownType::String))],
        );
        users.1.meta = Some(sensitive_meta);
        if let Some(user_field) = users.1.fields.get_mut("password_hash") {
            user_field.meta = Some(sensitive_field_meta);
        }

        let schema = SchemaOverview {
            collections: [users].into_iter().collect(),
            relations: Vec::new(),
        };
        let governance = GovernanceMetadata {
            policies: vec![PolicyNode {
                id: "content-admin".to_owned(),
            }],
            permissions: vec![PermissionNode {
                id: "messages-editor".to_owned(),
                policy: "content-admin".to_owned(),
                collection: "users".to_owned(),
                action: "update".to_owned(),
            }],
            agents: Vec::new(),
            surface_tags: BTreeMap::new(),
        };

        let text = emit_hypergraph(
            &schema,
            &governance,
            "sensitive run",
            ContractLimits::default(),
        )
        .expect("emit");

        // 1. Value sentinels absent.
        for sentinel in [SECRET, "192.168.0.0/24", "$CURRENT_ROLE"] {
            assert!(
                !text.contains(sentinel),
                "secret-bearing value {sentinel:?} must not serialize"
            );
        }
        // 2. Key envelope: only the contract's structural keys exist.
        let value: Value = serde_json::from_str(&text).expect("emitted bytes are JSON");
        let top_keys: Vec<&str> = value
            .as_object()
            .expect("document object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            top_keys,
            ["contract", "generated_by", "license", "nodes", "edges"]
        );
        let node_keys = [
            "id",
            "kind",
            "label",
            "parent",
            "target",
            "policy",
            "collection",
            "action",
            "tactics",
            "cwes",
        ];
        let edge_keys = ["from", "to", "kind"];
        for node in value["nodes"].as_array().expect("nodes") {
            for key in node.as_object().expect("node object").keys() {
                assert!(
                    node_keys.contains(&key.as_str()),
                    "node key {key} is outside the contract envelope"
                );
            }
        }
        for edge in value["edges"].as_array().expect("edges") {
            for key in edge.as_object().expect("edge object").keys() {
                assert!(
                    edge_keys.contains(&key.as_str()),
                    "edge key {key} is outside the contract envelope"
                );
            }
        }
    }

    #[test]
    fn policy_coverage_edges_dedupe_per_policy_collection_pair() {
        let schema = SchemaOverview {
            collections: [collection(
                "messages",
                &[("id", FieldType::Known(KnownType::Integer))],
            )]
            .into_iter()
            .collect(),
            relations: Vec::new(),
        };
        let governance = GovernanceMetadata {
            policies: vec![PolicyNode {
                id: "content-admin".to_owned(),
            }],
            permissions: vec![
                PermissionNode {
                    id: "p-read".to_owned(),
                    policy: "content-admin".to_owned(),
                    collection: "messages".to_owned(),
                    action: "read".to_owned(),
                },
                PermissionNode {
                    id: "p-update".to_owned(),
                    policy: "content-admin".to_owned(),
                    collection: "messages".to_owned(),
                    action: "update".to_owned(),
                },
            ],
            agents: Vec::new(),
            surface_tags: BTreeMap::new(),
        };
        let document = parse_hypergraph(
            &emit_hypergraph(&schema, &governance, "run", ContractLimits::default()).expect("emit"),
        )
        .expect("parses");
        let coverage: BTreeSet<(String, String)> = document
            .edges
            .iter()
            .filter(|edge| edge.kind == InterchangeEdgeKind::PolicyCoverage)
            .map(|edge| (edge.from.clone(), edge.to.clone()))
            .collect();
        assert_eq!(
            coverage,
            BTreeSet::from([
                ("perm:p-read".to_owned(), "pol:content-admin".to_owned()),
                ("perm:p-update".to_owned(), "pol:content-admin".to_owned()),
                ("pol:content-admin".to_owned(), "col:messages".to_owned()),
            ]),
            "two permissions, ONE policy→collection coverage edge"
        );
    }

    #[test]
    fn negative_suite_governance_and_snapshot_failures_are_typed() {
        let integer = || FieldType::Known(KnownType::Integer);

        // Duplicate policy ids.
        let schema = empty_schema();
        let duplicate_policies = GovernanceMetadata {
            policies: vec![
                PolicyNode { id: "a".to_owned() },
                PolicyNode { id: "a".to_owned() },
            ],
            ..Default::default()
        };
        assert_eq!(
            emit_hypergraph(
                &schema,
                &duplicate_policies,
                "run",
                ContractLimits::default()
            )
            .expect_err("duplicate policy ids refused"),
            InterchangeError::DuplicateNodeId("pol:a".to_owned())
        );

        // Relation into an unknown target collection.
        let dangling = SchemaOverview {
            collections: [collection("messages", &[("author", integer())])]
                .into_iter()
                .collect(),
            relations: vec![relation("messages", "author", "nowhere")],
        };
        assert_eq!(
            emit_hypergraph(
                &dangling,
                &GovernanceMetadata::default(),
                "run",
                ContractLimits::default()
            )
            .expect_err("dangling relation target refused"),
            InterchangeError::UnresolvedReference {
                node: "rel:messages-author".to_owned(),
                role: "target",
                reference: "col:nowhere".to_owned(),
            }
        );

        // Relation row naming a field the collection does not carry.
        let phantom_field = SchemaOverview {
            collections: [collection("messages", &[("id", integer())])]
                .into_iter()
                .collect(),
            relations: vec![relation("messages", "author", "users")],
        };
        assert_eq!(
            emit_hypergraph(
                &phantom_field,
                &GovernanceMetadata::default(),
                "run",
                ContractLimits::default()
            )
            .expect_err("relation on phantom field refused"),
            InterchangeError::UnresolvedReference {
                node: "rel:messages-author".to_owned(),
                role: "field",
                reference: "fld:messages.author".to_owned(),
            }
        );

        // Relation row owned by a collection the snapshot lacks.
        let orphan_row = SchemaOverview {
            collections: BTreeMap::new(),
            relations: vec![relation("messages", "author", "users")],
        };
        assert!(matches!(
            emit_hypergraph(
                &orphan_row,
                &GovernanceMetadata::default(),
                "run",
                ContractLimits::default()
            )
            .expect_err("orphan relation row refused"),
            InterchangeError::UnresolvedReference { role: "parent", .. }
        ));

        // Permission naming an unknown policy / collection.
        let policy_only = GovernanceMetadata {
            policies: vec![PolicyNode { id: "p".to_owned() }],
            ..Default::default()
        };
        let unknown_policy = GovernanceMetadata {
            policies: policy_only.policies.clone(),
            permissions: vec![PermissionNode {
                id: "perm".to_owned(),
                policy: "missing".to_owned(),
                collection: "messages".to_owned(),
                action: "read".to_owned(),
            }],
            ..Default::default()
        };
        assert!(matches!(
            emit_hypergraph(&schema, &unknown_policy, "run", ContractLimits::default())
                .expect_err("unknown policy ref refused"),
            InterchangeError::UnresolvedReference { role: "policy", .. }
        ));
        let unknown_collection = GovernanceMetadata {
            permissions: vec![PermissionNode {
                id: "perm".to_owned(),
                policy: "p".to_owned(),
                collection: "missing".to_owned(),
                action: "read".to_owned(),
            }],
            ..policy_only.clone()
        };
        assert!(matches!(
            emit_hypergraph(
                &schema,
                &unknown_collection,
                "run",
                ContractLimits::default()
            )
            .expect_err("unknown permission collection refused"),
            InterchangeError::UnresolvedReference {
                role: "collection",
                ..
            }
        ));

        // Surface tags: malformed ids and unknown nodes.
        let (fixture_schema, mut tagged) = contract_fixture_input();
        tagged.surface_tags.insert(
            "col:users".to_owned(),
            SurfaceTags {
                tactics: vec!["TA1".to_owned()],
                cwes: Vec::new(),
            },
        );
        assert!(matches!(
            emit_hypergraph(&fixture_schema, &tagged, "run", ContractLimits::default())
                .expect_err("malformed tactic refused"),
            InterchangeError::MalformedTactic { .. }
        ));
        let (fixture_schema, mut tagged) = contract_fixture_input();
        tagged
            .surface_tags
            .get_mut("col:users")
            .expect("fixture tags")
            .cwes = vec!["SQL-89".to_owned()];
        assert!(matches!(
            emit_hypergraph(&fixture_schema, &tagged, "run", ContractLimits::default())
                .expect_err("malformed cwe refused"),
            InterchangeError::MalformedCwe { .. }
        ));
        let (fixture_schema, mut tagged) = contract_fixture_input();
        tagged
            .surface_tags
            .insert("fld:ghost.ghost".to_owned(), SurfaceTags::default());
        assert_eq!(
            emit_hypergraph(&fixture_schema, &tagged, "run", ContractLimits::default())
                .expect_err("unknown tagged node refused"),
            InterchangeError::UnknownTaggedNode("fld:ghost.ghost".to_owned())
        );
    }

    #[test]
    fn fan_bounds_fail_the_emitter_run_before_any_document_exists() {
        // Default fan-out bound (10): a 12-field collection refuses.
        let mut wide_fields: BTreeMap<String, Field> = BTreeMap::new();
        for index in 0..12 {
            let name = format!("f{index}");
            wide_fields.insert(
                name.clone(),
                field("wide", &name, FieldType::Known(KnownType::Integer)),
            );
        }
        let wide = SchemaOverview {
            collections: [(
                "wide".to_owned(),
                Collection {
                    collection: "wide".to_owned(),
                    meta: None,
                    schema: None,
                    fields: wide_fields,
                },
            )]
            .into_iter()
            .collect(),
            relations: Vec::new(),
        };
        assert_eq!(
            emit_hypergraph(
                &wide,
                &GovernanceMetadata::default(),
                "run",
                ContractLimits::default()
            )
            .expect_err("fan-out 12 > 10 refused"),
            InterchangeError::FanOutExceeded {
                node: "col:wide".to_owned(),
                count: 12,
                limit: 10,
            }
        );

        // Custom tighter fan-in bound: three relations converge on one
        // target with limit 2.
        let mut hub_collections: BTreeMap<String, Collection> = BTreeMap::new();
        hub_collections.insert(
            "hub".to_owned(),
            collection("hub", &[("id", FieldType::Known(KnownType::Integer))]).1,
        );
        for index in 0..3 {
            let name = format!("c{index}");
            hub_collections.insert(
                name.clone(),
                collection(&name, &[("link", FieldType::Known(KnownType::Integer))]).1,
            );
        }
        let hub = SchemaOverview {
            collections: hub_collections,
            relations: vec![
                relation("c0", "link", "hub"),
                relation("c1", "link", "hub"),
                relation("c2", "link", "hub"),
            ],
        };
        let tight = ContractLimits {
            max_fan_in: 2,
            max_fan_out: 10,
        };
        assert_eq!(
            emit_hypergraph(&hub, &GovernanceMetadata::default(), "run", tight)
                .expect_err("fan-in 3 > 2 refused"),
            InterchangeError::FanInExceeded {
                node: "col:hub".to_owned(),
                count: 3,
                limit: 2,
            }
        );
    }

    #[test]
    fn local_mirror_rejects_raw_documents_the_way_the_validator_does() {
        // Not JSON.
        assert!(matches!(
            parse_hypergraph("nope"),
            Err(InterchangeError::MalformedJson(_))
        ));
        // Wrong contract discriminator (the version pin).
        assert!(parse_hypergraph(r#"{"contract":"mitred.interchange.v0","nodes":[]}"#).is_err());
        // Empty + duplicate ids on parsed documents.
        let empty_id = parse_hypergraph(
            r#"{"contract":"mitred.interchange.v1","nodes":[{"id":"","kind":"collection","label":"x"}],"edges":[]}"#,
        )
        .expect("parses structurally");
        assert!(matches!(
            validate_hypergraph(&empty_id, &ContractLimits::default()),
            Err(InterchangeError::EmptyNodeId)
        ));
        let duplicate = parse_hypergraph(
            r#"{"contract":"mitred.interchange.v1","nodes":[{"id":"a","kind":"collection","label":"x"},{"id":"a","kind":"policy","label":"y"}],"edges":[]}"#,
        )
        .expect("parses structurally");
        assert_eq!(
            validate_hypergraph(&duplicate, &ContractLimits::default())
                .expect_err("duplicate id refused"),
            InterchangeError::DuplicateNodeId("a".to_owned())
        );
        // A document whose edges name unknown nodes.
        let dangling = parse_hypergraph(
            r#"{"contract":"mitred.interchange.v1","nodes":[{"id":"a","kind":"collection","label":"x"}],"edges":[{"from":"a","to":"missing","kind":"fan-out"}]}"#,
        )
        .expect("parses structurally");
        assert!(matches!(
            validate_hypergraph(&dangling, &ContractLimits::default()),
            Err(InterchangeError::UnresolvedReference { role: "to", .. })
        ));
    }
}
