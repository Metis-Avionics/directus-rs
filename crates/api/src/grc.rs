//! `grc` — the GRC control-test pack seam (wave 1 of the control test).
//!
//! The claim under test (`/home/mint/metis-program/evidence/grc-control-test-brief.md`):
//! a healthcare data-center operator can run its ENTIRE cyber risk management
//! platform on directus-rs — schema, authz, evidence, workflows — with mitred
//! consuming it through the same permission-gated API every other client uses.
//!
//! This module owns the **deterministic GRC snapshot pack**: seven collections
//! (`grc_assets`, `grc_risks`, `grc_controls`, `grc_assessments`, `grc_findings`,
//! `grc_control_tasks`, `grc_reports`), the asset→risk→control→control-task
//! chain plus the finding→asset joins, and the GRC-role policy matrix
//! (risk-owner full, auditor read-only with FIELD-level masking on the
//! financial columns, grc-admin). It carries the
//! [`FINDINGS_SCHEMA_VERSION`] mirror pin
//! (`mitred.findings/v1` — the schema the enforced security-CI emits) and the
//! NIS2/CER deadline-engine semantics on `grc_control_tasks`.
//!
//! # Apply path — the parity-critical mechanism, honestly scoped
//!
//! The fork applies schema through `POST /collections` →
//! `CollectionsService.createOne` (`api/src/services/collections.ts:65-267`),
//! which in ONE transaction scope runs the DDL, the `directus_fields` meta
//! rows and the `directus_collections` meta row. The Rust router does NOT yet
//! route `/collections`, `/relations` or `/permissions` (see
//! `crates/api/src/server.rs` — only ping/info/health + the items slice; the
//! schema-management rung is open work, escalated in
//! `CONTRACT-grc.toml [engine_coverage]`, never faked). Until that rung
//! lands, [`GrcPack::apply`] drives the exact same transaction-scope writes
//! the fork's service would issue — DDL + meta rows + roles/policies/access/
//! permissions — through [`directus_db::Db`]. The byte-frozen snapshot
//! artifact (`tests/goldens/grc/pack-snapshot.json`) is shaped as the fork's
//! `RawCollection`/`Relation` payloads so the schema-apply rung consumes this
//! exact pack verbatim through the routes.
//!
//! Downstream seams: [`GrcPack::collections_index`] is the table the
//! economics wave's tenant fixture and the mitred interchange (agents/
//! policies nodes) populate against; `fixtures/econ/healthcare-dc.toml` is
//! the standing healthcare-DC tenant data the acceptance test seeds and the
//! quantitative waves read through the same permission-gated API.

use directus_db::{Db, DbError, Sql};
use serde_json::Value;

/// The findings mirror's schema version — `.scanning/findings-schema.json`
/// (`mitred.findings/v1`), pinned in the repo's living.toml `[scanning]`
/// section. Consumers reject any other value.
pub const FINDINGS_SCHEMA_VERSION: &str = "mitred.findings/v1";

/// The machine-checked contract for this pack (CONTRACT-grc.toml): drift
/// fails the test suite, not an operator.
pub const CONTRACT_GRC_TOML: &str = include_str!("../CONTRACT-grc.toml");

/// The physical column type a pack field lowers to per dialect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrcFieldType {
    /// Whole-number column (`BIGINT` in the pack's declared lowering).
    Integer,
    /// `VARCHAR(255)` — knex `string` in the fork's create payload.
    String,
    /// Free-text column (`TEXT`).
    Text,
    /// Integer money (whole dollars) — `BIGINT`. The masked-financial class.
    Money,
    /// `BOOLEAN` column.
    Boolean,
    /// JSON document — pack posture: `TEXT` carrying serialized JSON on every
    /// dialect (fork uses `jsonb` on pg; the determinism posture is
    /// documented in CONTRACT-grc.toml; the schema-apply rung owns the
    /// per-dialect json typing).
    Json,
    /// Temporal instant — pack posture: `TEXT` carrying ISO-8601 strings so
    /// readback bytes stay identical across dialects (real per-dialect
    /// timestamp typing is the schema-apply rung's surface).
    Timestamp,
}

impl GrcFieldType {
    /// knex type vocabulary (the fork's `RawField.type`).
    pub const fn node_type(self) -> &'static str {
        match self {
            Self::Integer => "integer",
            Self::String => "string",
            Self::Text => "text",
            Self::Money => "bigInteger",
            Self::Boolean => "boolean",
            Self::Json => "json",
            Self::Timestamp => "timestamp",
        }
    }
}

/// One declared pack field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrcFieldSpec {
    /// Column name.
    pub field: &'static str,
    /// Physical/node type.
    pub r#type: GrcFieldType,
    /// The primary key column (exactly one per collection).
    pub primary: bool,
    /// Financial column — the auditor persona's FIELD-level mask target.
    pub financial: bool,
    /// Declared nullable (informational: the pack seeds complete rows).
    pub nullable: bool,
    /// Human description (snapshot `meta.note`).
    pub note: &'static str,
}

/// One declared pack collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrcCollectionSpec {
    /// The collection name as the pack schema declares it.
    pub collection: &'static str,
    /// Human description (snapshot `meta.note`).
    pub note: &'static str,
    /// The declared field specs, in pack-schema declaration order.
    pub fields: &'static [GrcFieldSpec],
}

/// One declared m2o relation (many side → one side).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrcRelationSpec {
    /// Many-side collection.
    pub collection: &'static str,
    /// Many-side field.
    pub field: &'static str,
    /// One-side collection.
    pub related_collection: &'static str,
}

/// One declared permission row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrcPermissionSpec {
    /// The collection the row gates.
    pub collection: &'static str,
    /// `read | create | update | delete`.
    pub action: &'static str,
    /// The fields CSV (fork `directus_permissions.fields`). `Some("*")` grants
    /// all fields. A row whose CSV omits a field masks it (fork
    /// `validatePathPermissions` byte semantics) — the auditor's mask lives
    /// here, not in column redaction.
    pub fields: &'static str,
}

/// One declared policy + its permission rows (fork: `directus_policies` +
/// `directus_permissions` joined through `directus_access`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrcPolicySpec {
    /// The policy name (fork `directus_policies.policy`).
    pub policy: &'static str,
    /// The persona's role id string.
    pub role: &'static str,
    /// The persona's human role name.
    pub role_name: &'static str,
    /// The persona's user id string.
    pub user: &'static str,
    /// Static token the persona authenticates with (fork static-token branch:
    /// `SELECT id, role FROM directus_users WHERE token = ? AND status='active'`).
    pub token: &'static str,
    /// `app_access` (fork additive merge with admin_access=false — none of the
    /// GRC roles is a global admin; the bootstrap admin rider is the fixture's,
    /// per the `[quirk_ledger.quirks.bootstrap_env_only]` posture).
    pub app_access: bool,
    /// The permission rows joined to this policy (fork `directus_access`).
    pub permissions: &'static [GrcPermissionSpec],
}

/// The financial mask column names per collection (the CONTRACT-grc
/// `grc-role-matrix` rule machine-checks these against the personas).
pub const MASKED_FINANCIAL_FIELDS: &[(&str, &[&str])] = &[
    (
        "grc_assets",
        &["annual_revenue_impact", "compliance_budget"],
    ),
    ("grc_reports", &["financial_exposure", "premium_delta"]),
];

const ASSET_FIELDS: &[GrcFieldSpec] = &[
    GrcFieldSpec {
        field: "id",
        r#type: GrcFieldType::Integer,
        primary: true,
        financial: false,
        nullable: false,
        note: "primary key",
    },
    GrcFieldSpec {
        field: "name",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "asset name",
    },
    GrcFieldSpec {
        field: "asset_type",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "class: data-center, clinical-system, identity, archive",
    },
    GrcFieldSpec {
        field: "criticality",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "critical | high | medium | low",
    },
    GrcFieldSpec {
        field: "environment",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "production | staging | ot",
    },
    GrcFieldSpec {
        field: "location",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "data-center site",
    },
    GrcFieldSpec {
        field: "annual_revenue_impact",
        r#type: GrcFieldType::Money,
        primary: false,
        financial: true,
        nullable: false,
        note: "FINANCIAL — masked from the auditor persona",
    },
    GrcFieldSpec {
        field: "compliance_budget",
        r#type: GrcFieldType::Money,
        primary: false,
        financial: true,
        nullable: false,
        note: "FINANCIAL — masked from the auditor persona",
    },
    GrcFieldSpec {
        field: "notes",
        r#type: GrcFieldType::Text,
        primary: false,
        financial: false,
        nullable: true,
        note: "free text",
    },
];

const RISK_FIELDS: &[GrcFieldSpec] = &[
    GrcFieldSpec {
        field: "id",
        r#type: GrcFieldType::Integer,
        primary: true,
        financial: false,
        nullable: false,
        note: "primary key",
    },
    GrcFieldSpec {
        field: "title",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "risk title",
    },
    GrcFieldSpec {
        field: "description",
        r#type: GrcFieldType::Text,
        primary: false,
        financial: false,
        nullable: true,
        note: "risk description",
    },
    GrcFieldSpec {
        field: "asset",
        r#type: GrcFieldType::Integer,
        primary: false,
        financial: false,
        nullable: false,
        note: "m2o → grc_assets (chain start)",
    },
    GrcFieldSpec {
        field: "likelihood",
        r#type: GrcFieldType::Integer,
        primary: false,
        financial: false,
        nullable: false,
        note: "1-5 axis (heatmap vector half)",
    },
    GrcFieldSpec {
        field: "impact",
        r#type: GrcFieldType::Integer,
        primary: false,
        financial: false,
        nullable: false,
        note: "1-5 axis (heatmap vector half)",
    },
    GrcFieldSpec {
        field: "risk_score",
        r#type: GrcFieldType::Integer,
        primary: false,
        financial: false,
        nullable: false,
        note: "likelihood × impact",
    },
    GrcFieldSpec {
        field: "risk_treatment",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "mitigate | accept | transfer | avoid",
    },
    GrcFieldSpec {
        field: "status",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "open | mitigated | accepted",
    },
];

const CONTROL_FIELDS: &[GrcFieldSpec] = &[
    GrcFieldSpec {
        field: "id",
        r#type: GrcFieldType::Integer,
        primary: true,
        financial: false,
        nullable: false,
        note: "primary key",
    },
    GrcFieldSpec {
        field: "control_id",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "NIST 800-53 id, e.g. AC-3",
    },
    GrcFieldSpec {
        field: "name",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "control name",
    },
    GrcFieldSpec {
        field: "description",
        r#type: GrcFieldType::Text,
        primary: false,
        financial: false,
        nullable: true,
        note: "control description",
    },
    GrcFieldSpec {
        field: "framework",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "NIST-800-53 | NIS2 | CER",
    },
    GrcFieldSpec {
        field: "d3fend_technique",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: true,
        note: "D3FEND defense mapping",
    },
    GrcFieldSpec {
        field: "risk",
        r#type: GrcFieldType::Integer,
        primary: false,
        financial: false,
        nullable: false,
        note: "m2o → grc_risks",
    },
    GrcFieldSpec {
        field: "implementation_status",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "planned | in-progress | enforced",
    },
];

const ASSESSMENT_FIELDS: &[GrcFieldSpec] = &[
    GrcFieldSpec {
        field: "id",
        r#type: GrcFieldType::Integer,
        primary: true,
        financial: false,
        nullable: false,
        note: "primary key",
    },
    GrcFieldSpec {
        field: "risk",
        r#type: GrcFieldType::Integer,
        primary: false,
        financial: false,
        nullable: false,
        note: "m2o → grc_risks",
    },
    GrcFieldSpec {
        field: "assessed_by",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "assessor",
    },
    GrcFieldSpec {
        field: "assessment_date",
        r#type: GrcFieldType::Timestamp,
        primary: false,
        financial: false,
        nullable: false,
        note: "ISO-8601 instant",
    },
    GrcFieldSpec {
        field: "method",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "interview | inspection | test",
    },
    GrcFieldSpec {
        field: "controls_tested",
        r#type: GrcFieldType::Integer,
        primary: false,
        financial: false,
        nullable: false,
        note: "count",
    },
    GrcFieldSpec {
        field: "score",
        r#type: GrcFieldType::Integer,
        primary: false,
        financial: false,
        nullable: false,
        note: "0-100 effectiveness",
    },
];

const FINDINGS_FIELDS: &[GrcFieldSpec] = &[
    GrcFieldSpec {
        field: "id",
        r#type: GrcFieldType::Integer,
        primary: true,
        financial: false,
        nullable: false,
        note: "primary key",
    },
    GrcFieldSpec {
        field: "schema_version",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "FINDINGS_SCHEMA_VERSION pin (v1 envelope 'schema' key)",
    },
    GrcFieldSpec {
        field: "generated_at",
        r#type: GrcFieldType::Timestamp,
        primary: false,
        financial: false,
        nullable: false,
        note: "v1 envelope generated_at",
    },
    GrcFieldSpec {
        field: "tool",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "zap | nuclei | sqlmap | aggregate",
    },
    GrcFieldSpec {
        field: "scan_kind",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "passive | active",
    },
    GrcFieldSpec {
        field: "target_ref",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "loopback scan origin",
    },
    GrcFieldSpec {
        field: "scan_meta",
        r#type: GrcFieldType::Json,
        primary: false,
        financial: false,
        nullable: true,
        note: "v1 scan_meta provenance document",
    },
    GrcFieldSpec {
        field: "observation_id",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "v1 observation id — dedupe key half",
    },
    GrcFieldSpec {
        field: "title",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "v1 title (verbatim)",
    },
    GrcFieldSpec {
        field: "tool_id",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "v1 tool_id join key",
    },
    GrcFieldSpec {
        field: "severity",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "critical | high | medium | low | info | unknown",
    },
    GrcFieldSpec {
        field: "confidence",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "high | medium | low | unknown | false-positive",
    },
    GrcFieldSpec {
        field: "cwe_id",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: true,
        note: "CWE-<n>, nullable",
    },
    GrcFieldSpec {
        field: "capec_id",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: true,
        note: "CAPEC-<n>, nullable",
    },
    GrcFieldSpec {
        field: "attack_ids",
        r#type: GrcFieldType::Json,
        primary: false,
        financial: false,
        nullable: true,
        note: "ATT&CK technique ids array",
    },
    GrcFieldSpec {
        field: "request_excerpt",
        r#type: GrcFieldType::Text,
        primary: false,
        financial: false,
        nullable: true,
        note: "v1 request excerpt",
    },
    GrcFieldSpec {
        field: "remediation_ref",
        r#type: GrcFieldType::Text,
        primary: false,
        financial: false,
        nullable: true,
        note: "v1 remediation reference",
    },
    GrcFieldSpec {
        field: "asset",
        r#type: GrcFieldType::Integer,
        primary: false,
        financial: false,
        nullable: true,
        note: "m2o → grc_assets (finding→asset join)",
    },
];

const TASK_FIELDS: &[GrcFieldSpec] = &[
    GrcFieldSpec {
        field: "id",
        r#type: GrcFieldType::Integer,
        primary: true,
        financial: false,
        nullable: false,
        note: "primary key",
    },
    GrcFieldSpec {
        field: "control",
        r#type: GrcFieldType::Integer,
        primary: false,
        financial: false,
        nullable: false,
        note: "m2o → grc_controls",
    },
    GrcFieldSpec {
        field: "title",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "task title",
    },
    GrcFieldSpec {
        field: "description",
        r#type: GrcFieldType::Text,
        primary: false,
        financial: false,
        nullable: true,
        note: "task description",
    },
    GrcFieldSpec {
        field: "deadline_source",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "NIS2 | CER | NIST-800-53",
    },
    GrcFieldSpec {
        field: "deadline_article",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "directive/regulation article pin",
    },
    GrcFieldSpec {
        field: "deadline_due",
        r#type: GrcFieldType::Timestamp,
        primary: false,
        financial: false,
        nullable: false,
        note: "ISO-8601 instant",
    },
    GrcFieldSpec {
        field: "deadline_status",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "open | done | overdue",
    },
    GrcFieldSpec {
        field: "assigned_to",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: true,
        note: "assignee",
    },
    GrcFieldSpec {
        field: "priority",
        r#type: GrcFieldType::Integer,
        primary: false,
        financial: false,
        nullable: false,
        note: "1 highest",
    },
];

const REPORT_FIELDS: &[GrcFieldSpec] = &[
    GrcFieldSpec {
        field: "id",
        r#type: GrcFieldType::Integer,
        primary: true,
        financial: false,
        nullable: false,
        note: "primary key",
    },
    GrcFieldSpec {
        field: "title",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "report title",
    },
    GrcFieldSpec {
        field: "report_type",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "mitred report type (e.g. risk-financial)",
    },
    GrcFieldSpec {
        field: "generated_by",
        r#type: GrcFieldType::String,
        primary: false,
        financial: false,
        nullable: false,
        note: "producing engine (mitred)",
    },
    GrcFieldSpec {
        field: "financial_exposure",
        r#type: GrcFieldType::Money,
        primary: false,
        financial: true,
        nullable: false,
        note: "FINANCIAL — masked from the auditor persona",
    },
    GrcFieldSpec {
        field: "premium_delta",
        r#type: GrcFieldType::Money,
        primary: false,
        financial: true,
        nullable: false,
        note: "FINANCIAL — masked from the auditor persona",
    },
    GrcFieldSpec {
        field: "summary",
        r#type: GrcFieldType::Text,
        primary: false,
        financial: false,
        nullable: true,
        note: "report summary",
    },
    GrcFieldSpec {
        field: "report_payload",
        r#type: GrcFieldType::Json,
        primary: false,
        financial: false,
        nullable: true,
        note: "byte-identical mitred report carrier",
    },
    GrcFieldSpec {
        field: "generated_at",
        r#type: GrcFieldType::Timestamp,
        primary: false,
        financial: false,
        nullable: false,
        note: "ISO-8601 instant",
    },
];

const ALL_COLLECTIONS: &[GrcCollectionSpec] = &[
    GrcCollectionSpec {
        collection: "grc_assets",
        note: "the healthcare-DC tenant's assets (systems, OT, clinical, identity)",
        fields: ASSET_FIELDS,
    },
    GrcCollectionSpec {
        collection: "grc_risks",
        note: "cyber risks on tenant assets with 5×5 heatmap vectors",
        fields: RISK_FIELDS,
    },
    GrcCollectionSpec {
        collection: "grc_controls",
        note: "NIST 800-53 catalog mirror subset tied to living.toml [[frameworks]], mapped to D3FEND defenses",
        fields: CONTROL_FIELDS,
    },
    GrcCollectionSpec {
        collection: "grc_assessments",
        note: "periodic control assessments against risks",
        fields: ASSESSMENT_FIELDS,
    },
    GrcCollectionSpec {
        collection: "grc_findings",
        note: "mitred.findings/v1 observation mirror — the schema the enforced security CI emits",
        fields: FINDINGS_FIELDS,
    },
    GrcCollectionSpec {
        collection: "grc_control_tasks",
        note: "control backlog with NIS2/CER deadline-engine fields",
        fields: TASK_FIELDS,
    },
    GrcCollectionSpec {
        collection: "grc_reports",
        note: "mitred write-back reports (risk-financial) with the byte-identical payload carrier",
        fields: REPORT_FIELDS,
    },
];

const ALL_RELATIONS: &[GrcRelationSpec] = &[
    GrcRelationSpec {
        collection: "grc_risks",
        field: "asset",
        related_collection: "grc_assets",
    },
    GrcRelationSpec {
        collection: "grc_controls",
        field: "risk",
        related_collection: "grc_risks",
    },
    GrcRelationSpec {
        collection: "grc_assessments",
        field: "risk",
        related_collection: "grc_risks",
    },
    GrcRelationSpec {
        collection: "grc_findings",
        field: "asset",
        related_collection: "grc_assets",
    },
    GrcRelationSpec {
        collection: "grc_control_tasks",
        field: "control",
        related_collection: "grc_controls",
    },
];

fn csv(collection: &str, exclude_financial: bool) -> String {
    let spec = GrcPack::collection(collection)
        .unwrap_or_else(|| panic!("pack collection declared: {collection}"));
    spec.fields
        .iter()
        .filter(|field| !(exclude_financial && field.financial))
        .map(|field| field.field)
        .collect::<Vec<_>>()
        .join(",")
}

/// The policy matrix. Fields CSVs are computed from the collection
/// declarations (`'*'` or the explicit mask) — the auditor's FIELD-level
/// masking rides the fork's `directus_permissions.fields` CSV check.
const ALL_POLICIES: &[GrcPolicySpec] = &[
    GrcPolicySpec {
        policy: "policy-grc-risk-owner",
        role: "role-grc-risk-owner",
        role_name: "Risk Owner",
        user: "user-grc-risk-owner",
        token: "grc-token-risk-owner",
        app_access: true,
        permissions: &[
            GrcPermissionSpec {
                collection: "grc_assets",
                action: "read",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_risks",
                action: "read",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_controls",
                action: "read",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_assessments",
                action: "read",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_findings",
                action: "read",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_control_tasks",
                action: "read",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_reports",
                action: "read",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_findings",
                action: "create",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_assessments",
                action: "create",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_control_tasks",
                action: "create",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_reports",
                action: "create",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_control_tasks",
                action: "update",
                fields: "*",
            },
        ],
    },
    GrcPolicySpec {
        policy: "policy-grc-auditor",
        role: "role-grc-auditor",
        role_name: "Auditor",
        user: "user-grc-auditor",
        token: "grc-token-auditor",
        app_access: true,
        permissions: &[
            GrcPermissionSpec {
                collection: "grc_assets",
                action: "read",
                fields: "MASK:grc_assets",
            },
            GrcPermissionSpec {
                collection: "grc_risks",
                action: "read",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_controls",
                action: "read",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_assessments",
                action: "read",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_findings",
                action: "read",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_control_tasks",
                action: "read",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_reports",
                action: "read",
                fields: "MASK:grc_reports",
            },
        ],
    },
    GrcPolicySpec {
        policy: "policy-grc-admin",
        role: "role-grc-admin",
        role_name: "GRC Administrator",
        user: "user-grc-admin",
        token: "grc-token-grc-admin",
        app_access: true,
        permissions: &[
            GrcPermissionSpec {
                collection: "grc_assets",
                action: "read",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_assets",
                action: "create",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_assets",
                action: "update",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_assets",
                action: "delete",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_risks",
                action: "read",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_risks",
                action: "create",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_risks",
                action: "update",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_risks",
                action: "delete",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_controls",
                action: "read",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_controls",
                action: "create",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_controls",
                action: "update",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_controls",
                action: "delete",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_assessments",
                action: "read",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_assessments",
                action: "create",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_assessments",
                action: "update",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_assessments",
                action: "delete",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_findings",
                action: "read",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_findings",
                action: "create",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_findings",
                action: "update",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_findings",
                action: "delete",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_control_tasks",
                action: "read",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_control_tasks",
                action: "create",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_control_tasks",
                action: "update",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_control_tasks",
                action: "delete",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_reports",
                action: "read",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_reports",
                action: "create",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_reports",
                action: "update",
                fields: "*",
            },
            GrcPermissionSpec {
                collection: "grc_reports",
                action: "delete",
                fields: "*",
            },
        ],
    },
];

/// The GRC pack — the deterministic snapshot the control test applies.
pub struct GrcPack;

/// Deterministic id spaces for the pack's uuid-format row ids (fork column
/// types: `20240806A-permissions-policies.ts` — uuid primaries; the fixture
/// boots VARCHAR(36) columns and the fork-parity rung consumes the same
/// values as native uuids). A version-4/variant-8 shape keeps the literal
/// valid on pg uuid columns.
const PERMISSION_UUID_BASE: u32 = 0xd000_0000;

enum PolicyOrdinal {
    Role = 1,
    Policy = 2,
    Access = 3,
    User = 4,
}

impl PolicyOrdinal {
    fn ordinal(self) -> u32 {
        self as u32
    }
}

impl GrcPack {
    /// Per-policy id base (ordinal blocks of 0x100) — declared once so the
    /// apply statements and the snapshot artifact derive identical ids.
    pub fn policy_uuid_base(policy_index: usize) -> u32 {
        0xa000_0000 + (u32::try_from(policy_index).expect("small") * 0x100)
    }

    /// Deterministic uuid-format id literal: `{:08x}-0000-4000-8000-{:012x}`.
    pub fn uuid(base: u32, ordinal: u32) -> String {
        format!("{base:08x}-0000-4000-8000-{ordinal:012x}")
    }

    /// The policy row's uuid id (the `directus_access.policy` join value).
    pub fn policy_uuid(policy_index: usize) -> String {
        Self::uuid(
            Self::policy_uuid_base(policy_index),
            PolicyOrdinal::Policy as u32,
        )
    }

    /// The role row's uuid id.
    pub fn role_uuid(policy_index: usize) -> String {
        Self::uuid(
            Self::policy_uuid_base(policy_index),
            PolicyOrdinal::Role as u32,
        )
    }

    /// The persona user row's uuid id.
    pub fn user_uuid(policy_index: usize) -> String {
        Self::uuid(
            Self::policy_uuid_base(policy_index),
            PolicyOrdinal::User as u32,
        )
    }

    /// The permission row's uuid id by global declaration index (1-based).
    pub fn permission_uuid(index: usize) -> String {
        Self::uuid(PERMISSION_UUID_BASE, u32::try_from(index).expect("small"))
    }
}

impl GrcPack {
    /// The declared collections in snapshot order.
    pub const COLLECTIONS: &'static [GrcCollectionSpec] = ALL_COLLECTIONS;

    /// The declared m2o relations (asset→risk→control→control-task chain,
    /// finding→asset join, assessment→risk join).
    pub const RELATIONS: &'static [GrcRelationSpec] = ALL_RELATIONS;

    /// The declared GRC-role policy matrix. An anonymous request carries no
    /// policy and is denied (no anonymous rows are declared).
    pub const POLICIES: &'static [GrcPolicySpec] = ALL_POLICIES;

    /// One collection's spec by name.
    pub fn collection(name: &str) -> Option<&'static GrcCollectionSpec> {
        Self::COLLECTIONS
            .iter()
            .find(|spec| spec.collection == name)
    }

    /// The collections/fields table for the downstream waves (the economics
    /// wave's tenant fixture and the mitred interchange agents/policies
    /// nodes populate against this).
    pub fn collections_index() -> Vec<(&'static str, Vec<&'static str>)> {
        Self::COLLECTIONS
            .iter()
            .map(|spec| {
                (
                    spec.collection,
                    spec.fields.iter().map(|field| field.field).collect(),
                )
            })
            .collect()
    }

    /// The financial-masked columns per collection (CONTRACT-grc
    /// `grc-role-matrix` machine-check source).
    pub fn financial_fields() -> Vec<(&'static str, Vec<&'static str>)> {
        let declared: Vec<(&'static str, Vec<&'static str>)> = MASKED_FINANCIAL_FIELDS
            .iter()
            .map(|(collection, fields)| (*collection, fields.to_vec()))
            .collect();

        let derived: Vec<(&'static str, Vec<&'static str>)> = Self::COLLECTIONS
            .iter()
            .map(|spec| {
                (
                    spec.collection,
                    spec.fields
                        .iter()
                        .filter(|field| field.financial)
                        .map(|field| field.field)
                        .collect::<Vec<&'static str>>(),
                )
            })
            .filter(|(_, fields)| !fields.is_empty())
            .collect();

        // The declaration and the flags must agree — a drift is a pack bug.
        assert_eq!(
            declared, derived,
            "MASKED_FINANCIAL_FIELDS drifted from the field flags"
        );

        derived
    }

    /// Apply the pack — DDL, meta rows, role/policy/access/permission rows
    /// and the findings dedupe unique index in ONE transaction scope. The
    /// fork's `CollectionsService.createOne` runs its DDL + meta inside
    /// `transaction(this.knex, …)` (services/collections.ts:157-267).
    ///
    /// Supported dialects: Sqlite (hermetic default) and Postgres (the
    /// flag-gated rung variant). Others are loud
    /// `DbError::UnsupportedDialect` — rung follow-ups per
    /// `CONTRACT-grc.toml [engine_coverage].rungs`, not silent fallbacks.
    pub async fn apply(db: &Db) -> Result<(), DbError> {
        let statements = Self::apply_statements(db.dialect())?;
        db.execute_in_transaction(&statements).await
    }

    /// Every apply statement, in fork-service order: DDL → meta → relations
    /// → roles/policies → access/permissions → dedupe index.
    pub fn apply_statements(dialect: directus_db::Dialect) -> Result<Vec<Sql>, DbError> {
        if !matches!(
            dialect,
            directus_db::Dialect::Sqlite | directus_db::Dialect::Postgres
        ) {
            return Err(DbError::UnsupportedDialect {
                dialect: dialect.as_client().to_owned(),
            });
        }

        let mut statements = Vec::new();

        // ── DDL: the physical collections ────────────────────────────────
        for spec in Self::COLLECTIONS {
            statements.push(Self::create_table(spec, dialect));
        }

        statements.push(Sql::raw(
            "CREATE UNIQUE INDEX grc_findings_tool_observation_unique \
             ON grc_findings (tool, observation_id)",
        ));

        // ── directus_collections meta rows ───────────────────────────────
        for spec in Self::COLLECTIONS {
            let mut statement = Sql::raw(
                "INSERT INTO directus_collections (collection, singleton, accountability, sort_field, status, note) VALUES (",
            );
            push_binds(
                &mut statement,
                [
                    serde_json::Value::String(spec.collection.to_owned()),
                    serde_json::Value::Bool(false),
                    serde_json::Value::String("all".to_owned()),
                    serde_json::Value::Null,
                    serde_json::Value::String("active".to_owned()),
                    serde_json::Value::String(spec.note.to_owned()),
                ],
            );
            statement.text.push(')');
            statements.push(statement);
        }

        // ── directus_relations meta rows (m2o; no o2m alias direction —
        //    the alias-free fixture posture of the engine's seed fixtures) ─
        for relation in Self::RELATIONS {
            let mut statement = Sql::raw(
                "INSERT INTO directus_relations (many_collection, many_field, one_collection, one_field, junction_field) VALUES (",
            );
            push_binds(
                &mut statement,
                [
                    serde_json::Value::String(relation.collection.to_owned()),
                    serde_json::Value::String(relation.field.to_owned()),
                    serde_json::Value::String(relation.related_collection.to_owned()),
                    serde_json::Value::Null,
                    serde_json::Value::Null,
                ],
            );
            statement.text.push(')');
            statements.push(statement);
        }

        // ── roles + policies + access + users ────────────────────────────
        for (policy_index, policy) in Self::POLICIES.iter().enumerate() {
            let base = Self::policy_uuid_base(policy_index);
            let role_uuid = Self::uuid(base, PolicyOrdinal::Role.ordinal());
            let policy_uuid = Self::uuid(base, PolicyOrdinal::Policy.ordinal());

            let mut role = SqlList::new(Sql::raw(
                "INSERT INTO directus_roles (id, name, parent) VALUES (",
            ));
            role.uuid(dialect, Value::String(role_uuid.clone()));
            role.text(Value::String(policy.role_name.to_owned()));
            // NULL rides the uuid cast too (pg refuses a text-typed NULL into
            // the uuid column — 42804).
            role.uuid(dialect, Value::Null);
            statements.push(role.close());

            let mut policy_row = SqlList::new(Sql::raw(
                "INSERT INTO directus_policies (id, ip_access, admin_access, app_access) VALUES (",
            ));
            policy_row.uuid(dialect, Value::String(policy_uuid.clone()));
            policy_row.text(Value::Null);
            policy_row.text(Value::Bool(false));
            policy_row.text(Value::Bool(policy.app_access));
            statements.push(policy_row.close());

            let mut access = SqlList::new(Sql::raw(
                "INSERT INTO directus_access (id, role, \"user\", policy) VALUES (",
            ));
            access.uuid(
                dialect,
                Value::String(Self::uuid(base, PolicyOrdinal::Access.ordinal())),
            );
            access.uuid(dialect, Value::String(role_uuid.clone()));
            access.uuid(dialect, Value::Null);
            access.uuid(dialect, Value::String(policy_uuid.clone()));
            statements.push(access.close());

            let mut user = SqlList::new(Sql::raw(
                "INSERT INTO directus_users (id, status, role, token) VALUES (",
            ));
            user.uuid(
                dialect,
                Value::String(Self::uuid(base, PolicyOrdinal::User.ordinal())),
            );
            user.text(Value::String("active".to_owned()));
            user.uuid(dialect, Value::String(role_uuid.clone()));
            // Static tokens hashed at rest (defensive rung); the
            // persona still presents the plaintext token.
            user.text(Value::String(directus_auth::hash_static_token(
                &policy.token,
            )));
            statements.push(user.close());
        }

        // ── permission rows: every declared row is seeded (update/delete
        //    ride inert until the M4 write rung routes those actions) ─────
        let mut permission_index = 0usize;
        for policy_index in 0..Self::POLICIES.len() {
            let policy = &Self::POLICIES[policy_index];
            let policy_uuid = Self::policy_uuid(policy_index);

            for permission in policy.permissions.iter() {
                permission_index += 1;
                let fields_csv = if let Some(masked) = permission.fields.strip_prefix("MASK:") {
                    csv(masked, true)
                } else {
                    permission.fields.to_owned()
                };

                let mut statement = SqlList::new(Sql::raw(
                    "INSERT INTO directus_permissions (id, policy, collection, action, fields, permissions, validation) VALUES (",
                ));
                statement.uuid(
                    dialect,
                    Value::String(Self::permission_uuid(permission_index)),
                );
                statement.uuid(dialect, Value::String(policy_uuid.clone()));
                statement.text(Value::String(permission.collection.to_owned()));
                statement.text(Value::String(permission.action.to_owned()));
                statement.text(Value::String(fields_csv));
                statement.text(Value::Null);
                statement.text(Value::Null);
                statements.push(statement.close());
            }
        }

        Ok(statements)
    }

    fn create_table(spec: &GrcCollectionSpec, dialect: directus_db::Dialect) -> Sql {
        let mut sql = Sql::empty();
        sql.text.push_str("CREATE TABLE ");
        sql.text.push_str(spec.collection);
        sql.text.push_str(" (");

        for (index, field) in spec.fields.iter().enumerate() {
            if index > 0 {
                sql.text.push_str(", ");
            }

            if field.primary {
                // Fork: createOne injects the primary key when none is
                // declared — `id` integer with auto increment
                // (services/collections.ts:132-146).
                match dialect {
                    directus_db::Dialect::Sqlite => sql.text.push_str("id INTEGER PRIMARY KEY"),
                    directus_db::Dialect::Postgres => sql.text.push_str("id SERIAL PRIMARY KEY"),
                    _ => unreachable!("dialect gate"),
                };
                continue;
            }

            sql.text.push_str(field.field);
            sql.text.push(' ');
            let ddl = match field.r#type {
                GrcFieldType::Integer => "INTEGER",
                GrcFieldType::String => "VARCHAR(255)",
                GrcFieldType::Text => "TEXT",
                GrcFieldType::Money => "BIGINT",
                GrcFieldType::Boolean => "BOOLEAN",
                GrcFieldType::Json => "TEXT",
                GrcFieldType::Timestamp => "TEXT",
            };
            sql.text.push_str(ddl);
        }

        sql.text.push(')');
        sql
    }

    /// The fork-snapshot-shaped pack artifact — the byte-frozen input the
    /// schema-apply rung (`POST /collections` + `/relations` +
    /// `/permissions`) consumes verbatim. Struct fields serialize in
    /// declaration order (serde_json `preserve_order`).
    pub fn snapshot(&self) -> String {
        use serde_json::json;

        let collections = Self::COLLECTIONS
            .iter()
            .map(|spec| {
                let fields = spec
                    .fields
                    .iter()
                    .map(|field| {
                        json!({
                            "field": field.field,
                            "type": field.r#type.node_type(),
                            "meta": {
                                "collection": spec.collection,
                                "field": field.field,
                                "hidden": false,
                                "note": field.note,
                            },
                            "schema": {
                                "is_primary_key": field.primary,
                                "has_auto_increment": field.primary,
                            },
                        })
                    })
                    .collect::<Vec<_>>();

                json!({
                    "collection": spec.collection,
                    "meta": {
                        "collection": spec.collection,
                        "note": spec.note,
                        "hidden": false,
                        "singleton": false,
                        "accountability": "all",
                        "sort_field": serde_json::Value::Null,
                        "status": "active",
                    },
                    "fields": fields,
                })
            })
            .collect::<Vec<_>>();

        let relations = Self::RELATIONS
            .iter()
            .map(|relation| {
                json!({
                    "collection": relation.collection,
                    "field": relation.field,
                    "related_collection": relation.related_collection,
                    "schema": { "on_delete": "SET NULL" },
                    "meta": {
                        "one_field": serde_json::Value::Null,
                        "junction_field": serde_json::Value::Null,
                    },
                })
            })
            .collect::<Vec<_>>();

        let policies = Self::POLICIES
            .iter()
            .enumerate()
            .map(|(index, policy)| {
                let role_uuid = Self::role_uuid(index);
                let policy_uuid = Self::policy_uuid(index);
                let user_uuid = Self::user_uuid(index);

                let permissions = policy
                    .permissions
                    .iter()
                    .map(|permission| {
                        let fields = if let Some(masked) = permission.fields.strip_prefix("MASK:") {
                            csv(masked, true)
                        } else {
                            permission.fields.to_owned()
                        };
                        json!({
                            "policy": policy_uuid,
                            "policy_name": policy.policy,
                            "collection": permission.collection,
                            "action": permission.action,
                            "fields": fields,
                            "permissions": serde_json::Value::Null,
                            "validation": serde_json::Value::Null,
                        })
                    })
                    .collect::<Vec<_>>();

                json!({
                    "role": { "id": role_uuid, "name": policy.role_name },
                    "policy": {
                        "id": policy_uuid,
                        "name": policy.policy,
                        "ip_access": serde_json::Value::Null,
                        "admin_access": false,
                        "app_access": policy.app_access,
                    },
                    "user": { "id": user_uuid, "token": policy.token },
                    "permissions": permissions,
                })
            })
            .collect::<Vec<_>>();

        let findings_unique = json!({
            "collection": "grc_findings",
            "columns": ["tool", "observation_id"],
            "name": "grc_findings_tool_observation_unique",
        });

        let document = json!({
            "pack": {
                "name": "grc-control-pack",
                "findings_schema_version": FINDINGS_SCHEMA_VERSION,
                "findings_unique_index": findings_unique,
            },
            "collections": collections,
            "relations": relations,
            "policies": policies,
        });

        serde_json::to_string(&document).expect("pack snapshot serializes (typed sources)")
    }
}

/// Bind a list of JSON values onto a fragment (fragment.rs bind-marker order).
fn push_binds(statement: &mut Sql, values: impl IntoIterator<Item = serde_json::Value>) {
    for value in values {
        statement.push_bind(value);
        statement.text.push_str(", ");
    }

    // The last ", " is not wanted by callers that close with ' themselves —
    // trim the trailing separator so the tail bind lands exactly before the
    // closing paren the caller pushes.
    if statement.text.ends_with(", ") {
        let new_len = statement.text.len() - 2;
        statement.text.truncate(new_len);
    }
}

/// A bind-list fragment: one `Sql` with `(...)`-style bind management —
/// comma separators between binds, closes with `)`.
struct SqlList {
    sql: Sql,
    first: bool,
}

impl SqlList {
    fn new(sql: Sql) -> Self {
        Self { sql, first: true }
    }

    /// Push the `, ` separator ahead of everything but the first bind.
    fn separator(&mut self) {
        if self.first {
            self.first = false;
        } else {
            self.sql.text.push_str(", ");
        }
    }

    /// Bind one value that lands in a uuid-typed column: on pg (and the pg-wire
    /// cockroach rung) append the fork's `::uuid` cast — the established
    /// convention (`crates/permissions/src/policy.rs`: `cast_suffix(dialect,
    /// "uuid")` after `push_bind`; fragment.rs knex-untyped-param semantics).
    fn uuid(&mut self, dialect: directus_db::Dialect, value: serde_json::Value) {
        self.separator();
        self.sql.push_bind(value);

        if matches!(
            dialect,
            directus_db::Dialect::Postgres | directus_db::Dialect::CockroachDb
        ) {
            self.sql.text.push_str(
                directus_db::cast_suffix(directus_db::Dialect::Postgres, "uuid").as_str(),
            );
        }
    }

    /// Bind one plain value (text/bool/null — driver-inferred per dialect).
    fn text(&mut self, value: serde_json::Value) {
        self.separator();
        self.sql.push_bind(value);
    }

    fn close(mut self) -> Sql {
        self.sql.text.push(')');
        self.sql
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CONTRACT-grc.toml machine-check (crates/db + crates/schema include_str!
    /// convention): the contract parses and every invariant row is present.
    #[test]
    fn contract_grc_is_valid_and_names_its_proofs() {
        let contract: toml::Value =
            toml::from_str(CONTRACT_GRC_TOML).expect("CONTRACT-grc.toml parses");

        let invariants = contract
            .get("invariants")
            .and_then(toml::Value::as_array)
            .expect("invariants array");
        assert!(!invariants.is_empty(), "the contract carries invariants");

        let expected_ids = [
            "grc-role-matrix",
            "findings-mirror-schema-pin",
            "deadline-engine-nis2-cer",
            "apply-path-through-the-engine",
            "permission-matrix-through-the-gate",
            "create-gate-action-is-create",
            "nist-800-53-mirror-tied-to-the-registry",
            "byte-shaped-readbacks",
        ];
        for id in expected_ids {
            assert!(
                invariants
                    .iter()
                    .any(|invariant| invariant.get("id").and_then(toml::Value::as_str) == Some(id)),
                "CONTRACT-grc.toml drift: missing invariant {id}"
            );
        }

        assert!(
            CONTRACT_GRC_TOML.contains(FINDINGS_SCHEMA_VERSION),
            "the contract names the findings mirror version pin"
        );
    }

    /// Seven collections, five chain/join relations, three personas, and the
    /// financial-mask declaration matches the field flags.
    #[test]
    fn pack_inventory_is_complete_and_mask_consistent() {
        assert_eq!(GrcPack::COLLECTIONS.len(), 7);
        assert_eq!(GrcPack::RELATIONS.len(), 5);

        for spec in GrcPack::COLLECTIONS {
            let primaries = spec.fields.iter().filter(|field| field.primary).count();
            assert_eq!(
                primaries, 1,
                "{} declares exactly one primary",
                spec.collection
            );
        }

        for relation in GrcPack::RELATIONS {
            assert!(
                GrcPack::collection(relation.related_collection).is_some(),
                "relation target declared: {relation:?}",
            );
        }

        assert_eq!(GrcPack::financial_fields().len(), 2);
        assert_eq!(GrcPack::POLICIES.len(), 3);
        assert_eq!(FINDINGS_SCHEMA_VERSION, "mitred.findings/v1");
    }

    /// The snapshot is deterministic: two builds are byte-identical, the
    /// findings pin rides verbatim, and the mask CSVs are explicit.
    #[test]
    fn pack_snapshot_is_deterministic() {
        let first = GrcPack.snapshot();
        let second = GrcPack.snapshot();
        assert_eq!(first, second);

        let parsed: serde_json::Value = serde_json::from_str(&first).expect("snapshot JSON");
        assert_eq!(
            parsed["pack"]["findings_schema_version"],
            serde_json::json!(FINDINGS_SCHEMA_VERSION)
        );
        assert_eq!(
            parsed["collections"].as_array().expect("collections").len(),
            7
        );
        assert_eq!(parsed["relations"].as_array().expect("relations").len(), 5);
        assert_eq!(parsed["policies"].as_array().expect("policies").len(), 3);

        let auditor = parsed["policies"]
            .as_array()
            .expect("policies")
            .iter()
            .find(|policy| policy["policy"]["name"] == "policy-grc-auditor")
            .expect("auditor policy");
        let assets_csv = auditor["permissions"]
            .as_array()
            .expect("permissions")
            .iter()
            .find(|row| row["collection"] == "grc_assets")
            .expect("assets row")["fields"]
            .as_str()
            .expect("fields csv");
        assert!(
            !assets_csv.contains("annual_revenue_impact"),
            "auditor assets CSV must mask the financial column: {assets_csv}"
        );
    }
}
