//! Hypergraph emitter conformance — the engine half of the
//! `data_movement.Hypergraph` round-trip row.
//!
//! 1. **Golden determinism**: the shadow_selftest fixture registry shape
//!    (authors/blog_posts/tags/blog_posts_tags junction + policy-admin —
//!    the seed behind `crates/api/tests/goldens/matrix.json`) emits a
//!    byte-frozen document (`RS_WRITE_GOLDENS=1` re-records; default run
//!    is a strict diff, mirroring the harness convention).
//! 2. **Mutation property**: arbitrary schema-shape mutations flow through
//!    the emitter; an emitted document is always contract-valid (ids,
//!    references, fan bounds, key envelope) and a refusal is always a
//!    typed fail-closed error — never an invalid document.
//! 3. **Round trip** (the authoritative gate per
//!    `crates/schema/CONTRACT.toml`): with `MITRED_VALIDATOR_BIN` pointing
//!    at a built mitred binary, the emitted fixture-schema graph is fed to
//!    `mitred report attack-surface` — mitred's fail-closed consumer — and
//!    must accept + render it. Hermetic default: local pre-checks only
//!    (`validate_hypergraph`, the mirror of the mitred validator rules),
//!    and the skip is loud.

use directus_schema::interchange::{
    ContractLimits, GovernanceMetadata, InterchangeEdgeKind, PermissionNode, PolicyNode,
    emit_hypergraph, parse_hypergraph, validate_hypergraph,
};
use directus_schema::{AliasType, FieldType, KnownType, SchemaOverview};
use proptest::prelude::*;
use serde_json::Value;
use std::collections::BTreeMap;

/// Honest empty findings v1 for the round-trip run: this emitter test
/// attaches no scan evidence — the findings contract parses the empty
/// document and the report renders from the interchange alone.
const EMPTY_FINDINGS: &str = r#"{
  "contract": "mitred.findings.v1",
  "generated_by": "directus-schema emitter round-trip test — honest empty findings (no scan evidence attached to this run)",
  "license": "MIT — see docs/MATCHGOITHM.md (open methodology)",
  "findings": [],
  "tested_by": []
}"#;

/// The golden emitted document (written by `RS_WRITE_GOLDENS=1`).
const GOLDEN: &str = include_str!("goldens/interchange/fixture-schema.v1.json");

/// The emitter's run identity for the fixture graph — part of the document,
/// byte-pinned by the golden.
const GENERATED_BY: &str = "directus-schema::interchange emitter — shadow_selftest fixture registry seed (authors/blog_posts/tags/blog_posts_tags junction + policy-admin)";

// ── The fixture registry snapshot (shadow_selftest SEED shape) ──────────

fn field(collection: &str, name: &str, field_type: FieldType) -> directus_schema::Field {
    directus_schema::Field {
        collection: collection.to_owned(),
        field: name.to_owned(),
        field_type,
        meta: None,
        schema: None,
    }
}

fn collection(name: &str, fields: &[(&str, FieldType)]) -> (String, directus_schema::Collection) {
    (
        name.to_owned(),
        directus_schema::Collection {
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

fn relation(collection: &str, field: &str, related_collection: &str) -> directus_schema::Relation {
    directus_schema::Relation {
        collection: collection.to_owned(),
        field: field.to_owned(),
        related_collection: Some(related_collection.to_owned()),
        meta: None,
        schema: None,
    }
}

/// The shadow_selftest fixture registry shape: the four parity-seed user
/// tables + their registry-resolved relation rows + the bootstrap policy.
/// (`directus_policies` carries policy-admin, admin_access=1; the seed has
/// no permission rows — the emitter mirrors exactly what resolves.)
fn fixture_schema_graph() -> (SchemaOverview, GovernanceMetadata) {
    let integer = || FieldType::Known(KnownType::Integer);
    let string = || FieldType::Known(KnownType::String);
    let schema = SchemaOverview {
        collections: [
            collection(
                "authors",
                &[("id", integer()), ("name", string()), ("country", string())],
            ),
            collection(
                "blog_posts",
                &[
                    ("id", integer()),
                    ("title", string()),
                    ("views", integer()),
                    ("published", FieldType::Known(KnownType::Boolean)),
                    ("author", integer()),
                ],
            ),
            collection("tags", &[("id", integer()), ("tag", string())]),
            collection(
                "blog_posts_tags",
                &[("id", integer()), ("post", integer()), ("tag", integer())],
            ),
        ]
        .into_iter()
        .collect(),
        relations: vec![
            relation("blog_posts", "author", "authors"),
            relation("blog_posts_tags", "post", "blog_posts"),
            relation("blog_posts_tags", "tag", "tags"),
        ],
    };
    let governance = GovernanceMetadata {
        policies: vec![PolicyNode {
            id: "policy-admin".to_owned(),
        }],
        ..Default::default()
    };
    (schema, governance)
}

/// The contract envelope: emitted bytes carry only the structural keys the
/// interchange defines (the `no-secrets` CONTRACT row, key half).
fn assert_contract_envelope(text: &str) {
    let value: Value = serde_json::from_str(text).expect("emitted bytes are JSON");
    let document = value.as_object().expect("document object");
    assert_eq!(
        document.keys().map(String::as_str).collect::<Vec<_>>(),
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
                ["from", "to", "kind"].contains(&key.as_str()),
                "edge key {key} is outside the contract envelope"
            );
        }
    }
}

// ── 1. Golden determinism ────────────────────────────────────────────────

#[test]
fn fixture_schema_graph_is_byte_stable_against_the_golden() {
    let (schema, governance) = fixture_schema_graph();
    let text = emit_hypergraph(
        &schema,
        &governance,
        GENERATED_BY,
        ContractLimits::default(),
    )
    .expect("the fixture-schema graph emits");

    // Structure sanity: 21 nodes (4 collections, 13 fields, 3 relations,
    // 1 policy) and 19 edges (16 fan-out, 3 fan-in).
    let document = parse_hypergraph(&text).expect("emitted bytes parse");
    validate_hypergraph(&document, &ContractLimits::default()).expect("contract-valid");
    assert_eq!(document.nodes.len(), 21);
    assert_eq!(document.edges.len(), 19);
    assert_eq!(
        document
            .edges
            .iter()
            .filter(|edge| edge.kind == InterchangeEdgeKind::FanOut)
            .count(),
        16
    );
    assert_eq!(
        document
            .edges
            .iter()
            .filter(|edge| edge.kind == InterchangeEdgeKind::FanIn)
            .count(),
        3
    );
    assert_contract_envelope(&text);

    if std::env::var_os("RS_WRITE_GOLDENS").is_some() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/goldens/interchange/fixture-schema.v1.json");
        std::fs::create_dir_all(path.parent().expect("golden parent")).expect("golden dir");
        std::fs::write(&path, &text).expect("golden write");
        println!("golden re-recorded at {}", path.display());
        return;
    }

    assert_eq!(
        text, GOLDEN,
        "emitted fixture-schema graph drifted from the byte golden"
    );

    // Determinism: a second emit of the same snapshot is byte-identical.
    let again = emit_hypergraph(
        &schema,
        &governance,
        GENERATED_BY,
        ContractLimits::default(),
    )
    .expect("emit");
    assert_eq!(text, again);
}

// ── 2. Mutation property ─────────────────────────────────────────────────

/// Arbitrary-but-consistent schema shapes: collection names and field
/// names are index-derived (uniqueness by construction), relations always
/// name an existing field/target pair, so every generated input is a
/// schema the registry could resolve — the property then checks the
/// fail-closed outcome classes.
fn schema_strategy() -> impl Strategy<Value = (SchemaOverview, GovernanceMetadata)> {
    (
        1usize..=4,
        prop::collection::vec(0usize..=6, 4),
        prop::collection::vec((0usize..4, 0usize..6, 0usize..4), 0..=4),
        prop::option::of(1usize..=2),
        prop::collection::vec((0usize..4, 0usize..2, 0usize..3), 0..=2),
    )
        .prop_map(
            |(collection_count, field_counts, relation_specs, policy_count, permission_specs)| {
                let policy_count = policy_count.unwrap_or(0);
                let mut collections: BTreeMap<String, directus_schema::Collection> =
                    BTreeMap::new();
                for (index, field_count) in field_counts.iter().enumerate().take(collection_count) {
                    let name = format!("c{index}");
                    let mut fields: BTreeMap<String, directus_schema::Field> = BTreeMap::new();
                    for field_index in 0..*field_count {
                        let field_name = format!("f{index}_{field_index}");
                        // Every 5th field is alias-typed (registry-resolved
                        // relational pointers — no field node; the
                        // relation-surfaces-only rule is exercised).
                        let field_type = if field_index % 5 == 4 {
                            FieldType::Alias(AliasType::Group)
                        } else {
                            FieldType::Known(KnownType::Integer)
                        };
                        fields.insert(field_name.clone(), field(&name, &field_name, field_type));
                    }
                    collections.insert(
                        name.clone(),
                        directus_schema::Collection {
                            collection: name.clone(),
                            meta: None,
                            schema: None,
                            fields,
                        },
                    );
                }
                let relations = relation_specs
                    .iter()
                    .filter(|(owner, field_index, target)| {
                        *owner < collection_count
                            && *target < collection_count
                            && field_counts[*owner] > *field_index
                    })
                    .map(|(owner, field_index, target)| directus_schema::Relation {
                        collection: format!("c{owner}"),
                        field: format!("f{owner}_{field_index}"),
                        related_collection: Some(format!("c{target}")),
                        meta: None,
                        schema: None,
                    })
                    .collect();

                let policies = (0..policy_count)
                    .map(|index| PolicyNode {
                        id: format!("p{index}"),
                    })
                    .collect::<Vec<_>>();
                let permissions = permission_specs
                    .iter()
                    .enumerate()
                    .filter(|(_, (owner, policy_index, _))| {
                        *owner < collection_count
                            && policy_count > 0
                            && *policy_index < policy_count
                    })
                    .map(|(index, (owner, policy_index, action))| PermissionNode {
                        id: format!("perm{index}"),
                        policy: format!("p{policy_index}"),
                        collection: format!("c{owner}"),
                        action: ["create", "read", "update", "delete"][*action].to_owned(),
                    })
                    .collect::<Vec<_>>();

                (
                    SchemaOverview {
                        collections,
                        relations,
                    },
                    GovernanceMetadata {
                        policies,
                        permissions,
                        ..Default::default()
                    },
                )
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// P: any schema-shape mutation keeps the outcome contract-shaped —
    /// an emitted document is always contract-valid under the local
    /// mirror of the mitred rules, and every refusal is a typed
    /// fail-closed error. The emit never produces an invalid document
    /// (producers validate, consumers reject — enforced twice).
    #[test]
    fn emitted_graphs_stay_contract_valid(
        (schema, governance) in schema_strategy()
    ) {
        let limits = ContractLimits::default();
        match emit_hypergraph(&schema, &governance, "prop run", limits) {
            Ok(text) => {
                let document = parse_hypergraph(&text)
                    .expect("emitted bytes always parse back");
                validate_hypergraph(&document, &limits)
                    .expect("emitted document always contract-valid");
                assert_contract_envelope(&text);
                let again = emit_hypergraph(&schema, &governance, "prop run", limits)
                    .expect("second emit");
                prop_assert_eq!(text, again, "same snapshot, byte-identical document");
            }
            Err(error) => prop_assert!(
                matches!(
                    error,
                    directus_schema::InterchangeError::FanOutExceeded { .. }
                        | directus_schema::InterchangeError::FanInExceeded { .. }
                        | directus_schema::InterchangeError::DuplicateNodeId(_)
                ),
                "refusals are the typed fail-closed classes, got {error:?}"
            ),
        }
    }
}

// ── 3. The round trip (authoritative gate, flag-gated) ──────────────────

#[test]
fn mitred_validator_round_trip_accepts_the_emitted_surface_graph() {
    let Some(binary) = std::env::var_os("MITRED_VALIDATOR_BIN") else {
        println!(
            "skip: MITRED_VALIDATOR_BIN unset — hermetic default (local pre-checks only; \
             see crates/schema/CONTRACT.toml [invariants] round-trip-gate)"
        );
        return;
    };
    let binary = std::path::PathBuf::from(binary);
    assert!(
        binary.is_file(),
        "MITRED_VALIDATOR_BIN must point at the built mitred binary (got {})",
        binary.display()
    );

    // The mitred.toml the CLI loads fail-closed: explicit env override, or
    // derived by walking up from the binary (`<repo>/target/<profile>/…`).
    let config = std::env::var_os("MITRED_CONFIG")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            let mut ancestor = binary.parent();
            while let Some(dir) = ancestor {
                let candidate = dir.join("mitred.toml");
                if candidate.is_file() {
                    return candidate;
                }
                ancestor = dir.parent();
            }
            panic!(
                "mitred.toml not found above {} — set MITRED_CONFIG",
                binary.display()
            );
        });

    let (schema, governance) = fixture_schema_graph();
    let text = emit_hypergraph(
        &schema,
        &governance,
        GENERATED_BY,
        ContractLimits::default(),
    )
    .expect("emit");

    let dir =
        std::env::temp_dir().join(format!("directus-schema-roundtrip-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("round-trip scratch dir");
    let interchange_path = dir.join("interchange.json");
    let findings_path = dir.join("findings.json");
    let report_path = dir.join("surface-report.md");
    std::fs::write(&interchange_path, &text).expect("interchange write");
    std::fs::write(&findings_path, EMPTY_FINDINGS).expect("findings write");

    let output = std::process::Command::new(&binary)
        .arg("--config")
        .arg(&config)
        .args(["report", "attack-surface"])
        .arg("--interchange")
        .arg(&interchange_path)
        .arg("--findings")
        .arg(&findings_path)
        .arg("--out")
        .arg(&report_path)
        .output()
        .expect("mitred binary runs");
    assert!(
        output.status.success(),
        "mitred REJECTED the engine's emitted interchange (exit {:?})\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let report =
        std::fs::read_to_string(&report_path).expect("the accepted render wrote the report");
    // The header names the emitted graph: producers' surfaces, engine counts.
    assert!(
        report.contains("21 nodes, 19 edges"),
        "report header must name the emitted fixture graph size:\n{report}"
    );
    for surface in [
        "col:blog_posts",
        "col:authors",
        "rel:blog_posts_tags-post",
        "pol:policy-admin",
    ] {
        assert!(
            report.contains(surface),
            "report must carry {surface}:\n{report}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
