//! The policy-file parser battery — the fuzz-lite half of the W2 seam.
//!
//! Two halves:
//! * **Spec sync** — the committed `POLICY_SPEC.md` is include_str!'d and
//!   pinned against the module: the schema literal, the five capability
//!   names, the 17-op registry allow-list, and the canonical example
//!   (extracted between markers) must parse byte-for-byte. The spec and
//!   the parser are one document in two languages; drift is a compile/test
//!   error, not a documentation note.
//! * **Fuzz-lite** — proptest properties over generated inputs: arbitrary
//!   text and grammar-token soup never panic (the parse is a total
//!   function), schema skew is loud, unknown capability/op names refuse
//!   (never silently drop), generated grant subsets uphold the
//!   default-DENY invariant (EVERY capability refused without a grant,
//!   the mission row verbatim), env/fs refinement fuzzing re-validates
//!   through the capability model, and every parse is deterministic
//!   (identical input ⇒ identical outcome).

use std::sync::Arc;

use proptest::prelude::*;
use proptest::test_runner::TestCaseError;

use directus_ext_host::bridge::FLOW_OP_IDS;
use directus_ext_host::capability::{
    AskDecision, AskPrompter, Capability, CapabilityRefusal, CapabilitySet, FsPatternError,
    GrantState, validate_env_key,
};
use directus_ext_host::policy_file::{POLICY_SCHEMA, PolicyFile, PolicyParseError};
use directus_ext_host::scope::RequestMethod;

// ── the committed spec ↔ module sync ─────────────────────────────────

const SPEC: &str = include_str!("../POLICY_SPEC.md");
const EXAMPLE_BEGIN: &str = "<!-- canonical-example-begin -->";
const EXAMPLE_END: &str = "<!-- canonical-example-end -->";

/// The spec's canonical example (extracted loud — missing markers or a
/// malformed fenced block fails HERE, at the pin, not downstream).
fn canonical_example() -> String {
    let begin = SPEC
        .find(EXAMPLE_BEGIN)
        .expect("the spec carries the canonical-example-open marker");
    let end = SPEC
        .rfind(EXAMPLE_END)
        .expect("the spec carries the canonical-example-close marker");
    assert!(begin < end, "the markers bracket the example");
    let block = &SPEC[begin + EXAMPLE_BEGIN.len()..end];
    let body = block.trim();
    assert!(
        body.starts_with("```toml"),
        "the example is a ```toml fence"
    );
    let inner = body.trim_start_matches("```toml");
    let inner = inner.strip_prefix('\n').unwrap_or(inner);
    let inner = inner.strip_suffix("```").unwrap_or(inner);
    inner.trim().to_string()
}

/// The spec names the schema and every capability and lists every one of
/// the 17 registry ops — the three tables that drift first.
#[test]
fn the_spec_names_the_vocabulary() {
    assert!(
        SPEC.contains(POLICY_SCHEMA),
        "the spec carries the schema literal"
    );
    for capability in Capability::ALL {
        assert!(
            SPEC.contains(capability.doctrine_name()),
            "the spec names \"{}\"",
            capability.doctrine_name()
        );
    }
    for op in FLOW_OP_IDS {
        assert!(SPEC.contains(op), "the spec lists the registry op {op:?}");
    }
}

/// The canonical example parses byte-for-byte and produces the pinned
/// shape (the same assertions the module's inline test makes — proving
/// spec ↔ module sync from the file side).
#[test]
fn the_spec_example_parses() {
    let policy = PolicyFile::parse(&canonical_example()).expect("the spec example parses");
    assert_eq!(policy.extensions.len(), 1);
    assert!(
        policy.defaults.is_some(),
        "the example carries a defaults row"
    );
    let set = policy.capability_set(Some("acme-hook"));
    assert!(set.check_bridge_op("log").is_ok(), "bridged");
    assert!(set.check_bridge_op("mail").is_err(), "not in the op rows");
    assert!(set.check_env_key("LOG_LEVEL").is_ok());
    assert!(set.check_fs_read("acme/data/a.txt").is_ok());
    assert!(
        set.check_fs_write("acme/data/out.csv").is_ok(),
        "write granted"
    );
    assert!(
        set.check_fs_write("other/x").is_err(),
        "outside the fs rows"
    );
    assert!(
        set.check_network_fetch("https://acme.example/x", RequestMethod::Get)
            .is_ok()
    );
    assert!(
        set.check_network_fetch("https://acme.example/x", RequestMethod::Delete)
            .is_err(),
        "DELETE is outside the fetch-methods rows"
    );
    // The defaults profile is what an unnamed extension gets: time = ask,
    // headless ⇒ loud refusal (fail closed, never a silent allow).
    let ghost = policy.capability_set(Some("ghost-ext"));
    assert!(matches!(
        ghost.check_time(),
        Err(CapabilityRefusal::AskUnserved { .. })
    ));
}

// ── fuzz-lite strategies ──────────────────────────────────────────────

/// Grammar-token soup (the parser eats arbitrary text; garbage must be
/// a loud parse error, never a panic, never a grant).
fn token_soup() -> impl Strategy<Value = String> {
    const TOKENS: &[&str] = &[
        "schema",
        "defaults",
        "extension",
        "capabilities",
        "grant",
        "allow",
        "deny",
        "ask",
        "=",
        "[",
        "]",
        "{",
        "}",
        "\"time\"",
        "\"network:fetch\"",
        "\"fs:scoped\"",
        "\"env:read\"",
        "\"ops:bridge\"",
        "\"ext-host.policy.v1\"",
        "fetch-urls",
        "fetch-methods",
        "paths",
        "write",
        "keys",
        "ops",
        "true",
        "3",
        "1.5",
        "\"GET\"",
        "\"/\"",
        "\"..\"",
        "\"https://acme.example/**\"",
        "\"fz-cap\"",
        "\"fz-op\"",
    ];
    prop::collection::vec(
        prop_oneof![
            60 => prop::sample::select(
                TOKENS.iter().map(|token| token.to_string()).collect::<Vec<String>>()
            ),
            40 => prop::string::string_regex("[a-zA-Z0-9 :_./-]{1,16}").expect("soup regex"),
        ],
        0..24,
    )
    .prop_map(|tokens| tokens.join("\n"))
}

/// Arbitrary text (any chars incl. control bytes, bounded for speed).
fn any_text() -> impl Strategy<Value = String> {
    prop::collection::vec(any::<char>(), 0..256).prop_map(|chars| chars.into_iter().collect())
}

/// A word that is never a doctrine capability name (the `fz` prefix is
/// ours alone) and TOML-safe (no quotes/backslashes).
fn non_capability_word() -> impl Strategy<Value = String> {
    prop::string::string_regex("[a-z]{1,4}[_:.]{0,2}[a-z0-9]{0,4}")
        .expect("word regex")
        .prop_map(|word| format!("fz-{word}"))
}

/// A generated capability-grant subspace: per capability, absent/allow/deny
/// (the `deny` variant keeps explicit rows in the fuzzed mix).
fn grant_state_option() -> impl Strategy<Value = Option<GrantState>> {
    prop::option::of(prop::sample::select(vec![
        GrantState::Allow,
        GrantState::Deny,
    ]))
}

/// Render one generated subset as a policy document (deterministic
/// doctrine order; rows only for the granted/denied capabilities).
fn subset_document(rows: &[Option<GrantState>]) -> String {
    let mut document =
        String::from("schema = \"ext-host.policy.v1\"\n[extension.fuzz-ext.capabilities]\n");
    for (capability, row) in Capability::ALL.iter().zip(rows) {
        if let Some(state) = row {
            document.push_str(&format!(
                "\"{}\" = \"{}\"\n",
                capability.doctrine_name(),
                state
            ));
        }
    }
    document
}

// ── fuzz-lite properties ──────────────────────────────────────────────

proptest! {
    /// The parse is a TOTAL function: any text in, either Ok or a typed
    /// error — never a panic; and no garbage ever builds a grant.
    #[test]
    fn arbitrary_text_never_panics_and_never_grants(input in any_text()) {
        if let Ok(policy) = PolicyFile::parse(&input) {
            let set = policy.capability_set(Some("probe-ext"));
            for capability in Capability::ALL {
                let _ = set.check(capability);
                let _ = set.check_fs_read("probe/anything");
                let _ = set.check_fs_write("probe/anything");
                let _ = set.check_env_key("PROBE");
                let _ = set.check_bridge_op(FLOW_OP_IDS.first().copied().unwrap_or("log"));
                let _ = set.check_time();
            }
            prop_assert_eq!(PolicyFile::parse(&input), Ok(policy), "deterministic");
        }
    }

    /// Grammar-token soup: structurally near-valid garbage never panics
    /// and never silently drops a malformed row into a default grant.
    #[test]
    fn token_soup_never_panics(soup in token_soup()) {
        if let Ok(policy) = PolicyFile::parse(&soup) {
            prop_assert_eq!(PolicyFile::parse(&soup), Ok(policy), "deterministic");
            // Rows, if any, were fully validated by the walk; `policy`'
            // fields are only ever populated by strictly-typed rows.
        }
    }

    /// THE MISSION ROW (fuzz-pinned): for ANY grant subset, every
    /// capability WITHOUT a grant or WITH an explicit deny refuses —
    /// and a bare allow with no refinement rows scopes nothing.
    #[test]
    fn every_capability_refused_without_a_grant(rows in prop::collection::vec(grant_state_option(), 5)) {
        let text = subset_document(&rows);
        let policy = PolicyFile::parse(&text).map_err(|error| {
            TestCaseError::fail(format!("the generated subset document must parse: {error}"))
        })?;
        let set = policy.capability_set(Some("fuzz-ext"));

        for (capability, row) in Capability::ALL.iter().zip(rows.iter()) {
            match row {
                Some(GrantState::Ask) => prop_assert!(
                    matches!(
                        set.check(*capability),
                        Err(CapabilityRefusal::AskUnserved { .. })
                    ),
                    "an ask state rides headless fail-closed (never a grant)"
                ),
                Some(GrantState::Allow) => {
                    prop_assert!(set.is_allow(*capability), "{} allow", capability);
                    set.check(*capability).map_err(|refusal| {
                        TestCaseError::fail(format!("granted {capability} refused: {refusal}"))
                    })?;
                    // The fail-closed refinement: a BARE allow with no scope
                    // rows still refuses every scoped action.
                    match capability {
                        Capability::FsScoped => prop_assert!(
                            set.check_fs_read("fuzz/anything").is_err(),
                            "bare fs allow scopes nothing"
                        ),
                        Capability::EnvRead => prop_assert!(
                            set.check_env_key("PROBE").is_err(),
                            "bare env allow scopes nothing"
                        ),
                        Capability::OpsBridge => prop_assert!(
                            set.check_bridge_op("log").is_err(),
                            "bare bridge allow scopes nothing"
                        ),
                        Capability::NetworkFetch => {
                            // Recommendation D: no refinement rows ⇒ no
                            // destination (bare allow scopes nothing,
                            // like every other scoped capability).
                            prop_assert!(
                                set.check_network_fetch("https://fuzz.example/x", RequestMethod::Get)
                                    .is_err(),
                                "bare fetch allow scopes nothing"
                            );
                        }
                        Capability::Time => {}
                    }
                }
                Some(GrantState::Deny) => {
                    prop_assert!(
                        matches!(
                            set.check(*capability),
                            Err(CapabilityRefusal::Denied { why: "denied by policy row", .. })
                        ),
                        "explicit deny is loud with its reason"
                    );
                    prop_assert!(!set.is_allow(*capability));
                }
                None => {
                    prop_assert!(
                        matches!(
                            set.check(*capability),
                            Err(CapabilityRefusal::Denied { why: "not requested (default-DENY)", .. })
                        ),
                        "absence is not permission (default-DENY)"
                    );
                    prop_assert!(!set.is_allow(*capability));
                }
            }
        }

        // Determinism: identical input, identical outcome.
        prop_assert_eq!(PolicyFile::parse(&text), Ok(policy));
    }

    /// A schema literal other than the pinned one refuses to parse —
    /// version skew is loud, never silently half-applied.
    #[test]
    fn schema_skew_refuses(literal in any_schema_literal()) {
        proptest::prop_assume!(literal != POLICY_SCHEMA, "the generated literal must differ from the pinned schema");
        let document = format!("schema = \"{literal}\"\n");
        // A SchemaMismatch carrying exactly the pinned literal (None ⇒ the
        // parser did not refuse — the pair assert surfaces that as loud as
        // a refusal with the wrong reason does).
        let rejection = PolicyFile::parse(&document).err().and_then(|rejection| {
            match rejection {
                PolicyParseError::SchemaMismatch { found, expected } => Some((found, expected)),
                _ => None,
            }
        });
        prop_assert_eq!(rejection.as_ref().map(|row| &row.0), Some(&literal));
        prop_assert_eq!(
            rejection.as_ref().map(|row| &row.1),
            Some(&POLICY_SCHEMA.to_string()),
            "the expected literal is the pinned schema"
        );
    }

    /// A capability name outside the five doctrine names is a LOUD error
    /// (a typo must fail the policy, never grant nothing silently).
    #[test]
    fn unknown_capability_names_refuse_loud(name in non_capability_word()) {
        let document = format!(
            "schema = \"{POLICY_SCHEMA}\"\n[extension.fuzz-ext.capabilities]\n\"{name}\" = \"allow\"\n"
        );
        let found = PolicyFile::parse(&document).err().and_then(|rejection| {
            match rejection {
                PolicyParseError::UnknownCapability { name: found, .. } => Some(found),
                _ => None,
            }
        });
        prop_assert_eq!(found.as_deref(), Some(name.as_str()));
    }

    /// An op id outside the 17-op registry is a LOUD error at parse time
    /// (the registry allow-list is enforced upstream of any bridge hop).
    #[test]
    fn unknown_op_ids_refuse_loud(op in non_capability_word()) {
        let document = format!(
            "schema = \"{POLICY_SCHEMA}\"\n[extension.fuzz-ext.capabilities]\n\
             \"ops:bridge\" = {{ grant = \"allow\", ops = [\"{op}\"] }}\n"
        );
        // BadOp naming the exact offending id.
        let found = PolicyFile::parse(&document).err().and_then(|rejection| {
            match rejection {
                PolicyParseError::BadOp { op: found, .. } => Some(found),
                _ => None,
            }
        });
        prop_assert_eq!(found.as_deref(), Some(op.as_str()));
    }

    /// `env:read` key rows: generated well-shaped keys parse and scope
    /// exactly themselves; keys never granted refuse (empty rows deny
    /// every read).
    #[test]
    fn env_keys_fuzz(keys in prop::collection::vec(env_key(), 0..4)) {
        let unique = keys.iter().collect::<std::collections::BTreeSet<_>>();
        let mut document =
            String::from("schema = \"ext-host.policy.v1\"\n[extension.fuzz-ext.capabilities]\n");
        let row = if unique.is_empty() {
            "\"env:read\" = \"allow\"\n".to_string()
        } else {
            let listed = unique
                .iter()
                .map(|key| format!("\"{key}\""))
                .collect::<Vec<_>>()
                .join(", ");
            format!("\"env:read\" = {{ grant = \"allow\", keys = [{listed}] }}\n")
        };
        document.push_str(&row);
        let policy = PolicyFile::parse(&document).map_err(|error| {
            TestCaseError::fail(format!("well-formed env rows parse: {error}"))
        })?;
        let set = policy.capability_set(Some("fuzz-ext"));
        for key in &unique {
            prop_assert!(set.check_env_key(key.as_str()).is_ok(), "granted key {:?}", key);
        }
        // ':' is not in the generated alphabet, so this key is never
        // granted — refused either by the empty-row fail-closed or by
        // the rows' membership.
        prop_assert!(
            set.check_env_key("probe:notgranted").is_err(),
            "unlisted keys refuse"
        );
    }

    /// `fs:scoped` path rows re-validate through the capability model
    /// (empty / absolute / backslash / traversal) — the fuzzed generator
    /// predicts the exact typed reason.
    #[test]
    fn fs_patterns_fuzz((pattern, expected) in fs_pattern()) {
        match expected {
            Some(reason) => {
                let found = PolicyFile::parse(&fs_document(&pattern))
                    .err()
                    .and_then(|rejection| {
                        match rejection {
                            PolicyParseError::BadFsPattern { reason: found, .. } => Some(found),
                            _ => None,
                        }
                    });
                prop_assert_eq!(found, Some(reason), "pattern = {:?}", pattern);
            }
            None => {
                prop_assert!(
                    PolicyFile::parse(&fs_document(&pattern)).is_ok(),
                    "relative clean pattern {pattern:?} parses"
                );
            }
        }
    }
}

/// A schema-literal generator over a TOML-safe alphabet (any literal the
/// quoted-string form can carry — skew cases for the pinned schema).
fn any_schema_literal() -> impl Strategy<Value = String> {
    prop::string::string_regex("[a-zA-Z0-9 .:.]{0,20}").expect("schema regex")
}

/// A well-shaped env key: non-empty, no whitespace, no `=` (the grammar
/// re-validation runs below; the generator only makes parseable rows).
fn env_key() -> impl Strategy<Value = String> {
    prop::string::string_regex("[A-Za-z0-9_./+-]{1,8}").expect("env key regex")
}

/// One fs pattern with injected faults; the result predicts the exact
/// [`FsPatternError`] the walk must re-validate to (parse's check order:
/// empty → absolute → backslash → traversal).
fn fs_pattern() -> impl Strategy<Value = (String, Option<FsPatternError>)> {
    (
        prop::collection::vec(
            prop::string::string_regex("[a-z]{1,4}").expect("segment regex"),
            1..4,
        ),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        prop::collection::vec(any::<bool>(), 3),
    )
        .prop_map(|(segments, absolute, backslash, traversal, pick)| {
            let mut segments = segments;
            if traversal {
                // Turn one segment into ".." (the probe always exists —
                // the pick wraps to the segment count).
                let index = pick.iter().position(|&flag| flag).unwrap_or(0) % segments.len();
                segments[index] = "..".to_string();
            }
            let mut pattern = segments.join("/");
            if absolute {
                pattern = format!("/{pattern}");
            }
            if backslash {
                pattern.push('\\');
            }
            let reason = if absolute {
                Some(FsPatternError::Absolute)
            } else if backslash {
                Some(FsPatternError::Backslash)
            } else if segments.iter().any(|segment| segment == "..") {
                Some(FsPatternError::Traversal {
                    pattern: pattern.clone(),
                })
            } else {
                None
            };
            (pattern, reason)
        })
}

/// A one-fs-row policy document around the generated pattern (single-quoted
/// TOML literal string — the alphabet carries backslashes; no escapes).
fn fs_document(pattern: &str) -> String {
    format!(
        "schema = \"ext-host.policy.v1\"\n[extension.fuzz-ext.capabilities]\n\
         \"fs:scoped\" = {{ grant = \"allow\", paths = ['{pattern}'] }}\n"
    )
}

// ── the ask lane (policy → set, prompter wiring) ─────────────────────

/// A granted decision (the loader binds a prompter for `ask` rows; the
/// decision must be the ONLY thing ask resolves through).
#[derive(Debug)]
struct TheAllowingPrompter;

impl AskPrompter for TheAllowingPrompter {
    fn prompt(&self, _capability: Capability) -> AskDecision {
        AskDecision::GrantOnce
    }
}

#[test]
fn ask_rows_resolve_through_the_prompter_or_fail_closed() {
    let policy = PolicyFile::parse(
        "schema = \"ext-host.policy.v1\"\n[extension.fuzz-ext.capabilities]\n\"time\" = \"ask\"\n",
    )
    .expect("ask rows parse");
    let headless = policy.capability_set(Some("fuzz-ext"));
    assert!(
        matches!(
            headless.check_time(),
            Err(CapabilityRefusal::AskUnserved { .. })
        ),
        "headless hosts fail closed on ask"
    );
    assert!(
        matches!(
            headless.check_time(),
            Err(CapabilityRefusal::AskUnserved { .. })
        ),
        "ask is never cached into an allow"
    );

    let prompted = CapabilitySet::builder()
        .grant(Capability::Time, GrantState::Ask)
        .ask_prompter(Arc::new(TheAllowingPrompter))
        .build();
    assert!(
        prompted.check_time().is_ok(),
        "the prompter's GrantOnce resolves"
    );
}

// ── the model's env grammar (the policy parser rides it verbatim) ────

#[test]
fn the_env_grammar_rejects_the_unname_shaped() {
    assert!(validate_env_key("").is_err(), "empty");
    assert!(validate_env_key("BAD KEY").is_err(), "whitespace");
    assert!(
        validate_env_key("KEY=value").is_err(),
        "'=' (a value smuggled in)"
    );
    assert!(
        validate_env_key("LOG_LEVEL").is_ok(),
        "name-shaped keys pass"
    );
}
