//! Proptest battery at the TEMPLATE-SUBSTITUTION boundary — the
//! `{{ path }}` mustache resolution is the ops' TRUST SURFACE: every
//! op's options ride `applyOptionsData` against keyed data before dispatch,
//! so the resolution semantics must be total (never panic), value-preserving
//! on full tags, and loud-neutral on unresolved tags.

use directus_flows::options::{apply_options_data, render_mustache};
use proptest::prelude::*;
use serde_json::{Value, json};

fn arbitrary_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        // JSON-safe exact integers (|n| ≤ 2^53 — exact f64 round-trip).
        (-9007199254740992i64..=9007199254740992i64).prop_map(|n| json!(n)),
        any::<f64>()
            .prop_filter("frac+finite", |f| f.is_finite() && f.fract() != 0.0)
            .prop_map(|f| json!(f)),
        "[^\x00]{0,12}".prop_map(Value::String),
    ];
    leaf.prop_recursive(
        3, // levels
        8, // nodes per level
        4, // items per collection
        |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
                prop::collection::hash_map("[a-z]{1,4}", inner, 0..4)
                    .prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        },
    )
}

fn arbitrary_template() -> impl Strategy<Value = String> {
    // Templates built from mustache fragments + literal text: the tag names
    // probe dotted paths, brackets, whitespace and unresolved names.
    prop::collection::vec(
        prop_oneof![
            Just("{{ a.b }}".to_string()),
            Just("{{ $trigger.x }}".to_string()),
            Just("{{  }}".to_string()),
            Just("{{ never.set }}".to_string()),
            Just("{{ $last }}".to_string()),
            Just("literal text".to_string()),
            Just("text {{ a[0] }} tail".to_string()),
            Just("{{a.b}}".to_string()),
            ".{0,6}".prop_map(|text| text),
        ],
        0..4,
    )
    .prop_map(|fragments| fragments.concat())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// TOTALITY: any scope × any template renders WITHOUT panicking and
    /// returns syntactically-JSON (it IS a Value by construction) — the
    /// ops ride this seam before every dispatch, so a panic here is a
    /// chain-breaking fault class.
    #[test]
    fn rendering_is_total(scope in arbitrary_json(), template in arbitrary_template()) {
        let rendered = render_mustache(&Value::String(template.clone()), &scope, false);
        let _ = apply_options_data(&json!({ "key": Value::String(template.clone()) }), &scope, &[]);
        // Rendering a string NEVER turns it into a non-string unless the
        // WHOLE template was one full tag.
        prop_assert!(rendered.is_string(), "inline render must stay a string: {template:?} → {rendered:?}");
    }

    /// FULL-TAG identity: a template that IS one `{{ path }}` tag resolving
    /// inside the scope rides the RESOLVED SUBTREE verbatim.
    #[test]
    fn full_tags_ride_the_subtree(path in "[a-z]{1,3}(\\.[a-z0-9]{1,3}){0,2}",
                                  scope in arbitrary_json().prop_filter("objects only", |scope| scope.is_object())) {
        let template = format!("{{{{ {path} }}}}");
        let rendered = render_mustache(&json!(template), &scope, false);
        let resolved = directus_flows::options::get(&scope, &path);
        match resolved {
            Some(value) => prop_assert_eq!(rendered, value.clone(), "full tags ride the subtree"),
            None => prop_assert!(rendered.is_string(), "unresolved full tags render text"),
        }
    }

    /// TAG-FREE identity: templates without `{{` render byte-identically.
    #[test]
    fn tag_free_templates_render_verbatim(template in "[^\\{]{0,16}") {
        let scope = json!({});
        let rendered = render_mustache(&Value::String(template.clone()), &scope, false);
        prop_assert_eq!(rendered, json!(template), "no tags → verbatim");
    }

    /// UNRESOLVED tags ride the fork's `undefined` text (or the skip list's
    /// preserved `{{ path }}` form) — never silent drops, never panics.
    #[test]
    fn unresolved_tags_render_the_fork_text(name in "[a-z0-9]{1,4}") {
        let scope = json!({});
        // The fork's inline tag spellings normalize whitespace on render.
        let rendered = render_mustache(
            &json!(["x {{ ", name.as_str(), " }} y"].concat()),
            &scope,
            false,
        );
        prop_assert_eq!(rendered, json!("x undefined y"));
        // The skip list preserves the RAW template bytes verbatim.
        let template = ["x {{ ", name.as_str(), " }} y"].concat();
        let skipped = render_mustache(&json!(template.clone()), &scope, true);
        prop_assert_eq!(skipped, json!(template));
    }
}
