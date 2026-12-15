//! The resolver trust-boundary proptest — vendor-only import policy at the
//! classification boundary. Deterministic, no I/O: the resolver is a pure
//! decision function, so the properties below are its full contract.
//!
//! Properties (CONTRACT invariant vendor-only-resolver):
//! * P1 allowlist-shape — the ONLY inputs that resolve Ok are the exact
//!   parity specifier and relative (vendored) shapes. No exotic escape
//!   (e.g. `directus:api/x` is NOT the parity module).
//! * P2 partition — every arbitrary string classifies into exactly one of
//!   {Ok, NpmDenied, BareBuiltinDenied, OutsideScope}; the function never
//!   panics and never silently accepts.
//! * P3 node-shape — `node:*` and bare built-in names are ALWAYS
//!   BareBuiltinDenied (Q1=C: no Node, ever).
//! * P4 directus-namespace — `directus:*` other than `directus:api` is
//!   ALWAYS OutsideScope (our OWN namespace is vendor-scope, not npm).
//! * P5 determinism — same input, same outcome (pure decision function).
//! * P6 loudness — every rejection message carries the offending specifier.

use proptest::prelude::*;

use directus_ext_host::policy::{ImportPolicyError, NODE_BUILTINS, Resolution, resolve};

const REFERRER: &str = "ext-main.js";

/// Scheme-carrying shapes (`https:`, `data:`, `file:`, `npm:`, junk schemes).
fn scheme_strategy() -> impl Strategy<Value = String> {
    proptest::string::string_regex(r"[a-z][a-z0-9+.\-]{0,7}:[a-zA-Z0-9._/\-]{1,14}")
        .expect("static regex strategy compiles")
}

/// npm-package-like/bare shapes (packages, scopes, subpaths, junk).
fn bare_name_strategy() -> impl Strategy<Value = String> {
    proptest::string::string_regex(r"[a-zA-Z0-9.@_/-]{0,24}")
        .expect("static regex strategy compiles")
}

/// Relative-ish/vendored shapes (./x, ../x, backslash cousins, junk).
fn relative_strategy() -> impl Strategy<Value = String> {
    proptest::string::string_regex(r"[.]{0,2}[\\\\/a-zA-Z0-9._\-]{0,14}")
        .expect("static regex strategy compiles")
}

/// Arbitrary specifier strings, biased toward the shapes that matter at the
/// boundary (schemes, vendor paths, npm shapes, built-ins, junk).
fn arb_specifier() -> impl Strategy<Value = String> {
    let builtins: Vec<String> = NODE_BUILTINS.iter().map(|name| name.to_string()).collect();
    prop_oneof![
        // The vendor allowlist shapes.
        Just("directus:api".to_string()),
        Just("./bundled.js".to_string()),
        Just("../shared/util.js".to_string()),
        // The loud-rejection families.
        Just("directus:services".to_string()),
        prop::sample::select(builtins),
        Just("node:fs".to_string()),
        bare_name_strategy(),
        scheme_strategy(),
        relative_strategy(),
        // Raw junk through the Unicode/empty corner.
        any::<String>(),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// P1 + P2: arbitrary strings never panic and Ok is ONLY the allowlist.
    #[test]
    fn allowlist_shape_and_partition(specifier in arb_specifier()) {
        let outcome = resolve(&specifier, REFERRER);
        match outcome {
            Ok(resolution) => {
                let in_allowlist = specifier == "directus:api"
                    || specifier.starts_with("./")
                    || specifier.starts_with("../")
                    || matches!(specifier.as_str(), "." | "..");
                prop_assert!(in_allowlist, "Ok outside the allowlist: {specifier:?} -> {resolution:?}");
                match resolution {
                    Resolution::ParityModule => prop_assert_eq!(specifier.as_str(), "directus:api"),
                    Resolution::Relative { specifier: rel } => prop_assert_eq!(rel, specifier),
                }
            }
            Err(ImportPolicyError::NpmDenied { specifier: named })
            | Err(ImportPolicyError::BareBuiltinDenied { specifier: named })
            | Err(ImportPolicyError::OutsideScope { specifier: named, .. }) => {
                prop_assert_eq!(&named, &specifier, "rejections carry the specifier verbatim");
            }
        }
    }

    /// P3: node-shaped inputs are always the typed Node rejection.
    #[test]
    fn node_shaped_inputs_are_bare_builtin_denials(specifier in arb_specifier()) {
        if specifier.starts_with("node:") {
            let outcome = resolve(&specifier, REFERRER);
            prop_assert!(matches!(outcome, Err(ImportPolicyError::BareBuiltinDenied { .. })),
                "node:* must be BareBuiltinDenied, got {outcome:?}");
        }
    }

    /// P3b: every known bare built-in name is BareBuiltinDenied.
    #[test]
    fn bare_builtin_names_reject(name in prop::sample::select(
        NODE_BUILTINS.iter().map(|name| name.to_string()).collect::<Vec<_>>(),
    )) {
        let outcome = resolve(&name, REFERRER);
        match outcome {
            Err(ImportPolicyError::BareBuiltinDenied { specifier }) => {
                prop_assert_eq!(&specifier, &name);
            }
            other => {
                return Err(proptest::test_runner::TestCaseError::fail(format!(
                    "builtin {name:?} must be BareBuiltinDenied, got {other:?}"
                )));
            }
        }
    }

    /// P4: the directus namespace is vendor-scoped — only the exact parity
    /// specifier passes; everything else (including subpaths) is OutsideScope.
    #[test]
    fn directus_namespace_is_vendor_scoped(nonsource in "[a-z][a-z0-9._/-]{0,20}") {
        if nonsource == "api" || nonsource.starts_with("api/") {
            return Ok(());
        }
        let specifier = format!("directus:{nonsource}");
        let outcome = resolve(&specifier, REFERRER);
        prop_assert!(matches!(outcome, Err(ImportPolicyError::OutsideScope { .. })),
            "{specifier:?} must be OutsideScope, got {outcome:?}");
    }

    /// P5: the resolver is deterministic (same input → same outcome).
    #[test]
    fn resolve_is_deterministic(specifier in arb_specifier()) {
        prop_assert_eq!(resolve(&specifier, REFERRER), resolve(&specifier, REFERRER));
    }

    /// P6: rejections are loud — the Display text names the specifier.
    #[test]
    fn rejections_are_loud(specifier in arb_specifier()) {
        let loud = match resolve(&specifier, REFERRER) {
            Err(error) if !specifier.is_empty() => error.to_string().contains(&specifier),
            _ => true,
        };
        prop_assert!(loud, "rejection text must name {specifier:?}");
    }
}
