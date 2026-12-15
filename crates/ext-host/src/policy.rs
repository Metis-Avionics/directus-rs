//! The vendor-only import policy — the resolver at the trust boundary.
//!
//! The fork restricts sandboxed-extension imports to exactly `directus:api`
//! ("Imports other than 'directus:api' are prohibited", `manager.ts:610-668`).
//! This crate's posture (the doctrine, Q1=C) is **vendor-only**: the
//! resolution universe is the parity module, extension-relative (vendored)
//! sources, and nothing else — npm is not vendored, node built-ins do not
//! exist in the host. Any escape is a typed, loud rejection carrying the
//! offending specifier ([`ImportPolicyError`]) — dead silence is forbidden.
//!
//! Proptest: `tests/resolver_policy.rs` fuzzes arbitrary specifier strings
//! against the classification partition (deterministic, no I/O — a pure
//! decision function) and asserts the allowlist shape: the ONLY inputs that
//! resolve successfully are the exact parity specifier and relative
//! (vendored) specifiers.

use std::fmt;

/// The vendor-only specifier for the parity API module — exactly this string
/// resolves to [`Resolution::ParityModule`] (no subpaths: `directus:api/x`
/// is NOT the parity module and falls to [`ImportPolicyError::OutsideScope`]).
pub const PARITY_SPECIFIER: &str = "directus:api";

/// A loud, typed import-policy rejection. Every variant carries the specifier
/// (and the referrer where the scope context matters) — the operator-facing
/// message names what was denied and why, never a bare "denied".
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImportPolicyError {
    /// An npm specifier (bare package, `@scope/pkg`, subpaths) — npm is not
    /// vendored in this host (doctrine: no Node ecosystem dependency ever).
    #[error("npm specifier \"{specifier}\" denied: this host is vendor-only (no npm resolution)")]
    NpmDenied {
        /// The refused npm specifier.
        specifier: String,
    },
    /// A bare node built-in (`fs`, `node:fs`, `fs/promises`, …) — there is no
    /// Node runtime behind this host (doctrine Q1=C: no Node, ever).
    #[error("node built-in \"{specifier}\" denied: no Node runtime exists in this host")]
    BareBuiltinDenied {
        /// The refused bare/builtin specifier.
        specifier: String,
    },
    /// Outside the vendor scope: absolute paths, non-`api` `directus:*`
    /// namespaces, URL/file/data schemes, empties.
    #[error("specifier \"{specifier}\" (from {referrer}) is outside the vendor scope")]
    OutsideScope {
        /// The refused specifier.
        specifier: String,
        /// The extension module that issued the import.
        referrer: String,
    },
}

impl ImportPolicyError {
    /// The offending specifier (loudness accessor for telemetry surfaces).
    pub fn specifier(&self) -> &str {
        match self {
            Self::NpmDenied { specifier } | Self::BareBuiltinDenied { specifier } => specifier,
            Self::OutsideScope { specifier, .. } => specifier,
        }
    }
}

/// Resolution outcomes for allowed specifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// The parity API module (`directus:api`): supplies log/sleep/request.
    ParityModule,
    /// An extension-relative (vendored) source path — the host loads it from
    /// the manifest's vendored source map.
    Relative {
        /// The vendored source path, as named by the manifest's source map.
        specifier: String,
    },
}

/// The resolver. Pure decision function — deterministic, zero I/O, called at
/// the import trust boundary (the engine's module-loader resolve hook).
///
/// Classification order (fail closed at every miss):
/// 1. `directus:api` exactly → [`Resolution::ParityModule`].
/// 2. Other `directus:*` namespaces → [`ImportPolicyError::OutsideScope`].
/// 3. `node:*` (and bare built-in names) → [`ImportPolicyError::BareBuiltinDenied`].
/// 4. `./` / `../` (POSIX relative) → [`Resolution::Relative`] (vendored).
/// 5. Absolute paths, scheme-carrying specifiers (`https:`, `data:`,
///    `file:`, `npm:`, `jsr:`, …), empties → [`ImportPolicyError::OutsideScope`].
/// 6. Any other bare name → npm-shaped → [`ImportPolicyError::NpmDenied`].
///
/// # Errors
/// [`ImportPolicyError`] — one of the three typed rejections; never a
/// silent pass-through for anything outside the allowlist shapes.
pub fn resolve(specifier: &str, referrer: &str) -> Result<Resolution, ImportPolicyError> {
    if specifier == PARITY_SPECIFIER {
        return Ok(Resolution::ParityModule);
    }
    if specifier.is_empty() {
        return Err(ImportPolicyError::OutsideScope {
            specifier: String::new(),
            referrer: referrer.to_string(),
        });
    }
    if has_scheme(specifier) {
        return classify_schemed(specifier, referrer);
    }
    if is_relative(specifier) {
        return Ok(Resolution::Relative {
            specifier: specifier.to_string(),
        });
    }
    // Absolute-path shapes are outside the vendor universe (POSIX leading
    // slash / Windows backslash-leading) — fail-closed scope, not npm class.
    if specifier.starts_with('/') || specifier.starts_with('\\') {
        return Err(ImportPolicyError::OutsideScope {
            specifier: specifier.to_string(),
            referrer: referrer.to_string(),
        });
    }
    classify_bare(specifier, referrer)
}

/// `true` when the specifier carries a URL-like scheme prefix
/// (`^[A-Za-z][A-Za-z0-9+.\-]*:`), excluding the already-handled cases.
fn has_scheme(specifier: &str) -> bool {
    let bytes = specifier.as_bytes();
    let Some(colon) = specifier.find(':') else {
        return false;
    };
    if colon == 0 {
        return false; // a leading colon is not a scheme
    }
    let head = &bytes[..colon];
    head.iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'.' || *b == b'-')
        && bytes[0].is_ascii_alphabetic()
}

/// Absolute-path / URL / data / non-vendor-namespace classification.
fn classify_schemed(specifier: &str, referrer: &str) -> Result<Resolution, ImportPolicyError> {
    let outside = |specifier: &str| ImportPolicyError::OutsideScope {
        specifier: specifier.to_string(),
        referrer: referrer.to_string(),
    };
    if specifier.starts_with('/') {
        return Err(outside(specifier));
    }
    let scheme = specifier[..specifier.find(':').expect("checked scheme prefix")].to_string();
    match scheme.as_str() {
        // Node built-in namespacing is rejected as a Node import (Q1=C).
        "node" => Err(ImportPolicyError::BareBuiltinDenied {
            specifier: specifier.to_string(),
        }),
        // Our OWN namespace: anything past `directus:api` (handled above) is
        // vendor-scope violation, not npm — the namespace belongs to the host.
        "directus" => Err(ImportPolicyError::OutsideScope {
            specifier: specifier.to_string(),
            referrer: referrer.to_string(),
        }),
        _ => Err(outside(specifier)),
    }
}

/// POSIX relative (vendored) shapes: `./x`, `../x`, plain `.`/`..`.
fn is_relative(specifier: &str) -> bool {
    specifier.starts_with("./") || specifier.starts_with("../") || matches!(specifier, "." | "..")
}

/// Bare-name classification: node built-in first (typed as a Node import),
/// everything else is an npm shape (typed as npm). The distinction is
/// telemetry quality — BOTH are hard rejects (the allowlist is relative-only).
fn classify_bare(specifier: &str, _referrer: &str) -> Result<Resolution, ImportPolicyError> {
    let first_segment = specifier.split(['/', '\\']).next().unwrap_or(specifier);
    if NODE_BUILTINS.contains(&first_segment) {
        return Err(ImportPolicyError::BareBuiltinDenied {
            specifier: specifier.to_string(),
        });
    }
    Err(ImportPolicyError::NpmDenied {
        specifier: specifier.to_string(),
    })
}

impl fmt::Display for Resolution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ParityModule => f.write_str("directus:api (parity module)"),
            Self::Relative { specifier } => write!(f, "vendored {specifier:?}"),
        }
    }
}

/// The bare node module names the classification knows. This is the Node
/// builtin surface (fs, path, crypto, …) as of the fork's Node line; the
/// enforcement guarantee does NOT depend on its completeness — every bare
/// name is rejected (`NpmDenied` if unrecognized) — this table only decides
/// WHICH typed rejection rides the message. `fs/promises` classifies via its
/// `fs` first segment; scoped packages (`@org/x`) classify as npm.
pub const NODE_BUILTINS: [&str; 41] = [
    "assert",
    "async_hooks",
    "buffer",
    "child_process",
    "cluster",
    "console",
    "constants",
    "crypto",
    "dgram",
    "diagnostics_channel",
    "dns",
    "domain",
    "electron",
    "events",
    "fs",
    "http",
    "http2",
    "https",
    "inspector",
    "module",
    "net",
    "os",
    "path",
    "perf_hooks",
    "process",
    "punycode",
    "querystring",
    "readline",
    "repl",
    "stream",
    "string_decoder",
    "sys",
    "timers",
    "tls",
    "trace_events",
    "tty",
    "url",
    "util",
    "v8",
    "vm",
    "zlib",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parity_specifier_resolves_and_subpaths_do_not() {
        assert_eq!(
            resolve("directus:api", "./ext.js"),
            Ok(Resolution::ParityModule)
        );
        assert_eq!(
            resolve("directus:api/sub", "./ext.js"),
            Err(ImportPolicyError::OutsideScope {
                specifier: "directus:api/sub".into(),
                referrer: "./ext.js".into(),
            })
        );
    }

    #[test]
    fn relative_shapes_resolve_vendored() {
        assert_eq!(
            resolve("./helpers.js", "./ext.js"),
            Ok(Resolution::Relative {
                specifier: "./helpers.js".into()
            })
        );
        assert_eq!(
            resolve("../shared/util.js", "./ext.js"),
            Ok(Resolution::Relative {
                specifier: "../shared/util.js".into()
            })
        );
        assert_eq!(
            resolve(".", "./ext.js"),
            Ok(Resolution::Relative {
                specifier: ".".into()
            })
        );
    }

    #[test]
    fn node_builtins_typed_as_node_denials() {
        for spec in ["fs", "node:fs", "fs/promises", "node:child_process", "path"] {
            let outcome = resolve(spec, "./ext.js");
            assert!(
                matches!(&outcome, Err(ImportPolicyError::BareBuiltinDenied { specifier }) if specifier == spec),
                "{spec} must be BareBuiltinDenied, got {outcome:?}"
            );
        }
    }

    #[test]
    fn npm_shapes_typed_as_npm_denials() {
        for spec in ["express", "axios", "@scope/pkg", "knex/lib/query"] {
            let outcome = resolve(spec, "./ext.js");
            assert!(
                matches!(&outcome, Err(ImportPolicyError::NpmDenied { specifier }) if specifier == spec),
                "{spec} must be NpmDenied, got {outcome:?}"
            );
        }
    }

    #[test]
    fn outside_scope_covers_schemes_absolutes_and_other_namespaces() {
        for spec in [
            "/etc/passwd",
            "https://evil.example/x",
            "data:text/html,x",
            "file:///usr/lib/x",
            "npm:express",
            "directus:services",
            "wasi:io",
        ] {
            let outcome = resolve(spec, "./ext.js");
            assert!(
                matches!(&outcome, Err(ImportPolicyError::OutsideScope { specifier, .. }) if specifier == spec),
                "{spec} must be OutsideScope, got {outcome:?}"
            );
        }
    }

    #[test]
    fn errors_are_loud_and_carry_the_specifier() {
        let err = resolve("express", "./x.js").expect_err("npm denied");
        assert!(
            err.to_string().contains("express"),
            "message names the specifier: {err}"
        );
        assert_eq!(err.specifier(), "express");
    }
}
