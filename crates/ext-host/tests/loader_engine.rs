//! The loader-isolation ENGINE battery (behind the `host` feature): the
//! manifest-backed module loader inside a real `JsRuntime` — the entry
//! loads only when hash-pinned, imports resolve only through the
//! allow-list, the W2 capability gate rides above the loader seam, and
//! every refusal is typed (CONTRACT invariant loader-engine-default-deny).
#![cfg(feature = "host")]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use directus_ext_host::engine::{HostBindings, HostError, HostRuntime};
use directus_ext_host::loader::{DiskSourceReader, LoaderError, LoaderTables, sha256, to_hex};
use directus_ext_host::policy_file::PolicyFile;
use directus_ext_host::scope::{ResourceCaps, SandboxScope};

/// The sibling module bytes (the shared constant the fixture pins).
const ACME_BYTES: &[u8] = b"export const acme = 42;\n";

/// An entry module that imports the parity module and a LISTED sibling.
const ENTRY_SOURCE: &[u8] = b"import { acme } from \"./acme.js\";\n\
import { log } from \"directus:api\";\n\
log(\"loader-ok:\" + acme);\n";

struct Fixture {
    root: std::path::PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ext-host-w3-eng-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ignored = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("vendor/acme")).expect("fixture dirs");
        Self { root }
    }

    /// Write + pin one vendor file under `acme/`; returns the full
    /// `[[module]]` TOML row (real pins over the exact bytes).
    fn row(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.root.join("vendor").join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("fixture subdir");
        }
        std::fs::write(&path, bytes).expect("fixture file");
        format!(
            "\n[[module]]\nname = \"{name}\"\nroot = \"vendor\"\npath = \"{name}\"\
\nsha256 = \"{}\"\nsize = {}\n",
            to_hex(&sha256(bytes)),
            bytes.len()
        )
    }

    fn base(&self) -> &std::path::Path {
        &self.root
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ignored = std::fs::remove_dir_all(&self.root);
    }
}

/// A manifest over EXACT rows (names are `vendor`-root-relative keys).
fn manifest_of(rows: &[String]) -> String {
    format!(
        "schema = \"ext-host.loader.v1\"\
\n\n[limits]\nmax-module-bytes = 65536\nmax-total-bytes = 131072\nmax-modules = 64\
\n\n[cache]\nmax-entries = 128\nmax-total-bytes = 262144\
\n\n[root.vendor]\ndir = \"vendor\"\
\n{}",
        rows.concat()
    )
}

/// Boot a runtime over a fixture manifest + policy text (the production
/// pipeline: the W2 policy parse → CapabilitySet, the W3 manifest parse +
/// materialize → LoaderTables).
async fn boot(
    fixture: &Fixture,
    manifest: &str,
    policy_text: &str,
) -> Result<HostRuntime, HostError> {
    let tables =
        Arc::new(LoaderTables::materialize(manifest, fixture.base()).map_err(HostError::Loader)?);
    let policy = PolicyFile::parse(policy_text).expect("the composed policy parses");
    let capabilities = policy.capability_set(Some("acme-hook"));
    let runtime = HostRuntime::new(
        SandboxScope {
            log: true,
            ..SandboxScope::default()
        },
        ResourceCaps::default(),
        capabilities,
        HostBindings::unbound(),
        tables,
        Arc::new(DiskSourceReader),
    )?;
    Ok(runtime)
}

const EMPTY_POLICY: &str = "schema = \"ext-host.policy.v1\"\n";

/// A current-thread tokio runtime (the deno_core reactor shape).
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
}

#[test]
fn the_entry_loads_only_when_hash_pinned_and_its_imports_stay_allow_listed() {
    let fixture = Fixture::new("entry-ok");
    let manifest = manifest_of(&[
        fixture.row("acme/hook.js", ENTRY_SOURCE),
        fixture.row("acme/acme.js", ACME_BYTES),
    ]);
    runtime().block_on(async move {
        let mut runtime = boot(&fixture, &manifest, EMPTY_POLICY).await.expect("boot");
        assert!(runtime.scope_is_loaded(), "scope injected");
        assert!(runtime.capabilities_are_loaded(), "policy view injected");
        // The entry is a manifest row: it loads hash-verified, imports the
        // listed sibling (the loader pipeline) + the parity module
        // (host-owned), and its log call rides the fork-parity scope.
        runtime
            .evaluate_entrypoint("acme/hook.js")
            .await
            .expect("the pinned entry evaluates");
        let (entries, bytes) = runtime.loader_cache_stats();
        assert_eq!(
            (entries, bytes),
            (2, (ENTRY_SOURCE.len() + ACME_BYTES.len()) as u64),
            "both manifest identities admitted through the verified pipeline"
        );
    });
}

#[test]
fn an_unlisted_entry_is_a_typed_default_deny() {
    let fixture = Fixture::new("entry-deny");
    let manifest = manifest_of(&[fixture.row("acme/hook.js", ACME_BYTES)]);
    runtime().block_on(async move {
        let mut runtime = boot(&fixture, &manifest, EMPTY_POLICY).await.expect("boot");
        let outcome = runtime.evaluate_entrypoint("acme/unlisted.js").await;
        assert!(
            matches!(
                &outcome,
                Err(HostError::Loader(LoaderError::NotAllowListed { specifier, .. }))
                    if specifier == "acme/unlisted.js"
            ),
            "the unlisted entry refuses at the loader seam, typed: {outcome:?}"
        );
    });
}

#[test]
fn a_hash_drifted_entry_refuses_before_any_evaluation() {
    let fixture = Fixture::new("entry-drift");
    let manifest = manifest_of(&[fixture.row("acme/hook.js", ACME_BYTES)]);
    runtime().block_on(async move {
        // Tamper BEFORE boot: the manifest's pin no longer matches the disk.
        std::fs::write(
            fixture.root.join("vendor/acme/hook.js"),
            b"export const acme = 43;\n",
        )
        .expect("tamper lands");
        let mut runtime = boot(&fixture, &manifest, EMPTY_POLICY).await.expect("boot");
        let outcome = runtime.evaluate_entrypoint("acme/hook.js").await;
        assert!(
            matches!(
                &outcome,
                Err(HostError::Loader(LoaderError::HashMismatch { module, .. }))
                    if module == "acme/hook.js"
            ),
            "the drifted bytes refuse at the serve seam, typed: {outcome:?}"
        );
    });
}

#[test]
fn an_import_outside_the_manifest_refuses_at_resolution() {
    let fixture = Fixture::new("import-deny");
    // The entry row exists but its SIBLING import names an unlisted key.
    let entry = b"import { acme } from \"./acme.js\";\nlog(\"never reached\");\n";
    let manifest = manifest_of(&[fixture.row("acme/entry.js", entry)]);
    runtime().block_on(async move {
        let mut runtime = boot(&fixture, &manifest, EMPTY_POLICY).await.expect("boot");
        // The entry evaluates; its unlisted ./acme.js import refuses.
        let outcome = runtime.evaluate_entrypoint("acme/entry.js").await;
        let message = match &outcome {
            Err(HostError::Core(core)) => core.to_string(),
            other => panic!("expected the import's typed refusal, got {other:?}"),
        };
        assert!(
            message.contains("not allow-listed"),
            "the resolution refusal carries the loader's typed text: {message}"
        );
        assert!(
            message.contains("./acme.js") || message.contains("acme/acme.js"),
            "the refusal names the offending import: {message}"
        );
    });
}

#[test]
fn an_import_outside_the_vendor_policy_refuses_at_the_w1_boundary() {
    let fixture = Fixture::new("w1-gate");
    // A LISTED module whose pinned bytes carry a remote import: the
    // smuggling attempt is real module material evaluated by the engine —
    // and refused at resolution (the loader never served anything remote;
    // the W1 vendor-only boundary speaks).
    let smuggle = b"import \"https://evil.example/x.js\";\nlog(\"never\");\n";
    let manifest = manifest_of(&[fixture.row("acme/smuggle.js", smuggle)]);
    runtime().block_on(async move {
        let mut runtime = boot(&fixture, &manifest, EMPTY_POLICY).await.expect("boot");
        let outcome = runtime.evaluate_entrypoint("acme/smuggle.js").await;
        let message = match &outcome {
            Err(HostError::Core(core)) => core.to_string(),
            other => panic!("expected the smuggled import's refusal, got {other:?}"),
        };
        assert!(
            message.contains("prohibited"),
            "the W1 vendor-only boundary text rides the engine refusal: {message}"
        );
    });
}

#[test]
fn the_ops_import_gate_rides_the_capability_seam_not_the_manifest() {
    let fixture = Fixture::new("ops-gate");
    let ops_module = b"import { call } from \"directus:ops\";\nlog(\"reached\");\n";
    let entry = b"import \"./ops.js\";\n";
    let manifest = manifest_of(&[
        fixture.row("acme/ops.js", ops_module),
        fixture.row("acme/entry.js", entry),
    ]);
    runtime().block_on(async move {
        // WITHOUT the ops:bridge grant: the import refuses (the W2
        // capability gate — the manifest LISTS the module, the CAPABILITY
        // gates the import: two planes, the capability one speaks here).
        let mut runtime = boot(&fixture, &manifest, EMPTY_POLICY).await.expect("boot");
        let outcome = runtime.evaluate_entrypoint("acme/entry.js").await;
        let message = match &outcome {
            Err(HostError::Core(core)) => core.to_string(),
            other => panic!("expected the ops import's capability refusal, got {other:?}"),
        };
        assert!(
            message.contains("requires an ops:bridge grant"),
            "the ops import refuses on the capability seam (W2), not the loader seam: {message}"
        );
    });
}

#[test]
fn the_ops_import_resolves_with_a_grant_and_the_call_refuses_unbound() {
    let fixture = Fixture::new("ops-grant");
    let ops_module =
        b"import { call } from \"directus:ops\";\ncall(\"log\", {message: {text: \"hi\"}}, {});\n";
    let manifest = manifest_of(&[fixture.row("acme/ops.js", ops_module)]);
    let ops_policy = "schema = \"ext-host.policy.v1\"\n[extension.acme-hook.capabilities]\n\"ops:bridge\" = { grant = \"allow\", ops = [\"log\", \"transform\"] }\n";
    runtime().block_on(async move {
        let mut runtime = boot(&fixture, &manifest, ops_policy).await.expect("boot");
        // The directus:ops import RESOLVES (ops:bridge allow) — and the
        // call itself refuses on the unbound executor (the typed loud v1
        // seam; the flows adapter is the later wave), the manifest having
        // no say in what the imported module may DO.
        let outcome = runtime.evaluate_entrypoint("acme/ops.js").await;
        let message = match &outcome {
            Err(HostError::Core(core)) => core.to_string(),
            other => panic!("expected the unbound executor's typed refusal, got {other:?}"),
        };
        assert!(
            message.contains("no ops:bridge executor bound"),
            "the grant admits the import; the call refuses on the unbound seam: {message}"
        );
    });
}
