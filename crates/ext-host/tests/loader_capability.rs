//! The capability × loader composition battery — the W3 cross-check that
//! the loader refuses EXACTLY the W2 capability model: two independent
//! enforcement planes (WHERE bytes come from — the loader manifest; WHAT
//! bytes may do — the capability policy) compose without either overriding
//! the other. CONTRACT invariant `capability-loader-composition`.
//!
//! Every row builds the REAL W2 set (a parsed `ext-host.policy.v1`) and the
//! REAL W3 tables (a parsed + materialized `ext-host.loader.v1` over a real
//! fixture tree) — the composition is the production pipeline, never a
//! shortcut shape.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use directus_ext_host::capability::{Capability, CapabilityRefusal};
use directus_ext_host::loader::{
    DiskSourceReader, LoaderError, LoaderManifest, LoaderTables, ModuleCache,
};
use directus_ext_host::policy::resolve as import_policy_resolve;
use directus_ext_host::policy_file::PolicyFile;
use directus_ext_host::scope::RequestMethod;

/// The module bytes every fixture uses (pinned at test time).
const HOOK_BYTES: &[u8] = b"export const acme = 42;\n";

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ext-host-w3-cap-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ignored = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("vendor/acme")).expect("fixture dirs");
        Self { root }
    }

    fn vendor_file(&self, name: &str) -> (String, u64) {
        let path = self.root.join("vendor").join(name);
        std::fs::write(&path, HOOK_BYTES).expect("fixture file");
        (
            directus_ext_host::loader::to_hex(&directus_ext_host::loader::sha256(HOOK_BYTES)),
            HOOK_BYTES.len() as u64,
        )
    }

    fn base(&self) -> &Path {
        &self.root
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ignored = std::fs::remove_dir_all(&self.root);
    }
}

/// A one-module manifest: `acme/hook.js` under the `vendor` root.
fn one_module_manifest(hook_pin: &str, hook_size: u64) -> String {
    format!(
        "schema = \"ext-host.loader.v1\"\
\n\n[limits]\nmax-module-bytes = 65536\nmax-total-bytes = 131072\nmax-modules = 16\
\n\n[cache]\nmax-entries = 32\nmax-total-bytes = 262144\
\n\n[root.vendor]\ndir = \"vendor\"\
\n\n[[module]]\nname = \"acme/hook.js\"\nroot = \"vendor\"\npath = \"acme/hook.js\"\
\nsha256 = \"{hook_pin}\"\nsize = {hook_size}\n"
    )
}

/// A policy file with exactly the given capability rows for `acme-hook`.
fn policy_with(rows: &str) -> PolicyFile {
    let text =
        format!("schema = \"ext-host.policy.v1\"\n[extension.acme-hook.capabilities]\n{rows}");
    PolicyFile::parse(&text).expect("the composed policy parses")
}

#[test]
fn a_listed_module_loads_with_zero_privileges_when_the_policy_is_absent() {
    let fixture = Fixture::new("load-not-priv");
    let (hook_pin, hook_size) = fixture.vendor_file("acme/hook.js");
    let manifest = one_module_manifest(&hook_pin, hook_size);
    let tables = LoaderTables::materialize(&manifest, fixture.base()).expect("tables materialize");
    let cache = std::sync::Mutex::new(ModuleCache::new(tables.cache_budgets()));
    // LOADING (the loader plane) — the listed module serves its pinned bytes.
    let served = tables
        .serve(&cache, "acme/hook.js", &DiskSourceReader)
        .expect("the pinned row serves");
    assert_eq!(
        served.source,
        String::from_utf8(HOOK_BYTES.to_vec()).expect("utf8"),
        "exactly the pinned bytes — no more"
    );

    // PRIVILEGE (the capability plane) — an extension absent from the policy
    // file holds NO grants (the default-deny): every capability refuses with
    // the W2 `not requested (default-DENY)` refusal — LOADING IS NOT PRIVILEGE.
    let empty_policy = policy_with("");
    let set = empty_policy.capability_set(Some("acme-hook"));
    for capability in Capability::ALL {
        let outcome = set.check(capability);
        assert!(
            matches!(
                &outcome,
                Err(CapabilityRefusal::Denied {
                    why: "not requested (default-DENY)",
                    ..
                })
            ),
            "{capability} refuses without a policy row: {outcome:?}"
        );
    }
    assert!(
        set.check_network_fetch("https://acme.example/feed", RequestMethod::Get)
            .is_err(),
        "the op-level network gate refuses without rows"
    );
}

#[test]
fn a_network_fetch_grant_never_reaches_the_loader_module_plane() {
    // The mission's headline: a module WITH a network:fetch grant is NOT
    // thereby network reachable, and — the W3 composition side — the grant
    // does NOT open the MODULE loading plane either (no remote import, no
    // protocol widening): the loader refuses the same refusal it would
    // refuse under deny-all.
    let fixture = Fixture::new("grant-not-reach");
    let (hook_pin, hook_size) = fixture.vendor_file("acme/hook.js");
    let manifest = one_module_manifest(&hook_pin, hook_size);
    let tables = LoaderTables::materialize(&manifest, fixture.base()).expect("tables materialize");
    let cache = std::sync::Mutex::new(ModuleCache::new(tables.cache_budgets()));

    // The W2 grant exists (the policy carried the row).
    let policy = policy_with("\"network:fetch\" = \"allow\"\n");
    let set = policy.capability_set(Some("acme-hook"));
    assert!(
        set.check(Capability::NetworkFetch).is_ok(),
        "the network:fetch row is a real allow (the capability plane granted)"
    );

    // (1) A REMOTE MODULE import is still refused at the loader plane, with
    // the grant standing: https is not a loader protocol, and the W1
    // vendor-only policy rejects it BEFORE the loader — two planes, same
    // loud refusal shape, no capability overrides either.
    for remote in [
        "https://acme.example/module.js",
        "http://acme.example/module.js",
        "file:///etc/passwd",
    ] {
        let outcome = import_policy_resolve(remote, "./acme/hook.js");
        assert!(
            outcome.is_err(),
            "the remote module import {remote:?} refuses despite the network:fetch grant"
        );
        let loader_side = tables.serve(&cache, remote, &DiskSourceReader);
        assert!(
            matches!(&loader_side, Err(LoaderError::NotAllowListed { .. })),
            "no remote key exists in the manifest namespace (the lookup only rejects): {loader_side:?}"
        );
    }
    // (2) The op layer still gates on the capability (the W2 seam riding
    // above loading): recommendation D — a bare allow grants no
    // destination, so the destination check refuses even with the
    // grant standing; with url+method rows it passes. Either way the
    // NETWORK remains unreachable in the v1 engine (no transport
    // bound) and the LOADER lists no remote material. grant ≠
    // reachability, on both planes.
    assert!(
        set.check_network_fetch("https://acme.example/feed", RequestMethod::Get)
            .is_err(),
        "bare allow grants no destination (recommendation D)"
    );
    let scoped = policy_with(
        "\"network:fetch\" = { grant = \"allow\", fetch-urls = [\"https://acme.example/**\"], fetch-methods = [\"GET\"] }\n",
    )
    .capability_set(Some("acme-hook"));
    assert!(
        scoped
            .check_network_fetch("https://acme.example/feed", RequestMethod::Get)
            .is_ok(),
        "with rows the destination check passes"
    );
    assert!(
        tables
            .serve(&cache, "https://acme.example/feed", &DiskSourceReader)
            .is_err(),
        "the fetch URL is not a loader key: no network material ever loads"
    );
}

#[test]
fn policy_rows_are_the_only_grant_path_and_the_loader_plane_cannot_invent_them() {
    let fixture = Fixture::new("row-only");
    let (hook_pin, hook_size) = fixture.vendor_file("acme/hook.js");

    // (A) WITH a real policy row + refinement rows, the W2 gate behaves
    // exactly as the policy says — in-scope passes, out-of-scope fails,
    // explicit deny refuses differently from never-requested.
    let policy = policy_with(
        "\"network:fetch\" = { grant = \"allow\", fetch-urls = [\"https://acme.example/**\"], fetch-methods = [\"GET\"] }\n",
    );
    let set = policy.capability_set(Some("acme-hook"));
    assert!(
        set.check_network_fetch("https://acme.example/feed", RequestMethod::Get)
            .is_ok()
    );
    assert!(matches!(
        set.check_network_fetch("https://other.example/feed", RequestMethod::Get),
        Err(CapabilityRefusal::ScopeViolation { .. })
    ));
    let denied = policy_with("\"network:fetch\" = \"deny\"\n");
    let denied_set = denied.capability_set(Some("acme-hook"));
    assert!(matches!(
        denied_set.check_network_fetch("https://acme.example/feed", RequestMethod::Get),
        Err(CapabilityRefusal::Denied {
            why: "denied by policy row",
            ..
        })
    ));

    // (B) The LOADER manifest grammar declares NO capability fields, and a
    // smuggling attempt is a parse-time loud error — the loader plane
    // structurally cannot grant anything.
    let manifest = one_module_manifest(&hook_pin, hook_size).replacen(
        &format!("size = {hook_size}"),
        &format!("size = {hook_size}\ncapabilities = \"network:fetch\""),
        1,
    );
    let outcome = LoaderManifest::parse(&manifest);
    assert!(
        matches!(
            outcome,
            Err(ref err)
                if matches!(err, directus_ext_host::loader::LoaderParseError::UnknownKey { .. })
        ),
        "a capability attempt inside the loader manifest is a loud parse refusal: {outcome:?}"
    );
}

#[test]
fn fs_scoped_and_ask_grants_never_widen_the_loader_roots_or_refusals() {
    let fixture = Fixture::new("fs-widen");
    let (hook_pin, hook_size) = fixture.vendor_file("acme/hook.js");
    let manifest = one_module_manifest(&hook_pin, hook_size);
    let tables = LoaderTables::materialize(&manifest, fixture.base()).expect("tables materialize");
    let cache = std::sync::Mutex::new(ModuleCache::new(tables.cache_budgets()));
    // The MAXIMAL fs grant: read+write `**` (the widest scope the W2 model
    // can express for fs).
    let set = directus_ext_host::capability::CapabilitySet::builder()
        .grant(
            Capability::FsScoped,
            directus_ext_host::capability::GrantState::Allow,
        )
        .fs_refinement(
            vec![directus_ext_host::capability::FsCapPattern::parse("**").expect("valid")],
            true,
        )
        .build();
    assert!(
        set.check_fs_write("acme/data/out.txt").is_ok(),
        "the fs grant is real"
    );

    // The LOADER plane is unaffected: a hop THAT would leave the namespace
    // root refuses even under the maximal fs grant ("acme/../" stays
    // INSIDE — only the root-adjacent escape is a hop out); the unlisted
    // escape key refuses; the listed module serves.
    let outcome = directus_ext_host::loader::import_key("hook.js", "../etc/host");
    assert!(
        matches!(&outcome, Err(LoaderError::PathEscape { .. })),
        "the loader never widens hops out of the namespace root by capability: {outcome:?}"
    );
    assert!(
        matches!(
            tables.serve(&cache, "vendor/../outside.js", &DiskSourceReader),
            Err(LoaderError::NotAllowListed { .. })
        ),
        "the unlisted escape key stays refused under the widest fs grant"
    );
    let served = tables
        .serve(&cache, "acme/hook.js", &DiskSourceReader)
        .expect("the pinned row still serves — the fs grant changed nothing loader-side");
    assert!(!served.source.is_empty());
}

#[derive(Debug)]
struct AlwaysGrantPrompter;

impl directus_ext_host::capability::AskPrompter for AlwaysGrantPrompter {
    fn prompt(
        &self,
        _capability: directus_ext_host::capability::Capability,
    ) -> directus_ext_host::capability::AskDecision {
        directus_ext_host::capability::AskDecision::GrantOnce
    }
}

#[test]
fn ask_is_refused_in_the_capability_plane_while_the_loader_plane_is_unaware_of_it() {
    let fixture = Fixture::new("ask-plane");
    let (hook_pin, hook_size) = fixture.vendor_file("acme/hook.js");
    let manifest = one_module_manifest(&hook_pin, hook_size);
    let tables = LoaderTables::materialize(&manifest, fixture.base()).expect("tables materialize");
    let cache = std::sync::Mutex::new(ModuleCache::new(tables.cache_budgets()));

    // The capability plane: `ask` is fail-closed headless — a LOUD refusal
    // (AskUnserved); with a prompter bound the SAME ask row is promptable —
    // the decision rides the seam, never the loader.
    let policy = policy_with("\"time\" = \"ask\"\n");
    let set = policy.capability_set(Some("acme-hook"));
    assert!(
        matches!(
            set.check(Capability::Time),
            Err(CapabilityRefusal::AskUnserved { .. })
        ),
        "ask refuses headless (never a silent allow), per the W2 posture"
    );
    let prompted = directus_ext_host::capability::CapabilitySet::builder()
        .grant(
            Capability::Time,
            directus_ext_host::capability::GrantState::Ask,
        )
        .ask_prompter(std::sync::Arc::new(AlwaysGrantPrompter))
        .build();
    assert!(
        prompted.check(Capability::Time).is_ok(),
        "a bound prompter resolves the ask row — inside the capability plane only"
    );

    // The loader plane: the module loads byte-identically regardless of the
    // capability's ask state (the planes do not consult each other — and
    // the loader has no "ask" concept at all).
    assert!(
        tables
            .serve(&cache, "acme/hook.js", &DiskSourceReader)
            .is_ok(),
        "loading is not prompt-inducing, not capability-decided"
    );
}

#[test]
fn a_hash_drifted_deny_rowed_module_never_serves_bytes_either_plane() {
    // The inverse cross-check: an explicit capability DENY row must not stop
    // the loader from serving the listed PINNED bytes (loading ≠ privilege),
    // while the tampered bytes refuse on the LOADER plane regardless of any
    // capability state. Both refusals keep their own vocabulary.
    let fixture = Fixture::new("deny-drift");
    let (hook_pin, hook_size) = fixture.vendor_file("acme/hook.js");
    let manifest = one_module_manifest(&hook_pin, hook_size);
    let tables = LoaderTables::materialize(&manifest, fixture.base()).expect("tables materialize");
    let cache = std::sync::Mutex::new(ModuleCache::new(tables.cache_budgets()));

    let policy = policy_with(
        "\"network:fetch\" = \"deny\"\n\"fs:scoped\" = \"deny\"\n\"time\" = \"deny\"\n",
    );
    let set = policy.capability_set(Some("acme-hook"));
    // Deny rows refuse the ACTIONS (the capability plane)…
    assert!(matches!(
        set.check(Capability::NetworkFetch),
        Err(CapabilityRefusal::Denied {
            why: "denied by policy row",
            ..
        })
    ));
    // …but the PINNED bytes still serve (the loader plane is policy-blind —
    // byte material is not capability; the capability gates actions only).
    assert!(
        tables
            .serve(&cache, "acme/hook.js", &DiskSourceReader)
            .is_ok(),
        "deny rows do not erase the allow-listed material (no loader-policy coupling)"
    );
    // And the tampered bytes can NEVER enter, on EITHER cache path:
    // (a) a cold cache re-reads and refuses the drifted bytes
    // (HashMismatch — the LOADER vocabulary, not the capability vocabulary);
    let cold = std::sync::Mutex::new(ModuleCache::new(tables.cache_budgets()));
    std::fs::write(
        fixture.root.join("vendor/acme/hook.js"),
        "z".repeat(HOOK_BYTES.len()).as_bytes(),
    )
    .expect("tamper");
    assert!(
        matches!(
            tables.serve(&cold, "acme/hook.js", &DiskSourceReader),
            Err(LoaderError::HashMismatch { .. })
        ),
        "the drifted bytes refuse with the LOADER vocabulary, not the capability vocabulary"
    );
    // (b) a WARM cache only serves the VERIFIED original bytes — the
    // tampered on-disk bytes are unreachable through the cached identity
    // (the pin is the authority, content-pinned, never the path).
    let warm = tables
        .serve(&cache, "acme/hook.js", &DiskSourceReader)
        .expect("the pinned identity keeps serving its verified bytes");
    assert_eq!(
        warm.source,
        String::from_utf8(HOOK_BYTES.to_vec()).expect("utf8"),
        "the cache never serves tampered bytes — identity is the verified pin"
    );
}

#[test]
fn the_composed_pipeline_types_never_cross_into_each_other() {
    // THE composition invariant, pinned as a vocabulary contract: the W2
    // refusal type NEVER wraps a loader refusal and vice versa — refusals
    // from each plane keep their own loud class.
    let fixture = Fixture::new("vocab");
    let (hook_pin, _hook_size) = fixture.vendor_file("acme/hook.js");
    let manifest = one_module_manifest(&hook_pin, _hook_size + 1);
    let tables = LoaderTables::materialize(&manifest, fixture.base()).expect("tables materialize");
    let cache = std::sync::Mutex::new(ModuleCache::new(tables.cache_budgets()));
    // The loader refusal (size mismatch) carries the LOADER vocabulary
    // (declared/actual) — never a capability refusal.
    let outcome = tables.serve(&cache, "acme/hook.js", &DiskSourceReader);
    let message = match &outcome {
        Err(LoaderError::SizeMismatch {
            declared,
            actual,
            module,
        }) => {
            assert_eq!(*declared, _hook_size + 1);
            assert_eq!(*actual, _hook_size);
            format!("loader plane: {module} pins {declared}, are {actual}")
        }
        other => panic!("expected the loader plane's size refusal, got {other:?}"),
    };
    assert!(
        !message.contains("capability"),
        "the vocabularies stay distinct: {message}"
    );
}
