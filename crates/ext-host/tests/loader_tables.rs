//! The loader-tables battery — the W3 loader-isolation seam, tested against
//! REAL filesystem trees (the manifest is a deterministic file: hash-pinned
//! modules, traversal/protocol refusals, oversized reads, hash-mismatch —
//! every failure class a typed loader error; CONTRACT invariants
//! loader-manifest-fail-closed + loader-cache-bounds).
//!
//! The fixture helper owns its temp tree (unique per test, best-effort
//! cleanup on exit); the manifest text is assembled at test time from real
//! fixture bytes + REAL hashes (`crate::loader::{sha256, to_hex}`) — the
//! pins are the authority, never hard-coded drift.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use directus_ext_host::loader::{
    DiskSourceReader, LoaderError, LoaderManifest, LoaderParseError, LoaderTables, ModuleCache,
    ModulePath, import_key, sha256, to_hex, verify_source,
};
use proptest::prelude::*;

/// The canonical example from the committed spec (include_str!-pinned).
const SPEC: &str = include_str!("../MANIFEST_SPEC.md");

/// The schema literal the spec and parser must share.
const SCHEMA: &str = "ext-host.loader.v1";

/// The canonical spec pins (spec §5) — the bytes they pin are asserted
/// against, not taken on faith.
const HOOK_BYTES: &[u8] = b"export const acme = 42;\n";
const TAG_BYTES: &[u8] = b"export function tag(event, payload) {\n  return payload;\n}\n";

#[test]
fn the_spec_pins_the_schema_and_the_canonical_pins() {
    assert!(
        SPEC.contains(SCHEMA),
        "the committed spec carries the schema literal"
    );
    assert!(
        SPEC.contains(&format!("sha256 = \"{}\"", to_hex(&sha256(HOOK_BYTES)))),
        "the spec's canonical hook pin is the real digest of the canonical bytes"
    );
    assert!(
        SPEC.contains(&format!("sha256 = \"{}\"", to_hex(&sha256(TAG_BYTES)))),
        "the spec's canonical tag pin is the real digest of the canonical bytes"
    );
    assert!(
        SPEC.contains("loads NOTHING by default"),
        "the default-deny posture is the spec's stated commitment"
    );
}

/// THE spec⇄parser⇄loader closed loop: the committed spec's canonical
/// example (between the `canonical-example` markers) parses, materializes
/// over a real tree with the canonical bytes on disk, and SERVES both
/// pinned modules — the byte-for-byte sync promise, enforced.
#[test]
fn the_spec_canonical_example_loads_end_to_end() {
    let begin = SPEC
        .find("canonical-example-begin")
        .expect("the spec carries the canonical-example marker");
    let text_start = SPEC[begin..]
        .find("```toml")
        .map(|offset| begin + offset + "```toml\n".len())
        .expect("the example fence");
    let text_end = SPEC[text_start..]
        .find("```")
        .map(|offset| text_start + offset)
        .expect("the closing fence");
    let manifest = &SPEC[text_start..text_end];
    let parsed =
        LoaderManifest::parse(manifest).expect("the spec's canonical example parses verbatim");
    assert_eq!(parsed.modules.len(), 2);

    let fixture = Fixture::new("spec-loop");
    let (_hook_pin, _hook_size) = fixture.vendor_file("acme/hook.js", HOOK_BYTES);
    let (_tag_pin, _tag_size) = fixture.vendor_file("acme/tag.js", TAG_BYTES);
    let tables =
        LoaderTables::materialize(manifest, fixture.base()).expect("the spec example materializes");
    let cache = std::sync::Mutex::new(ModuleCache::new(tables.cache_budgets()));
    let hook = tables
        .serve(&cache, "acme/hook.js", &DiskSourceReader)
        .expect("the spec's hook row serves its pinned bytes");
    assert_eq!(
        hook.source,
        String::from_utf8(HOOK_BYTES.to_vec()).expect("utf8")
    );
    let tag = tables
        .serve(&cache, "acme/tag.js", &DiskSourceReader)
        .expect("the spec's tag row serves its pinned bytes");
    assert_eq!(
        tag.source,
        String::from_utf8(TAG_BYTES.to_vec()).expect("utf8")
    );
}

/// One unique fixture tree under the temp dir (per-test, no contention).
struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("ext-host-w3-{label}-{}-{seq}", std::process::id()));
        let _ignored = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("vendor/acme")).expect("fixture dirs");
        Self { root }
    }

    /// Drop a fixture file under the `vendor` root; returns its pin+size.
    fn vendor_file(&self, name: &str, bytes: &[u8]) -> (String, u64) {
        let path = self.root.join("vendor").join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("fixture subdir");
        }
        std::fs::write(&path, bytes).expect("fixture file");
        (to_hex(&sha256(bytes)), bytes.len() as u64)
    }

    /// The manifest directory (where `extension.loader.toml` would sit).
    fn base(&self) -> &Path {
        &self.root
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ignored = std::fs::remove_dir_all(&self.root);
    }
}

/// A canonical two-module manifest over `HOOK`/`TAG` fixture bytes.
fn canonical_manifest(hook_pin: &str, hook_size: u64, tag_pin: &str, tag_size: u64) -> String {
    format!(
        "schema = \"{SCHEMA}\"\
\n\n[limits]\nmax-module-bytes = 65536\nmax-total-bytes = 131072\nmax-modules = 16\
\n\n[cache]\nmax-entries = 32\nmax-total-bytes = 262144\
\n\n[root.vendor]\ndir = \"vendor\"\
\n\n[[module]]\nname = \"acme/hook.js\"\nroot = \"vendor\"\npath = \"acme/hook.js\"\
\nsha256 = \"{hook_pin}\"\nsize = {hook_size}\
\n\n[[module]]\nname = \"acme/tag.js\"\nroot = \"vendor\"\npath = \"acme/tag.js\"\
\nsha256 = \"{tag_pin}\"\nsize = {tag_size}\n"
    )
}

#[test]
fn the_loader_loads_exactly_the_pinned_rows_and_nothing_else() {
    let fixture = Fixture::new("allow");
    let (hook_pin, hook_size) = fixture.vendor_file("acme/hook.js", HOOK_BYTES);
    let (tag_pin, tag_size) = fixture.vendor_file("acme/tag.js", TAG_BYTES);
    let manifest = canonical_manifest(&hook_pin, hook_size, &tag_pin, tag_size);
    let tables = LoaderTables::materialize(&manifest, fixture.base()).expect("tables materialize");
    assert_eq!(tables.module_count(), 2, "exactly the two listed rows");
    let cache = std::sync::Mutex::new(ModuleCache::new(tables.cache_budgets()));
    let served = tables
        .serve(&cache, "acme/hook.js", &DiskSourceReader)
        .expect("the pinned hook serves");
    assert_eq!(served.key, "acme/hook.js");
    assert_eq!(
        served.source,
        String::from_utf8(HOOK_BYTES.to_vec()).expect("utf8"),
        "the served bytes ARE the pinned bytes"
    );
    let (entries, bytes) = cache.lock().expect("no panic").stats();
    assert_eq!(
        (entries, bytes),
        (1, HOOK_BYTES.len() as u64),
        "the cache admits the served identity"
    );
    // The second serve rides the cache (same stats afterwards — no re-read).
    let second = tables
        .serve(&cache, "acme/hook.js", &DiskSourceReader)
        .expect("the cached identity serves");
    assert_eq!(second.source, served.source, "deterministic serving");
    let (after, bytes_after) = cache.lock().expect("no panic").stats();
    assert_eq!(
        (after, bytes_after),
        (1, HOOK_BYTES.len() as u64),
        "a cache hit does not grow the cache"
    );
    // The tag module serves through the same pipeline.
    let tag = tables
        .serve(&cache, "acme/tag.js", &DiskSourceReader)
        .expect("the pinned tag serves");
    assert_eq!(
        tag.source,
        String::from_utf8(TAG_BYTES.to_vec()).expect("utf8")
    );
    // THE default-deny: anything not listed refuses — the entry included.
    for unlisted in [
        "acme/unknown.js",
        "other/x.js",
        "hook.js",
        "acme/../etc/passwd",
    ] {
        let outcome = tables.serve(&cache, unlisted, &DiskSourceReader);
        assert!(
            matches!(&outcome, Err(LoaderError::NotAllowListed { specifier, .. }) if specifier == unlisted),
            "the loader loads NOTHING that is not a pinned row: {outcome:?}"
        );
    }
}

#[test]
fn a_tampered_file_refuses_by_size_then_hash() {
    let fixture = Fixture::new("tamper");
    let (hook_pin, hook_size) = fixture.vendor_file("acme/hook.js", HOOK_BYTES);
    let manifest = canonical_manifest(&hook_pin, hook_size, &"0".repeat(64), 1);
    let tables = LoaderTables::materialize(&manifest, fixture.base()).expect("tables materialize");
    let cache = std::sync::Mutex::new(ModuleCache::new(tables.cache_budgets()));
    // Tamper the ON-DISK bytes after the manifests pinned them.
    std::fs::write(
        fixture.root.join("vendor/acme/hook.js"),
        b"export const acme = 43;\n",
    )
    .expect("tamper lands");
    let outcome = tables.serve(&cache, "acme/hook.js", &DiskSourceReader);
    assert!(
        matches!(&outcome, Err(LoaderError::HashMismatch { module, expected, actual })
            if module == "acme/hook.js"
                && expected == hook_pin.as_str()
                && actual != expected.as_str()),
        "a hash-drifted module is a typed refusal naming both digests: {outcome:?}"
    );
    // A drifted SIZE (same bytes, one byte shorter pin) refuses first: the
    // size class, typed and loud — hash mismatch would be the wrong class.
    let manifest = canonical_manifest(&hook_pin, hook_size - 1, &"0".repeat(64), 1);
    let tables = LoaderTables::materialize(&manifest, fixture.base()).expect("tables materialize");
    let cache = std::sync::Mutex::new(ModuleCache::new(tables.cache_budgets()));
    let outcome = tables.serve(&cache, "acme/hook.js", &DiskSourceReader);
    assert!(
        matches!(&outcome, Err(LoaderError::SizeMismatch { declared, actual, .. })
            if *declared == hook_size - 1 && *actual == hook_size),
        "a size-drifted module is a typed refusal naming declared vs actual: {outcome:?}"
    );
}

#[test]
fn an_oversized_module_refuses_at_the_bounded_read() {
    let fixture = Fixture::new("oversize");
    // The per-module cap is 40 bytes; the manifest pins size = 30 — then the
    // FILE GROWS to 90 bytes after pinning. The bounded reader returns at
    // most 41 bytes (cap + 1) and refuses WITHOUT materializing the rest
    // (the oversize class wins over every later verification class).
    let (_, _) = fixture.vendor_file("acme/growing.js", b"0123456789_0123456789_0123456789");
    let manifest = canonical_manifest(
        &to_hex(&sha256(b"0123456789_0123456789_0123456789")),
        40,
        &"0".repeat(64),
        1,
    )
    .replacen("name = \"acme/hook.js\"", "name = \"acme/growing.js\"", 1)
    .replacen("path = \"acme/hook.js\"", "path = \"acme/growing.js\"", 1)
    .replacen("size = 40", "size = 30", 1)
    .replacen("max-module-bytes = 65536", "max-module-bytes = 40", 1);
    let tables = LoaderTables::materialize(&manifest, fixture.base()).expect("tables materialize");
    let cache = std::sync::Mutex::new(ModuleCache::new(tables.cache_budgets()));
    // The on-disk growth (30 pinned → 90 bytes after the manifest shipped).
    std::fs::write(
        fixture.root.join("vendor/acme/growing.js"),
        "x".repeat(90).as_bytes(),
    )
    .expect("the grow lands");
    let outcome = tables.serve(&cache, "acme/growing.js", &DiskSourceReader);
    assert!(
        matches!(&outcome, Err(LoaderError::Oversized { module, limit: 40 })
            if module == "acme/growing.js"),
        "an oversized module refuses at the bounded read, before hashing: {outcome:?}"
    );
    // The cache stays empty — nothing was admitted.
    assert_eq!(
        cache.lock().expect("no panic").stats(),
        (0, 0),
        "a refused module never enters the cache"
    );
}

#[test]
fn a_symlink_escape_refuses_at_serve_time() {
    let fixture = Fixture::new("symlink");
    let (hook_pin, hook_size) = fixture.vendor_file("acme/hook.js", HOOK_BYTES);
    let manifest = canonical_manifest(&hook_pin, hook_size, &"0".repeat(64), 1);
    let tables = LoaderTables::materialize(&manifest, fixture.base()).expect("tables materialize");
    let cache = std::sync::Mutex::new(ModuleCache::new(tables.cache_budgets()));
    // A smuggled symlink: an allow-listed KEY whose on-disk file is a link
    // pointing OUTSIDE the declared root.
    let outside = fixture.root.join("outside.txt");
    std::fs::write(&outside, b"outside").expect("outside file");
    let link = fixture.root.join("vendor/acme/hook.js");
    let _ignored = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&outside, &link).expect("symlink fixture (unix)");
    let outcome = tables.serve(&cache, "acme/hook.js", &DiskSourceReader);
    assert!(
        matches!(&outcome, Err(err)
            if matches!(err, LoaderError::PathEscape { .. } | LoaderError::HashMismatch { .. } | LoaderError::SizeMismatch { .. })),
        "a canonical-path escape is refused loudly (the escape class, or the pinned-bytes verdict for the outside file): {outcome:?}"
    );
    if let Err(LoaderError::PathEscape { detail, .. }) = &outcome {
        assert!(
            detail.contains("outside its declared root"),
            "the escape detail names the root boundary: {outcome:?}"
        );
    }
}

#[test]
fn traversal_and_protocol_shapes_never_reach_the_tables() {
    let fixture = Fixture::new("smuggle");
    let (hook_pin, hook_size) = fixture.vendor_file("acme/hook.js", HOOK_BYTES);
    // A manifest whose row path traverses: the PARSE refuses (never walking
    // a smuggled path).
    for (smuggled, toml_shape) in [
        ("../escape.js", "../escape.js"),             // traversal
        ("/etc/passwd", "/etc/passwd"),               // absolute
        ("file:///etc/passwd", "file:///etc/passwd"), // scheme shape
        ("acme\\hook.js", "acme\\hook.js"),           // backslash
        ("acme/c.js", "acme%2ehook.js"),              // percent evasion
        ("acme/c.js\u{0}x", "acme/hook.js\\u0000"),   // NUL (basic-string escape)
    ] {
        let manifest = canonical_manifest(&hook_pin, hook_size, &"0".repeat(64), 1).replacen(
            "path = \"acme/hook.js\"",
            &format!("path = '{toml_shape}'"),
            1,
        );
        let outcome = LoaderManifest::parse(&manifest);
        assert!(
            matches!(&outcome, Err(LoaderParseError::BadPath { .. })),
            "the smuggled path {smuggled:?} is a parse-time refusal: {outcome:?}"
        );
    }
    // An absolute root dir shape also refuses (the namespace is
    // manifest-relative, by definition).
    let manifest = canonical_manifest(&hook_pin, hook_size, &"0".repeat(64), 1).replacen(
        "dir = \"vendor\"",
        "dir = \"/etc\"",
        1,
    );
    assert!(
        matches!(
            LoaderManifest::parse(&manifest),
            Err(LoaderParseError::BadPath { .. })
        ),
        "an absolute root dir is a parse-time refusal"
    );
    // Import-side: the join re-asserts (defense in depth ABOVE the W1
    // policy resolve) — scheme shapes are ProtocolRefused, hops out of the
    // namespace root are PathEscape.
    assert!(matches!(
        import_key("acme/hook.js", "file:///etc/passwd"),
        Err(LoaderError::ProtocolRefused { .. })
    ));
    assert!(matches!(
        import_key("acme/hook.js", "https://evil.example/x.js"),
        Err(LoaderError::ProtocolRefused { .. })
    ));
    assert!(matches!(
        import_key("hook.js", "../outside.js"),
        Err(LoaderError::PathEscape { .. })
    ));
    // A key that cannot exist is not a silent default either: unlisted
    // keys (even plain relative ones) refuse at the tables lookup.
    let tables = LoaderTables::materialize(
        &canonical_manifest(&hook_pin, hook_size, &"0".repeat(64), 1),
        fixture.base(),
    )
    .expect("tables materialize");
    let key = import_key("acme/hook.js", "./sibling.js").expect("a plain relative join parses");
    assert!(
        matches!(
            tables.serve(
                &std::sync::Mutex::new(ModuleCache::new(tables.cache_budgets())),
                &key,
                &DiskSourceReader
            ),
            Err(LoaderError::NotAllowListed { .. })
        ),
        "an in-namespace but UNLISTED relative import stays refused (the default is the deny)"
    );
}

#[test]
fn materialize_fails_loud_when_the_universe_is_absent_and_stays_deterministic() {
    let fixture = Fixture::new("boot");
    let (hook_pin, hook_size) = fixture.vendor_file("acme/hook.js", HOOK_BYTES);
    let manifest = canonical_manifest(&hook_pin, hook_size, &"0".repeat(64), 1);
    // A missing base dir is a boot-time typed refusal, never silent tables.
    let missing = fixture.root.join("nowhere");
    assert!(matches!(
        LoaderTables::materialize(&manifest, &missing),
        Err(LoaderError::CannotMaterialize { .. })
    ));
    // A missing root dir is too.
    fixture.vendor_file("acme/tag.js", TAG_BYTES);
    let manifest = canonical_manifest(
        &hook_pin,
        hook_size,
        &to_hex(&sha256(TAG_BYTES)),
        TAG_BYTES.len() as u64,
    );
    let _ = std::fs::remove_dir_all(fixture.root.join("vendor"));
    assert!(matches!(
        LoaderTables::materialize(&manifest, fixture.base()),
        Err(LoaderError::CannotMaterialize { .. })
    ));
    // Recreate + re-materialize: identical identity digest (determinism).
    std::fs::create_dir_all(fixture.root.join("vendor/acme")).expect("recreate");
    fixture.vendor_file("acme/hook.js", HOOK_BYTES);
    fixture.vendor_file("acme/tag.js", TAG_BYTES);
    let left = LoaderTables::materialize(&manifest, fixture.base()).expect("tables materialize");
    let right = LoaderTables::materialize(&manifest, fixture.base()).expect("tables materialize");
    assert_eq!(
        left.identity, right.identity,
        "identity = the manifest digest"
    );
    assert_eq!(sha256(manifest.as_bytes()), left.identity);
    assert_eq!(left.manifest, right.manifest);
    // A manifest regeneration (new pins) yields a NEW identity.
    let drifted = canonical_manifest(
        &to_hex(&sha256(b"drift")),
        1,
        &to_hex(&sha256(TAG_BYTES)),
        TAG_BYTES.len() as u64,
    );
    let drifted_tables = LoaderTables::materialize(&drifted, fixture.base())
        .expect("the drifted manifest parses (its own pins need no matching file at boot)");
    assert_ne!(
        left.identity, drifted_tables.identity,
        "a new manifest is a new generation"
    );
}

#[test]
fn a_manifest_without_rows_means_zero_grant_surface() {
    let fixture = Fixture::new("empty");
    let manifest = format!(
        "schema = \"{SCHEMA}\"\
\n\n[limits]\nmax-module-bytes = 1024\nmax-total-bytes = 4096\nmax-modules = 4\
\n\n[cache]\nmax-entries = 4\nmax-total-bytes = 4096\n"
    );
    let tables =
        LoaderTables::materialize(&manifest, fixture.base()).expect("empty manifest materializes");
    assert_eq!(tables.module_count(), 0, "nothing is allow-listed");
    let cache = std::sync::Mutex::new(ModuleCache::new(tables.cache_budgets()));
    let outcome = tables.serve(&cache, "anything.js", &DiskSourceReader);
    assert!(
        matches!(&outcome, Err(LoaderError::NotAllowListed { .. })),
        "the loader loads NOTHING by default — an empty manifest is zero grant surface"
    );
}

/// The verify pipeline re-asserted against injected (non-disk) bytes — the
/// pure decision table, pinned independent of any reader.
#[test]
fn verify_source_is_total_over_injected_bytes() {
    let pin = to_hex(&sha256(HOOK_BYTES));
    let row = directus_ext_host::loader::ModuleRow {
        name: ModulePath::parse("acme/hook.js").expect("valid"),
        root: "vendor".to_string(),
        path: ModulePath::parse("acme/hook.js").expect("valid"),
        pin: directus_ext_host::loader::ModulePin::parse(&pin).expect("valid"),
        size: HOOK_BYTES.len() as u64,
    };
    assert!(
        verify_source(HOOK_BYTES, &row, 1024).is_ok(),
        "pinned bytes verify"
    );
    // A drifted pin is typed even at the pure layer (the same class as the
    // serve path).
    let drifted = directus_ext_host::loader::ModuleRow {
        pin: directus_ext_host::loader::ModulePin::parse(&to_hex(&sha256(b"drift")))
            .expect("valid"),
        ..row.clone()
    };
    assert!(matches!(
        verify_source(HOOK_BYTES, &drifted, 1024),
        Err(LoaderError::HashMismatch { .. })
    ));
}

prop_compose! {
    fn arbitrary_text()(s in "\\PC*") -> String { s }
}

proptest! {
    /// Total parse: arbitrary text NEVER panics the manifest walk — the
    /// fuzz-lite battery (the W2 policy-parser pattern).
    #[test]
    fn parse_is_total_over_any_text(manifest in arbitrary_text()) {
        let outcome = LoaderManifest::parse(&manifest);
        let _ = outcome;
    }
}
