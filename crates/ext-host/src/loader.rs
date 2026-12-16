//! The sandboxed module loader manifest — the loader-isolation seam (W3).
//!
//! Doctrine sources (binding): the extension-host doctrine (the
//! vendor-only host, loud degradation AGENTS §5) and the fork's own load
//! layer (`/home/mint/directus` `api/src/manager.ts` — extensions read
//! through a fixed source set; the fork's sandbox imports are restricted to
//! `directus:api`, `manager.ts:610-668`).
//!
//! The model (fail-closed at EVERY layer):
//! * **Loads NOTHING by default.** The only module material the loader will
//!   serve is the material an explicit allow-list manifest names. An
//!   absent/empty manifest is not an "empty allow-list with defaults" — it
//!   is zero grant surface: every entry request and every import resolves
//!   to [`LoaderError::NotAllowListed`].
//! * **Hash-pinned rows.** Every manifest row pins the module's exact
//!   SHA-256 and its exact byte size; the loader verifies BOTH against the
//!   bytes it reads, per load ([`LoaderError::HashMismatch`],
//!   [`LoaderError::SizeMismatch`]). A cache hit re-asserts the pin —
//!   identity is (module key, pin): content-pinned, never path-pinned.
//! * **Path + protocol restriction.** Module paths are plain POSIX-relative
//!   paths under a declared root inside the manifest's own directory tree:
//!   no `..` traversal, no absolute/backslash/colon/NUL/percent bytes, no
//!   nested `.`-segments ([`PathError`]); `file://` with a non-empty
//!   (remote) URL authority is a smuggling class
//!   ([`LoaderError::ProtocolRefused`]), and NO remote protocol is ever
//!   servable — the loader has no protocol-widening capability (§ the
//!   capability cross-check, `tests/loader_capability.rs`: a capability
//!   grant never loosens a loading decision).
//! * **Size bounds.** A per-module ceiling ([`LoaderLimits`]), a
//!   manifest-wide byte/row budget and the cache budgets — all manifest-
//!   REQUIRED fields (no silent defaults anywhere). Reads are BOUNDED
//!   ([`DiskSourceReader`] reads at most `max-module-bytes + 1`; one byte
//!   over the cap refuses with [`LoaderError::Oversized`] without
//!   materializing unbounded disk I/O into memory).
//! * **Typed, loud errors** ([`LoaderError`], [`LoaderParseError`]) — the
//!   capability-seam error vocabulary: every refusal names what and why;
//!   no unwrap/expect paths in the loading decision.
//!
//! The parse layer is the policy-file pattern (`crate::policy_file`) —
//! a hand-rolled, ordered walk over a `toml::Value` tree (`ext-host.loader.v1`;
//! committed spec beside the module: `MANIFEST_SPEC.md`, include_str!-pinned
//! by the battery). Pure tables (`LoaderManifest`, [`LoaderTables`' decision
//! functions]) compile ALWAYS — the `host` feature gates only the V8 glue,
//! never the isolation logic.
//!
//! The two-plane composition (W2 × W3): loading (WHERE bytes come from) and
//! capabilities (WHAT bytes may do) are independent enforcement planes. The
//! loader plane NEVER consults a capability grant, and the capability plane
//! NEVER consults the loader — composition keeps both loud (`tests/loader_capability.rs`).

use std::collections::BTreeMap;
use std::fmt;
use std::io::Read as ReadExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sha2::{Digest, Sha256};
use toml::Value as Toml;

/// The only schema literal the manifest parser accepts (version skew is
/// LOUD — a manifest written for another parser version refuses to parse).
pub const MANIFEST_SCHEMA: &str = "ext-host.loader.v1";

/// The SHA-256 over arbitrary bytes (the content-pin authority the manifest
/// rows and the loader verification share — ONE hash function, no drift).
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(bytes);
    digest.finalize().into()
}

/// Lowercase hex encoding of a byte slice (the pin spelling).
pub fn to_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        hex.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('?'));
        hex.push(char::from_digit((byte & 0xf) as u32, 16).unwrap_or('?'));
    }
    hex
}

/// A validated manifest pin: exactly 64 lowercase hex digits (parsed
/// case-insensitive, stored NORMALIZED — determinism over spelling).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ModulePin {
    bytes: [u8; 32],
}

/// The bytes a manifest key may NOT carry: everything the URL parser would
/// percent-encode (breaking the byte-exact vendor-URL round-trip) plus the
/// quote/space class. Keys are plain paths — these spells do not exist.
const URL_UNSAFE_BYTES: [char; 10] = [' ', '"', '<', '>', '`', '?', '#', '{', '}', '|'];

impl ModulePin {
    /// Parse + take a pin (fail closed: wrong length or non-hex bytes are
    /// typed errors, never a fallback to "unpinned").
    ///
    /// # Errors
    /// [`LoaderParseError::BadHash`] — the loud, per-reason rejection.
    pub fn parse(text: &str) -> Result<Self, String> {
        let normalized = text.to_ascii_lowercase();
        let bytes = hex_decode(&normalized)?;
        let bytes = <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
            format!(
                "a sha256 pin is exactly 64 hex digits, found {}",
                text.len()
            )
        })?;
        Ok(Self { bytes })
    }

    /// The raw 32 digest bytes (verify comparisons).
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl fmt::Display for ModulePin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&to_hex(&self.bytes))
    }
}

/// Hex decode a string (each byte two nibbles; loud per-offense reason).
fn hex_decode(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
        return Err(format!("odd hex length {}", text.len()));
    }
    let mut bytes = Vec::with_capacity(text.len() / 2);
    let mut nibbles = text.chars();
    while let (Some(high), Some(low)) = (nibbles.next(), nibbles.next()) {
        let high = hex_digit(high)?;
        let low = hex_digit(low)?;
        bytes.push((high << 4) | low);
    }
    Ok(bytes)
}

/// One hex character → its value (fail closed on anything else).
fn hex_digit(character: char) -> Result<u8, String> {
    character
        .to_digit(16)
        .map(|digit| digit as u8)
        .ok_or_else(|| format!("\"{character}\" is not a hex digit"))
}

/// A namespace-relative path: the manifest's path namespace. EVERY path the
/// loader touches (module keys, module file paths, root directories) is a
/// [`ModulePath`]: plain, POSIX-relative, component-normalized, and safe
/// from every smuggling class the grammar refuses ([`PathError`]). In
/// particular the grammar forbids `%` AND every URL-unsafe byte — loader
/// keys are plain paths, never percent-decoded, and their `Url::parse`d
/// vendor forms round-trip byte-exactly, so no encoded-traversal evasion
/// exists and resolve/load key spaces cannot desynchronize.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ModulePath {
    text: String,
}

impl ModulePath {
    /// Validate + take the path (fail closed per segment).
    ///
    /// # Errors
    /// [`PathError`] — the loud, per-reason refusal (empty, absolute,
    /// backslash, traversal, dot-segment, percent, colon, NUL, empty or
    /// doubled separators, trailing separator).
    pub fn parse(text: &str) -> Result<Self, PathError> {
        if text.is_empty() {
            return Err(PathError::Empty);
        }
        for (byte, why) in [('\\', PathError::Backslash), ('\0', PathError::Nul)] {
            if text.contains(byte) {
                return Err(why);
            }
        }
        if text.contains('%') {
            return Err(PathError::Percent {
                offending: text.to_string(),
            });
        }
        if text.starts_with('/') {
            return Err(PathError::Absolute);
        }
        if text.contains(':') {
            return Err(PathError::Colon {
                offending: text.to_string(),
            });
        }
        // The URL-parsed forms of keys must be byte-identical round-trips:
        // these bytes get percent-encoded by the URL parser, which would
        // desynchronize the resolve/load key spaces (and hide traversal a
        // percent-decoder would "helpfully" undo).
        if text.chars().any(|byte| URL_UNSAFE_BYTES.contains(&byte)) {
            return Err(PathError::UrlUnsafe {
                offending: text.to_string(),
            });
        }
        for segment in text.split('/') {
            match segment {
                "" => {
                    return Err(PathError::EmptySegment {
                        path: text.to_string(),
                    });
                }
                "." => {
                    return Err(PathError::DotSegment {
                        path: text.to_string(),
                    });
                }
                ".." => {
                    return Err(PathError::Traversal {
                        path: text.to_string(),
                    });
                }
                _ => {
                    if segment.trim().is_empty() {
                        return Err(PathError::EmptySegment {
                            path: text.to_string(),
                        });
                    }
                }
            }
        }
        if text.ends_with('/') {
            return Err(PathError::TrailingSlash {
                path: text.to_string(),
            });
        }
        Ok(Self {
            text: text.to_string(),
        })
    }

    /// The raw path text (the policy diagnostics / URL-joining space).
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The validated components (the directory-join space; never empty).
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.text.split('/')
    }

    /// The directory prefix of a multi-segment path (None for a bare name —
    /// the referrer's parent directory in the relative-import join).
    pub fn parent_segments(&self) -> Vec<&str> {
        let mut segments: Vec<&str> = self.text.split('/').collect();
        let _removed = segments.pop();
        segments
    }
}

impl fmt::Display for ModulePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// Why a path string failed the [`ModulePath`] grammar.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathError {
    /// The row was empty.
    #[error("path is empty")]
    Empty,
    /// Absolute paths are outside the namespace (namespace-relative only).
    #[error("path is absolute — the module namespace is relative")]
    Absolute,
    /// Backslashes are not separators here (POSIX-only; Windows forms are
    /// refused, never rewritten).
    #[error("path carries a backslash")]
    Backslash,
    /// A NUL byte (kernel-truncation smuggling class).
    #[error("path carries a NUL byte")]
    Nul,
    /// A `%` byte: loader keys are never percent-decoded, so any percent
    /// spelling is an evasion attempt, refused before it exists.
    #[error(
        "path \"{offending}\" carries a percent byte (no percent-decoding exists in this namespace)"
    )]
    Percent {
        /// The offending path.
        offending: String,
    },
    /// A `:` byte (drive letters, NTFS streams, forged scheme shapes).
    #[error("path \"{offending}\" carries a colon (no scheme shape exists in this namespace)")]
    Colon {
        /// The offending path.
        offending: String,
    },
    /// A byte the URL parser would percent-encode (space, quotes, angle
    /// brackets, `?`, `#`, …) — vendor keys must round-trip byte-exactly
    /// through `Url::parse`, so the spell does not exist in this namespace.
    #[error(
        "path \"{offending}\" carries a URL-unsafe byte (vendor keys round-trip the URL parser byte-exactly)"
    )]
    UrlUnsafe {
        /// The offending path.
        offending: String,
    },
    /// A `..` segment — traversal is refused, never rewritten.
    #[error("path \"{path}\" carries a \"..\" traversal segment")]
    Traversal {
        /// The offending path.
        path: String,
    },
    /// A `.` segment (nothing sane wants a spelling with dots to strip).
    #[error("path \"{path}\" carries a \".\" dot-segment")]
    DotSegment {
        /// The offending path.
        path: String,
    },
    /// An empty segment (`//`, leading `/` body, trailing `/`).
    #[error("path \"{path}\" carries an empty segment (\"//\")")]
    EmptySegment {
        /// The offending path.
        path: String,
    },
    /// A trailing `/` — paths name files/modules, never directories.
    #[error("path \"{path}\" ends with a slash")]
    TrailingSlash {
        /// The offending path.
        path: String,
    },
}

/// The manifest's resource bounds — REQUIRED fields (no silent defaults;
/// a loader without explicit bounds is a manifest that refuses to parse).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoaderLimits {
    /// Ceiling for ONE module's byte size (read-time bound; a row pinning a
    /// larger size is a parse-time `BudgetOvershoot`).
    pub max_module_bytes: u64,
    /// The manifest-wide byte budget (the sum of pinned sizes must fit).
    pub max_total_bytes: u64,
    /// The manifest-wide row budget.
    pub max_modules: u64,
}

/// The module cache's bounds — REQUIRED fields; v1 budgets must SUBSUME the
/// manifest budgets (parse-time loud, provable no-exhaustion posture: the
/// cache can hold every manifest identity, so serving NEVER hits a budget
/// wall — the exhausted variants remain as typed defense).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheBudget {
    /// The entry-count bound (one per (key, pin) identity).
    pub max_entries: u64,
    /// The total cached byte bound.
    pub max_total_bytes: u64,
}

/// A declared load root: the manifest-relative directory prefix every row's
/// `path` may live under (`[root.<id>] dir = "…"`; ids and dirs are both
/// [`ModulePath`]-validated — a root dir with traversal refuses at parse).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestRoot {
    /// The root id (the row `root = "<id>"` spelling; a single directory).
    pub id: String,
    /// The directory, relative to the manifest's own directory.
    pub dir: ModulePath,
}

/// One manifest module row: one hash-pinned allow-list entry. The name IS
/// the vendor key the module is importable/pinnable as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleRow {
    /// The vendor key (unique across the manifest; [`ModulePath`]-valid,
    /// colon-free so host namespaces (`directus:`) are unreachable spells).
    pub name: ModulePath,
    /// The declared root id ([`LoaderParseError::UnknownRoot`] otherwise).
    pub root: String,
    /// The file path, relative to the root's directory.
    pub path: ModulePath,
    /// The exact SHA-256 content pin.
    pub pin: ModulePin,
    /// The exact byte-size pin (verified per load, alongside the hash).
    pub size: u64,
}

/// A parsed manifest. Deterministic in the outcome: rows/roots sit in
/// alphabetical [`BTreeMap`]s regardless of document order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoaderManifest {
    /// The resource bounds (required at parse).
    pub limits: LoaderLimits,
    /// The cache budgets (required at parse; must subsume the limits).
    pub cache: CacheBudget,
    /// The declared load roots, keyed by id.
    pub roots: BTreeMap<String, ManifestRoot>,
    /// The allow-listed modules, keyed by vendor key.
    pub modules: BTreeMap<String, ModuleRow>,
}

/// The typed, loud manifest-parse failure (the policy-file pattern: every
/// variant names the dotted TOML path and the offense).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LoaderParseError {
    /// The document is not parseable TOML.
    #[error("loader manifest is not valid TOML: {message}")]
    Syntax {
        /// The parser's message.
        message: String,
    },
    /// The document is empty (nothing is here: an empty file allow-lists
    /// nothing and is not a table).
    #[error(
        "loader manifest is empty — a manifest must be a TOML document with a schema row (nothing loads without one)"
    )]
    NotATable,
    /// A key was where a string was required.
    #[error("at {path}: expected a TOML string, found {found}")]
    ExpectedString {
        /// Where the value sat.
        path: String,
        /// How the value was malformed.
        found: String,
    },
    /// A key was where a table/array/integer was required.
    #[error("at {path}: expected {expected}, found {found}")]
    WrongKind {
        /// Where the value sat.
        path: String,
        /// What the grammar requires.
        expected: &'static str,
        /// How the value was malformed.
        found: String,
    },
    /// The `schema` literal rejected (version skew is loud).
    #[error(
        "schema \"{found}\" is not this loader-manifest format (expected \"{expected}\") — refusing to parse"
    )]
    SchemaMismatch {
        /// The literal found.
        found: String,
        /// The accepted literal.
        expected: String,
    },
    /// A REQUIRED key absent (limits/cache rows are mandatory — no silent
    /// default budgets exist anywhere in this loader).
    #[error("at {path}: missing required key \"{name}\" (this manifest grammar has no defaults)")]
    MissingKey {
        /// Where the requirement sat.
        path: String,
        /// The missing key.
        name: String,
    },
    /// A key the grammar does not declare (fail closed at every level).
    #[error(
        "at {path}: unknown key \"{name}\" — this loader-manifest grammar declares its keys exhaustively"
    )]
    UnknownKey {
        /// Where the row sat.
        path: String,
        /// The unknown key.
        name: String,
    },
    /// A path-shaped value refused by the [`ModulePath`] grammar.
    #[error("at {path}: invalid module-namespace path: {reason}")]
    BadPath {
        /// Where the value sat.
        path: String,
        /// The grammar's reason.
        reason: PathError,
    },
    /// A hash pin that did not parse (length/hex).
    #[error("at {path}: invalid sha256 pin: {reason}")]
    BadHash {
        /// Where the value sat.
        path: String,
        /// The loud reason.
        reason: String,
    },
    /// A size pin that did not parse (missing, negative, not an integer).
    #[error("at {path}: invalid size pin: {reason}")]
    BadSize {
        /// Where the value sat.
        path: String,
        /// The loud reason.
        reason: String,
    },
    /// A module row names a `root` the manifest never declared.
    #[error("at {path}: module names undeclared root \"{root}\" — declare it under [root] first")]
    UnknownRoot {
        /// Where the row sat.
        path: String,
        /// The undeclared root id.
        root: String,
    },
    /// A `[root.<id>]` id outside the plain-identifier grammar (separators,
    /// whitespace, quote shapes — single directory names only).
    #[error(
        "at {path}: root id \"{name}\" is not a plain identifier (no separators, whitespace, or quotes in a root id)"
    )]
    BadRootId {
        /// Where the row sat.
        path: String,
        /// The refused id.
        name: String,
    },
    /// Two module rows claim one vendor key (the allow-list is a set).
    #[error(
        "at {path}: duplicate module row for \"{name}\" — every module row must name a distinct key"
    )]
    DuplicateModule {
        /// Where the second row sat.
        path: String,
        /// The duplicated vendor key.
        name: String,
    },
    /// A budget row the manifest contradicts (row size above the cap, cache
    /// budgets below the manifest scale, pinned sums above the totals).
    #[error("at {path}: budget conflict: {detail}")]
    BudgetOvershoot {
        /// Where the conflict sat.
        path: String,
        /// What contradicts what.
        detail: String,
    },
}

/// The dotted path prefix used in error locations (deterministic texts).
pub(crate) fn join(path: &str, segment: &str) -> String {
    if path.is_empty() {
        segment.to_string()
    } else {
        format!("{path}.{segment}")
    }
}

/// How a value was malformed (deterministic descriptor for error texts).
fn descriptor(value: &Toml) -> String {
    match value {
        Toml::String(_) => "a string".to_string(),
        Toml::Integer(_) => "an integer".to_string(),
        Toml::Float(_) => "a float".to_string(),
        Toml::Boolean(_) => "a boolean".to_string(),
        Toml::Datetime(_) => "a datetime".to_string(),
        Toml::Table(_) => "a table".to_string(),
        Toml::Array(_) => "an array".to_string(),
    }
}

impl LoaderManifest {
    /// Parse a manifest document. Total function — never panics; identical
    /// input always yields an identical outcome. The parse entry is the
    /// DOCUMENT level (`toml::from_str` — table headers are the spine); an
    /// empty/whitespace-only file is its own loud rejection.
    ///
    /// # Errors
    /// [`LoaderParseError`] — the typed, loud rejection vocabulary.
    pub fn parse(text: &str) -> Result<Self, LoaderParseError> {
        if text.trim().is_empty() {
            return Err(LoaderParseError::NotATable);
        }
        let document = toml::from_str::<Toml>(text).map_err(|error| LoaderParseError::Syntax {
            message: error.message().to_string(),
        })?;
        let table = match document.as_table() {
            Some(table) => table,
            None => return Err(LoaderParseError::NotATable),
        };
        Self::walk_document(table)
    }

    /// The top-level walk (exact key set, schema literal, sub-tables) — the
    /// fixed assembly order (schema → limits → cache → roots → modules)
    /// makes the outcome independent of document table order.
    fn walk_document(table: &toml::Table) -> Result<Self, LoaderParseError> {
        const TOP_LEVEL_KEYS: [&str; 5] = ["schema", "limits", "cache", "root", "module"];
        for (name, _) in table {
            if !TOP_LEVEL_KEYS.contains(&name.as_str()) {
                return Err(LoaderParseError::UnknownKey {
                    path: String::new(),
                    name: name.clone(),
                });
            }
        }
        let schema = table
            .get("schema")
            .ok_or_else(|| Self::missing_schema(table))?;
        let schema = schema
            .as_str()
            .ok_or_else(|| LoaderParseError::ExpectedString {
                path: "schema".to_string(),
                found: descriptor(schema),
            })?;
        if schema != MANIFEST_SCHEMA {
            return Err(LoaderParseError::SchemaMismatch {
                found: schema.to_string(),
                expected: MANIFEST_SCHEMA.to_string(),
            });
        }
        let limits = Self::parse_limits(table)?;
        let cache = Self::parse_cache(table, &limits)?;
        let roots = Self::parse_roots(table)?;
        let modules = Self::parse_modules(table, &limits, &roots)?;
        Self::check_budgets("module", &limits, &modules, &cache)?;
        Ok(Self {
            limits,
            cache,
            roots,
            modules,
        })
    }

    /// The schema-missing error (uniform message regardless of position).
    fn missing_schema(table: &toml::Table) -> LoaderParseError {
        let _ = table;
        LoaderParseError::SchemaMismatch {
            found: "<missing>".to_string(),
            expected: MANIFEST_SCHEMA.to_string(),
        }
    }

    /// `[limits]`: required, exact keys, positive budgets.
    fn parse_limits(table: &toml::Table) -> Result<LoaderLimits, LoaderParseError> {
        let limits = table
            .get("limits")
            .ok_or_else(|| LoaderParseError::MissingKey {
                path: String::new(),
                name: "limits".to_string(),
            })?;
        let limits = limits
            .as_table()
            .ok_or_else(|| LoaderParseError::WrongKind {
                path: "limits".to_string(),
                expected: "a table of budget rows",
                found: descriptor(limits),
            })?;
        for (name, _) in limits {
            if name != "max-module-bytes" && name != "max-total-bytes" && name != "max-modules" {
                return Err(LoaderParseError::UnknownKey {
                    path: "limits".to_string(),
                    name: name.clone(),
                });
            }
        }
        let max_module_bytes = Self::budget_integer(limits, "limits", "max-module-bytes")?;
        let max_total_bytes = Self::budget_integer(limits, "limits", "max-total-bytes")?;
        let max_modules = Self::budget_integer(limits, "limits", "max-modules")?;
        if max_module_bytes == 0 {
            return Err(LoaderParseError::BudgetOvershoot {
                path: "limits.max-module-bytes".to_string(),
                detail: "the per-module cap must be at least 1 byte".to_string(),
            });
        }
        if max_modules == 0 {
            return Err(LoaderParseError::BudgetOvershoot {
                path: "limits.max-modules".to_string(),
                detail: "the row budget must be at least 1".to_string(),
            });
        }
        Ok(LoaderLimits {
            max_module_bytes,
            max_total_bytes,
            max_modules,
        })
    }

    /// `[cache]`: required, exact keys; the budgets must SUBSUME the
    /// manifest's (provable no-exhaustion: the cache holds every identity).
    fn parse_cache(
        table: &toml::Table,
        limits: &LoaderLimits,
    ) -> Result<CacheBudget, LoaderParseError> {
        let cache = table
            .get("cache")
            .ok_or_else(|| LoaderParseError::MissingKey {
                path: String::new(),
                name: "cache".to_string(),
            })?;
        let cache = cache
            .as_table()
            .ok_or_else(|| LoaderParseError::WrongKind {
                path: "cache".to_string(),
                expected: "a table of budget rows",
                found: descriptor(cache),
            })?;
        for (name, _) in cache {
            if name != "max-entries" && name != "max-total-bytes" {
                return Err(LoaderParseError::UnknownKey {
                    path: "cache".to_string(),
                    name: name.clone(),
                });
            }
        }
        let max_entries = Self::budget_integer(cache, "cache", "max-entries")?;
        let max_total_bytes = Self::budget_integer(cache, "cache", "max-total-bytes")?;
        if max_entries < limits.max_modules {
            return Err(LoaderParseError::BudgetOvershoot {
                path: "cache.max-entries".to_string(),
                detail: format!(
                    "the cache must hold every manifest row's identity ({} rows, budget {max_entries})",
                    limits.max_modules
                ),
            });
        }
        if max_total_bytes < limits.max_total_bytes {
            return Err(LoaderParseError::BudgetOvershoot {
                path: "cache.max-total-bytes".to_string(),
                detail: format!(
                    "the cache budget must hold the manifest's total byte budget ({} bytes, budget {max_total_bytes})",
                    limits.max_total_bytes
                ),
            });
        }
        Ok(CacheBudget {
            max_entries,
            max_total_bytes,
        })
    }

    /// One positive integer budget row (typed loud on anything else).
    fn budget_integer(
        table: &toml::Table,
        prefix: &str,
        key: &str,
    ) -> Result<u64, LoaderParseError> {
        let value = table.get(key).ok_or_else(|| LoaderParseError::MissingKey {
            path: prefix.to_string(),
            name: key.to_string(),
        })?;
        let raw = value
            .as_integer()
            .ok_or_else(|| LoaderParseError::WrongKind {
                path: join(prefix, key),
                expected: "an integer byte/entry count",
                found: descriptor(value),
            })?;
        if raw <= 0 {
            return Err(LoaderParseError::BudgetOvershoot {
                path: join(prefix, key),
                detail: format!("the budget must be positive, found {raw}"),
            });
        }
        Ok(raw as u64)
    }

    /// `[root.<id>]` rows: dirs validated through the path grammar.
    fn parse_roots(
        table: &toml::Table,
    ) -> Result<BTreeMap<String, ManifestRoot>, LoaderParseError> {
        let mut roots = BTreeMap::new();
        if let Some(roots_value) = table.get("root") {
            let roots_table =
                roots_value
                    .as_table()
                    .ok_or_else(|| LoaderParseError::WrongKind {
                        path: "root".to_string(),
                        expected: "a table of [root.<id>] rows",
                        found: descriptor(roots_value),
                    })?;
            for (id, value) in roots_table {
                let path = join("root", id);
                if !root_is_plain_id(id) {
                    return Err(LoaderParseError::BadRootId {
                        path,
                        name: id.to_string(),
                    });
                }
                let row = Self::parse_root_row(id, &path, value)?;
                roots.insert(id.to_string(), row);
            }
        }
        Ok(roots)
    }

    /// One `[root.<id>]` row (exactly `dir = "<module-path>"`).
    fn parse_root_row(
        id: &str,
        path: &str,
        value: &Toml,
    ) -> Result<ManifestRoot, LoaderParseError> {
        let row_table = value
            .as_table()
            .ok_or_else(|| LoaderParseError::WrongKind {
                path: path.to_string(),
                expected: "a table with a \"dir\" row",
                found: descriptor(value),
            })?;
        for (name, _) in row_table {
            if name != "dir" {
                return Err(LoaderParseError::UnknownKey {
                    path: path.to_string(),
                    name: name.clone(),
                });
            }
        }
        let dir = row_table
            .get("dir")
            .ok_or_else(|| LoaderParseError::MissingKey {
                path: path.to_string(),
                name: "dir".to_string(),
            })?;
        let dir = dir
            .as_str()
            .ok_or_else(|| LoaderParseError::ExpectedString {
                path: join(path, "dir"),
                found: descriptor(dir),
            })?;
        let dir = ModulePath::parse(dir).map_err(|reason| LoaderParseError::BadPath {
            path: join(path, "dir"),
            reason,
        })?;
        Ok(ManifestRoot {
            id: id.to_string(),
            dir,
        })
    }

    /// `[[module]]` rows: exact keys, valid paths/pins/sizes, declared
    /// roots, unique names, row/size budgets — in the FIXED walk order.
    fn parse_modules(
        table: &toml::Table,
        limits: &LoaderLimits,
        roots: &BTreeMap<String, ManifestRoot>,
    ) -> Result<BTreeMap<String, ModuleRow>, LoaderParseError> {
        let mut modules: BTreeMap<String, ModuleRow> = BTreeMap::new();
        if let Some(rows_value) = table.get("module") {
            let rows = rows_value
                .as_array()
                .ok_or_else(|| LoaderParseError::WrongKind {
                    path: "module".to_string(),
                    expected: "an array of [[module]] row tables",
                    found: descriptor(rows_value),
                })?;
            if rows.len() as u64 > limits.max_modules {
                return Err(LoaderParseError::BudgetOvershoot {
                    path: "module".to_string(),
                    detail: format!(
                        "the manifest names {} module rows over the max-modules budget {}",
                        rows.len(),
                        limits.max_modules
                    ),
                });
            }
            for (index, row_value) in rows.iter().enumerate() {
                let path = "module";
                let row = Self::parse_module_row(row_value, path, index, limits, roots)?;
                let key = row.name.as_str().to_string();
                if modules.insert(key.clone(), row).is_some() {
                    return Err(LoaderParseError::DuplicateModule {
                        path: join("module", &key),
                        name: key,
                    });
                }
            }
        }
        Ok(modules)
    }

    /// One `[[module]]` row (exactly `{name, root, path, sha256, size}`).
    fn parse_module_row(
        row_value: &Toml,
        path: &str,
        index: usize,
        limits: &LoaderLimits,
        roots: &BTreeMap<String, ManifestRoot>,
    ) -> Result<ModuleRow, LoaderParseError> {
        let row_path = format!("{path}[{index}]");
        let row_table = row_value
            .as_table()
            .ok_or_else(|| LoaderParseError::WrongKind {
                path: row_path.clone(),
                expected: "a [[module]] row table",
                found: descriptor(row_value),
            })?;
        const ROW_KEYS: [&str; 5] = ["name", "root", "path", "sha256", "size"];
        for (name, _) in row_table {
            if !ROW_KEYS.contains(&name.as_str()) {
                return Err(LoaderParseError::UnknownKey {
                    path: row_path.clone(),
                    name: name.clone(),
                });
            }
        }
        let name = Self::row_string(row_table, &row_path, "name")?;
        let root = Self::row_string(row_table, &row_path, "root")?;
        let pin_text = Self::row_string(row_table, &row_path, "sha256")?;
        let name = ModulePath::parse(&name).map_err(|reason| LoaderParseError::BadPath {
            path: join(&row_path, "name"),
            reason,
        })?;
        if !root_is_plain_id(&root) {
            return Err(LoaderParseError::BadPath {
                path: join(&row_path, "root"),
                reason: PathError::EmptySegment { path: root.clone() },
            });
        }
        if !roots.contains_key(&root) {
            return Err(LoaderParseError::UnknownRoot {
                path: join(&row_path, "root"),
                root,
            });
        }
        let module_file = Self::row_string(row_table, &row_path, "path")?;
        let path_field =
            ModulePath::parse(&module_file).map_err(|reason| LoaderParseError::BadPath {
                path: join(&row_path, "path"),
                reason,
            })?;
        let pin = ModulePin::parse(&pin_text).map_err(|reason| LoaderParseError::BadHash {
            path: join(&row_path, "sha256"),
            reason,
        })?;
        let size = Self::row_size(row_table, &row_path)?;
        if size > limits.max_module_bytes {
            return Err(LoaderParseError::BudgetOvershoot {
                path: join(&row_path, "size"),
                detail: format!(
                    "module {} pins {size} bytes over the per-module cap {}",
                    name, limits.max_module_bytes
                ),
            });
        }
        Ok(ModuleRow {
            name,
            root,
            path: path_field,
            pin,
            size,
        })
    }

    /// One required string row (typed loud otherwise).
    fn row_string(
        row_table: &toml::Table,
        row_path: &str,
        key: &str,
    ) -> Result<String, LoaderParseError> {
        let missing = || LoaderParseError::MissingKey {
            path: row_path.to_string(),
            name: key.to_string(),
        };
        let value = row_table.get(key).ok_or_else(missing)?;
        value
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| LoaderParseError::ExpectedString {
                path: join(row_path, key),
                found: descriptor(value),
            })
    }

    /// One required non-negative integer size row (typed loud otherwise).
    fn row_size(row_table: &toml::Table, row_path: &str) -> Result<u64, LoaderParseError> {
        let value = row_table
            .get("size")
            .ok_or_else(|| LoaderParseError::MissingKey {
                path: row_path.to_string(),
                name: "size".to_string(),
            })?;
        let raw = value
            .as_integer()
            .ok_or_else(|| LoaderParseError::BadSize {
                path: join(row_path, "size"),
                reason: format!(
                    "expected an integer byte count, found {}",
                    descriptor(value)
                ),
            })?;
        if raw < 0 {
            return Err(LoaderParseError::BadSize {
                path: join(row_path, "size"),
                reason: format!("sizes are non-negative, found {raw}"),
            });
        }
        Ok(raw as u64)
    }

    /// The manifest-wide budget rows: pinned sizes against the totals.
    fn check_budgets(
        path: &str,
        limits: &LoaderLimits,
        modules: &BTreeMap<String, ModuleRow>,
        cache: &CacheBudget,
    ) -> Result<(), LoaderParseError> {
        let total: u64 = modules.values().map(|row| row.size).sum();
        if total > limits.max_total_bytes {
            return Err(LoaderParseError::BudgetOvershoot {
                path: path.to_string(),
                detail: format!(
                    "pinned sizes sum to {total} bytes over the max-total-bytes budget {}",
                    limits.max_total_bytes
                ),
            });
        }
        if total > cache.max_total_bytes {
            return Err(LoaderParseError::BudgetOvershoot {
                path: path.to_string(),
                detail: format!(
                    "pinned sizes sum to {total} bytes over the cache byte budget {}",
                    cache.max_total_bytes
                ),
            });
        }
        if modules.len() as u64 > cache.max_entries {
            return Err(LoaderParseError::BudgetOvershoot {
                path: path.to_string(),
                detail: format!(
                    "{} module rows over the cache entry budget {}",
                    modules.len(),
                    cache.max_entries
                ),
            });
        }
        Ok(())
    }
}

/// A root id must be a plain identifier shape: non-empty, no separators,
/// no whitespace, no quotes (single directory names only — the nested path
/// structure belongs to the module `path` field, one namespace, one job).
fn root_is_plain_id(text: &str) -> bool {
    !text.is_empty()
        && !text.contains(['/', '\\', ' ', '\t', '"', '\''])
        && ModulePath::parse(text).is_ok()
}

/// The verified module source — EXACTLY the bytes the manifest pinned
/// (hash + size verified), decoded as UTF-8 for the module map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSource {
    /// The vendor key it was served under.
    pub key: String,
    /// The verified, UTF-8 module source.
    pub source: String,
}

/// The resolved loader tables: a parsed manifest re-based onto the
/// filesystem (roots canonicalized ONCE at boot) — the object the engine's
/// module loader serves from. Construction is fail-closed: a missing
/// manifest dir/root dir is a boot-time typed refusal, never a silent
/// empty universe.
#[derive(Debug, Clone)]
pub struct LoaderTables {
    /// The SHA-256 over the manifest text (the generation identity the
    /// cache's determinism rides; same text ⇒ same tables).
    pub identity: [u8; 32],
    /// The parsed manifest.
    pub manifest: LoaderManifest,
    /// The canonical absolute directory per declared root id.
    root_dirs: BTreeMap<String, PathBuf>,
}

impl LoaderTables {
    /// Materialize a parsed manifest against its on-disk base directory.
    ///
    /// # Errors
    /// [`LoaderError::CannotMaterialize`] / [`LoaderError::Disk`] — the
    /// loud boot-time refusals (missing base dir, missing root dir,
    /// filesystem failure); never silent empty tables.
    pub fn materialize(manifest_text: &str, manifest_dir: &Path) -> Result<Self, LoaderError> {
        let manifest = LoaderManifest::parse(manifest_text).map_err(|error| LoaderError::Disk {
            module: "<manifest>".to_string(),
            reason: error.to_string(),
        })?;
        if manifest_dir.as_os_str().is_empty() {
            return Err(LoaderError::CannotMaterialize {
                path: String::new(),
                reason: "the manifest's base directory is empty".to_string(),
            });
        }
        let manifest_dir =
            std::fs::canonicalize(manifest_dir).map_err(|_| LoaderError::CannotMaterialize {
                path: manifest_dir.display().to_string(),
                reason: "cannot canonicalize the manifest directory".to_string(),
            })?;
        let mut root_dirs = BTreeMap::new();
        for (id, root) in &manifest.roots {
            let joined = join_components(&manifest_dir, &root.dir);
            let canonical =
                std::fs::canonicalize(&joined).map_err(|_| LoaderError::CannotMaterialize {
                    path: joined.display().to_string(),
                    reason: format!("root {id:?} cannot be canonicalized"),
                })?;
            if canonical != manifest_dir && !canonical.starts_with(&manifest_dir) {
                return Err(LoaderError::PathEscape {
                    path: root.dir.as_str().to_string(),
                    detail: format!(
                        "root {id:?} canonicalizes to {}, outside the manifest directory {}",
                        canonical.display(),
                        manifest_dir.display()
                    ),
                });
            }
            root_dirs.insert(id.clone(), canonical);
        }
        Ok(Self {
            identity: sha256(manifest_text.as_bytes()),
            manifest,
            root_dirs,
        })
    }

    /// The manifest's cache budgets (the cache constructor's input).
    pub fn cache_budgets(&self) -> CacheBudget {
        self.manifest.cache
    }

    /// The per-module byte ceiling (the bounded-read cap).
    pub fn max_module_bytes(&self) -> u64 {
        self.manifest.limits.max_module_bytes
    }

    /// The allow-list lookup — THE default-deny seam: an unlisted key is
    /// `None`, and every None caller MUST refuse
    /// ([`LoaderError::NotAllowListed`]).
    pub fn lookup(&self, key: &str) -> Option<&ModuleRow> {
        self.manifest.modules.get(key)
    }

    /// The declared row count (telemetry/contract surface).
    pub fn module_count(&self) -> usize {
        self.manifest.modules.len()
    }

    /// Resolve a row's declared file path against its canonical root
    /// (pure path algebra over validated components).
    pub fn row_path(&self, row: &ModuleRow) -> Result<PathBuf, LoaderError> {
        let root_dir = self
            .root_dirs
            .get(&row.root)
            .ok_or_else(|| LoaderError::RootMissing {
                root: row.root.clone(),
            })?;
        Ok(join_components(root_dir, &row.path))
    }

    /// Serve ONE module through the full fail-closed pipeline (the cache
    /// consult first, the bounded read + verification on miss). The engine
    /// module loader's only entry into module material.
    ///
    /// # Errors
    /// [`LoaderError`] — the typed refusal vocabulary (default-deny, size,
    /// hash, utf8, disk, cache budgets).
    pub fn serve(
        &self,
        cache: &Mutex<ModuleCache>,
        key: &str,
        reader: &dyn SourceReader,
    ) -> Result<VerifiedSource, LoaderError> {
        let row = self
            .lookup(key)
            .ok_or_else(|| LoaderError::NotAllowListed {
                specifier: key.to_string(),
                referrer: key.to_string(),
            })?;
        let mut cache = cache.lock().unwrap_or_else(|poisoned| {
            // A panic-holding thread poisoned the lock; the cache state is
            // still valid (entries are content-pinned) — recover and keep
            // serving rather than wedge the host. Loud in Display via the
            // module's docs (no silent fallback class exists here: the
            // alternative is refusing the module forever).
            poisoned.into_inner()
        });
        if let Some(source) = cache.fetch_identity(key, row) {
            return Ok(VerifiedSource {
                key: key.to_string(),
                source,
            });
        }
        let path = self.row_path(row)?;
        let bytes = reader.read(&path, self.max_module_bytes(), row)?;
        verify_source(&bytes, row, self.max_module_bytes())?;
        let canonical = std::fs::canonicalize(&path).map_err(|_| LoaderError::Disk {
            module: key.to_string(),
            reason: "cannot canonicalize the module file (missing?)".to_string(),
        })?;
        self.assert_canonical_path(key, &canonical)?;
        let source = String::from_utf8(bytes).map_err(|_| LoaderError::NotUtf8 {
            module: key.to_string(),
        })?;
        cache
            .admit(key, row, &source)
            .map_err(|error| match error {
                CacheBudgetError::Entries { limit } => LoaderError::CacheEntriesExhausted { limit },
                CacheBudgetError::Bytes { limit, demand } => {
                    LoaderError::CacheBytesExhausted { limit, demand }
                }
            })?;
        Ok(VerifiedSource {
            key: key.to_string(),
            source,
        })
    }

    /// The symlink-escape re-assertion: the canonicalized module path must
    /// sit under its canonical root (a symlink smuggled inside the root
    /// pointing at the host filesystem is a `PathEscape`, fail closed).
    ///
    /// # Errors
    /// [`LoaderError::PathEscape`]/[`LoaderError::RootMissing`].
    pub fn assert_canonical_path(&self, key: &str, canonical: &Path) -> Result<(), LoaderError> {
        let row = self
            .lookup(key)
            .ok_or_else(|| LoaderError::NotAllowListed {
                specifier: key.to_string(),
                referrer: key.to_string(),
            })?;
        let root_dir = self
            .root_dirs
            .get(&row.root)
            .ok_or_else(|| LoaderError::RootMissing {
                root: row.root.clone(),
            })?;
        if canonical != root_dir && !canonical.starts_with(root_dir) {
            return Err(LoaderError::PathEscape {
                path: canonical.display().to_string(),
                detail: format!(
                    "module {key:?} canonicalizes to {}, outside its declared root {}",
                    canonical.display(),
                    root_dir.display()
                ),
            });
        }
        Ok(())
    }
}

/// Join a directory with a validated [`ModulePath`]'s components (only
/// `Normal` components survive; the grammar has already refused `.`/`..`).
fn join_components(base: &Path, path: &ModulePath) -> PathBuf {
    let mut joined = base.to_path_buf();
    for segment in path.segments() {
        joined.push(segment);
    }
    joined
}

/// The pure verification: exact size pin, then exact hash pin, then the
/// loader-wide per-module ceiling (the bounded read already enforced it;
/// re-asserting here keeps the pipeline honest independent of the reader).
///
/// # Errors
/// [`LoaderError::Oversized`]/[`LoaderError::SizeMismatch`]/[`LoaderError::HashMismatch`].
pub fn verify_source(
    bytes: &[u8],
    row: &ModuleRow,
    max_module_bytes: u64,
) -> Result<(), LoaderError> {
    let actual = bytes.len() as u64;
    if actual > max_module_bytes {
        return Err(LoaderError::Oversized {
            module: row.name.to_string(),
            limit: max_module_bytes,
        });
    }
    if actual != row.size {
        return Err(LoaderError::SizeMismatch {
            module: row.name.to_string(),
            declared: row.size,
            actual,
        });
    }
    let actual_hash = sha256(bytes);
    if actual_hash != *row.pin.as_bytes() {
        return Err(LoaderError::HashMismatch {
            module: row.name.to_string(),
            expected: row.pin.to_string(),
            actual: to_hex(&actual_hash),
        });
    }
    Ok(())
}

/// The bounded-read seam: the loader's ONLY byte source. Readers read AT
/// MOST `max_module_bytes + 1` meaningful bytes and refuse beyond
/// ([`LoaderError::Oversized`]) — no implementation may materialize
/// unbounded I/O.
pub trait SourceReader: fmt::Debug + Send + Sync {
    /// Read one module file, bounded by the loader's per-module cap.
    ///
    /// # Errors
    /// [`LoaderError::Oversized`]/[`LoaderError::Disk`] — the typed refusals.
    fn read(
        &self,
        path: &Path,
        max_module_bytes: u64,
        row: &ModuleRow,
    ) -> Result<Vec<u8>, LoaderError>;
}

/// The disk reader (std::fs, bounded). The host-feature engine serves
/// manifest modules through this; tests may inject their own [`SourceReader`]
/// or use this one against real fixture directories.
#[derive(Debug)]
pub struct DiskSourceReader;

impl SourceReader for DiskSourceReader {
    fn read(
        &self,
        path: &Path,
        max_module_bytes: u64,
        row: &ModuleRow,
    ) -> Result<Vec<u8>, LoaderError> {
        let file = std::fs::File::open(path).map_err(|_reason| LoaderError::Disk {
            module: row.name.to_string(),
            reason: format!("cannot open {path:?}"),
        })?;
        let mut file = ReadExt::take(file, max_module_bytes + 1);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|_reason| LoaderError::Disk {
                module: row.name.to_string(),
                reason: format!("cannot read {path:?}"),
            })?;
        if bytes.len() as u64 > max_module_bytes {
            return Err(LoaderError::Oversized {
                module: row.name.to_string(),
                limit: max_module_bytes,
            });
        }
        Ok(bytes)
    }
}

/// The cache-budget refusal, typed (the loader maps these onto the loud
/// cache-exhaustion variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CacheBudgetError {
    /// Exceeded the entry-count bound.
    Entries { limit: u64 },
    /// Exceeded the total-bytes bound.
    Bytes { limit: u64, demand: u64 },
}

/// One cached entry: (vendor key, pin)-identified verified source. Identity
/// is content — a manifest regeneration that changes a pin changes the
/// identity, so a stale entry for the same key can NEVER be served.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheEntry {
    pin: ModulePin,
    source: String,
    bytes: u64,
}

/// The module cache: deterministic, bounded, content-pinned. v1 admits
/// without eviction (the manifest's parse-time budgets guarantee admission
/// for every manifest row — see [`CacheBudget`] docs); a wall is still a
/// typed loud error, never a silent overwrite.
#[derive(Debug)]
pub struct ModuleCache {
    budget: CacheBudget,
    entries: BTreeMap<(u64, String), CacheEntry>,
    sequence: u64,
    total_bytes: u64,
}

impl ModuleCache {
    /// An empty cache with its budgets (from the manifest's `[cache]`).
    pub fn new(budget: CacheBudget) -> Self {
        Self {
            budget,
            entries: BTreeMap::new(),
            sequence: 0,
            total_bytes: 0,
        }
    }

    /// The hit path: the strict (vendor key, pin) lookup — a hit ONLY for
    /// exactly the pinned identity; a manifest regeneration that changes a
    /// pin changes the identity (a different miss → fresh verification),
    /// so a stale byte-stream for the same key can never be served.
    fn fetch_identity(&self, key: &str, row: &ModuleRow) -> Option<String> {
        self.entries
            .iter()
            .find(|(index, entry)| index.1 == key && entry.pin == row.pin)
            .map(|(_, entry)| entry.source.clone())
    }

    /// Admit a verified source (budget-checked; typed loud on a wall).
    ///
    /// # Errors
    /// [`CacheBudgetError`] — the byte bound is checked FIRST (the more
    /// precise class), then the entry bound; never a silent eviction in v1.
    fn admit(&mut self, key: &str, row: &ModuleRow, source: &str) -> Result<(), CacheBudgetError> {
        let bytes = source.len() as u64;
        if self.total_bytes + bytes > self.budget.max_total_bytes {
            return Err(CacheBudgetError::Bytes {
                limit: self.budget.max_total_bytes,
                demand: self.total_bytes + bytes,
            });
        }
        if self.entries.len() as u64 >= self.budget.max_entries {
            return Err(CacheBudgetError::Entries {
                limit: self.budget.max_entries,
            });
        }
        self.sequence += 1;
        self.entries.insert(
            (self.sequence, key.to_string()),
            CacheEntry {
                pin: row.pin.clone(),
                source: source.to_string(),
                bytes,
            },
        );
        self.total_bytes += bytes;
        Ok(())
    }

    /// The live entry/byte counts (telemetry/contract surface).
    pub fn stats(&self) -> (u64, u64) {
        (self.entries.len() as u64, self.total_bytes)
    }
}

impl fmt::Display for ModuleCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "module cache: {} entries / {} bytes (budget {} entries / {} bytes)",
            self.entries.len(),
            self.total_bytes,
            self.budget.max_entries,
            self.budget.max_total_bytes
        )
    }
}

/// The vendor-relative key resolution for an EXTENSION import: join the
/// `./…`/`../…` specifier against the referrer's directory, re-validating
/// every byte through the [`ModulePath`] grammar (the loader-side
/// path/protocol re-assertion — defense in depth ABOVE
/// [`crate::policy::resolve`], which the engine consulted first).
///
/// The only success class is a plain in-namespace vendor key; every scheme
/// shape (`file:`, `https:`, `data:`, …), absolute, backslash, or
/// traversal spelling is a typed refusal. The returned key is the
/// allow-list lookup string (the tables decide membership).
///
/// # Errors
/// [`LoaderError::ProtocolRefused`] — scheme-shaped/absolute specifiers;
/// [`LoaderError::PathEscape`] — traversal beyond the namespace root,
/// invalid segments, grammar-refused bytes (the [`PathError`] ride).
pub fn import_key(referrer_key: &str, specifier: &str) -> Result<String, LoaderError> {
    if specifier.contains(':') || specifier.starts_with('/') {
        return Err(LoaderError::ProtocolRefused {
            specifier: specifier.to_string(),
            detail: "the loader serves only in-namespace relative paths (no scheme, no absolute)"
                .to_string(),
        });
    }
    if specifier.contains('\\') {
        return Err(LoaderError::PathEscape {
            path: specifier.to_string(),
            detail: "backslashes are not separators in the module namespace".to_string(),
        });
    }
    let referrer = ModulePath::parse(referrer_key).map_err(|error| LoaderError::PathEscape {
        path: referrer_key.to_string(),
        detail: error.to_string(),
    })?;
    let directory = referrer.parent_segments();
    let mut segments: Vec<String> = directory
        .iter()
        .map(|segment| (*segment).to_string())
        .collect();
    let relative: &str = match specifier.strip_prefix("./") {
        Some(rest) => rest,
        None => match specifier.strip_prefix("../") {
            Some(rest) => {
                // The leading `..` pops exactly one directory segment HERE;
                // further `..`s pop inside the loop (both fail closed on an
                // empty namespace — nothing escapes the module root).
                if segments.pop().is_none() {
                    return Err(LoaderError::PathEscape {
                        path: specifier.to_string(),
                        detail: "a \"..\" hop escapes the module namespace root".to_string(),
                    });
                }
                rest
            }
            None => {
                return Err(LoaderError::PathEscape {
                    path: specifier.to_string(),
                    detail: "the specifier is neither a ./ nor a ../-prefixed relative form"
                        .to_string(),
                });
            }
        },
    };
    for part in relative.split('/') {
        if part == ".." {
            match segments.last() {
                Some(_) => {
                    let _popped = segments.pop();
                }
                None => {
                    return Err(LoaderError::PathEscape {
                        path: specifier.to_string(),
                        detail: "a \"..\" hop escapes the module namespace root".to_string(),
                    });
                }
            }
            continue;
        }
        if part == "." || part.is_empty() {
            return Err(LoaderError::PathEscape {
                path: specifier.to_string(),
                detail: "empty or dot segments are invalid in the module namespace".to_string(),
            });
        }
        segments.push(part.to_string());
    }
    let joined = segments.join("/");
    let validated = ModulePath::parse(&joined).map_err(|error| LoaderError::PathEscape {
        path: joined.clone(),
        detail: error.to_string(),
    })?;
    Ok(validated.as_str().to_string())
}

/// The loading-plane failures — every variant a loud, typed refusal
/// (the capability-seam error vocabulary; no unwrap/expect anywhere).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LoaderError {
    /// The manifest does not allow-list the module (the default-deny
    /// posture: the loader serves NOTHING that is not an explicit row).
    #[error(
        "module \"{specifier}\" (from {referrer}) is not allow-listed: the loader loads nothing that the manifest does not pin"
    )]
    NotAllowListed {
        /// The refused module key/specifier.
        specifier: String,
        /// The importing module (or the entry origin).
        referrer: String,
    },
    /// A protocol-smuggling shape (remote scheme, `file://` with a remote
    /// authority, a forged scheme inside a path row).
    #[error("specifier \"{specifier}\" refused by the loader protocol: {detail}")]
    ProtocolRefused {
        /// The refused specifier/input.
        specifier: String,
        /// The loud reason (which class and why).
        detail: String,
    },
    /// A path that escapes the namespace: traversal, dot-hops out of the
    /// root, a symlink resolving outside its declared root at load time.
    #[error("path \"{path}\" refused by the loader: {detail}")]
    PathEscape {
        /// The offending path.
        path: String,
        /// The loud reason (traversal, escape, symlink).
        detail: String,
    },
    /// A module row names a root the manifest never declared (parse-time
    /// refusal surfaced again at tables time — defense in depth).
    #[error(
        "module names undeclared root \"{root}\" — the manifest must declare [root.{root}] first"
    )]
    RootMissing {
        /// The undeclared root id.
        root: String,
    },
    /// The module's bytes exceed the loader-wide per-module ceiling —
    /// refused at the bounded read, before any hashing, never materialized.
    #[error(
        "module \"{module}\" is oversized: the loader ceiling is {limit} bytes (the read refused before serving)"
    )]
    Oversized {
        /// The refused module.
        module: String,
        /// The ceiling.
        limit: u64,
    },
    /// The module's byte count differs from its pinned `size`.
    #[error(
        "module \"{module}\" size mismatch: the manifest pins {declared} bytes, the bytes are {actual}"
    )]
    SizeMismatch {
        /// The refused module.
        module: String,
        /// The pinned size.
        declared: u64,
        /// The actual size.
        actual: u64,
    },
    /// The module's SHA-256 differs from its pinned `sha256`.
    #[error(
        "module \"{module}\" hash mismatch: the manifest pins sha256 {expected}, the bytes hash {actual}"
    )]
    HashMismatch {
        /// The refused module.
        module: String,
        /// The pinned digest.
        expected: String,
        /// The actual digest.
        actual: String,
    },
    /// The verified bytes are not UTF-8 (module sources are text).
    #[error("module \"{module}\" is not UTF-8 text")]
    NotUtf8 {
        /// The refused module.
        module: String,
    },
    /// A filesystem failure while loading (missing file, permission, …).
    #[error("module \"{module}\" failed to load: {reason}")]
    Disk {
        /// The failed module (or `<manifest>`).
        module: String,
        /// The underlying reason.
        reason: String,
    },
    /// A boot-time root/materialization failure (the base dir or a root
    /// dir cannot be canonicalized — the universe is absent, fail closed).
    #[error("loader boot failed for \"{path}\": {reason}")]
    CannotMaterialize {
        /// The failed path.
        path: String,
        /// The underlying reason.
        reason: String,
    },
    /// The cache entry budget wall (v1: loud refusal, no eviction).
    #[error(
        "module cache exhausted its entry budget ({limit} entries — the manifest's cache budget subsumed the manifest scale, this wall is a fail-closed defense"
    )]
    CacheEntriesExhausted {
        /// The bound.
        limit: u64,
    },
    /// The cache byte budget wall (v1: loud refusal, no eviction).
    #[error(
        "module cache exhausted its byte budget: {demand} bytes demanded over the {limit}-byte budget"
    )]
    CacheBytesExhausted {
        /// The bound.
        limit: u64,
        /// The demand.
        demand: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The canonical example manifest (MANIFEST_SPEC.md §5); the pins are
    /// over the spec's fixed source bytes, asserted byte-for-byte in the
    /// table battery (tests/loader_tables.rs).
    const CANONICAL: &str = r#"
schema = "ext-host.loader.v1"

[limits]
max-module-bytes = 65536
max-total-bytes = 131072
max-modules = 16

[cache]
max-entries = 32
max-total-bytes = 262144

[root.vendor]
dir = "vendor"

[[module]]
name = "acme/hook.js"
root = "vendor"
path = "acme/hook.js"
sha256 = "76507734a13739637dd11f322531f47bbf2c61a47cc6f698873191bbaf5c97a0"
size = 24

[[module]]
name = "acme/tag.js"
root = "vendor"
path = "acme/tag.js"
sha256 = "d8ba4ef15ec993148bc98ae86d0165a19f799fa68b54ea15df2f85128ea8cd48"
size = 58
"#;

    /// The bytes the canonical pins pin (the spec's canonical sources).
    const CANONICAL_HOOK: &[u8] = b"export const acme = 42;\n";
    const CANONICAL_TAG: &[u8] = b"export function tag(event, payload) {\n  return payload;\n}\n";

    #[test]
    fn canonical_example_parses_deterministically() {
        let manifest = LoaderManifest::parse(CANONICAL)
            .expect("the canonical manifest parses against its own spec");
        assert_eq!(manifest.modules.len(), 2);
        assert_eq!(manifest.roots.len(), 1);
        assert_eq!(
            manifest.limits,
            LoaderLimits {
                max_module_bytes: 65536,
                max_total_bytes: 131072,
                max_modules: 16
            }
        );
        assert_eq!(
            manifest
                .modules
                .get("acme/hook.js")
                .expect("the row is listed")
                .pin
                .to_string(),
            "76507734a13739637dd11f322531f47bbf2c61a47cc6f698873191bbaf5c97a0"
        );
        // Determinism: identical text ⇒ identical outcome.
        assert_eq!(LoaderManifest::parse(CANONICAL).as_ref(), Ok(&manifest));
    }

    #[test]
    fn the_canonical_pins_match_the_canonical_bytes() {
        // The SHA-256 of the module sources the spec pins — if the crate's
        // digest drifted, the spec pin would refuse: loud.
        assert_eq!(
            to_hex(&sha256(CANONICAL_HOOK)),
            ModulePin::parse("76507734a13739637dd11f322531f47bbf2c61a47cc6f698873191bbaf5c97a0")
                .expect("valid")
                .to_string()
        );
        assert_eq!(
            to_hex(&sha256(CANONICAL_TAG)),
            ModulePin::parse("d8ba4ef15ec993148bc98ae86d0165a19f799fa68b54ea15df2f85128ea8cd48")
                .expect("valid")
                .to_string()
        );
    }

    #[test]
    fn module_paths_refuse_every_smuggling_class() {
        for bad in [
            "acme/../etc/passwd", // traversal
            "../../etc/passwd",   // pure traversal
            "/etc/passwd",        // absolute
            "acme\\hook.js",      // backslash
            "file:///etc/passwd", // scheme shape (colon refused)
            "https://evil/x",     // remote
            "vendor://evil",      // forged scheme
            "directus:api",       // forged host namespace
            "acme%2ehook.js",     // percent-decoded traversal attempt
            "acme/hook js",       // URL-unsafe byte (round-trip break)
            "acme/#hook",         // URL fragment byte
            "acme//hook.js",      // doubled separator
            "acme/hook.js/",      // trailing separator
            "./acme/hook.js",     // dot-segment (keys are normalized; raw dots
            // do not survive the grammar)
            "acme/hook.js\u{0}.x", // NUL truncation
        ] {
            let outcome = ModulePath::parse(bad);
            assert!(outcome.is_err(), "{bad:?} must refuse, got {outcome:?}");
        }
        for good in ["acme/hook.js", "shared/util.js", "a.js"] {
            assert!(ModulePath::parse(good).is_ok(), "{good:?} must parse");
        }
    }

    #[test]
    fn path_error_messages_name_the_class() {
        let traversal = ModulePath::parse("a/../b").expect_err("traversal");
        assert!(traversal.to_string().contains(".."), "{traversal}");
        let percent = ModulePath::parse("a%2eb").expect_err("percent");
        assert!(
            percent.to_string().contains("percent"),
            "the evasion class is named: {percent}"
        );
        let colon = ModulePath::parse("directus:api").expect_err("scheme forge");
        assert!(
            colon.to_string().contains("colon"),
            "the colon is named: {colon}"
        );
    }

    #[test]
    fn missing_limits_or_cache_refuse_loud() {
        let no_limits = "schema = \"ext-host.loader.v1\"\n";
        let outcome = LoaderManifest::parse(no_limits);
        assert!(matches!(
            &outcome,
            Err(LoaderParseError::MissingKey { name, .. }) if name == "limits"
        ));
        let no_cache = "schema = \"ext-host.loader.v1\"\n[limits]\nmax-module-bytes = 100\nmax-total-bytes = 100\nmax-modules = 10\n";
        let outcome = LoaderManifest::parse(no_cache);
        assert!(matches!(
            &outcome,
            Err(LoaderParseError::MissingKey { name, .. }) if name == "cache"
        ));
    }

    #[test]
    fn cache_budgets_must_subsume_the_manifest_scale() {
        let text = CANONICAL.replacen("max-modules = 16", "max-modules = 64", 1);
        assert!(
            matches!(
                LoaderManifest::parse(&text),
                Err(LoaderParseError::BudgetOvershoot { detail, .. }) if detail.contains("identity")
            ),
            "the subsume rule is loud: {text}"
        );
    }

    #[test]
    fn row_size_over_the_per_module_cap_refuses_at_parse() {
        let text = CANONICAL.replacen("max-module-bytes = 65536", "max-module-bytes = 20", 1);
        assert!(matches!(
            LoaderManifest::parse(&text),
            Err(LoaderParseError::BudgetOvershoot { .. })
        ));
    }

    #[test]
    fn an_undeclared_root_key_is_loud_in_walk_order() {
        // The rows still name `vendor`; the [[module]] walk hits the
        // undeclared-root refusal (the row budget still admits both rows).
        let text = CANONICAL.replacen("[root.vendor]", "[root.other]", 1);
        assert!(matches!(
            LoaderManifest::parse(&text),
            Err(LoaderParseError::UnknownRoot { root, .. }) if root == "vendor"
        ));
    }

    #[test]
    fn unknown_top_level_and_row_keys_are_loud() {
        let text = CANONICAL.replacen("[limits]", "[limits]\nextra = 1", 1);
        assert!(matches!(
            LoaderManifest::parse(&text),
            Err(LoaderParseError::UnknownKey { path, name }) if path == "limits" && name == "extra"
        ));
        // A no-op replacement guard: the same key set must still walk.
        let text = CANONICAL.replacen("size = 24\n", "size = 24\ninline = true\n", 1);
        assert!(
            matches!(
                LoaderManifest::parse(&text),
                Err(LoaderParseError::UnknownKey { path, .. }) if path.contains("module[0]")
            ),
            "unknown module-row keys are loud: {text}"
        );
    }

    #[test]
    fn schema_skew_refuses() {
        let text = CANONICAL.replacen("ext-host.loader.v1", "ext-host.loader.v2", 1);
        assert!(matches!(
            LoaderManifest::parse(&text),
            Err(LoaderParseError::SchemaMismatch { found, expected })
                if found == "ext-host.loader.v2" && expected == MANIFEST_SCHEMA
        ));
        // A bare value (not a document) is a loud Syntax rejection — the
        // policy-file posture (a bare value is never walked); so is total
        // emptiness (NotATable).
        assert!(matches!(
            LoaderManifest::parse("42"),
            Err(LoaderParseError::Syntax { .. })
        ));
        assert!(matches!(
            LoaderManifest::parse("\n\n"),
            Err(LoaderParseError::NotATable)
        ));
    }

    #[test]
    fn bad_root_ids_and_bad_sizes_are_their_own_classes() {
        let text = CANONICAL.replacen("[root.vendor]", "[root.\"ven dor\"]", 1);
        // The module rows still name `vendor` — but the root-id grammar is
        // checked BEFORE its rows (the fixed walk order).
        assert!(matches!(
            LoaderManifest::parse(&text),
            Err(LoaderParseError::BadRootId { name, .. }) if name == "ven dor"
        ));
        let text = CANONICAL.replacen("size = 24", "size = -1", 1);
        assert!(matches!(
            LoaderManifest::parse(&text),
            Err(LoaderParseError::BadSize { .. })
        ));
        let text = CANONICAL.replacen("size = 24", "size = \"21\"", 1);
        assert!(matches!(
            LoaderManifest::parse(&text),
            Err(LoaderParseError::BadSize { .. })
        ));
        let text = CANONICAL.replacen("size = 24", "size = true", 1);
        assert!(matches!(
            LoaderManifest::parse(&text),
            Err(LoaderParseError::BadSize { .. })
        ));
    }

    #[test]
    fn hash_pin_grammar_is_strict_and_normalizing() {
        for bad in [
            "a".repeat(63),
            "a".repeat(65),
            "g".repeat(64),
            String::new(),
        ] {
            assert!(
                ModulePin::parse(&bad).is_err(),
                "{bad:?} must refuse ({} chars)",
                bad.len()
            );
        }
        assert_eq!(
            ModulePin::parse(&"A".repeat(64))
                .expect("uppercase is legal input")
                .to_string(),
            "a".repeat(64),
            "pins store lowercase (determinism over spelling)"
        );
        assert_eq!(
            to_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "the empty-string digest pins the SHA-256 implementation"
        );
    }

    #[test]
    fn import_key_joins_relative_hops_and_refuses_escape() {
        assert_eq!(
            import_key("acme/hook.js", "./acme.js").expect("sibling join"),
            "acme/acme.js"
        );
        assert_eq!(
            import_key("acme/hook.js", "../shared/util.js").expect("up-then-sibling join"),
            "shared/util.js"
        );
        assert_eq!(
            import_key("hook.js", "./sibling.js").expect("root-level join"),
            "sibling.js"
        );
        for bad in [
            "../../etc/passwd",
            "https://evil/x",
            "file:///etc/passwd",
            "/etc/passwd",
        ] {
            let outcome = import_key("acme/hook.js", bad);
            assert!(outcome.is_err(), "{bad} must refuse, got {outcome:?}");
        }
        // A root-level `..` that would escape the namespace root is typed.
        let outcome = import_key("hook.js", "../outside.js");
        assert!(
            matches!(&outcome, Err(LoaderError::PathEscape { detail, .. })
                if detail.contains("escapes")),
            "root-level .. escapes: {outcome:?}"
        );
        // A bare (npm-shaped) specifier is NOT a loader key form.
        assert!(matches!(
            import_key("acme/hook.js", "axios"),
            Err(LoaderError::PathEscape { detail, .. }) if detail.contains("relative form")
        ));
    }

    #[test]
    fn verify_source_pins_size_then_hash() {
        let pin = ModulePin::parse(&to_hex(&sha256(CANONICAL_HOOK))).expect("valid");
        let row = ModuleRow {
            name: ModulePath::parse("acme/hook.js").expect("valid"),
            root: "vendor".to_string(),
            path: ModulePath::parse("acme/hook.js").expect("valid"),
            pin,
            size: CANONICAL_HOOK.len() as u64,
        };
        assert!(
            verify_source(CANONICAL_HOOK, &row, 1024).is_ok(),
            "the pinned bytes verify"
        );
        // Size first (a drifted size refuses with the size class).
        let short_row = ModuleRow {
            size: 999,
            ..row.clone()
        };
        assert!(matches!(
            verify_source(CANONICAL_HOOK, &short_row, 1024),
            Err(LoaderError::SizeMismatch { declared: 999, .. })
        ));
        // Hash second.
        let flipped_pin = ModuleRow {
            pin: ModulePin::parse(&to_hex(&sha256(b"flipped"))).expect("valid"),
            ..row.clone()
        };
        let outcome = verify_source(CANONICAL_HOOK, &flipped_pin, 1024);
        assert!(
            matches!(&outcome, Err(LoaderError::HashMismatch { module, expected, actual })
                if module == "acme/hook.js"
                    && expected == flipped_pin.pin.to_string().as_str()
                    && actual == to_hex(&sha256(CANONICAL_HOOK)).as_str()),
            "hash mismatch is typed and names both digests: {outcome:?}"
        );
        // The loader ceiling is re-asserted (byte-exact).
        assert!(matches!(
            verify_source(CANONICAL_HOOK, &row, 20),
            Err(LoaderError::Oversized { limit: 20, .. })
        ));
    }

    #[test]
    fn cache_is_content_pinned_and_bounded() {
        let pin = ModulePin::parse(&to_hex(&sha256(CANONICAL_HOOK))).expect("valid");
        let row = ModuleRow {
            name: ModulePath::parse("acme/hook.js").expect("valid"),
            root: "vendor".to_string(),
            path: ModulePath::parse("acme/hook.js").expect("valid"),
            pin,
            size: CANONICAL_HOOK.len() as u64,
        };
        let mut cache = ModuleCache::new(CacheBudget {
            max_entries: 1,
            max_total_bytes: 4096,
        });
        assert_eq!(
            cache.fetch_identity("acme/hook.js", &row),
            None,
            "a cold cache misses"
        );
        cache
            .admit("acme/hook.js", &row, "export const acme = 42;\n")
            .expect("admit lands");
        assert_eq!(
            cache.fetch_identity("acme/hook.js", &row).as_deref(),
            Some("export const acme = 42;\n"),
            "the pinned identity hits"
        );
        // A drifted pin = a different identity ⇒ miss (a stale entry for the
        // same key can never be served).
        let drifted = ModuleRow {
            pin: ModulePin::parse(&to_hex(&sha256(b"drifted"))).expect("valid"),
            ..row.clone()
        };
        assert_eq!(cache.fetch_identity("acme/hook.js", &drifted), None);
        // The byte wall is typed (4072 admitted + 4080 exceeds 4096).
        let big = "x".repeat(4080);
        assert!(matches!(
            cache.admit("big.js", &row, &big),
            Err(CacheBudgetError::Bytes {
                limit: 4096,
                demand: 4104
            })
        ));
        // The entry wall (the budget is exactly one identity).
        let other = ModuleRow {
            pin: ModulePin::parse(&to_hex(&sha256(b"other"))).expect("valid"),
            ..row.clone()
        };
        assert!(matches!(
            cache.admit("acme/other.js", &other, "y"),
            Err(CacheBudgetError::Entries { limit: 1 })
        ));
    }
}
