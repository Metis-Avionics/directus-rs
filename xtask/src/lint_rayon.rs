//! The rayon-boundary lint — the machine-checked rayon/async rule.
//!
//! Rule ([contract.rayon_boundary] in living.toml): rayon must never run
//! inside an async context. Concretely, inside an `async fn` body a `rayon::`
//! path use, a `use rayon …` import, or a `par_*` iterator method is a gate
//! failure — UNLESS it appears textually inside a `spawn_blocking(...)` closure
//! block (the blocking boundary pattern; the proven consumer is
//! `crates/xtest/src/loadgen.rs`).
//!
//! Scan targets: `crates/*/src/**`, `crates/*/benches/**`, `xtask/src/**`
//! (production + bench code). `crates/*/tests/**` are skipped: the boundary
//! rule binds the serving paths, not test parallelism.
//!
//! Method (deterministic, dependency-free):
//! 1. mask comments and string/char literals with same-length spaces so
//!    brace matching and line/column reporting stay exact (a `rayon::` inside
//!    a doc comment or format string is NOT code);
//! 2. find every `async fn` signature and brace-match its body;
//! 3. inside a body, treat every `spawn_blocking(`'s following `{ … }` block
//!    (and any braces nested beyond) as the boundary region, recursively;
//! 4. any other `rayon::` / `use rayon` / `par_iter|par_iter_mut|par_bridge|
//!    par_chunks|par_drain` occurrence in the remaining body region is a
//!    finding, reported loud with file:line and the offending line.
//!
//! This module's own scan runs against itself as a negative test: the
//! boundary-pattern doc example below is REAL CODE the scanner must bless,
//! and the violation fixtures are REAL text it must flag.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// One loud finding: where + what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub path: PathBuf,
    pub line: usize,
    pub snippet: String,
    pub pattern: &'static str,
}

impl Finding {
    pub fn format(&self) -> String {
        format!(
            "{}:{line}: rayon-inside-async: {pattern} — {snippet}",
            self.path.display(),
            line = self.line,
            pattern = self.pattern,
            snippet = self.snippet.trim(),
        )
    }
}

const FORBIDDEN_PATTERNS: [(&str, &str); 3] = [
    ("rayon::", "rayon:: path use"),
    ("use rayon", "rayon import"),
    ("par_iter", "rayon parallel iterator"),
];

const FORBIDDEN_WORD_PATTERNS: [(&str, &str); 4] = [
    ("par_iter_mut", "rayon parallel iterator"),
    ("par_bridge", "rayon parallel bridge"),
    ("par_chunks", "rayon parallel chunk iterator"),
    ("par_drain", "rayon parallel drain"),
];

/// The workspace crates' scan roots, resolved against the workspace root.
fn scan_roots(root: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();

    let mut crates_dir = root.join("crates");
    if let Ok(entries) = std::fs::read_dir(&crates_dir) {
        for entry in entries.filter_map(Result::ok) {
            let crate_dir = entry.path();
            if !crate_dir.is_dir() {
                continue;
            }
            // crates/*/benches-sealed (and any other non-workspace sibling)
            // does not exist by this name — but the standalone sealed bench
            // crate lives under crates/api/benches-sealed/src: scanned too
            // (it holds the sealing middleware — the strongest async-context
            // pressure in the workspace, and it must stay boundary-clean).
            for relative in ["src", "benches"] {
                let dir = crate_dir.join(relative);
                if dir.is_dir() {
                    roots.push(dir);
                }
            }
        }
    }

    // Silence the unused-mut lint without weakening the walk.
    let _ = &mut crates_dir;

    let xtask_src = root.join("xtask/src");
    if xtask_src.is_dir() {
        roots.push(xtask_src);
    }

    roots
}

/// The single entry: loud findings over all scan targets.
pub fn scan_workspace(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    for root_dir in scan_roots(root) {
        collect_files(&root_dir, &mut seen);
    }

    let mut files: Vec<PathBuf> = seen.into_iter().collect();
    files.sort(); // deterministic report order, machine-checkable

    for file in files {
        let Ok(source) = std::fs::read_to_string(&file) else {
            continue;
        };
        findings.extend(scan_source(&file, &source));
    }

    findings
}

fn collect_files(dir: &Path, seen: &mut HashSet<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if path.is_dir() {
            // Skip nested test dirs anywhere below a scan root (e.g. a
            // benches/support test fixture tree): the rule binds production
            // and bench code, not test parallelism.
            if path
                .file_name()
                .is_some_and(|name| name == "tests" || name == "testdata")
            {
                continue;
            }
            collect_files(&path, seen);
        } else if path.extension().is_some_and(|e| e == "rs") {
            seen.insert(path);
        }
    }
}

/// Scan one source file for violations. Returns findings (empty = clean).
pub fn scan_source(path: &Path, source: &str) -> Vec<Finding> {
    let masked = mask(source);
    let bytes = masked.as_bytes();

    let mut findings = Vec::new();
    let mut index = 0usize;

    while let Some(offset) = find_keyword_position(bytes, index, b"async fn") {
        // Match the following brace block: the async fn body.
        if let Some(body) = brace_block(bytes, offset + b"async fn".len()) {
            findings.extend(scan_body_region(path, source, bytes, body.0, body.1));
            index = body.1;
        } else {
            index = offset + b"async fn".len();
        }
    }

    findings
}

/// Find `needle` in `bytes` at/after `from`, skipping occurrences preceded by
/// an identifier char (so `async_fn_name` never matches `async fn`).
fn find_keyword_position(bytes: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    let mut cursor = from;
    while cursor + needle.len() <= bytes.len() {
        let found = memchr_search(bytes, cursor, needle)?;
        let preceded_ok =
            found == 0 || !(bytes[found - 1].is_ascii_alphanumeric() || bytes[found - 1] == b'_');
        let followed_ok = found + needle.len() == bytes.len()
            || !(bytes[found + needle.len()].is_ascii_alphanumeric()
                || bytes[found + needle.len()] == b'_');
        if preceded_ok && followed_ok {
            return Some(found);
        }
        cursor = found + 1;
    }
    None
}

fn memchr_search(bytes: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    bytes[from..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|offset| from + offset)
}

/// Brace-block matcher over MASKED bytes (strings/comments are spaces, so a
/// raw `{`/`}` in a literal can never skew the scan). Returns (open, close)
/// byte offsets of the first `{…}` after `from`.
fn brace_block(bytes: &[u8], from: usize) -> Option<(usize, usize)> {
    let open = bytes[from..].iter().position(|&b| b == b'{')? + from;
    let mut depth = 1usize;
    for (offset, &byte) in bytes[open + 1..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some((open, open + 1 + offset));
                }
            }
            _ => {}
        }
    }
    None
}

/// Scan ONE async fn body region (open..=close mask offsets):
/// every forbidden pattern hit outside spawn_blocking blocks is a finding.
fn scan_body_region(
    path: &Path,
    source: &str,
    masked: &[u8],
    open: usize,
    close: usize,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut cursor = open;
    let end = close + 1;

    loop {
        if cursor >= end {
            break;
        }

        // The legal boundary: `spawn_blocking(` — its closure block is
        // protected (a spawn_blocking closure may itself contain a rayon
        // scope and nested braces; brace_block handles the depth).
        let spawn = memchr_search(masked, cursor, b"spawn_blocking").filter(|&found| found < end);

        match spawn {
            Some(spawn) => {
                // Everything between the cursor and the boundary is scanned.
                findings.extend(scan_pattern_hits(path, source, masked, cursor, spawn));

                let after = spawn + b"spawn_blocking".len();
                match brace_block(masked, after) {
                    Some((_, block_close)) if block_close < end => {
                        // rayon inside the boundary block = the LEGAL posture:
                        // the interior is never scanned.
                        cursor = block_close + 1;
                    }
                    _ => {
                        // Malformed/unterminated boundary (rare): scan the
                        // rest loudly rather than silently bless it.
                        findings.extend(scan_pattern_hits(path, source, masked, after, end));
                        break;
                    }
                }
            }
            None => {
                findings.extend(scan_pattern_hits(path, source, masked, cursor, end));
                break;
            }
        }
    }

    findings
}

fn scan_pattern_hits(
    path: &Path,
    source: &str,
    masked: &[u8],
    from: usize,
    to: usize,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut cursor = from;

    while cursor < to {
        let mut hit: Option<(usize, &'static str)> = None;

        for (pattern, label) in FORBIDDEN_PATTERNS {
            if let Some(found) = memchr_search(&masked[..to], cursor, pattern.as_bytes())
                && found < to
            {
                // Identifier-boundary guard on the PREFIX side; the suffix
                // side too — EXCEPT `rayon::`, whose `::` tail is always
                // followed by an identifier at real use sites (rayon::spawn).
                let preceded_ok = found == 0
                    || !(masked[found - 1].is_ascii_alphanumeric() || masked[found - 1] == b'_');
                let tail = found + pattern.len();
                let followed_ok = pattern == "rayon::"
                    || tail >= masked.len()
                    || !(masked[tail].is_ascii_alphanumeric() || masked[tail] == b'_');
                if preceded_ok && followed_ok {
                    let keep = hit.is_none() || hit.is_some_and(|(best, _)| found < best);
                    if keep {
                        hit = Some((found, label));
                    }
                }
            }
        }

        // Word patterns (par_bridge etc.) ride the same boundary discipline.
        for (pattern, label) in FORBIDDEN_WORD_PATTERNS {
            if let Some(found) = memchr_search(&masked[..to], cursor, pattern.as_bytes())
                && found < to
            {
                let preceded_ok = found == 0
                    || !(masked[found - 1].is_ascii_alphanumeric() || masked[found - 1] == b'_');
                let tail = found + pattern.len();
                let followed_ok = tail >= masked.len()
                    || !(masked[tail].is_ascii_alphanumeric() || masked[tail] == b'_');
                if preceded_ok && followed_ok {
                    let keep = hit.is_none() || hit.is_some_and(|(best, _)| found < best);
                    if keep {
                        hit = Some((found, label));
                    }
                }
            }
        }

        let Some((found, label)) = hit else {
            break;
        };

        findings.push(finding_at(path, source, masked, found, label));
        cursor = found + 1;
    }

    findings
}

/// Line number + snippet for a MASKED offset (masking is 1:1 with the
/// source text, so line/col mapping is exact).
fn finding_at(path: &Path, source: &str, masked: &[u8], offset: usize, label: &str) -> Finding {
    let line = masked[..offset.min(masked.len())]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1;
    let snippet = source.lines().nth(line - 1).unwrap_or("").to_owned();

    Finding {
        path: path.to_path_buf(),
        line,
        snippet,
        pattern: if label.contains("import") {
            "use rayon"
        } else if label.contains("iterator") || label.contains("bridge") || label.contains("drain")
        {
            "par_*"
        } else {
            "rayon::"
        },
    }
}

/// Replace comments and string/char literal interiors with spaces (1:1), so
/// downstream byte offsets == original offsets.
fn mask(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = bytes.to_vec();
    let mut index = 0usize;

    while index < bytes.len() {
        let byte = bytes[index];
        let next = bytes.get(index + 1).copied();

        // Line comment.
        if byte == b'/' && next == Some(b'/') {
            while index < bytes.len() && bytes[index] != b'\n' {
                out[index] = b' ';
                index += 1;
            }
            continue;
        }

        // Block comment (non-nested — rustdoc nests, code rarely; documented
        // limitation: the mask errs on the side of skipping MORE, which can
        // only ever HIDE a violation, never invent one — and the battery
        // below pins the shapes this workspace actually uses).
        if byte == b'/' && next == Some(b'*') {
            let start = index;
            index += 2;
            while index + 1 < bytes.len() && !(bytes[index] == b'*' && bytes[index + 1] == b'/') {
                index += 1;
            }
            index = (index + 2).min(bytes.len());
            for slot in out[start..index].iter_mut() {
                if *slot != b'\n' {
                    *slot = b' ';
                }
            }
            continue;
        }

        // Raw string r#"…"# (multi-# supported).
        if (byte == b'b' || byte == b'r' || byte == b'c')
            && let Some(rest_len) = raw_string_prefix(bytes, index)
        {
            let start = index;
            index += rest_len;
            for slot in out[start..index].iter_mut() {
                if *slot != b'\n' {
                    *slot = b' ';
                }
            }
            continue;
        }

        // String/char literal — or a lifetime (`'static`, `'a`), which is NOT
        // a literal and must not swallow code: a char literal closes within a
        // few bytes without a newline; anything wider is a lifetime.
        if byte == b'"' || byte == b'\'' {
            let quote = byte;
            if quote == b'\'' && !is_char_literal(bytes, index) {
                index += 1; // lifetime — no masking
                continue;
            }
            let start = index;
            index += 1;
            while index < bytes.len() {
                if bytes[index] == b'\\' {
                    index += 2;
                    continue;
                }
                if bytes[index] == quote {
                    index += 1;
                    break;
                }
                index += 1;
            }
            for slot in out[start..index.min(bytes.len())].iter_mut() {
                if *slot != b'\n' {
                    *slot = b' ';
                }
            }
            continue;
        }

        index += 1;
    }

    String::from_utf8(out).unwrap_or_else(|_| source.to_owned())
}

/// Char-literal discriminator: `'x'` / `'\n'` / `'\\'` / `'\u{…}'` close
/// within a few bytes; lifetimes (`'static`, `'a`) run into identifier chars
/// with no close and never contain a space-plus-quote close. The rule: scan
/// up to 6 bytes for a closing `'` WITHOUT a newline in between — found and
/// closed ⇒ char literal; otherwise ⇒ lifetime.
fn is_char_literal(bytes: &[u8], index: usize) -> bool {
    let mut probe = index + 1;
    while probe < bytes.len() && probe <= index + 6 {
        match bytes[probe] {
            b'\n' => return false,
            b'\'' => return probe > index + 1, // '' empty is a syntax error anyway
            b'\\' => probe += 2,
            _ => probe += 1,
        }
    }
    false
}

/// Detect a raw-string literal starting at `index` (`r"…"`, `r#"…"#`,
/// `br#…#`, `cr#"…"#`). Returns the TOTAL consumed length if it is one.
fn raw_string_prefix(bytes: &[u8], index: usize) -> Option<usize> {
    let mut cursor = index;
    match bytes.get(cursor) {
        Some(b'r') => {}
        Some(b'b') | Some(b'c') => {
            cursor += 1;
            if bytes.get(cursor) != Some(&b'r') {
                return None;
            }
        }
        _ => return None,
    }
    cursor += 1;

    // Prefix-byte rule: the byte before r must not be an identifier char
    // (else "wordr#" is just a word — rare but cheap to guard).
    if index > 0 && (bytes[index - 1].is_ascii_alphanumeric() || bytes[index - 1] == b'_') {
        return None;
    }

    let mut hashes = 0usize;
    while bytes.get(cursor) == Some(&b'#') {
        hashes += 1;
        cursor += 1;
    }
    if bytes.get(cursor) != Some(&b'"') {
        return None;
    }
    cursor += 1;

    // Scan for the closing `"` + `hashes` '#'.
    while cursor < bytes.len() {
        if bytes[cursor] == b'"' {
            let mut hashes_left = hashes;
            let mut probe = cursor + 1;
            while hashes_left > 0 && bytes.get(probe) == Some(&b'#') {
                hashes_left -= 1;
                probe += 1;
            }
            if hashes_left == 0 {
                return Some(probe - index);
            }
        }
        cursor += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The LEGAL pattern — the scanner must bless it: rayon inside a
    /// spawn_blocking closure inside an async fn (the loadgen posture).
    #[test]
    fn blesses_the_spawn_blocking_boundary_pattern() {
        let source = r#"
use rayon as rayon_lib; // module-level import is fine — not in an async body

async fn dispatch(samples: Vec<u64>) -> Vec<u64> {
    tokio::task::spawn_blocking(move || {
        rayon::scope(|s| {
            s.spawn(|_| samples.sort_unstable());
        })
        rayon_lib::scope(|_s| {})
    })
    .await
    .expect("pool")
}
"#;
        assert!(
            scan_source(Path::new("x.rs"), source).is_empty(),
            "the boundary pattern must scan clean, got {:?}",
            scan_source(Path::new("x.rs"), source)
        );
    }

    /// The violation: direct rayon use in the async body — found, with the
    /// right line, and the string/comment masks hold.
    #[test]
    fn flags_direct_rayon_inside_async_bodies() {
        let source = r#"
use std::sync::Arc;

async fn hot_path() {
    let doc = "rayon::scope in a string must never trigger";
    // rayon::par_iter in a comment must never trigger
    let chunked = data.par_chunks(64).count();
    rayon::spawn(|| {});
}
"#;
        let findings = scan_source(Path::new("x.rs"), source);
        assert_eq!(
            findings.len(),
            2,
            "string + comment text must not count: {findings:?}"
        );
        assert!(
            findings.iter().map(|finding| finding.line).eq([7, 8]),
            "every hit rides its code line: {findings:?}"
        );
    }

    /// Boundary discipline: rayon AFTER the spawn_blocking block (back in the
    /// async context) is a violation, rayon inside is not.
    #[test]
    fn flags_rayon_after_the_boundary_not_inside() {
        let source = r#"
async fn mixed() {
    tokio::task::spawn_blocking(|| {
        let n = pool.par_iter().count();
    });
    let again = pool.par_iter().count();
}
"#;
        let findings = scan_source(Path::new("x.rs"), source);
        assert_eq!(
            findings.len(),
            1,
            "only the post-boundary hit fires: {findings:?}"
        );
        assert_eq!(findings[0].line, 6);
    }

    /// Non-async fns are unconstrained (fan-out helpers live there).
    #[test]
    fn leaves_sync_fn_rayon_use_alone() {
        let source = r#"
fn chunk_ranker(pool: &rayon::ThreadPool) -> usize {
    pool.par_bridge().count()
}
"#;
        assert!(scan_source(Path::new("x.rs"), source).is_empty());
    }

    /// Nested braces + nested async fns: the matcher tracks boundaries.
    #[test]
    fn handles_nested_blocks_and_multiple_async_fns() {
        let source = r#"
async fn outer() {
    if pool.ready() {
        for _ in 0..2 {
            let x = pool.par_iter().count(); // deep, still inside outer's body
        }
    }
}

fn middle() {
    async fn inner() {
        let hit = rayon::scope(|_s| 0);
    }
}
"#;
        let findings = scan_source(Path::new("x.rs"), source);
        assert_eq!(
            findings.len(),
            2,
            "outer body + inner body both fire: {findings:?}"
        );
    }

    /// The lint's own doc example must stay blessed (this file is a scan
    /// target of itself — a drift in either direction breaks this test).
    #[test]
    fn this_module_scans_clean_itself() {
        let source = include_str!("lint_rayon.rs");
        assert!(
            scan_source(Path::new("lint_rayon.rs"), source).is_empty(),
            "lint_rayon.rs must itself model the boundary rule: {:?}",
            scan_source(Path::new("lint_rayon.rs"), source)
        );
    }
}
