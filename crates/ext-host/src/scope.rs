//! The sandbox scope — the capability set an extension requested, ported
//! from the fork's `ExtensionSandboxRequestedScopes` zod schema
//! (packages/types/src/extensions/app-extension-config.ts: `request.urls`
//! array, `request.methods` in `{GET, POST, PATCH, PUT, DELETE}`, `log`
//! and `sleep` as present/absent gates). **Fail closed:** every parity op
//! re-asserts its scope at the op boundary ([`crate::parity`]; the engine ops in
//! `engine.rs` repeat the assertion Rust-side so JS cannot bypass it).
//!
//! Resource caps mirror the fork's env defaults
//! (packages/env/src/constants/defaults.ts:111-112): `EXTENSIONS_SANDBOX_MEMORY`
//! = 100 MB, `EXTENSIONS_SANDBOX_TIMEOUT` = 1000 ms.

use std::fmt;

/// The fork's exact scope-deny message for a capability (`log`/`sleep`/
/// `request` — sandbox/sdk/generators: `No permission to access "X"`).
pub fn no_permission_message(capability: &str) -> String {
    format!("No permission to access \"{capability}\"")
}

/// The HTTP methods the fork's request scope accepts
/// (`z.literal('GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE')`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestMethod {
    /// `GET` (also the fork's default when options omit `method`).
    Get,
    /// `POST`.
    Post,
    /// `PATCH`.
    Patch,
    /// `PUT`.
    Put,
    /// `DELETE`.
    Delete,
}

impl RequestMethod {
    /// Parse a method string case-insensitively against the five allowed.
    pub fn parse(raw: &str) -> Option<Self> {
        let upper = raw.to_ascii_uppercase();
        match upper.as_str() {
            "GET" => Some(Self::Get),
            "POST" => Some(Self::Post),
            "PATCH" => Some(Self::Patch),
            "PUT" => Some(Self::Put),
            "DELETE" => Some(Self::Delete),
            _ => None,
        }
    }

    /// The wire spelling (`GET` … — the fork's zod literal set exactly).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Patch => "PATCH",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
        }
    }
}

impl fmt::Display for RequestMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A URL scope pattern. Ported from the fork's `assert-url-is-in-scope.ts`
/// (npm `glob-to-regexp`, DEFAULT flags — `globstar: false, extended: false`).
///
/// Port scope, documented divergence risks:
/// * `*` and `**` match any run of characters *including* `/` (the library
///   without `globstar` compiles both to `.*` — the fork's own scope tests
///   only exercise `/**` shapes, e.g. `https://allowed.example/**`).
/// * `?` matches exactly one character.
/// * Extended-glob constructs (`{a,b}` alternates, `[a-z]` classes) are NOT
///   ported: they match as *literals*. The marketplace scope surface uses
///   `/**` shapes; any extension relying on extended globs is a golden-
///   capture finding (file at capture time), never a silent mis-match.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UrlScope {
    pattern: String,
}

impl UrlScope {
    /// Take the raw scope pattern as requested by the extension (the fork
    /// compiles it through `globToRegExp(urlScope)` per check — this crate
    /// matches directly against the pattern with the same semantics).
    pub fn new(pattern: impl Into<String>) -> Self {
        Self {
            pattern: pattern.into(),
        }
    }

    /// The raw pattern.
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// Full-match a URL against the scope (the fork's `regex.test(url)` with
    /// the compiled glob anchored by `^…$`).
    pub fn matches(&self, url: &str) -> bool {
        glob_match(&self.pattern, url)
    }
}

/// `glob-to-regexp` (default flags) full-match semantics: `*`/`**` → any run
/// (greedy, `/` included), `?` → one char, all else literal. Bounded char-walk;
/// no regex engine dependency — the pattern language is exactly this small.
/// `pub(crate)`: the W2 capability scopes reuse the same pattern language
/// (one grammar across url-scoped and fs-scoped rows — never two dialects).
pub(crate) fn glob_match(pattern: &str, url: &str) -> bool {
    match_segment(pattern.chars(), url.chars())
}

/// Recursive two-runner matcher: `p` the pattern cursor, `u` the url cursor.
fn match_segment(mut p: std::str::Chars<'_>, mut u: std::str::Chars<'_>) -> bool {
    loop {
        match (p.next(), u.clone().next()) {
            (Some('*'), _) => {
                // `*` and `**` are equivalent under the fork's default flags:
                // any run of characters (including `/`), possibly empty.
                let collapsed = collapse_stars(p);
                if star_matches(collapsed, u) {
                    return true;
                }
                return false;
            }
            (Some('?'), Some(_)) => {
                u.next();
            }
            (Some(pc), Some(uc)) if pc == uc => {
                u.next();
            }
            (Some(_), Some(_)) | (None, Some(_)) => return false,
            (None, None) => return true,
            (Some(_), None) => return false,
        }
    }
}

/// Consume consecutive stars (the pattern cursor); they compile to one `.*`.
fn collapse_stars(p: std::str::Chars<'_>) -> std::str::Chars<'_> {
    let mut p = p;
    while matches!(p.clone().next(), Some('*')) {
        p.next();
    }
    p
}

/// The `.*` arm: try every split point of `u` until the remaining pattern
/// segment matches the remaining url.
fn star_matches(rest_pattern: std::str::Chars<'_>, u: std::str::Chars<'_>) -> bool {
    if rest_pattern.as_str().is_empty() {
        return true;
    }
    let rest_pattern_str = rest_pattern.as_str();
    let url_after = u.as_str();
    for split in 0..=url_after.len() {
        // Split only on char boundaries — urls are UTF-8 here.
        if !url_after.is_char_boundary(split) {
            continue;
        }
        if match_segment(rest_pattern_str.chars(), url_after[split..].chars()) {
            return true;
        }
    }
    false
}

/// The `request` scope: URLs + methods (the fork's zod object). Absent
/// `request` scope denies every request (`No permission to access "request"`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RequestScope {
    /// URL scope patterns, checked per call AND after each redirect hop
    /// (fork: axios `beforeRedirect` re-asserts `assertUrlIsInScope`).
    pub urls: Vec<UrlScope>,
    /// Granted methods. The default method (`GET`, when options omit it) is
    /// checked like any other — a scope without `GET` denies plain requests.
    pub methods: Vec<RequestMethod>,
}

impl RequestScope {
    /// The fork's URL scope check: allowed iff ANY pattern full-matches.
    pub fn url_in_scope(&self, url: &str) -> bool {
        self.urls.iter().any(|scope| scope.matches(url))
    }

    /// The fork's method check: the resolved method (default `GET`) must be
    /// in the granted set.
    pub fn method_in_scope(&self, method: RequestMethod) -> bool {
        self.methods.contains(&method)
    }
}

/// The sandbox scope a sandboxed extension requested — the Rust-side port of
/// `ExtensionSandboxRequestedScopes`. Every field absent = fail closed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SandboxScope {
    /// `None` ⇒ every request rejects with `No permission to access "request"`.
    pub request: Option<RequestScope>,
    /// `false` ⇒ `log` rejects. The fork's schema models `log` as an optional
    /// empty object; presence is the grant.
    pub log: bool,
    /// `false` ⇒ `sleep` rejects.
    pub sleep: bool,
}

impl SandboxScope {
    /// Grant check for `log`.
    pub fn allows_log(&self) -> bool {
        self.log
    }

    /// Grant check for `sleep`.
    pub fn allows_sleep(&self) -> bool {
        self.sleep
    }

    /// Grant check for `request` (whole-capability gate, before url/method).
    pub fn allows_request(&self) -> bool {
        self.request.is_some()
    }

    /// The request scope, when granted.
    pub fn request_scope(&self) -> Option<&RequestScope> {
        self.request.as_ref()
    }
}

/// Resource caps for sandbox-class execution — the fork's isolation floor
/// (`manager.ts:610-668`: memoryLimit / eval timeout defaults
/// packages/env/src/constants/defaults.ts:111-112). Typed, never ambient
/// (resilience-domain policy posture: caps are policy-sized configs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceCaps {
    /// Isolate memory limit in bytes (fork default: 100 MB).
    pub memory_bytes: u64,
    /// Per-handler-execution timeout in ms (fork default: 1000 ms — the
    /// `EXTENSIONS_SANDBOX_TIMEOUT` budget that wraps `callReference`).
    pub timeout_ms: u64,
}

impl Default for ResourceCaps {
    /// The fork defaults, byte-exact: 100 MB / 1000 ms.
    fn default() -> Self {
        const MB: u64 = 1024 * 1024;
        Self {
            memory_bytes: 100 * MB,
            timeout_ms: 1000,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mirrors the fork's own scope test rows
    /// (sandbox/sdk/utils/assert-url-is-in-scope.test.ts).
    #[test]
    fn url_scope_matches_like_the_fork_glob_to_regexp() {
        let scopes = ["https://other.example/**", "https://allowed.example/**"];
        assert!(UrlScope::new(scopes[0]).matches("https://other.example/path"));
        assert!(UrlScope::new(scopes[1]).matches("https://allowed.example/path"));
        assert!(!UrlScope::new(scopes[0]).matches("https://blocked.example/path"));
        // The fork's "checked against no scopes" case denies everything.
        assert!(!UrlScope::new("https://allowed.example/**").matches(""));
    }

    #[test]
    fn scope_default_is_fail_closed() {
        let scope = SandboxScope::default();
        assert!(!scope.allows_log() && !scope.allows_sleep() && !scope.allows_request());
        assert!(scope.request_scope().is_none());
    }

    #[test]
    fn resource_caps_carry_the_fork_defaults() {
        let caps = ResourceCaps::default();
        assert_eq!(caps.memory_bytes, 100 * 1024 * 1024);
        assert_eq!(caps.timeout_ms, 1000);
    }

    #[test]
    fn method_parse_is_case_insensitive_and_bounded() {
        assert_eq!(RequestMethod::parse("delete"), Some(RequestMethod::Delete));
        assert_eq!(RequestMethod::parse("PATCH"), Some(RequestMethod::Patch));
        assert!(RequestMethod::parse("TRACE").is_none());
        assert_eq!(RequestMethod::Get.to_string(), "GET");
    }

    #[test]
    fn no_permission_message_is_fork_exact() {
        assert_eq!(
            no_permission_message("log"),
            "No permission to access \"log\""
        );
    }

    #[test]
    fn glob_star_matches_multiple_path_segments() {
        let scope = UrlScope::new("https://allowed.example/**");
        assert!(scope.matches("https://allowed.example/a/b/c"));
        assert!(scope.matches("https://allowed.example/"));
        assert!(!scope.matches("https://allowed.example"));
        // `?` is the one-char wildcard.
        assert!(UrlScope::new("https://a.example/?x").matches("https://a.example/ax"));
        assert!(UrlScope::new("https://a.example/?x").matches("https://a.example/xx"));
        assert!(!UrlScope::new("https://a.example/?x").matches("https://a.example/yy"));
    }
}
