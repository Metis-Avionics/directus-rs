//! The capability/permission model — the W2 seam between "the sandbox can
//! execute" (W1) and "governs what executing code may touch".
//!
//! Doctrine sources (binding): the extension-host doctrine composite
//! (`Q1=C` vendor-only host; loud degradation AGENTS §5) and the brief's
//! permission posture: the deno-class permission model the CLI owns is
//! **re-built here** as a lean Rust surface (brief §6, candidate (b) column:
//! "permission enforcement must be re-built Rust-side per host-function").
//!
//! The model:
//! * Five capabilities — `network:fetch`, `fs:scoped`, `env:read`, `time`,
//!   `ops:bridge` ([`Capability::ALL`]) — each in one of three grant states
//!   ([`GrantState`]: `allow` / `deny` / `ask`, the deno posture verbatim).
//! * **Default-DENY**: a capability that was never granted is refused —
//!   absence is not permission ([`CapabilitySet::check`]; the refusal names
//!   whether the row was an explicit deny or never requested).
//! * `ask` is fail-closed in headless hosts: without a bound
//!   [`AskPrompter`] it resolves to a refusal ([`CapabilityRefusal::AskUnserved`])
//!   — determinism over interactivity.
//! * Scoping refinements are REQUIRED to do anything: `fs:scoped` with no
//!   path rows refuses every path, `env:read` with no keys refuses every
//!   read, `ops:bridge` with no op rows refuses every op (an empty list is
//!   an explicit deny — fail closed, never a wildcard escape).
//! * Layering (loud, documented): this capability layer sits ABOVE the W1
//!   fork-parity sandbox scope ([`crate::scope`]). The engine ops consult
//!   it FIRST (deployment policy), then the fork-parity scope (SDK bytes),
//!   then any further fine-grain refinement rows. Fork-parity error strings
//!   are never replaced by policy errors — policy denials are their own,
//!   louder vocabulary.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use crate::scope::{RequestMethod, RequestScope, UrlScope};

/// The capability vocabulary — exactly the five doctrine capabilities.
///
/// The names are the doctrine spellings (`network:fetch` et al.); every
/// surface (policy parser, refusals, telemetry) prints them verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    /// Outbound HTTP through the `directus:api` `request` SDK op (the W1
    /// scope layer keeps the fork's url/method checks; this is the
    /// deployment-level gate above them).
    NetworkFetch,
    /// Scoped file-system access inside the host's namespace-relative data
    /// root (`fs:scoped` — read rows plus an explicit opt-in write flag).
    FsScoped,
    /// Reading named environment variables (the fork's
    /// `FLOWS_ENV_ALLOW_LIST` posture, generalized: keys are allow-listed,
    /// everything else refused).
    EnvRead,
    /// Clock/timer access — the `sleep` SDK op and any future time-reading
    /// surface. Budgets (the timer/budget wave) ride ON TOP of this grant.
    Time,
    /// Bridging to the flows engine's operation registry
    /// (`ops:bridge` — the W2 bridge; the allow-list is exactly the 17
    /// registry op ids, `crate::bridge`).
    OpsBridge,
}

impl Capability {
    /// All capabilities, in a stable (deterministic display/test) order.
    pub const ALL: [Capability; 5] = [
        Capability::NetworkFetch,
        Capability::FsScoped,
        Capability::EnvRead,
        Capability::Time,
        Capability::OpsBridge,
    ];

    /// The doctrine name (`network:fetch` …) — the spelling every loud
    /// surface and the policy file use.
    pub const fn doctrine_name(self) -> &'static str {
        match self {
            Capability::NetworkFetch => "network:fetch",
            Capability::FsScoped => "fs:scoped",
            Capability::EnvRead => "env:read",
            Capability::Time => "time",
            Capability::OpsBridge => "ops:bridge",
        }
    }

    /// Parse a doctrine name (the policy parser's capability gate).
    pub fn from_doctrine_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|cap| cap.doctrine_name() == name)
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.doctrine_name())
    }
}

/// A grant state: the deno posture (`allow` / `deny` / `ask`) ported
/// verbatim. `Deny` and "not requested" refuse identically but are reported
/// distinctly (loud diagnostics distinguish policy intent from omission).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GrantState {
    /// Granted.
    Allow,
    /// Requires a live [`AskPrompter`] decision at check time; headless
    /// hosts refuse.
    Ask,
    /// Refused by an explicit policy row.
    Deny,
}

impl GrantState {
    /// Parse the policy's grant literal — exactly `allow` / `deny` / `ask`
    /// (lowercase, no whitespace tolerance: a typo must LOUDLY fail the
    /// policy parse, never fall through to a default).
    pub fn parse(literal: &str) -> Option<Self> {
        match literal {
            "allow" => Some(Self::Allow),
            "deny" => Some(Self::Deny),
            "ask" => Some(Self::Ask),
            _ => None,
        }
    }
}

impl fmt::Display for GrantState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GrantState::Allow => f.write_str("allow"),
            GrantState::Ask => f.write_str("ask"),
            GrantState::Deny => f.write_str("deny"),
        }
    }
}

/// The ask decision a prompter returned for one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AskDecision {
    /// Grant this check (v1: the decision is evaluated per check, never
    /// cached — a policy with `ask` is a per-use decision, documented).
    GrantOnce,
    /// Refuse this check.
    Refuse,
}

/// The interactive-grant seam: resolves `ask` states at check time. The
/// ABSENT prompter is the headless default — and `ask` then resolves to a
/// loud refusal, never a silent allow.
pub trait AskPrompter: fmt::Debug + Send + Sync {
    /// Decide one ask. Pure decisions only — v1 prompts are synchronous.
    fn prompt(&self, capability: Capability) -> AskDecision;
}

/// A fail-closed refusal — every variant names the capability and WHY.
/// Dead silence is forbidden (AGENTS §5): these refusal texts are the
/// operator-facing messages, also surfaced to sandbox faults.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CapabilityRefusal {
    /// The capability was never granted (the default-DENY posture) or was
    /// explicitly denied — the `why` distinguishes the two.
    #[error("capability \"{capability}\" is denied: {why}")]
    Denied {
        /// The refused capability.
        capability: Capability,
        /// Whether the row was explicit, or the capability was never requested.
        why: &'static str,
    },
    /// An `ask` state with no prompter bound (headless host, fail closed).
    #[error(
        "capability \"{capability}\" requires an interactive grant (\"ask\") and no prompter is bound in this headless host"
    )]
    AskUnserved {
        /// The capability stuck in ask.
        capability: Capability,
    },
    /// An `ask` state whose prompter refused.
    #[error("capability \"{capability}\" was refused by the interactive prompter")]
    AskRefused {
        /// The capability the prompter refused.
        capability: Capability,
    },
    /// The grant exists but the action is outside the required refinement
    /// scope (path/key/op/url rows) — or the refinement is empty (an empty
    /// refinement is an explicit deny, fail closed).
    #[error("capability \"{capability}\" scope violation: {detail}")]
    ScopeViolation {
        /// The granted capability.
        capability: Capability,
        /// What escaped the scope.
        detail: String,
    },
    /// A write action against a read-only `fs:scoped` grant.
    #[error(
        "capability \"{capability}\" scope violation: write not granted (read-scope rows only)"
    )]
    FsWriteNotGranted {
        /// The read-only capability.
        capability: Capability,
    },
}

impl CapabilityRefusal {
    /// The refused capability (loudness accessor for telemetry).
    pub fn capability(&self) -> Capability {
        match self {
            Self::Denied { capability, .. }
            | Self::AskUnserved { capability }
            | Self::AskRefused { capability }
            | Self::ScopeViolation { capability, .. }
            | Self::FsWriteNotGranted { capability } => *capability,
        }
    }
}

/// A namespace-relative fs path scope pattern. The grammar is the SAME glob
/// language as the W1 URL scope (`*`/`**` = any run of chars including `/`,
/// `?` = one char — the fork's `glob-to-regexp` default flags, ported in
/// [`crate::scope`]); the namespace differs: fs patterns are RELATIVE to
/// the host data root, never absolute, never escaping (`..` segments are
/// validated out at parse time — a traversal pattern is a policy-parse
/// error, loud).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FsCapPattern(String);

impl FsCapPattern {
    /// Validate + take the pattern (fail closed: empty, absolute,
    /// backslash-carrying, and traversal (`.`/`..` segments) patterns are
    /// typed errors).
    ///
    /// # Errors
    /// [`FsPatternError`] — the loud, per-reason pattern rejection.
    pub fn parse(pattern: &str) -> Result<Self, FsPatternError> {
        if pattern.is_empty() {
            return Err(FsPatternError::Empty);
        }
        if pattern.starts_with('/') {
            return Err(FsPatternError::Absolute);
        }
        if pattern.contains('\\') {
            return Err(FsPatternError::Backslash);
        }
        for segment in pattern.split('/') {
            if segment == ".." {
                return Err(FsPatternError::Traversal {
                    pattern: pattern.to_string(),
                });
            }
        }
        Ok(Self(pattern.to_string()))
    }

    /// The raw pattern string (policy diagnostics).
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Full-match a namespace-relative path against the scope pattern.
    pub fn matches(&self, path: &str) -> bool {
        crate::scope::glob_match(&self.0, path)
    }
}

impl fmt::Display for FsCapPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why a fs pattern string failed validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FsPatternError {
    /// The row was empty.
    #[error("fs scope pattern is empty")]
    Empty,
    /// Absolute paths are outside the namespace (the scope is RELATIVE to
    /// the host data root by definition).
    #[error("fs scope pattern is absolute — the scope namespace is relative to the host data root")]
    Absolute,
    /// Backslashes are not path separators in this namespace (POSIX-only).
    #[error("fs scope pattern carries a backslash — the namespace is POSIX-relative")]
    Backslash,
    /// A `..` segment would escape the data root — refusal, never rewrite.
    #[error("fs scope pattern \"{pattern}\" carries a \"..\" traversal segment")]
    Traversal {
        /// The offending pattern.
        pattern: String,
    },
}

/// Validate one `env:read` key (the allow-list grammar): non-empty, no
/// whitespace, no `=` (name-shaped: the fork's `FLOWS_ENV_ALLOW_LIST` rows
/// are plain env names; a non-name-shaped key LOUDLY fails the grant).
///
/// # Errors
/// A tuple of (key, reason) — used verbatim in scope-violation texts.
pub fn validate_env_key(key: &str) -> Result<(), (String, &'static str)> {
    if key.is_empty() {
        return Err((key.to_string(), "empty key"));
    }
    if key.chars().any(char::is_whitespace) {
        return Err((key.to_string(), "key carries whitespace"));
    }
    if key.contains('=') {
        return Err((key.to_string(), "key carries '='"));
    }
    Ok(())
}

/// The capability set — the per-extension grant table the policy loader
/// (and the engine's OpState) carries. DEFAULT-DENY: an empty set grants
/// nothing ([`CapabilitySet::default`]).
#[derive(Debug, Clone, Default)]
pub struct CapabilitySet {
    /// Per-capability grant states; `None` = never requested = deny.
    grants: BTreeMap<Capability, GrantState>,
    /// `network:fetch` narrowing (url + method rows); `None` = the
    /// namespace without further narrowing (the fork-parity sandbox scope
    /// above at the SDK layer still applies — W1).
    fetch_refinement: Option<RequestScope>,
    /// `fs:scoped` path rows (read scope). An EMPTY vec denies every path
    /// (fail closed) even when the grant state is allow.
    fs_paths: Vec<FsCapPattern>,
    /// The `fs:scoped` write flag (default false — write must be explicit).
    fs_write: bool,
    /// `env:read` key allow-list. EMPTY denies every read (fail closed).
    env_keys: BTreeSet<String>,
    /// `ops:bridge` op allow-list (the registry allow-list is enforced by
    /// the policy parser before construction; an EMPTY set denies every op
    /// — fail closed).
    bridge_ops: BTreeSet<String>,
    /// The ask prompter (None = headless; ask then refuses).
    ask_prompter: Option<Arc<dyn AskPrompter>>,
}

impl CapabilitySet {
    /// An all-deny, headless set (the deployment default — the fail-closed
    /// posture: no policy rows, no grants).
    pub fn deny_all() -> Self {
        Self::default()
    }

    /// Build grant rows (the policy loader's constructor; direct
    /// construction keeps the fields policy-owned).
    pub fn builder() -> CapabilitySetBuilder {
        CapabilitySetBuilder::default()
    }

    /// Whether the capability is check-granted WITHOUT the ask side effect
    /// (loader fast-path: only an unambiguous `allow` counts; `ask` is NOT
    /// a grant for module-resolution gating — the import gate must be
    /// deterministic, never prompt-inducing).
    pub fn is_allow(&self, capability: Capability) -> bool {
        self.grants.get(&capability) == Some(&GrantState::Allow)
    }

    /// The coarse grant check: default-DENY, explicit deny, ask resolution
    /// through the prompter (or loud headless refusal).
    ///
    /// # Errors
    /// [`CapabilityRefusal`] — the typed, loud refusal vocabulary.
    pub fn check(&self, capability: Capability) -> Result<(), CapabilityRefusal> {
        match self.grants.get(&capability) {
            Some(GrantState::Allow) => Ok(()),
            Some(GrantState::Deny) => Err(CapabilityRefusal::Denied {
                capability,
                why: "denied by policy row",
            }),
            Some(GrantState::Ask) => match self.ask_prompter.as_ref() {
                None => Err(CapabilityRefusal::AskUnserved { capability }),
                Some(prompter) => match prompter.prompt(capability) {
                    AskDecision::GrantOnce => Ok(()),
                    AskDecision::Refuse => Err(CapabilityRefusal::AskRefused { capability }),
                },
            },
            None => Err(CapabilityRefusal::Denied {
                capability,
                why: "not requested (default-DENY)",
            }),
        }
    }

    /// `network:fetch` — state + (when rows exist) the url/method narrowing.
    ///
    /// # Errors
    /// [`CapabilityRefusal`] — grant or scope refusal.
    pub fn check_network_fetch(
        &self,
        url: &str,
        method: RequestMethod,
    ) -> Result<(), CapabilityRefusal> {
        self.check(Capability::NetworkFetch)?;
        if let Some(scope) = &self.fetch_refinement {
            if !scope.url_in_scope(url) {
                return Err(CapabilityRefusal::ScopeViolation {
                    capability: Capability::NetworkFetch,
                    detail: format!("url {url:?} is outside the fetch scope rows"),
                });
            }
            if !scope.method_in_scope(method) {
                return Err(CapabilityRefusal::ScopeViolation {
                    capability: Capability::NetworkFetch,
                    detail: format!("method {method} is outside the fetch scope rows"),
                });
            }
        }
        Ok(())
    }

    /// `fs:scoped` — state + path rows (read; empty rows deny every path).
    ///
    /// # Errors
    /// [`CapabilityRefusal`] — grant or scope refusal.
    pub fn check_fs_read(&self, path: &str) -> Result<(), CapabilityRefusal> {
        self.check(Capability::FsScoped)?;
        if self.fs_paths.is_empty() {
            return Err(CapabilityRefusal::ScopeViolation {
                capability: Capability::FsScoped,
                detail: "no scope rows (fail closed)".to_string(),
            });
        }
        if self.fs_paths.iter().any(|pattern| pattern.matches(path)) {
            return Ok(());
        }
        Err(CapabilityRefusal::ScopeViolation {
            capability: Capability::FsScoped,
            detail: format!("path {path:?} is outside the scope rows"),
        })
    }

    /// `fs:scoped` — a WRITE action (also requires the explicit write flag).
    ///
    /// # Errors
    /// [`CapabilityRefusal`] — grant, read-scope, or write-flag refusal.
    pub fn check_fs_write(&self, path: &str) -> Result<(), CapabilityRefusal> {
        self.check(Capability::FsScoped)?;
        if !self.fs_write {
            return Err(CapabilityRefusal::FsWriteNotGranted {
                capability: Capability::FsScoped,
            });
        }
        self.check_fs_read(path)
    }

    /// `env:read` — state + key rows (empty rows deny every read).
    ///
    /// # Errors
    /// [`CapabilityRefusal`] — grant or scope refusal.
    pub fn check_env_key(&self, key: &str) -> Result<(), CapabilityRefusal> {
        self.check(Capability::EnvRead)?;
        if self.env_keys.is_empty() {
            return Err(CapabilityRefusal::ScopeViolation {
                capability: Capability::EnvRead,
                detail: "no scope rows (fail closed)".to_string(),
            });
        }
        if self.env_keys.contains(key) {
            return Ok(());
        }
        Err(CapabilityRefusal::ScopeViolation {
            capability: Capability::EnvRead,
            detail: format!("key {key:?} is outside the scope rows"),
        })
    }

    /// `time` — the state check (a state-only capability: no refinement;
    /// budgets ride the timer/budget wave).
    ///
    /// # Errors
    /// [`CapabilityRefusal`] — the grant refusal.
    pub fn check_time(&self) -> Result<(), CapabilityRefusal> {
        self.check(Capability::Time)
    }

    /// `ops:bridge` — state + the op allow-list rows (empty rows deny every
    /// op; the REGISTRY allow-list, exactly the 17 flows op ids, is enforced
    /// upstream of this set by the policy parser and the bridge itself).
    ///
    /// # Errors
    /// [`CapabilityRefusal`] — grant or scope refusal.
    pub fn check_bridge_op(&self, op: &str) -> Result<(), CapabilityRefusal> {
        self.check(Capability::OpsBridge)?;
        if self.bridge_ops.is_empty() {
            return Err(CapabilityRefusal::ScopeViolation {
                capability: Capability::OpsBridge,
                detail: "no bridge op rows (fail closed)".to_string(),
            });
        }
        if self.bridge_ops.contains(op) {
            return Ok(());
        }
        Err(CapabilityRefusal::ScopeViolation {
            capability: Capability::OpsBridge,
            detail: format!("op {op:?} is not in the bridge op rows"),
        })
    }
}

/// The grant-table constructor (the policy loader's vocabulary; tests and
/// the parser build sets through it so every grant row is deliberate).
#[derive(Debug, Default)]
pub struct CapabilitySetBuilder {
    set: CapabilitySet,
}

impl CapabilitySetBuilder {
    /// Grant one capability in one state (a `Deny` row is also deliberate —
    /// it distinguishes "denied by policy row" from "never requested" in
    /// refusals).
    pub fn grant(mut self, capability: Capability, state: GrantState) -> Self {
        self.set.grants.insert(capability, state);
        self
    }

    /// Narrow `network:fetch` with url/method rows (the W1 scope shapes —
    /// the same `glob-to-regexp`-language url patterns and method set).
    pub fn fetch_refinement(mut self, urls: Vec<UrlScope>, methods: Vec<RequestMethod>) -> Self {
        self.set.fetch_refinement = Some(RequestScope { urls, methods });
        self
    }

    /// Scope `fs:scoped` (path rows + the explicit write flag).
    pub fn fs_refinement(mut self, paths: Vec<FsCapPattern>, write: bool) -> Self {
        self.set.fs_paths = paths;
        self.set.fs_write = write;
        self
    }

    /// Scope `env:read` (key rows).
    pub fn env_refinement(mut self, keys: BTreeSet<String>) -> Self {
        self.set.env_keys = keys;
        self
    }

    /// Scope `ops:bridge` (the bridged op-id rows — validated against the
    /// 17-op registry by the policy parser upstream).
    pub fn bridge_refinement(mut self, ops: BTreeSet<String>) -> Self {
        self.set.bridge_ops = ops;
        self
    }

    /// Bind the ask prompter (interactive-decision seam; absent = headless).
    pub fn ask_prompter(mut self, prompter: Arc<dyn AskPrompter>) -> Self {
        self.set.ask_prompter = Some(prompter);
        self
    }

    /// Take the set.
    pub fn build(self) -> CapabilitySet {
        self.set
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A prompter granting everything except `env:read`.
    #[derive(Debug)]
    struct GrantBut(Capability);

    impl AskPrompter for GrantBut {
        fn prompt(&self, capability: Capability) -> AskDecision {
            if capability == self.0 {
                AskDecision::Refuse
            } else {
                AskDecision::GrantOnce
            }
        }
    }

    fn fs_paths<const N: usize>(paths: [&str; N]) -> Vec<FsCapPattern> {
        paths
            .iter()
            .map(|p| FsCapPattern::parse(p).expect("valid pattern"))
            .collect()
    }

    /// Every capability refused without a grant — the mission row, verbatim:
    /// default-DENY + loud failures, per capability.
    #[test]
    fn every_capability_is_refused_without_a_grant() {
        let set = CapabilitySet::deny_all();
        assert!(matches!(
            set.check(Capability::NetworkFetch),
            Err(CapabilityRefusal::Denied {
                why: "not requested (default-DENY)",
                ..
            })
        ));
        assert!(set.check_fs_read("data/x.txt").is_err(), "fs:scopes denied");
        assert!(set.check_fs_write("data/x.txt").is_err());
        assert!(set.check_env_key("LOG_LEVEL").is_err());
        assert!(set.check_time().is_err(), "time denied");
        assert!(set.check_bridge_op("log").is_err(), "ops:bridge denied");
    }

    #[test]
    fn explicit_deny_and_absence_are_distinct_but_both_loud() {
        let set = CapabilitySet::builder()
            .grant(Capability::Time, GrantState::Deny)
            .build();
        assert!(matches!(
            set.check(Capability::Time),
            Err(CapabilityRefusal::Denied {
                why: "denied by policy row",
                ..
            })
        ));
        assert!(matches!(
            set.check(Capability::Time),
            Err(refusal) if refusal.to_string().contains("denied by policy row")
        ));
        // Absence still reports the default-DENY reason.
        assert!(matches!(
            set.check(Capability::NetworkFetch),
            Err(CapabilityRefusal::Denied {
                why: "not requested (default-DENY)",
                ..
            })
        ));
    }

    #[test]
    fn ask_is_fail_closed_headless_and_promptable() {
        let headless = CapabilitySet::builder()
            .grant(Capability::Time, GrantState::Ask)
            .build();
        assert!(matches!(
            headless.check(Capability::Time),
            Err(CapabilityRefusal::AskUnserved { .. })
        ));

        let prompted = CapabilitySet::builder()
            .grant(Capability::Time, GrantState::Ask)
            .grant(Capability::EnvRead, GrantState::Ask)
            .ask_prompter(Arc::new(GrantBut(Capability::EnvRead)))
            .build();
        assert!(
            prompted.check(Capability::Time).is_ok(),
            "prompter grants time"
        );
        assert!(
            matches!(
                prompted.check(Capability::EnvRead),
                Err(CapabilityRefusal::AskRefused { .. })
            ),
            "the prompter's refusal resolves the ask row loudly"
        );
    }

    #[test]
    fn is_allow_requires_an_unambiguous_allow() {
        let set = CapabilitySet::builder()
            .grant(Capability::Time, GrantState::Ask)
            .grant(Capability::OpsBridge, GrantState::Allow)
            .build();
        assert!(
            !set.is_allow(Capability::Time),
            "ask is NOT a deterministic grant"
        );
        assert!(set.is_allow(Capability::OpsBridge));
        assert!(!set.is_allow(Capability::NetworkFetch));
    }

    #[test]
    fn network_fetch_refinement_narrows_urls_and_methods() {
        let set = CapabilitySet::builder()
            .grant(Capability::NetworkFetch, GrantState::Allow)
            .fetch_refinement(
                vec![UrlScope::new("https://acme.example/**")],
                vec![RequestMethod::Get],
            )
            .build();
        assert!(
            set.check_network_fetch("https://acme.example/feed", RequestMethod::Get)
                .is_ok()
        );
        assert!(matches!(
            set.check_network_fetch("https://other.example/feed", RequestMethod::Get),
            Err(CapabilityRefusal::ScopeViolation { detail, .. }) if detail.contains("other.example")
        ));
        assert!(matches!(
            set.check_network_fetch("https://acme.example/feed", RequestMethod::Delete),
            Err(CapabilityRefusal::ScopeViolation { detail, .. }) if detail.contains("DELETE")
        ));
        // Without rows the namespace is granted outright (the W1 scope still
        // applies at the SDK layer — this layer is coarse).
        let bare = CapabilitySet::builder()
            .grant(Capability::NetworkFetch, GrantState::Allow)
            .build();
        assert!(
            bare.check_network_fetch("https://anything.example/", RequestMethod::Delete)
                .is_ok()
        );
    }

    #[test]
    fn fs_scope_is_fail_closed_and_write_is_explicit() {
        // Grant with NO rows: nothing is accessible (the empty refinement is
        // an explicit deny, fail closed).
        let bare = CapabilitySet::builder()
            .grant(Capability::FsScoped, GrantState::Allow)
            .build();
        assert!(matches!(
            bare.check_fs_read("acme/data/a.txt"),
            Err(CapabilityRefusal::ScopeViolation { detail, .. }) if detail.contains("no scope rows")
        ));
        assert!(
            matches!(
                bare.check_fs_write("acme/a.txt"),
                Err(CapabilityRefusal::FsWriteNotGranted { .. })
            ),
            "write is explicit, default read-scope"
        );

        let scoped = CapabilitySet::builder()
            .grant(Capability::FsScoped, GrantState::Allow)
            .fs_refinement(fs_paths(["acme/**"]), false)
            .build();
        assert!(scoped.check_fs_read("acme/data/a.txt").is_ok());
        assert!(
            scoped.check_fs_read("other/a.txt").is_err(),
            "outside the pattern"
        );
        assert!(
            matches!(
                scoped.check_fs_write("acme/a.txt"),
                Err(CapabilityRefusal::FsWriteNotGranted { .. })
            ),
            "read rows do not imply write"
        );

        let writable = CapabilitySet::builder()
            .grant(Capability::FsScoped, GrantState::Allow)
            .fs_refinement(fs_paths(["acme/out/**"]), true)
            .build();
        assert!(writable.check_fs_write("acme/out/x.csv").is_ok());
    }

    #[test]
    fn env_scope_is_key_allow_listed() {
        let set = CapabilitySet::builder()
            .grant(Capability::EnvRead, GrantState::Allow)
            .env_refinement(BTreeSet::from(["LOG_LEVEL".to_string()]))
            .build();
        assert!(set.check_env_key("LOG_LEVEL").is_ok());
        assert!(matches!(
            set.check_env_key("DATABASE_URL"),
            Err(CapabilityRefusal::ScopeViolation { detail, .. }) if detail.contains("DATABASE_URL")
        ));
        // Empty keys deny everything.
        let bare = CapabilitySet::builder()
            .grant(Capability::EnvRead, GrantState::Allow)
            .build();
        assert!(bare.check_env_key("LOG_LEVEL").is_err());
    }

    #[test]
    fn bridge_ops_are_scoped_to_the_grammar() {
        let set = CapabilitySet::builder()
            .grant(Capability::OpsBridge, GrantState::Allow)
            .bridge_refinement(BTreeSet::from(["log".to_string(), "transform".to_string()]))
            .build();
        assert!(set.check_bridge_op("log").is_ok());
        assert!(set.check_bridge_op("transform").is_ok());
        assert!(matches!(
            set.check_bridge_op("mail"),
            Err(CapabilityRefusal::ScopeViolation { detail, .. }) if detail.contains("mail")
        ));
        let bare = CapabilitySet::builder()
            .grant(Capability::OpsBridge, GrantState::Allow)
            .build();
        assert!(
            bare.check_bridge_op("log").is_err(),
            "empty rows deny every op"
        );
    }

    #[test]
    fn fs_patterns_validate_fail_closed() {
        for bad in ["", "/etc/passwd", "a/../b", "..", "C:\\x"] {
            assert!(FsCapPattern::parse(bad).is_err(), "{bad:?} must fail");
        }
        for good in ["acme/**", "data/a?c/*.json", "shared/*"] {
            assert!(FsCapPattern::parse(good).is_ok(), "{good:?} must parse");
        }
        let pattern = FsCapPattern::parse("acme/**").expect("valid");
        assert!(pattern.matches("acme/a/b/c.txt"));
        assert!(!pattern.matches("other/a.txt"));
    }

    #[test]
    fn env_key_grammar_is_loud() {
        for key in ["LOG LEVEL", "", "PATH=SURPRISE"] {
            assert!(validate_env_key(key).is_err(), "{key:?} must fail");
        }
        assert_eq!(validate_env_key("LOG_LEVEL"), Ok(()));
    }

    #[test]
    fn capability_names_round_trip() {
        for cap in Capability::ALL {
            assert_eq!(
                Capability::from_doctrine_name(cap.doctrine_name()),
                Some(cap)
            );
        }
        assert!(Capability::from_doctrine_name("fs").is_none());
        assert!(
            Capability::from_doctrine_name("network:fetch ").is_none(),
            "no tolerance: exact names only"
        );
    }
}
