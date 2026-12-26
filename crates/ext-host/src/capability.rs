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

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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

/// Deny-by-default sub-scopes for the effectful `ops:bridge` ops
/// (recommendation D, Leo 2026-12-18 — `OPS-BRIDGE-ANALYSIS.md` in the
/// finishing record). The op row is reachability only; every effect
/// class additionally needs refinement rows bounding it, and EMPTY rows
/// deny the effect (the fs/env/op-rows posture extended to
/// destinations). `request` reuses the `network:fetch` rows as the
/// single destination authority (no bridge-local URL rows);
/// `sleep` conjoins `time`; `$env` exposure intersects `env:read`
/// ([`CapabilitySet::filter_env`]).
#[derive(Debug, Clone, Default)]
pub struct BridgeSubScopes {
    /// `mail` recipient patterns (glob language, case-insensitive;
    /// matched against every `to`/`cc`/`bcc` address). Empty = no mail.
    pub mail_recipients: Vec<String>,
    /// `mail` template allow-list (`type = "template"` names; the fork
    /// default `base` must be listed explicitly). Empty = no templated
    /// mail; body mail (`markdown`/`wysiwyg`) needs no template row.
    pub mail_templates: BTreeSet<String>,
    /// `mail` `fromName` pinning: the exact display names allowed.
    /// Empty = `fromName` must be absent.
    pub mail_from_names: BTreeSet<String>,
    /// `mail` `replyTo` address patterns. Empty = `replyTo` must be
    /// absent.
    pub mail_reply_to: Vec<String>,
    /// `mail` rate rows. `None` = no mail (rate rows are mandatory —
    /// unrated mail from the instance identity is not a grant shape).
    pub mail_rate: Option<MailRate>,
    /// `trigger` target flow-id allow-list. Empty = no triggering
    /// (transitivity is scoped by target, not just by op id).
    pub trigger_flows: BTreeSet<String>,
    /// `notification` recipient patterns (glob language). Empty = no
    /// notifications.
    pub notification_recipients: Vec<String>,
    /// `notification` `permissions` values allowed BEYOND the default
    /// `$trigger` pin — `$full`/`$public`/role selection each need
    /// their explicit row here.
    pub notification_permissions: BTreeSet<String>,
    /// Live mail-send timestamps for the rate window (shared across
    /// clones of one set: the executor clones the set per call path,
    /// the budget must not reset with it). Live state, not policy —
    /// constructors leave it default.
    pub mail_sends: Arc<Mutex<VecDeque<Instant>>>,
}

impl BridgeSubScopes {
    /// Whether every sub-scope row set is empty (no effect bounded,
    /// therefore no effect granted).
    pub fn is_empty(&self) -> bool {
        self.mail_recipients.is_empty()
            && self.mail_templates.is_empty()
            && self.mail_from_names.is_empty()
            && self.mail_reply_to.is_empty()
            && self.mail_rate.is_none()
            && self.trigger_flows.is_empty()
            && self.notification_recipients.is_empty()
            && self.notification_permissions.is_empty()
    }
}

impl PartialEq for BridgeSubScopes {
    /// Row equality; the live rate-window state is not policy.
    fn eq(&self, other: &Self) -> bool {
        self.mail_recipients == other.mail_recipients
            && self.mail_templates == other.mail_templates
            && self.mail_from_names == other.mail_from_names
            && self.mail_reply_to == other.mail_reply_to
            && self.mail_rate == other.mail_rate
            && self.trigger_flows == other.trigger_flows
            && self.notification_recipients == other.notification_recipients
            && self.notification_permissions == other.notification_permissions
    }
}

/// `mail` rate rows: at most `max_sends` sends per rolling
/// `window_secs` window, per extension capability set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailRate {
    /// Maximum sends inside the window (must be ≥ 1).
    pub max_sends: u32,
    /// Rolling window length in seconds (must be ≥ 1).
    pub window_secs: u64,
}

/// Extract bare addresses from a mail address field: comma/semicolon
/// separated, `Display Name <addr>` unwrapped, trimmed, lowercased.
/// Empty segments are dropped; a field with no extractable address
/// yields an empty vec (callers refuse — fail closed).
pub(crate) fn extract_addresses(field: &str) -> Vec<String> {
    // Harden6b S4: strict segment grammar. Ambiguous forms (multiple
    // angle-addrs, trailing junk, quoted/comment/control-char forms)
    // are parser differentials against the downstream mailer — the
    // whole field refuses (empty vec, callers fail closed) rather
    // than approving the one address this checker happened to see.
    if field.chars().any(char::is_control) {
        return Vec::new();
    }
    let mut addresses = Vec::new();
    for part in field.split([',', ';']) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let addr = if part.contains('<') || part.contains('>') {
            // Exactly one `<addr>` at the very end, display text before
            // it free of angle brackets and controls.
            let Some(open) = part.find('<') else {
                return Vec::new();
            };
            if !part.ends_with('>')
                || part.matches('<').count() != 1
                || part.matches('>').count() != 1
                || part[..open].chars().any(char::is_control)
            {
                return Vec::new();
            }
            part[open + 1..part.len() - 1].trim()
        } else {
            part
        };
        if !is_bare_address(addr) {
            return Vec::new();
        }
        addresses.push(addr.to_ascii_lowercase());
    }
    addresses
}

/// One bare `local@domain` address: exactly one `@`, no whitespace,
/// controls, quotes, comments, or list/angle punctuation.
fn is_bare_address(addr: &str) -> bool {
    let mut parts = addr.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !addr.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    '"' | '\'' | '(' | ')' | '<' | '>' | '[' | ']' | ':' | ';' | '\\' | ','
                )
        })
}

/// Whether `address` (already lowercased) matches any recipient
/// pattern (patterns matched case-insensitively, glob language).
fn recipient_in_scope(patterns: &[String], address: &str) -> bool {
    patterns
        .iter()
        .any(|pattern| crate::scope::glob_match(&pattern.to_ascii_lowercase(), address))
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
    /// `ops:bridge` effect sub-scopes (recommendation D; empty rows
    /// deny the effect — see [`BridgeSubScopes`]).
    bridge_subscopes: BridgeSubScopes,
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
        // Rows are MANDATORY (recommendation D, sub-ruling 3): a bare
        // allow grants no destination. The pre-D asymmetry — bare
        // `network:fetch` meant any URL while every other scoped
        // capability failed closed on empty rows — is closed; partial
        // rows (urls without methods or vice versa) deny everything.
        let Some(scope) = &self.fetch_refinement else {
            return Err(CapabilityRefusal::ScopeViolation {
                capability: Capability::NetworkFetch,
                detail: "no fetch scope rows (fail closed — bare allow grants no destination)"
                    .to_string(),
            });
        };
        if scope.urls.is_empty() || scope.methods.is_empty() {
            return Err(CapabilityRefusal::ScopeViolation {
                capability: Capability::NetworkFetch,
                detail: "fetch scope rows are incomplete (url AND method rows are both required)"
                    .to_string(),
            });
        }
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
        Ok(())
    }

    /// `fs:scoped` — state + path rows (read; empty rows deny every path).
    ///
    /// # Errors
    /// [`CapabilityRefusal`] — grant or scope refusal.
    pub fn check_fs_read(&self, path: &str) -> Result<(), CapabilityRefusal> {
        self.check(Capability::FsScoped)?;
        // Candidate-path grammar (dogfood 2026-12-18): the pattern side
        // already rejects traversal, but the CANDIDATE was only
        // glob-matched — `acme/**` matched `acme/../../etc/passwd`
        // because `*` eats dots and slashes. A scoped path is a
        // namespace-relative path: no absolute, backslash, NUL, empty,
        // `.` or `..` segments, ever, whatever the pattern says.
        if !is_namespace_relative_path(path) {
            return Err(CapabilityRefusal::ScopeViolation {
                capability: Capability::FsScoped,
                detail: format!("path {path:?} is not a namespace-relative path"),
            });
        }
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

    /// Filter an env object down to the keys this set may read
    /// (`env:read` grant + key rows). Used where a host surface would
    /// otherwise hand an extension the whole injected env (the
    /// ops:bridge `$env` seed — dogfood 2026-12-18): no grant, no keys.
    pub fn filter_env(&self, env: &serde_json::Value) -> serde_json::Value {
        let Some(object) = env.as_object() else {
            return serde_json::json!({});
        };
        let filtered: serde_json::Map<String, serde_json::Value> = object
            .iter()
            .filter(|(key, _)| self.check_env_key(key).is_ok())
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        serde_json::Value::Object(filtered)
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
        if !self.bridge_ops.contains(op) {
            return Err(CapabilityRefusal::ScopeViolation {
                capability: Capability::OpsBridge,
                detail: format!("op {op:?} is not in the bridge op rows"),
            });
        }
        // Valved ops are refused at the gate (recommendation D,
        // sub-ruling 1): a grant row written today must not silently
        // become live the day the op ports. The flows valve still
        // exists for flow chains; the bridge — an authority boundary —
        // refuses the row outright until the port lands WITH its
        // sub-scope rows.
        if directus_flows::ops::VALVED_OPERATION_TYPES.contains(&op) {
            return Err(CapabilityRefusal::ScopeViolation {
                capability: Capability::OpsBridge,
                detail: format!(
                    "op {op:?} is valved (not natively ported) — bridge rows for valved ops are refused until the port lands with its sub-scope rows"
                ),
            });
        }
        Ok(())
    }

    /// The bridge sub-scopes this set carries (policy diagnostics).
    pub fn bridge_subscopes(&self) -> &BridgeSubScopes {
        &self.bridge_subscopes
    }

    /// Sub-scope PRESENCE gate (recommendation D), run at approve time
    /// on both sides of the bridge: an effectful op whose bounding
    /// rows are absent refuses before templating/dispatch. Destination
    /// checks proper run post-template in the bound executor
    /// ([`Self::check_bridge_mail`] et al.).
    ///
    /// # Errors
    /// [`CapabilityRefusal`] — the missing-rows refusal, naming the op.
    pub fn check_bridge_subscope_presence(&self, op: &str) -> Result<(), CapabilityRefusal> {
        let sub = &self.bridge_subscopes;
        let missing = |detail: String| CapabilityRefusal::ScopeViolation {
            capability: Capability::OpsBridge,
            detail,
        };
        match op {
            // Destination authority is the network:fetch row set.
            "request" => {
                self.check(Capability::NetworkFetch)?;
                match &self.fetch_refinement {
                    Some(scope) if !scope.urls.is_empty() && !scope.methods.is_empty() => Ok(()),
                    _ => Err(missing(
                        "op \"request\" requires network:fetch url+method rows (bare allow grants no destination)"
                            .to_string(),
                    )),
                }
            }
            "mail" => {
                if sub.mail_recipients.is_empty() {
                    return Err(missing(
                        "op \"mail\" requires mail-recipients rows (empty rows deny mail)"
                            .to_string(),
                    ));
                }
                if sub.mail_rate.is_none() {
                    return Err(missing(
                        "op \"mail\" requires mail rate rows (unrated mail is not a grant shape)"
                            .to_string(),
                    ));
                }
                // Zero rate rows refuse (2026-12-19 sweep): window_secs=0
                // expired every send instantly (unlimited mail) when the
                // set was built programmatically; the policy parser's
                // positive() guard only covers the file path.
                if let Some(rate) = sub.mail_rate
                    && (rate.max_sends == 0 || rate.window_secs == 0)
                {
                    return Err(missing(
                        "op \"mail\" rate rows must be positive (max_sends and window_secs >= 1)"
                            .to_string(),
                    ));
                }
                Ok(())
            }
            "trigger" => {
                if sub.trigger_flows.is_empty() {
                    return Err(missing(
                        "op \"trigger\" requires trigger-flows rows (empty rows deny triggering)"
                            .to_string(),
                    ));
                }
                Ok(())
            }
            "notification" => {
                if sub.notification_recipients.is_empty() {
                    return Err(missing(
                        "op \"notification\" requires notification-recipients rows (empty rows deny notifications)"
                            .to_string(),
                    ));
                }
                Ok(())
            }
            // Timer effect conjoins the time capability.
            "sleep" => self.check_time(),
            _ => Ok(()),
        }
    }

    /// `mail` destination check (recommendation D), run against the
    /// TEMPLATED options at the engine boundary: every `to`/`cc`/`bcc`
    /// address inside the recipient rows, template allow-listed,
    /// `fromName`/`replyTo` pinned, then the rate budget consumed.
    /// A refusal never consumes budget; a pass consumes exactly one.
    ///
    /// # Errors
    /// [`CapabilityRefusal`] — the first violated bound, loud.
    pub fn check_bridge_mail(&self, options: &serde_json::Value) -> Result<(), CapabilityRefusal> {
        self.check_bridge_subscope_presence("mail")?;
        let sub = &self.bridge_subscopes;
        let violation = |detail: String| CapabilityRefusal::ScopeViolation {
            capability: Capability::OpsBridge,
            detail,
        };
        for field in ["to", "cc", "bcc"] {
            let Some(raw) = options.get(field) else {
                continue;
            };
            let Some(raw) = raw.as_str() else {
                return Err(violation(format!(
                    "mail field \"{field}\" is not a string after templating"
                )));
            };
            let addresses = extract_addresses(raw);
            if addresses.is_empty() {
                return Err(violation(format!(
                    "mail field \"{field}\" carries no extractable address"
                )));
            }
            for address in addresses {
                if !recipient_in_scope(&sub.mail_recipients, &address) {
                    return Err(violation(format!(
                        "mail recipient {address:?} (field \"{field}\") is outside the mail-recipients rows"
                    )));
                }
            }
        }
        match options.get("type").and_then(serde_json::Value::as_str) {
            Some("template") => {
                let template = options
                    .get("template")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("base");
                if !sub.mail_templates.contains(template) {
                    return Err(violation(format!(
                        "mail template {template:?} is not in the mail-templates rows"
                    )));
                }
            }
            Some("markdown" | "wysiwyg") => {}
            other => {
                return Err(violation(format!(
                    "mail type {other:?} is not a recognised mail type (markdown|wysiwyg|template)"
                )));
            }
        }
        if let Some(from_name) = options.get("fromName") {
            let Some(from_name) = from_name.as_str() else {
                return Err(violation(
                    "mail field \"fromName\" is not a string after templating".to_string(),
                ));
            };
            if !sub.mail_from_names.contains(from_name) {
                return Err(violation(format!(
                    "mail fromName {from_name:?} is not pinned in the mail-from-names rows"
                )));
            }
        }
        if let Some(reply_to) = options.get("replyTo") {
            let Some(reply_to) = reply_to.as_str() else {
                return Err(violation(
                    "mail field \"replyTo\" is not a string after templating".to_string(),
                ));
            };
            for address in extract_addresses(reply_to) {
                if !recipient_in_scope(&sub.mail_reply_to, &address) {
                    return Err(violation(format!(
                        "mail replyTo {address:?} is outside the mail-reply-to rows"
                    )));
                }
            }
            if extract_addresses(reply_to).is_empty() {
                return Err(violation(
                    "mail field \"replyTo\" carries no extractable address".to_string(),
                ));
            }
        }
        // Rate budget last: only a fully in-scope send consumes it.
        let rate = sub.mail_rate.expect("presence checked above");
        let now = Instant::now();
        let window = Duration::from_secs(rate.window_secs);
        let mut sends = sub
            .mail_sends
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while sends
            .front()
            .is_some_and(|sent| now.duration_since(*sent) >= window)
        {
            sends.pop_front();
        }
        if sends.len() >= rate.max_sends as usize {
            return Err(violation(format!(
                "mail rate rows exhausted ({} sends per {}s window)",
                rate.max_sends, rate.window_secs
            )));
        }
        sends.push_back(now);
        Ok(())
    }

    /// `trigger` target check (recommendation D), post-template: the
    /// target flow id must be allow-listed — transitivity is scoped
    /// by target, not just by op id.
    ///
    /// # Errors
    /// [`CapabilityRefusal`] — target outside the rows.
    pub fn check_bridge_trigger(
        &self,
        options: &serde_json::Value,
    ) -> Result<(), CapabilityRefusal> {
        self.check_bridge_subscope_presence("trigger")?;
        let flow = options
            .get("flow")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if self.bridge_subscopes.trigger_flows.contains(flow) {
            return Ok(());
        }
        Err(CapabilityRefusal::ScopeViolation {
            capability: Capability::OpsBridge,
            detail: format!("trigger target flow {flow:?} is not in the trigger-flows rows"),
        })
    }

    /// `notification` check (recommendation D), post-template:
    /// recipient inside the rows; `permissions` pinned to `$trigger`
    /// unless the exact value carries its own row (`$full` included).
    ///
    /// # Errors
    /// [`CapabilityRefusal`] — recipient or permissions outside rows.
    pub fn check_bridge_notification(
        &self,
        options: &serde_json::Value,
    ) -> Result<(), CapabilityRefusal> {
        self.check_bridge_subscope_presence("notification")?;
        let sub = &self.bridge_subscopes;
        let recipient = options
            .get("recipient")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        // Harden6b S4: one recipient value only — list separators,
        // angle forms, whitespace/controls refuse before the glob, so
        // `*` cannot eat a smuggled first recipient.
        if recipient.is_empty()
            || recipient
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ',' | ';' | '<' | '>'))
        {
            return Err(CapabilityRefusal::ScopeViolation {
                capability: Capability::OpsBridge,
                detail: format!(
                    "notification recipient {recipient:?} is not a single recipient value"
                ),
            });
        }
        if !recipient_in_scope(
            &sub.notification_recipients,
            &recipient.to_ascii_lowercase(),
        ) {
            return Err(CapabilityRefusal::ScopeViolation {
                capability: Capability::OpsBridge,
                detail: format!(
                    "notification recipient {recipient:?} is outside the notification-recipients rows"
                ),
            });
        }
        let permissions = options
            .get("permissions")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if permissions == "$trigger" || sub.notification_permissions.contains(permissions) {
            return Ok(());
        }
        Err(CapabilityRefusal::ScopeViolation {
            capability: Capability::OpsBridge,
            detail: format!(
                "notification permissions {permissions:?} is not pinned (default pin is \"$trigger\"; other values need notification-permissions rows)"
            ),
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

    /// Scope the `ops:bridge` effect sub-scopes (recommendation D).
    pub fn bridge_subscopes(mut self, subscopes: BridgeSubScopes) -> Self {
        self.set.bridge_subscopes = subscopes;
        self
    }

    /// Clear a capability's refinement rows (overlay semantics,
    /// recommendation D sub-ruling 2: a named extension row WINS per
    /// capability — a bare row clears the defaults refinement instead
    /// of inheriting it).
    pub fn clear_refinement(mut self, capability: Capability) -> Self {
        match capability {
            Capability::NetworkFetch => self.set.fetch_refinement = None,
            Capability::FsScoped => {
                self.set.fs_paths = Vec::new();
                self.set.fs_write = false;
            }
            Capability::EnvRead => self.set.env_keys = BTreeSet::new(),
            Capability::Time => {}
            Capability::OpsBridge => {
                self.set.bridge_ops = BTreeSet::new();
                self.set.bridge_subscopes = BridgeSubScopes::default();
            }
        }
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

/// Namespace-relative candidate path: non-empty segments joined by `/`,
/// no `.`/`..`, no backslash or NUL, never absolute.
fn is_namespace_relative_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.contains('\0')
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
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
        // Without rows NOTHING is granted (recommendation D,
        // sub-ruling 3: bare allow grants no destination — the pre-D
        // asymmetry is closed).
        let bare = CapabilitySet::builder()
            .grant(Capability::NetworkFetch, GrantState::Allow)
            .build();
        assert!(matches!(
            bare.check_network_fetch("https://anything.example/", RequestMethod::Delete),
            Err(CapabilityRefusal::ScopeViolation { detail, .. })
                if detail.contains("no fetch scope rows")
        ));
        // Partial rows deny everything too.
        let partial = CapabilitySet::builder()
            .grant(Capability::NetworkFetch, GrantState::Allow)
            .fetch_refinement(vec![UrlScope::new("https://acme.example/**")], vec![])
            .build();
        assert!(
            partial
                .check_network_fetch("https://acme.example/x", RequestMethod::Get)
                .is_err()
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

    /// Dogfood 2026-12-18: candidate paths are grammar-checked, not just
    /// glob-matched — traversal/absolute/backslash shapes refuse even
    /// under a `**` pattern.
    #[test]
    fn fs_candidate_traversal_refuses_under_any_pattern() {
        let scoped = CapabilitySet::builder()
            .grant(Capability::FsScoped, GrantState::Allow)
            .fs_refinement(fs_paths(["acme/**", "**"]), true)
            .build();
        for path in [
            "acme/../../etc/passwd",
            "../etc/passwd",
            "/etc/passwd",
            "acme\\..\\secret",
            "acme//a.txt",
            "acme/./a.txt",
            "",
        ] {
            assert!(scoped.check_fs_read(path).is_err(), "read {path:?}");
            assert!(scoped.check_fs_write(path).is_err(), "write {path:?}");
        }
        assert!(scoped.check_fs_read("acme/data/a.txt").is_ok());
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

    /// Fail-open sweep 2026-12-19: zero mail-rate rows refuse at presence.
    #[test]
    fn zero_mail_rate_rows_refuse() {
        for rate in [
            MailRate {
                max_sends: 0,
                window_secs: 60,
            },
            MailRate {
                max_sends: 5,
                window_secs: 0,
            },
        ] {
            let set = CapabilitySet::builder()
                .grant(Capability::OpsBridge, GrantState::Allow)
                .bridge_subscopes(BridgeSubScopes {
                    mail_recipients: vec!["*@acme.example".to_owned()],
                    mail_rate: Some(rate),
                    ..Default::default()
                })
                .build();
            assert!(
                set.check_bridge_subscope_presence("mail").is_err(),
                "{rate:?} must refuse"
            );
        }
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

    fn mail_set(max_sends: u32) -> CapabilitySet {
        CapabilitySet::builder()
            .grant(Capability::OpsBridge, GrantState::Allow)
            .bridge_subscopes(BridgeSubScopes {
                mail_recipients: vec!["*@acme.example".to_owned()],
                mail_reply_to: vec!["*@acme.example".to_owned()],
                mail_rate: Some(MailRate {
                    max_sends,
                    window_secs: 3600,
                }),
                notification_recipients: vec!["*@acme.example".to_owned()],
                ..Default::default()
            })
            .build()
    }

    /// Harden6b S4: ambiguous mail address forms (parser differentials
    /// between this checker and a downstream mailer) refuse outright —
    /// the checker must never approve a string a mailer could deliver
    /// somewhere else.
    #[test]
    fn harden6b_ambiguous_mail_addresses_refuse() {
        let set = mail_set(100);
        for to in [
            // Two angle-addr forms: checker sees one, mailer may see both.
            "x <evil@outside.example> <ada@acme.example>",
            "x <ada@acme.example> <evil@outside.example>",
            // Trailing junk after the angle form.
            "<ada@acme.example> evil@outside.example",
            // Header-injection / control characters.
            "ada@acme.example\r\nBcc: evil@outside.example",
            "ada@acme.example\n",
            // Whitespace / comment forms inside the address.
            "ada @acme.example",
            "ada@acme.example (evil@outside.example)",
            // Quoted-string local part smuggling a second address.
            "\"evil@outside.example\"@acme.example",
            // Multiple @ signs.
            "ada@evil@acme.example",
            // Empty angle form beside a valid one.
            "<> , ada@acme.example",
        ] {
            let options = serde_json::json!({"to": to, "type": "markdown"});
            assert!(
                set.check_bridge_mail(&options).is_err(),
                "to={to:?} must refuse"
            );
        }
        // The plain and display-name forms still pass.
        for to in [
            "ada@acme.example",
            "Ada <ada@acme.example>",
            "ada@acme.example, bob@acme.example",
        ] {
            let options = serde_json::json!({"to": to, "type": "markdown"});
            assert!(
                set.check_bridge_mail(&options).is_ok(),
                "to={to:?} must pass"
            );
        }
    }

    /// Harden6b S4: a notification recipient carrying a list must not
    /// glob-match its way in (`*` eats the comma and the first address).
    #[test]
    fn harden6b_notification_recipient_list_refuses() {
        let set = mail_set(100);
        for recipient in [
            "evil@outside.example, ada@acme.example",
            "ada@acme.example;evil@outside.example",
            "<ada@acme.example>",
            "ada@acme.example\r\n",
        ] {
            let options = serde_json::json!({"recipient": recipient, "permissions": "$trigger"});
            assert!(
                set.check_bridge_notification(&options).is_err(),
                "recipient={recipient:?} must refuse"
            );
        }
        let ok = serde_json::json!({"recipient": "ada@acme.example", "permissions": "$trigger"});
        assert!(set.check_bridge_notification(&ok).is_ok());
    }

    /// Harden6b S4 held pin: concurrent mail checks consume the rate
    /// budget atomically — exactly max_sends pass under contention,
    /// across clones of the set (shared budget, never reset by clone).
    #[test]
    fn harden6b_concurrent_mail_rate_budget_is_exact() {
        let set = mail_set(5);
        let mut handles = Vec::new();
        for _ in 0..32 {
            let set = set.clone();
            handles.push(std::thread::spawn(move || {
                let options = serde_json::json!({"to": "ada@acme.example", "type": "markdown"});
                set.check_bridge_mail(&options).is_ok()
            }));
        }
        let passed = handles
            .into_iter()
            .map(|h| h.join().expect("thread"))
            .filter(|ok| *ok)
            .count();
        assert_eq!(passed, 5);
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
