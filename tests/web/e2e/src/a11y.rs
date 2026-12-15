//! The WCAG 2.2 AA a11y gate — **wired at the M2 stage** (was a declared
//! placeholder), schema-enforced tags pinned by the e2e schema.
//!
//! # The gate (user record: full WCAG 2.2 AA scope)
//!
//! * **axe-core under the Playwright backstop** (chromium + webkit): the
//!   runner injects the pinned axe bundle per page (`tests/web/package.json`
//!   `axe-core` pin, mirrored by the contract) and runs `axe.run` with the
//!   contract's tag set on every console route a scenario visits (the
//!   `snapshot-a11y` steps). Findings become [`A11yFinding`] rows:
//!   **reported wholesale**, and the run fails only on violations the
//!   baseline lacks (see [`policy`]).
//! * **Engine divergence cross-check**: findings that appear on ONE engine
//!   only land in the matrix as `a11y-finding` rows (engine gaps are engine
//!   business, never silently merged or averaged away). Findings BOTH
//!   engines agree on are UI-level findings — they must be in the
//!   baseline to be accepted.
//! * **Ladybird probe**: the primary engine is pending acquisition on the
//!   provisioning machine (checked PATH/WebDriver/packages — recorded,
//!   never faked, docs/TRACK_C.md §M2-stage). Its probe joins the matrix
//!   the moment the engine lands.
//!
//! # Threshold policy (the stage contract)
//!
//! * Every violation is reported — the a11y report is the full surface, in
//!   the WCAG tag rows the contract declares.
//! * The run FAILS only when a violation is absent from the committed
//!   baseline (`tests/web/.a11y/baseline.json`): new violations gate, the
//!   recorded accepted-set does not silently regress. Extending the
//!   baseline is a reviewed commit (rationale per row), never a silent
//!   waiver.
//! * Tag coverage is asserted: the contract's AA tags must match rules in
//!   the pinned axe bundle (a tag matching zero rules means the bundle
//!   drifted from the pin — a typed run failure, not a report row).

use std::path::Path;

use serde::{Deserialize, Serialize};

/// The AA tag set the SCHEMA enforces on a11y steps today (static mirror of
/// the web crate's contract — cross-checked by the check gate).
pub const SCHEMA_ENFORCED_TAGS: [&str; 3] = ["wcag2a", "wcag2aa", "wcag22aa"];

/// The full tag vocabulary the axe gate will run with (static mirror).
pub const AXE_TAGS: [&str; 4] = ["wcag2a", "wcag2aa", "wcag22aa", "best-practice"];

/// A finding from an a11y gate run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11yFinding {
    pub route: String,
    pub rule: String,
    pub tags: Vec<String>,
    pub impact: String,
    pub target_selector: String,
    pub engine: String,
    /// Human-readable axe `help` text (report prose).
    #[serde(default)]
    pub help: String,
}

impl std::fmt::Display for A11yFinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} ({}, impact={}, target={})",
            if self.help.is_empty() {
                "axe finding"
            } else {
                &self.help
            },
            self.rule,
            self.impact,
            self.target_selector
        )
    }
}

/// One axe tag's covered rule counts (the WCAG rows of the report — the
/// gate ran the contract's tags; zero covered rules means bundle drift).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagCoverage {
    pub passed: usize,
    pub violated: usize,
    pub incomplete: usize,
    pub inapplicable: usize,
}

/// One route's assembled policy verdict row (the report's shape): route +
/// (baselined, new-violations, engine-only) findings.
pub type RouteVerdicts = (String, Vec<A11yFinding>, Vec<A11yFinding>, Vec<A11yFinding>);

/// The axe snapshot of one route on one engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11ySnapshot {
    pub route: String,
    pub engine: String,
    pub axe_version: String,
    /// The tags the run executed (the contract's set, echoed for the report).
    pub tags: Vec<String>,
    pub findings: Vec<A11yFinding>,
    /// Rules covered per tag (asserted non-zero for `wag2*` tags by the gate).
    pub coverage: std::collections::BTreeMap<String, TagCoverage>,
}

/// The a11y gate failure classes (all typed, all loud).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum A11yGateError {
    #[error("a11y baseline at {path} is unreadable: {reason}")]
    BaselineIo { path: String, reason: String },
    #[error("a11y findings on {route} are NOT all baselined ({count} new): first = {summary}")]
    NewViolations {
        route: String,
        count: usize,
        summary: String,
    },
    #[error("axe run for {route} failed: {reason}")]
    RunFailed { route: String, reason: String },
    #[error(
        "a11y tag coverage drift on {route} ({engine}): tag {tag} matched 0 rules — the bundle does not carry the contract's tags"
    )]
    TagCoverageDrift {
        route: String,
        engine: String,
        tag: String,
    },
    #[error("a11y findings on {route} ({count}): first = {summary}")]
    Findings {
        route: String,
        count: usize,
        summary: String,
    },
}

/// The committed baseline of accepted a11y findings — the threshold policy's
/// accepted-set. Extend by reviewed commit only; entries carry a rationale.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    pub schema: u64,
    pub entries: Vec<BaselineEntry>,
}

/// One baselined finding: route + axe rule + the target selector it hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub route: String,
    pub rule: String,
    pub target: String,
    /// Why this finding is accepted (reviewed rationale, never silent).
    pub rationale: String,
}

impl Baseline {
    /// Load the baseline from the repo root (`tests/web/.a11y/baseline.json`).
    pub fn load(root: &Path) -> Result<Self, A11yGateError> {
        let path = root.join("tests/web/.a11y/baseline.json");
        let text = std::fs::read_to_string(&path).map_err(|source| A11yGateError::BaselineIo {
            path: path.display().to_string(),
            reason: source.to_string(),
        })?;
        serde_json::from_str(&text).map_err(|source| A11yGateError::BaselineIo {
            path: path.display().to_string(),
            reason: format!("does not parse: {source}"),
        })
    }

    /// Is this finding accepted by the baseline? (route + rule + target —
    /// engine-agnostic: an accepted UI finding is accepted on every engine.)
    pub fn accepts(&self, route: &str, rule: &str, target: &str) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.route == route && entry.rule == rule && entry.target == target)
    }
}

/// The a11y policy layer (the wired `axe_gate`): evaluate one route's
/// per-engine snapshots against the baseline. Returns the acceptance verdict
/// (typed failures) plus everything the REPORT must carry.
pub mod policy {
    use std::collections::BTreeSet;

    use super::{A11yFinding, A11yGateError, A11ySnapshot, Baseline};

    /// The verdict of one route's a11y gate.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct RouteVerdict {
        /// UI-level findings (BOTH engines agree) that are baselined —
        /// accepted, reported.
        pub baselined: Vec<A11yFinding>,
        /// UI-level findings the baseline LACKS — run failure rows.
        pub new_violations: Vec<A11yFinding>,
        /// Findings only ONE engine produced while the others were clean
        /// — engine business, reported as matrix material.
        pub engine_only: Vec<A11yFinding>,
    }

    impl RouteVerdict {
        pub fn is_acceptable(&self) -> bool {
            self.new_violations.is_empty()
        }
    }

    fn dedupe_by_finding(findings: &[A11yFinding]) -> Vec<A11yFinding> {
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        for finding in findings {
            if seen.insert((finding.rule.clone(), finding.target_selector.clone())) {
                out.push(finding.clone());
            }
        }
        out
    }

    /// Evaluate the per-engine snapshots of one route against the baseline.
    pub fn evaluate(
        route: &str,
        snapshots: &[A11ySnapshot],
        baseline: &Baseline,
    ) -> Result<RouteVerdict, Vec<A11yGateError>> {
        // Ordered engine identity → (rule, target) key sets.
        let engines: Vec<(&str, BTreeSet<(String, String)>)> = snapshots
            .iter()
            .map(|snapshot| {
                (
                    snapshot.engine.as_str(),
                    snapshot
                        .findings
                        .iter()
                        .map(|finding| (finding.rule.clone(), finding.target_selector.clone()))
                        .collect(),
                )
            })
            .collect();

        let mut verdict = RouteVerdict::default();
        let mut failures = Vec::new();

        // Tag coverage drift first: the contract's tags must match rules in
        // the pinned bundle; a zero-coverage `wcag*` tag = bundle/pin drift.
        for snapshot in snapshots {
            for tag in snapshot.tags.iter().filter(|tag| tag.starts_with("wcag")) {
                let covered = snapshot
                    .coverage
                    .get(tag)
                    .map(|c| c.passed + c.violated + c.incomplete + c.inapplicable)
                    .unwrap_or(0);
                if covered == 0 {
                    failures.push(A11yGateError::TagCoverageDrift {
                        route: route.to_owned(),
                        engine: snapshot.engine.clone(),
                        tag: tag.clone(),
                    });
                }
            }
        }

        // Classification: findings ALL engines produced are UI-level; a
        // finding only one engine produced is engine business. Dedupe by
        // (rule, target) — one engine reporting one finding twice stays one
        // row (the axe nodes were already bounded per snapshot).
        for snapshot in snapshots {
            for finding in &snapshot.findings {
                let key = (finding.rule.clone(), finding.target_selector.clone());
                let produced_by = engines
                    .iter()
                    .filter(|(_, rules)| rules.contains(&key))
                    .count();
                if produced_by == engines.len() {
                    if baseline.accepts(route, &finding.rule, &finding.target_selector) {
                        verdict.baselined.push(A11yFinding {
                            route: route.to_owned(),
                            ..finding.clone()
                        });
                    } else {
                        verdict.new_violations.push(A11yFinding {
                            route: route.to_owned(),
                            ..finding.clone()
                        });
                    }
                } else {
                    verdict.engine_only.push(A11yFinding {
                        route: route.to_owned(),
                        ..finding.clone()
                    });
                }
            }
        }

        if !failures.is_empty() {
            return Err(failures);
        }
        // One row per (rule, target) per class — engine snapshots repeat the
        // same finding; the verdict is about the FINDING, not the engine
        // copy count (the report artifacts stay no-noise).
        verdict.baselined = dedupe_by_finding(&verdict.baselined);
        verdict.new_violations = dedupe_by_finding(&verdict.new_violations);
        verdict.engine_only = dedupe_by_finding(&verdict.engine_only);
        if !verdict.is_acceptable() {
            failures.push(A11yGateError::NewViolations {
                route: route.to_owned(),
                count: verdict.new_violations.len(),
                summary: verdict
                    .new_violations
                    .first()
                    .map(std::string::ToString::to_string)
                    .unwrap_or_default(),
            });
            return Err(failures);
        }
        Ok(verdict)
    }
}
/// The axe gate module (the wired runner layer): findings arrive from the
/// driver runs; the gate's job here is the POLICY above. Legacy single-route
/// probe retained for typed refusal on un-provisioned engines.
pub mod axe_gate {
    use super::{A11yGateError, A11ySnapshot, Baseline, policy};

    /// Evaluate one route's snapshots against the baseline — the wired gate.
    pub fn gate(
        route: &str,
        snapshots: Vec<A11ySnapshot>,
        baseline: &Baseline,
    ) -> Result<policy::RouteVerdict, A11yGateError> {
        match policy::evaluate(route, &snapshots, baseline) {
            Ok(verdict) => Ok(verdict),
            Err(mut failures) => {
                let first = failures.remove(0);
                Err(first)
            }
        }
    }
}

/// The a11y section of the web crate's `CONTRACT.toml`, parsed from its
/// bytes at the repo root — the single source of truth for tags.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "a11y")]
pub struct ContractA11y {
    pub standard: String,
    pub tags: Vec<String>,
    pub schema_enforced_tags: Vec<String>,
    /// The axe-core rule-bundle pin (mirror surface: tests/web/package.json,
    /// machine-checked by crates/web/tests/contract.rs).
    #[serde(default)]
    pub axe_core_pin: Option<String>,
    /// The Playwright driver pin (same mirror surface).
    #[serde(default)]
    pub playwright_pin: Option<String>,
}

/// Load the contract's a11y section from the repo root's web crate.
pub fn contract_tags(root: &Path) -> Result<ContractA11y, String> {
    let path = root.join("crates/web/CONTRACT.toml");
    let text = std::fs::read_to_string(&path)
        .map_err(|source| format!("cannot read {}: {source}", path.display()))?;
    let table: toml::Table = toml::from_str(&text)
        .map_err(|source| format!("CONTRACT.toml does not parse: {source}"))?;
    table
        .get("a11y")
        .map(|value| value.clone().try_into::<ContractA11y>())
        .transpose()
        .map_err(|source| format!("[a11y] section does not parse: {source}"))?
        .ok_or_else(|| "CONTRACT.toml has no [a11y] section".to_owned())
}

/// Cross-check: the static AA tag set of this module equals the contract's
/// `schema_enforced_tags`. The check gate runs this on every `--check`.
pub fn cross_check_contract(root: &Path) -> Result<(), String> {
    let loaded = contract_tags(root)?;
    if loaded.standard != "WCAG 2.2 AA" {
        return Err(format!(
            "contract [a11y].standard is {:?}, expected the WCAG 2.2 AA scope (user record)",
            loaded.standard
        ));
    }
    let static_set: Vec<&str> = SCHEMA_ENFORCED_TAGS.to_vec();
    let contract_set: Vec<String> = loaded.schema_enforced_tags;
    if contract_set != static_set {
        return Err(format!(
            "contract schema_enforced_tags {contract_set:?} != the schema-enforced static set {static_set:?} (WCAG 2.2 AA scope)"
        ));
    }
    // The runner's full tag set equals the contract's tag list exactly (the
    // axe bundle executes what the contract declares — nothing more, and —
    // never — silently less).
    let full_set: Vec<String> = AXE_TAGS.iter().map(|tag| (*tag).to_owned()).collect();
    if loaded.tags != full_set {
        return Err(format!(
            "contract [a11y].tags {tags:?} != the runner's axe tag set {full_set:?}",
            tags = loaded.tags
        ));
    }
    // The rule-bundle/tooling pins ride the contract (pin discipline): the
    // axe bundle the runner injects and the playwright driver version are
    // named, never floating.
    if loaded.axe_core_pin.as_deref().unwrap_or("").is_empty() {
        return Err(
            "contract [a11y].axe_core_pin is missing — pin the axe rule bundle (tests/web/package.json mirror)"
                .to_owned(),
        );
    }
    if loaded.playwright_pin.as_deref().unwrap_or("").is_empty() {
        return Err(
            "contract [a11y].playwright_pin is missing — pin the playwright driver (tests/web/package.json mirror)"
                .to_owned(),
        );
    }
    Ok(())
}
