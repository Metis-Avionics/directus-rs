//! The `--check` schema gate: load every scenario file, schema-validate,
//! cross-check envelope codes against the program record, cross-check the
//! a11y tag contract — and report every finding, typed.
//!
//! The gate collects ALL findings (fail-slow: one bad file hides another if
//! the gate bailed at the first), prints them with file context, and the
//! caller maps a non-empty finding list to exit code 1. `--check` cannot
//! panic on scenario content — the loader turns read/parse/schema faults
//! into [`ScenarioError`]s.

use std::path::Path;

use crate::a11y;
use crate::error::ScenarioError;
use crate::scenario::Scenario;

/// Everything the gate found, grouped.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CheckReport {
    /// Files successfully loaded and validated, in sorted order.
    pub scenarios: Vec<Scenario>,
    /// Files that were skipped loudly (unreadable / unparseable).
    pub skipped: Vec<ScenarioError>,
    /// Scenario-level semantic findings the schema itself could not see.
    pub findings: Vec<ScenarioError>,
}

impl CheckReport {
    /// The gate is green when every file either loaded cleanly or was
    /// reported skipped, and no semantic findings exist. A skipped file is
    /// NOT green: the caller treats a non-empty `skipped` as failure.
    pub fn is_green(&self) -> bool {
        self.skipped.is_empty() && self.findings.is_empty()
    }

    /// Render the human report (the `--check` output).
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("scenarios: {}", self.scenarios.len()));
        for scenario in &self.scenarios {
            let codes = scenario.expected_codes();
            out.push_str(&format!(
                "\n  ok: {} — steps={} drivers={}{} a11y={} codes={:?}",
                scenario.id,
                scenario.steps.len(),
                scenario.drivers.primary.as_str(),
                if scenario.drivers.backstop.is_empty() {
                    String::new()
                } else {
                    format!("+{} backstop", scenario.drivers.backstop.len())
                },
                scenario.has_a11y_steps(),
                codes,
            ));
        }
        for error in &self.skipped {
            out.push_str(&format!("\n  SKIPPED: {error}"));
        }
        for finding in &self.findings {
            out.push_str(&format!("\n  FINDING: {finding}"));
        }
        if self.is_green() {
            out.push_str("\ncheck: GREEN\n");
        } else {
            out.push_str("\ncheck: RED\n");
        }
        out
    }
}

/// Load + validate every `*.toml` scenario file under `scenarios_dir`.
pub fn load_scenarios(scenarios_dir: &Path) -> CheckReport {
    let mut report = CheckReport::default();
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(scenarios_dir)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
                .collect()
        })
        .unwrap_or_default();
    files.sort();

    if files.is_empty() {
        report.skipped.push(ScenarioError::Io {
            file: scenarios_dir.display().to_string(),
            message: "no scenario files found (not a scenarios dir?)".to_owned(),
        });
        return report;
    }

    for path in &files {
        let name = path.display().to_string();
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(source) => {
                report.skipped.push(ScenarioError::Io {
                    file: name,
                    message: source.to_string(),
                });
                continue;
            }
        };
        match Scenario::parse(&name, &text) {
            Ok(scenario) => report.scenarios.push(scenario),
            Err(error) => report.skipped.push(error),
        }
    }
    report.scenarios.sort_by(|a, b| a.id.cmp(&b.id));

    // Cross-scenario semantic rules — the schema is file-local, these are not.
    let duplicate = duplicate_ids(&report);
    if let Some(error) = duplicate {
        report.findings.push(error);
    }
    report
}

/// Duplicate ids would make the matrix rows ambiguous — loud failure.
fn duplicate_ids(report: &CheckReport) -> Option<ScenarioError> {
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    for scenario in &report.scenarios {
        let entry = seen.entry(scenario.id.clone()).or_insert(0);
        *entry += 1;
    }
    let duplicates: Vec<String> = seen
        .into_iter()
        .filter(|(_, count)| *count > 1)
        .map(|(id, _)| id)
        .collect();
    if duplicates.is_empty() {
        None
    } else {
        Some(ScenarioError::Schema {
            file: "<scenarios-dir>".to_owned(),
            message: format!("duplicate scenario ids: {duplicates:?}"),
        })
    }
}

/// The complete `--check` run: scenarios + record codes + a11y contract.
pub fn check(root: &Path) -> Result<CheckReport, ScenarioError> {
    let scenarios_dir = root.join("tests/web/scenarios");
    let mut report = load_scenarios(&scenarios_dir);

    // Record cross-check: every error-envelope code must exist in
    // living.toml [contract.xtest.error_codes] (the record is the point of
    // truth for the wire taxonomy).
    let record_codes = record_error_codes(root)?;
    for scenario in &report.scenarios {
        for code in scenario.expected_codes() {
            if !record_codes.contains(&code.to_owned()) {
                report.findings.push(ScenarioError::Schema {
                    file: format!("{}/{}.toml", scenarios_dir.display(), scenario.id),
                    message: format!(
                        "error-envelope code {code:?} is not a row of living.toml \
                         [contract.xtest.error_codes]"
                    ),
                });
            }
        }
    }

    // A11y contract cross-check: the static AA tag set == the web crate's
    // contract (single source of truth for the WCAG 2.2 AA gate).
    if let Err(message) = a11y::cross_check_contract(root) {
        report.findings.push(ScenarioError::Schema {
            file: "crates/web/CONTRACT.toml".to_owned(),
            message,
        });
    }

    Ok(report)
}

/// Parse `[contract.xtest.error_codes]` keys out of the living record.
fn record_error_codes(root: &Path) -> Result<Vec<String>, ScenarioError> {
    let path = root.join("living.toml");
    let text = std::fs::read_to_string(&path).map_err(|source| ScenarioError::Io {
        file: path.display().to_string(),
        message: source.to_string(),
    })?;
    let table: toml::Table = toml::from_str(&text).map_err(|source| ScenarioError::Parse {
        file: path.display().to_string(),
        message: source.to_string(),
    })?;
    let codes = table
        .get("contract")
        .and_then(|contract| contract.get("xtest"))
        .and_then(|xtest| xtest.get("error_codes"))
        .and_then(|codes| codes.as_table())
        .ok_or_else(|| ScenarioError::Schema {
            file: path.display().to_string(),
            message: "living.toml has no [contract.xtest.error_codes] table".to_owned(),
        })?;
    Ok(codes.keys().cloned().collect())
}
