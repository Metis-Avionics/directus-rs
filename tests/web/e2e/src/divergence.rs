//! The engine-compat divergence report module.
//!
//! When the primary (Ladybird) and the backstop (Playwright chromium/webkit)
//! disagree on a step — an engine quirk, an axe finding gap, a layout-only
//! failure, an envelope-render mismatch — the disagreement is recorded, not
//! averaged away. The report is deterministic (stable sort by scenario,
//! step, driver) so report order never depends on completion order — the
//! same discipline the xtest shadow-diff runner holds.
//!
//! The matrix format (`docs/TRACK_C.md §engine-compat`) is the rendered
//! form: `render_matrix()` emits the Markdown table the docs keep.

use serde::{Deserialize, Serialize};

/// One divergence observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Divergence {
    pub scenario: String,
    /// 0 = driver-level refusal (nothing stepped); otherwise the step
    /// index within the scenario.
    pub step: usize,
    pub driver: String,
    /// Engine identity/version string as probed (or "not-probed (stub)").
    pub engine: String,
    pub observation: String,
    pub classification: DivergenceClass,
}

/// Why the engines disagreed — the classification column of the matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DivergenceClass {
    /// The engine itself behaved differently (WebDriver dialect, timing,
    /// rendering) — never a console defect.
    EngineCompat,
    /// axe-core findings differ between engines (missing rule coverage).
    A11yFinding,
    /// Pure layout/visual difference — logged, judged by the parity gate.
    Layout,
    /// The API envelope rendered differently — console defect, escalate.
    EnvelopeRender,
}

/// The collected divergence set.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DivergenceReport {
    pub entries: Vec<Divergence>,
}

impl DivergenceReport {
    pub fn push(&mut self, entry: Divergence) {
        self.entries.push(entry);
    }

    /// Deterministic order: scenario, then step, then driver. Report order
    /// is completion-order independent.
    pub fn sorted(&self) -> impl Iterator<Item = Divergence> {
        let mut entries = self.entries.clone();
        entries.sort_by(|a, b| {
            (&a.scenario, a.step, a.driver.as_str()).cmp(&(&b.scenario, b.step, b.driver.as_str()))
        });
        entries.into_iter()
    }

    /// The engine-compat matrix as Markdown (docs/TRACK_C.md format).
    pub fn render_matrix(&self) -> String {
        let mut out =
            String::from("| scenario | step | driver | engine | classification | observation |\n");
        out.push_str("|---|---|---|---|---|---|\n");
        for entry in self.sorted() {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                entry.scenario,
                entry.step,
                entry.driver,
                entry.engine,
                classification_label(entry.classification),
                observation_cell(&entry.observation)
            ));
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Escape pipes; collapse newlines — table cells stay single-line.
fn observation_cell(observation: &str) -> String {
    observation.replace('|', "\\|").replace('\n', " ⏎ ")
}

fn classification_label(class: DivergenceClass) -> &'static str {
    match class {
        DivergenceClass::EngineCompat => "engine-compat",
        DivergenceClass::A11yFinding => "a11y-finding",
        DivergenceClass::Layout => "layout",
        DivergenceClass::EnvelopeRender => "envelope-render",
    }
}
