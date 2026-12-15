//! The persisted evidence: the engine-compat divergence report (JSON +
//! matrix Markdown), the a11y report, and the run summary — written to
//! `target/web-e2e/` on every wired run and uploaded by CI. Formats are the
//! contract surfaces (docs/TRACK_C.md §engine-compat): deterministic order,
//! loud classifications, every finding reported.

use std::path::Path;

use crate::a11y::{A11yFinding, A11yGateError, A11ySnapshot, Baseline, RouteVerdicts};
use crate::divergence::DivergenceReport;

/// The divergence report artifact: the JSON (machine) + the matrix (human).
pub fn write_divergence(
    dir: &Path,
    report: &DivergenceReport,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let json_path = dir.join("divergence-report.json");
    let matrix_path = dir.join("divergence-matrix.md");

    let json = serde_json::to_string_pretty(report)
        .unwrap_or_else(|error| panic!("divergence report serializes: {error}"));
    std::fs::write(&json_path, json + "\n")
        .unwrap_or_else(|error| panic!("cannot write {}: {error}", json_path.display()));

    std::fs::write(&matrix_path, render_divergence_doc(report))
        .unwrap_or_else(|error| panic!("cannot write {}: {error}", matrix_path.display()));
    (json_path, matrix_path)
}

pub fn render_divergence_doc(report: &DivergenceReport) -> String {
    let mut out = String::new();
    out.push_str("# Engine-compat divergence report (Track C — first real run)\n\n");
    out.push_str("Scenarios: the committed battery (`tests/web/scenarios/`). Engines: ");
    out.push_str("primary = Ladybird (pending acquisition — honest, never faked); backstop = ");
    out.push_str("chromium + webkit (Playwright pins). Classifications:\n\n");
    out.push_str("  engine-compat / a11y-finding / layout — engine business;\n");
    out.push_str("  envelope-render / console-contract — console defects (escalate);\n");
    out.push_str("  milestone-pending — later-milestone seam evidence (recorded, never faked);\n");
    out.push_str("  driver-pending-acquisition — the engine is not obtainable yet.\n\n");
    out.push_str(
        "Order is completion-order independent (deterministic sort: scenario → step → driver).\n\n",
    );
    out.push_str("## Matrix\n\n");
    out.push_str(&report.render_matrix());
    if report.is_empty() {
        out.push_str("\n(none — the wired slice rendered identically across engines)\n");
    }
    out
}

/// The a11y artifact: raw findings JSON + the human report.
pub fn write_a11y(
    dir: &Path,
    snapshots: &[A11ySnapshot],
    verdicts: &[RouteVerdicts],
    failures: &[A11yGateError],
    baseline: &Baseline,
    axe_pin: &str,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let json_path = dir.join("a11y-findings.json");
    let report_path = dir.join("a11y-report.md");

    let json = serde_json::json!({
        "schema": "directus-rs.web-a11y-report/v1",
        "axe_core_pin": axe_pin,
        "baseline_entries": baseline.entries.len(),
        "snapshots": snapshots,
        "verdicts": verdicts.iter().map(|(route, baselined, new_violations, engine_only)| {
            serde_json::json!({
                "route": route,
                "baselined": baselined,
                "new_violations": new_violations,
                "engine_only": engine_only,
            })
        }).collect::<Vec<_>>(),
        "failures": failures,
    });
    std::fs::write(
        &json_path,
        serde_json::to_string_pretty(&json)
            .unwrap_or_else(|error| panic!("a11y findings serialize: {error}"))
            + "\n",
    )
    .unwrap_or_else(|error| panic!("cannot write {}: {error}", json_path.display()));

    std::fs::write(
        &report_path,
        render_a11y_doc(snapshots, verdicts, failures, baseline, axe_pin),
    )
    .unwrap_or_else(|error| panic!("cannot write {}: {error}", report_path.display()));
    (json_path, report_path)
}

pub fn render_a11y_doc(
    snapshots: &[A11ySnapshot],
    verdicts: &[RouteVerdicts],
    failures: &[A11yGateError],
    baseline: &Baseline,
    axe_pin: &str,
) -> String {
    let mut out = String::new();
    out.push_str("# A11y report — WCAG 2.2 AA (axe-core, dual-engine)\n\n");
    out.push_str(&format!(
        "Tag set: the contract's `[a11y].tags` (wcag2a, wcag2aa, wcag22aa, best-practice). \
         Rule-bundle pin: axe-core {axe_pin} (mirrored by crates/web/CONTRACT.toml, \
         machine-checked by tests/contract.rs). Threshold policy (the stage contract): \
         **report all violations; fail the run only on violations the baseline lacks** \
         (`tests/web/.a11y/baseline.json`, {count} entries — extend by reviewed commit only).\n\n",
        count = baseline.entries.len()
    ));

    // Tag coverage across all snapshots (the WCAG rows the contract declares).
    let mut coverage: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for snapshot in snapshots {
        for (tag, counts) in &snapshot.coverage {
            let total = counts.passed + counts.violated + counts.incomplete + counts.inapplicable;
            *coverage.entry(tag.clone()).or_default() += total;
        }
    }
    if !coverage.is_empty() {
        out.push_str(
            "## Tag coverage (rules matched by the pinned bundle, summed over snapshots)\n\n",
        );
        out.push_str("| tag | rules covered |\n|---|---|\n");
        for (tag, total) in &coverage {
            out.push_str(&format!("| {tag} | {total} |\n"));
        }
        out.push('\n');
    }

    out.push_str("## Findings (ALL reported)\n\n");
    if snapshots.is_empty() {
        out.push_str("(no snapshots — no a11y steps ran)\n");
    }
    for (route, baselined, new_violations, engine_only) in verdicts {
        out.push_str(&format!("### route {route}\n\n"));
        let section = |title: &str, findings: &[A11yFinding], verdict_note: &str| {
            if findings.is_empty() {
                return format!("#### {title}\n\n(none)\n\n");
            }
            let mut text = format!("#### {title} — {verdict_note}\n\n");
            text.push_str("| scenario | step route | rule | impact | target | engine |\n");
            text.push_str("|---|---|---|---|---|---|\n");
            for finding in findings {
                text.push_str(&format!(
                    "| {} | {} | {} | {} | `{}` | {} |\n",
                    finding.help,
                    finding.route,
                    finding.rule,
                    finding.impact,
                    finding.target_selector,
                    finding.engine
                ));
            }
            text.push('\n');
            text
        };
        out.push_str(&section(
            "New violations (baseline lacks these — RUN FAILS)",
            new_violations,
            "gate failure",
        ));
        out.push_str(&section(
            "Baselined (accepted set — reported, never silently dropped)",
            baselined,
            "accepted by baseline",
        ));
        out.push_str(&section(
            "Engine-only (one engine saw it while the other was clean — engine business)",
            engine_only,
            "matrix: a11y-finding",
        ));
    }

    if failures.is_empty() {
        out.push_str(
            "\n**verdict: GREEN** — every violation is either baselined or engine-only.\n",
        );
    } else {
        out.push_str("\n**verdict: RED** — failures:\n");
        for failure in failures {
            out.push_str(&format!("- {failure}\n"));
        }
    }
    out
}

/// The run summary (what `--run` prints about the verdict and what CI reads).
pub fn write_summary(dir: &Path, summary: &str) -> std::path::PathBuf {
    let path = dir.join("run-summary.md");
    std::fs::write(&path, summary)
        .unwrap_or_else(|error| panic!("cannot write {}: {error}", path.display()));
    path
}
