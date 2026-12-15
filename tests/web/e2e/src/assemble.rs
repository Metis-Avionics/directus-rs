//! The run assembly: per-scenario outcomes across engines, the a11y policy
//! pass, and the divergence-matrix materialization. This is where the wired
//! run's honest verdict vocabulary is computed — pending steps record
//! evidence, the wired slice gates.
//!
//! Assembly is a pure fold over the typed driver outputs (no I/O), so the
//! verdict rows are unit-testable without a browser.

use std::collections::BTreeMap;

use crate::a11y::policy;
use crate::a11y::{A11yFinding, A11yGateError, A11ySnapshot, Baseline};
use crate::divergence::{Divergence, DivergenceClass};
use crate::driver::DriverBattery;
use crate::error::DriverError;
use crate::playwright::OutputStep;
use crate::scenario::{Action, Expectation, OutcomeStatus, Scenario};

/// The assembled result of a wired run (all engines).
#[derive(Debug, Default, Clone)]
pub struct RunAssembly {
    /// Matrix rows the step-level assembly contributed (pending rows,
    /// console-contract rows, envelope-render rows, engine-only a11y rows).
    pub extra_divergences: Vec<Divergence>,
    /// Human-readable run failures (scenario surface; exit 1 when any).
    pub scenario_failures: Vec<String>,
    /// Typed a11y policy failures (exit 1 when non-empty).
    pub a11y_failures: Vec<A11yGateError>,
    /// Every a11y snapshot (the report artifact's raw evidence).
    pub a11y_snapshots: Vec<A11ySnapshot>,
    /// Per-route policy verdicts: (route, baselined, new-violations, engine-only).
    pub a11y_verdicts: Vec<crate::a11y::RouteVerdicts>,
    /// scenario id → per-engine statuses in battery order (chromium, webkit).
    pub status_table: Vec<(String, Vec<OutcomeStatus>)>,
    /// Per-scenario pending notes ("pending: M4 — step 5 → M4").
    pub notes: BTreeMap<String, String>,
    pub pending_rows: usize,
}

/// Assemble the run from the two backstop batteries (chromium first).
pub fn assemble_run(
    scenarios: &[&Scenario],
    batteries: &[DriverBattery],
    baseline: &Baseline,
) -> Result<RunAssembly, DriverError> {
    let mut assembly = RunAssembly::default();
    if batteries.len() != N_ENGINES {
        return Err(DriverError::Infrastructure {
            reason: format!(
                "expected exactly {N_ENGINES} backstop batteries (chromium + webkit), got {} — \
                 the runner refuses to assemble a half-driven matrix",
                batteries.len()
            ),
        });
    }

    // ── A11y policy first (per route, across BOTH engines), then applied
    //    back onto each engine's snapshot-a11y steps.
    let mut by_route: BTreeMap<String, Vec<A11ySnapshot>> = BTreeMap::new();
    for battery in batteries {
        for snapshot in &battery.output.a11y_snapshots {
            by_route
                .entry(snapshot.route.clone())
                .or_default()
                .push(snapshot.clone());
        }
    }
    assembly.a11y_snapshots = by_route.values().flatten().cloned().collect();

    let mut route_acceptable: BTreeMap<String, bool> = BTreeMap::new();
    for (route, snapshots) in &by_route {
        match policy::evaluate(route, snapshots, baseline) {
            Ok(verdict) => {
                // Engine-only findings are matrix material (engine business,
                // recorded, never averaged away).
                for finding in &verdict.engine_only {
                    assembly.extra_divergences.push(Divergence {
                        scenario: scenario_of_route(route),
                        step: 0,
                        driver: "playwright-backstop".to_owned(),
                        engine: finding.engine.clone(),
                        observation: format!(
                            "a11y finding on ONE engine (the other is clean): {} on {} → \
                             {} (engine rule-coverage gap — engine business, not a console fix)",
                            finding.rule, finding.target_selector, finding.help
                        ),
                        classification: DivergenceClass::A11yFinding,
                    });
                }
                assembly.a11y_verdicts.push((
                    route.clone(),
                    dedupe(&verdict.baselined),
                    dedupe(&verdict.new_violations),
                    dedupe(&verdict.engine_only),
                ));
                route_acceptable.insert(route.clone(), verdict.new_violations.is_empty());
            }
            Err(failures) => {
                // The policy refused (tag-coverage drift and/or new
                // violations): the failure rows keep the report surface, and
                // the route is NOT acceptable.
                route_acceptable.insert(route.clone(), false);
                assembly.a11y_failures.extend(failures);
                let mut baselined = Vec::new();
                let mut new_violations = Vec::new();
                for snapshot in snapshots {
                    for finding in &snapshot.findings {
                        let scoped = A11yFinding {
                            route: route.clone(),
                            ..finding.clone()
                        };
                        if baseline.accepts(route, &finding.rule, &finding.target_selector) {
                            baselined.push(scoped);
                        } else {
                            new_violations.push(scoped);
                        }
                    }
                }
                assembly.a11y_verdicts.push((
                    route.clone(),
                    dedupe(&baselined),
                    dedupe(&new_violations),
                    Vec::new(),
                ));
            }
        }
    }
    assembly.a11y_verdicts.sort_by(|a, b| a.0.cmp(&b.0));

    // ── Per scenario × battery: statuses + step-level matrix rows.
    for scenario in scenarios {
        let mut statuses = Vec::new();
        for battery in batteries {
            statuses.push(evaluate_scenario(
                scenario,
                battery,
                &route_acceptable,
                &mut assembly,
            ));
        }
        let pending_note = pending_note(scenario);
        if let Some(note) = pending_note {
            assembly.notes.insert(scenario.id.clone(), note);
        }
        assembly.status_table.push((scenario.id.clone(), statuses));
    }

    Ok(assembly)
}

/// Exactly two wired engines this stage (chromium + webkit).
const N_ENGINES: usize = 2;

fn evaluate_scenario(
    scenario: &Scenario,
    battery: &DriverBattery,
    route_acceptable: &BTreeMap<String, bool>,
    assembly: &mut RunAssembly,
) -> OutcomeStatus {
    let output_scenario = battery
        .output
        .scenarios
        .iter()
        .find(|output| output.id == scenario.id);

    let Some(output_scenario) = output_scenario else {
        assembly.scenario_failures.push(format!(
            "scenario {} on {}: the battery reported no outcome (driver ended early)",
            scenario.id, battery.engine
        ));
        return OutcomeStatus::Failed;
    };

    let mut any_failed = false;
    let mut any_pending_unmet = false;

    for (index, step) in scenario.steps.iter().enumerate() {
        let Some(outcome) = output_scenario.steps.get(index) else {
            any_failed = true;
            let observation = format!(
                "no outcome for step {} — the battery ended early (context crash or fatal)",
                index + 1
            );
            assembly.scenario_failures.push(format!(
                "scenario {} on {}: {observation}",
                scenario.id, battery.engine
            ));
            assembly.extra_divergences.push(Divergence {
                scenario: scenario.id.clone(),
                step: index,
                driver: battery.driver.as_str().to_owned(),
                engine: battery.engine.clone(),
                observation: format!("console contract unmet: {observation}"),
                classification: DivergenceClass::ConsoleContract,
            });
            continue;
        };
        match evaluate_step(
            scenario,
            battery,
            index,
            step,
            outcome,
            route_acceptable,
            assembly,
        ) {
            StepState::Met => {}
            StepState::Pending => any_pending_unmet = true,
            StepState::Failed => any_failed = true,
        }
    }

    if any_failed {
        OutcomeStatus::Failed
    } else if any_pending_unmet {
        OutcomeStatus::PendingMilestone
    } else {
        OutcomeStatus::Passed
    }
}

enum StepState {
    Met,
    Pending,
    Failed,
}

/// Evaluate ONE step: fill its verdict (the a11y gate consults the route
/// policy), push matrix rows / failures, and return the step state.
#[allow(clippy::too_many_arguments)]
fn evaluate_step(
    scenario: &Scenario,
    battery: &DriverBattery,
    index: usize,
    step: &crate::scenario::Step,
    outcome: &OutputStep,
    route_acceptable: &BTreeMap<String, bool>,
    assembly: &mut RunAssembly,
) -> StepState {
    let is_a11y = matches!(step.action, Action::SnapshotA11y { .. });

    if is_a11y {
        // The route gate fills the a11y step's verdict: met = the route's
        // policy is acceptable — and ONLY when the snapshot actually exists.
        // A missing snapshot (the driver could not run axe) is never a pass:
        // the default is NOT acceptable, so no snapshot means an unmet gate
        // (loud, never a silent green).
        let snapshot = outcome
            .a11y_snapshot
            .and_then(|snapshot_index| battery.output.a11y_snapshots.get(snapshot_index));
        let route = snapshot
            .map(|snapshot| snapshot.route.clone())
            .unwrap_or_default();
        let acceptable =
            !route.is_empty() && route_acceptable.get(&route).copied().unwrap_or(false);
        if acceptable {
            return StepState::Met;
        }
        let note = if route.is_empty() {
            "no a11y snapshot was captured (axe could not run on this page)".to_owned()
        } else {
            format!("the route `{route}` was not accepted")
        };
        let detail = outcome
            .action_error
            .as_deref()
            .unwrap_or("(no action error)");
        // Not acceptable: pending steps absorb it as milestone evidence;
        // wired steps are run failures (the policy failures are already on
        // the assembly).
        match step.pending.as_deref() {
            Some(milestone) => {
                assembly.pending_rows += 1;
                assembly.extra_divergences.push(Divergence {
                    scenario: scenario.id.clone(),
                    step: index,
                    driver: battery.driver.as_str().to_owned(),
                    engine: battery.engine.clone(),
                    observation: format!(
                        "pending-{milestone}: the a11y gate is not green — {note} (action error: \
                         {detail})"
                    ),
                    classification: DivergenceClass::MilestonePending,
                });
                StepState::Pending
            }
            None => {
                assembly.scenario_failures.push(format!(
                    "scenario {} on {}: the a11y gate failed — {note} (action error: {detail})",
                    scenario.id, battery.engine
                ));
                StepState::Failed
            }
        }
    } else {
        let broken = outcome.action_error.is_some();
        if !broken && outcome.met >= outcome.total {
            return StepState::Met;
        }
        let observation = build_observation(step, outcome);
        match step.pending.as_deref() {
            Some(milestone) => {
                assembly.pending_rows += 1;
                assembly.extra_divergences.push(Divergence {
                    scenario: scenario.id.clone(),
                    step: index,
                    driver: battery.driver.as_str().to_owned(),
                    engine: battery.engine.clone(),
                    observation: format!(
                        "pending-{milestone} — owns this step's expectations (the wired surface \
                         satisfies them when the milestone lands): {observation}"
                    ),
                    classification: DivergenceClass::MilestonePending,
                });
                StepState::Pending
            }
            None => {
                let classification = if step.expect.iter().any(|expectation| {
                    matches!(
                        expectation,
                        Expectation::ErrorEnvelope { .. } | Expectation::DataEnvelope
                    )
                }) {
                    DivergenceClass::EnvelopeRender
                } else {
                    DivergenceClass::ConsoleContract
                };
                assembly.scenario_failures.push(format!(
                    "scenario {} on {}: step {} unmet — {observation}",
                    scenario.id,
                    battery.engine,
                    index + 1
                ));
                assembly.extra_divergences.push(Divergence {
                    scenario: scenario.id.clone(),
                    step: index,
                    driver: battery.driver.as_str().to_owned(),
                    engine: battery.engine.clone(),
                    observation: format!(
                        "{} {observation}",
                        if matches!(classification, DivergenceClass::EnvelopeRender) {
                            "envelope render diverged:"
                        } else {
                            "console contract unmet:"
                        }
                    ),
                    classification,
                });
                StepState::Failed
            }
        }
    }
}

fn build_observation(step: &crate::scenario::Step, outcome: &OutputStep) -> String {
    let expected = step
        .expect
        .iter()
        .map(Expectation::describe)
        .collect::<Vec<_>>()
        .join(", ");
    let observed = outcome.observations.join("; ");
    let action = outcome
        .action_error
        .as_ref()
        .map(|error| format!(" (action error: {error})"))
        .unwrap_or_default();
    format!("observed ⟦{observed}⟧ vs expected ⟦{expected}⟧{action}")
}

fn pending_note(scenario: &Scenario) -> Option<String> {
    let pending: Vec<String> = scenario
        .steps
        .iter()
        .enumerate()
        .filter(|(_, step)| step.pending.is_some())
        .filter_map(|(index, step)| {
            Some(format!("step {} → {}", index + 1, step.pending.as_deref()?))
        })
        .collect();
    if pending.is_empty() {
        None
    } else {
        Some(pending.join(", "))
    }
}

fn scenario_of_route(route: &str) -> String {
    format!("a11y (route {route})")
}

/// The snapshot findings repeat per engine snapshot; dedupe by
/// (rule, target, engine) so the report carries one row per finding class.
fn dedupe(findings: &[A11yFinding]) -> Vec<A11yFinding> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for finding in findings {
        let key = (
            finding.rule.clone(),
            finding.target_selector.clone(),
            finding.engine.clone(),
        );
        if seen.insert(key) {
            out.push(finding.clone());
        }
    }
    out
}
