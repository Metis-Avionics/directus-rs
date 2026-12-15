//! `web-e2e` — the Track C e2e entry point.
//!
//! * `--check` — the schema gate (WIRE THIS TODAY): validate every scenario
//!   file (schema + record codes + a11y contract cross-checks), print the
//!   report, exit 1 on findings. Typed errors only; scenario content can
//!   never panic this process.
//! * `--run` — the live runner: a typed refusal until M2 wires the dual
//!   drivers (no fake passes).
//! * no args — print usage.

use std::path::PathBuf;
use std::process::ExitCode;

use directus_web_e2e::check::{check, load_scenarios};
use directus_web_e2e::divergence::DivergenceReport;
use directus_web_e2e::driver::{dual_driver_set, stub_refusal_divergence};

/// The repo root default: three levels up from this crate's manifest dir
/// (`tests/web/e2e` → repo root).
fn default_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .components()
        .collect()
}

const USAGE: &str = "web-e2e — Track C web e2e harness (runner-agnostic schema gate)

USAGE:
  web-e2e --check [--root <repo-root>]
      validate every scenario file in tests/web/scenarios (schema, record
      codes, a11y contract); exit 1 on findings, 0 green.
  web-e2e --run [--root <repo-root>] [--scenarios-dir <dir>]
      live dual-driver run — a typed refusal in this scaffold (M2 wires the
      drivers); exit 3.
  web-e2e (no args)
      print this usage.";

fn main() -> ExitCode {
    run(std::env::args().skip(1).collect())
}

/// Argument handling is total: unknown args and bad values are usage errors
/// printed to stdout; the process never panics.
fn run(args: Vec<String>) -> ExitCode {
    let mut mode = Mode::Usage;
    let mut root = default_root();
    let mut scenarios_dir: Option<PathBuf> = None;

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--check" => mode = Mode::Check,
            "--run" => mode = Mode::Run,
            "--root" => match iter.next() {
                Some(value) => root = PathBuf::from(value),
                None => {
                    return usage("--root requires a value");
                }
            },
            "--scenarios-dir" => match iter.next() {
                Some(value) => scenarios_dir = Some(PathBuf::from(value)),
                None => {
                    return usage("--scenarios-dir requires a value");
                }
            },
            other => {
                return usage(&format!("unknown argument: {other:?}"));
            }
        }
    }

    match mode {
        Mode::Usage => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Mode::Check => run_check(&root),
        Mode::Run => run_stubbed(scenarios_dir.as_deref()),
    }
}

enum Mode {
    Usage,
    Check,
    Run,
}

fn usage(message: &str) -> ExitCode {
    println!("{USAGE}");
    println!();
    println!("error: {message}");
    ExitCode::from(2)
}

/// The wired mode of this scaffold: the schema gate.
fn run_check(root: &std::path::Path) -> ExitCode {
    match check(root) {
        Ok(report) => {
            print!("{}", report.render());
            if report.is_green() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(error) => {
            println!("check infrastructure failed (not a scenario finding): {error}");
            ExitCode::from(1)
        }
    }
}

/// The live runner — a loud, typed refusal in this scaffold, and the
/// divergence matrix rows that represent the refusals (the M2 wave replaces
/// the stubs' `NotWired` with real per-step outcomes; the report plumbing
/// already exists).
fn run_stubbed(scenarios_dir: Option<&std::path::Path>) -> ExitCode {
    let root = default_root();
    let dir = scenarios_dir.map_or_else(|| root.join("tests/web/scenarios"), PathBuf::from);
    let report = load_scenarios(&dir);

    let mut matrix = DivergenceReport::default();
    if report.skipped.is_empty() {
        let drivers = dual_driver_set();
        for scenario in &report.scenarios {
            for driver in &drivers {
                // A stub run refuses; the refusal is itself recorded as an
                // engine-compat row until the M2 wiring replaces it.
                let error = match driver.run(scenario) {
                    Ok(_) => continue,
                    Err(error) => error,
                };
                matrix.push(stub_refusal_divergence(&scenario.id, &driver.id(), &error));
            }
        }
        print!("{}", matrix.render_matrix());
    }
    println!(
        "run: NOT WIRED — the dual drivers (Ladybird primary, Playwright chromium+webkit backstop) are typed stubs until M2."
    );
    for error in &report.skipped {
        println!("  SKIPPED: {error}");
    }
    ExitCode::from(3)
}
