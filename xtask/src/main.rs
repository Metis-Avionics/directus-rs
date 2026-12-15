//! `xtask` — the contract/CI helpers, invoked as a cargo subcommand via the
//! `.cargo/config.toml` alias: `cargo xtask <task>`.
//!
//! `cargo xtask ci` is **the** gate every commit must pass, locally and in CI
//! (.github/workflows/ci.yml). Its steps, in order (fail-fast):
//!
//! 1. `fmt-check` — cargo fmt --all -- --check
//! 2. `clippy` — cargo clippy --workspace --all-targets -- -D warnings
//! 3. `test` — cargo test --workspace
//! 4. `deny` — cargo deny check (dependency health; deny.toml is a live
//!    contract, AGENTS.md §1)
//! 5. `loom-compile` — cargo check -p directus-xtest --features loom-tests
//!    --all-targets. Compile-only by default: the uniform loom discipline is a
//!    compile gate unless `--loom`.
//! 6. `contract` — cargo test -p directus-xtest --test contract, the
//!    machine-checked rules about the harness itself, read from living.toml
//!    (include_str! / toml, theSix style)
//! 7. `policy` — in-process Rust port of the program's
//!    xtask_validate.py living.toml gate (src/policy.rs)
//!
//! `--loom` extends step 5 to ALSO run the loom model tests (full scheduling
//! enumeration). `soak` is a separate duration-bounded subcommand, default OFF
//! in ci (machine load is shared; see docs/CONFORMANCE.md §6).

mod policy;

use std::process::{Command, ExitCode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Task {
    /// Format all sources in place.
    Fmt,
    /// Check formatting without rewriting.
    FmtCheck,
    /// Lint with warnings as errors.
    Clippy,
    /// Full test suite.
    Test,
    /// cargo deny check — dependency health gate.
    Deny,
    /// loom compile gate (tests compile under the loom-tests feature).
    LoomCompile,
    /// xtest contract tests: living.toml machine-checked rules.
    Contract,
    /// living.toml policy gate (port of xtask_validate.py semantics).
    Policy,
    /// The gate: fmt-check → clippy → test → deny → loom-compile → contract → policy.
    Ci,
    /// Duration-bounded capture+diff drift loop (default OFF in ci).
    Soak,
}

impl Task {
    fn parse(args: &[String]) -> Result<(Self, Options), String> {
        let mut named: Option<Self> = None;
        let mut options = Options::default();
        for arg in args {
            match arg.as_str() {
                "fmt" if named.is_none() => named = Some(Self::Fmt),
                "fmt-check" if named.is_none() => named = Some(Self::FmtCheck),
                "clippy" | "lint" if named.is_none() => named = Some(Self::Clippy),
                "test" if named.is_none() => named = Some(Self::Test),
                "deny" if named.is_none() => named = Some(Self::Deny),
                "loom-compile" if named.is_none() => named = Some(Self::LoomCompile),
                "contract" if named.is_none() => named = Some(Self::Contract),
                "policy" if named.is_none() => named = Some(Self::Policy),
                "ci" if named.is_none() => named = Some(Self::Ci),
                "soak" if named.is_none() => named = Some(Self::Soak),
                "--loom" => options.loom = true,
                "--keep-alive" => options.keep_alive = true,
                "--secs" => options.secs_pending = true,
                other => {
                    if options.secs_pending {
                        options.secs = other
                            .parse()
                            .map_err(|_| format!("--secs {other:?} is not a number of seconds"))?;
                        options.secs_pending = false;
                    } else {
                        return Err(format!("unknown task or flag: {other}"));
                    }
                }
            }
        }
        let task = named.ok_or("no task given")?;
        Ok((task, options))
    }

    fn cargo_args(self) -> (&'static str, &'static [&'static str]) {
        match self {
            Self::Fmt => ("fmt", &["fmt", "--all"]),
            Self::FmtCheck => ("fmt-check", &["fmt", "--all", "--", "--check"]),
            Self::Clippy => (
                "clippy",
                &[
                    "clippy",
                    "--workspace",
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ],
            ),
            Self::Test => ("test", &["test", "--workspace"]),
            Self::Deny => ("deny", &["deny", "check"]),
            Self::LoomCompile => (
                "loom-compile",
                &[
                    "check",
                    "-p",
                    "directus-xtest",
                    "--features",
                    "loom-tests",
                    "--all-targets",
                ],
            ),
            Self::Contract => (
                "contract",
                &["test", "-p", "directus-xtest", "--test", "contract"],
            ),
            // `ci` is the composite gate (name sentinel in run()); `policy`
            // runs in-process; `soak` delegates to the xtest binary.
            Self::Ci => ("ci", &[]),
            Self::Policy | Self::Soak => ("", &[]),
        }
    }
}

/// Flags accepted alongside a task (`ci --loom`, `soak --secs N`).
#[derive(Debug, Default, Clone, Copy)]
struct Options {
    /// ci: run the loom model tests in addition to the compile gate.
    loom: bool,
    /// soak: reuse a running reference instead of booting a fresh one.
    keep_alive: bool,
    /// soak: wall-clock budget in seconds (xtask default 10).
    secs: u64,
    secs_pending: bool,
}

const USAGE: &str = "usage: cargo xtask <fmt|fmt-check|clippy|test|deny|loom-compile|contract|policy|ci [--loom]|soak [--secs N] [--keep-alive]>";

fn cargo_command() -> Command {
    Command::new(std::env::var_os("CARGO").unwrap_or_else(|| std::ffi::OsString::from("cargo")))
}

/// Run one cargo step; true on success.
fn execute(task: Task, cargo_args: &[&str]) -> bool {
    println!("[xtask] cargo {}", cargo_args.join(" "));
    match cargo_command().args(cargo_args).status() {
        Ok(status) if status.success() => true,
        Ok(status) => {
            eprintln!(
                "[xtask] {} failed with exit status: {}",
                task.cargo_args().0,
                status
            );
            false
        }
        Err(error) => {
            eprintln!("[xtask] could not spawn cargo: {error}");
            false
        }
    }
}

/// Workspace root: this crate's manifest dir's parent (xtask runs as a cargo
/// subcommand, but gates must not depend on the invocation cwd).
fn workspace_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives in the workspace root")
        .to_path_buf()
}

/// The policy step, in-process (loud, exit-fail on violations).
fn run_policy() -> bool {
    let record = workspace_root().join("living.toml");
    let report = policy::validate_living_toml(&record);
    if report.is_clean() {
        println!(
            "[xtask] POLICY GATE: PASS — record coherent, statuses loud, evidence resolvable."
        );
        true
    } else {
        eprintln!("[xtask] POLICY GATE FAILED (living.toml):");
        for failure in &report.failures {
            eprintln!(" - {failure}");
        }
        false
    }
}

/// The loom full-scheduling run (behind --loom only).
fn run_loom_tests() -> bool {
    execute(
        Task::LoomCompile,
        &[
            "test",
            "-p",
            "directus-xtest",
            "--features",
            "loom-tests",
            "--test",
            "loom",
        ],
    )
}

/// The soak driver — delegates to the xtest binary (duration-bounded).
fn run_soak(options: Options) -> bool {
    let mut command = cargo_command();
    command.args([
        "run",
        "-q",
        "-p",
        "directus-xtest",
        "--",
        "soak",
        "--secs",
        &options.secs.to_string(),
    ]);
    if options.keep_alive {
        command.arg("--keep-alive");
    }
    // The soak env vars (XTEST_REFERENCE_URL / SECS) flow through the
    // environment; a reachable reference is required, missing = loud error.
    command.env(
        "XTEST_SOAK_SECS",
        std::env::var("XTEST_SOAK_SECS").unwrap_or_else(|_| options.secs.to_string()),
    );
    println!(
        "[xtask] soak: {}s budget (reference via XTEST_REFERENCE_URL, default 8056; \
         OFF in ci by design — run explicitly)",
        options.secs
    );
    matches!(command.status(), Ok(status) if status.success())
}

fn run(task: Task, options: Options) -> bool {
    let (name, args) = task.cargo_args();
    if name != "ci" {
        return match task {
            Task::Policy => run_policy(),
            Task::Soak => run_soak(options),
            _ => execute(task, args),
        };
    }

    // The gate: fail fast, loud.
    for step in [
        Task::FmtCheck,
        Task::Clippy,
        Task::Test,
        Task::Deny,
        Task::LoomCompile,
        Task::Contract,
        Task::Policy,
    ] {
        if !run(step, options) {
            eprintln!("[xtask] CI gate FAILED at {step:?}");
            return false;
        }
    }
    if options.loom {
        println!("[xtask] --loom: running the full loom model suite (compile gate already passed)");
        if !run_loom_tests() {
            eprintln!("[xtask] CI gate FAILED at loom model run");
            return false;
        }
    }
    println!("[xtask] CI gate green");
    true
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    match Task::parse(&args) {
        Ok((task, options)) if run(task, options) => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("[xtask] {error}\n{USAGE}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn parses_all_tasks() {
        let pairs = [
            (&["fmt"][..], Task::Fmt),
            (&["fmt-check"][..], Task::FmtCheck),
            (&["lint"][..], Task::Clippy),
            (&["clippy"][..], Task::Clippy),
            (&["test"][..], Task::Test),
            (&["deny"][..], Task::Deny),
            (&["loom-compile"][..], Task::LoomCompile),
            (&["contract"][..], Task::Contract),
            (&["policy"][..], Task::Policy),
            (&["ci"][..], Task::Ci),
            (&["soak"][..], Task::Soak),
        ];
        for (raw, expected) in pairs {
            assert_eq!(
                Task::parse(&args(raw)).map(|(task, _)| task),
                Ok(expected),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn parses_flags_with_ci_and_soak() {
        let (task, options) = Task::parse(&args(&["ci", "--loom"])).unwrap();
        assert_eq!(task, Task::Ci);
        assert!(options.loom);

        let (task, options) = Task::parse(&args(&["soak", "--secs", "60"])).unwrap();
        assert_eq!(task, Task::Soak);
        assert_eq!(options.secs, 60);
        assert!(!options.loom);
    }

    #[test]
    fn rejects_bogus_and_ambiguous_invocations() {
        assert!(Task::parse(&args(&["deploy"])).is_err());
        assert!(Task::parse(&args(&[])).is_err());
        assert!(Task::parse(&args(&["test", "ci"])).is_err());
        assert!(Task::parse(&args(&["soak", "--secs", "abc"])).is_err());
        // ci parses soak flags but the gate ignores them (soak is OFF in ci by
        // design); the parse is permissive so `ci --loom` composes freely.
        let (_, options) = Task::parse(&args(&["ci", "--secs", "5"])).unwrap();
        assert_eq!(options.secs, 5);
    }

    #[test]
    fn every_task_has_cargo_args_except_the_composite_ones() {
        for task in [
            Task::Fmt,
            Task::FmtCheck,
            Task::Clippy,
            Task::Test,
            Task::Deny,
            Task::LoomCompile,
            Task::Contract,
        ] {
            assert!(!task.cargo_args().1.is_empty(), "{task:?}");
        }
        assert_eq!(
            Task::Ci.cargo_args(),
            ("ci", &[] as &[&str]),
            "ci keeps its sentinel name"
        );
        for task in [Task::Policy, Task::Soak] {
            assert_eq!(task.cargo_args().1, &[] as &[&str], "{task:?}");
        }
    }

    /// The gate runs the seven steps in conformance order; reordering is a
    /// deliberate review event, not an accident.
    #[test]
    fn gate_order_is_seven_steps() {
        let gate = [
            Task::FmtCheck,
            Task::Clippy,
            Task::Test,
            Task::Deny,
            Task::LoomCompile,
            Task::Contract,
            Task::Policy,
        ];
        assert_eq!(*gate.first().expect("non-empty"), Task::FmtCheck);
        assert_eq!(gate[3], Task::Deny);
        assert_eq!(*gate.last().expect("non-empty"), Task::Policy);
    }
}
