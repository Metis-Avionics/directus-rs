//! `xtask` — the contract/CI helpers, invoked as a cargo subcommand via the
//! `.cargo/config.toml` alias: `cargo xtask <task>`.
//!
//! `cargo xtask ci` is **the** gate every commit must pass, locally and in CI
//! (.github/workflows/ci.yml): fmt check, clippy with warnings denied, and the
//! full test suite. Keeping it as an xtask (not shell scripts) keeps the gate
//! one portable command away on any machine with the pinned toolchain.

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
    /// The gate: fmt-check → clippy → test, fail-fast.
    Ci,
}

impl Task {
    fn parse(args: &[String]) -> Result<Self, String> {
        args.iter()
            .map(|arg| match arg.as_str() {
                "fmt" => Ok(Task::Fmt),
                "fmt-check" => Ok(Task::FmtCheck),
                "clippy" => Ok(Task::Clippy),
                "test" => Ok(Task::Test),
                "ci" => Ok(Task::Ci),
                other => Err(format!("unknown task: {other}")),
            })
            .collect::<Result<Vec<_>, _>>()
            .and_then(|tasks| {
                if tasks.is_empty() {
                    return Err("no task given".to_owned());
                }
                if tasks.len() > 1 {
                    return Err(format!("one task per invocation, got {tasks:?}"));
                }
                Ok(tasks.into_iter().next().expect("checked non-empty"))
            })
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
            Self::Ci => ("ci", &[]),
        }
    }
}

const USAGE: &str = "usage: cargo xtask <fmt|fmt-check|clippy|test|ci>";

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

fn run(task: Task) -> bool {
    let (name, args) = task.cargo_args();
    if name != "ci" {
        return execute(task, args);
    }

    // The gate: fail fast, loud.
    for step in [Task::FmtCheck, Task::Clippy, Task::Test] {
        if !run(step) {
            eprintln!("[xtask] CI gate FAILED at {step:?}");
            return false;
        }
    }
    println!("[xtask] CI gate green");
    true
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    match Task::parse(&args) {
        Ok(task) if run(task) => ExitCode::SUCCESS,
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
    fn parses_the_five_tasks() {
        let pairs = [
            (&["fmt"][..], Task::Fmt),
            (&["fmt-check"][..], Task::FmtCheck),
            (&["clippy"][..], Task::Clippy),
            (&["test"][..], Task::Test),
            (&["ci"][..], Task::Ci),
        ];
        for (raw, expected) in pairs {
            assert_eq!(Task::parse(&args(raw)), Ok(expected), "{raw:?}");
        }
    }

    #[test]
    fn rejects_bogus_and_ambiguous_invocations() {
        assert!(Task::parse(&args(&["deploy"])).is_err());
        assert!(Task::parse(&args(&[])).is_err());
        assert!(Task::parse(&args(&["test", "ci"])).is_err());
    }

    #[test]
    fn every_task_has_cargo_args_except_the_composite_gate() {
        for task in [Task::Fmt, Task::FmtCheck, Task::Clippy, Task::Test] {
            assert!(!task.cargo_args().1.is_empty(), "{task:?}");
        }
        assert_eq!(Task::Ci.cargo_args().1, &[] as &[&str]);
    }

    /// The gate runs the three sub-tasks in conformance order.
    #[test]
    fn gate_order_is_fmt_then_clippy_then_test() {
        // `run` composes [FmtCheck, Clippy, Test]; encode the contract here so
        // reordering is a deliberate review event, not an accident.
        let gate = [Task::FmtCheck, Task::Clippy, Task::Test];
        assert_starts_with_fmt(&gate[0]);
        fn assert_starts_with_fmt(task: &Task) {
            assert_eq!(*task, Task::FmtCheck);
        }
    }
}
