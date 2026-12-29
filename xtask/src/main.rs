//! `xtask` — the contract/CI helpers, invoked as a cargo subcommand via the
//! `.cargo/config.toml` alias: `cargo xtask <task>`.
//!
//! `cargo xtask ci` is **the** gate every commit must pass, locally and in CI
//! (.github/workflows/ci.yml). The gate is declared ONCE (GATE_FULL) and the
//! `--fast` scope is derived from that same declaration, so the hooks and CI
//! cannot drift — see gate_steps().
//!
//! The full scope — the ten-step program gate (CI on push/PR, `pre-push`
//! hook) — runs, in order (fail-fast):
//!
//! 1. `fmt-check` — cargo fmt --all -- --check
//! 2. `clippy` — cargo clippy --workspace --all-targets -- -D warnings
//! 3. `test` — cargo test --workspace
//! 4. `doc` — cargo doc --no-deps --all-features with warnings-as-errors
//!    (RUSTDOCFLAGS), owned by the runner: a broken intra-doc link or a
//!    rustdoc warning fails the gate instead of rotting the published page.
//! 5. `deny` — cargo deny check (dependency health; deny.toml is a live
//!    contract, AGENTS.md §1)
//! 6. `machete` — cargo machete (unused declared dependencies; the DRS-G1
//!    slot, immediately after deny — the peer battery order, mitred's
//!    scripts/ci-battery.sh slot 7)
//! 7. `loom-compile` — cargo check -p directus-xtest --features loom-tests
//!    --all-targets. Compile-only by default: the uniform loom discipline is a
//!    compile gate unless `--loom`.
//! 8. `contract` — cargo test -p directus-xtest --test contract, the
//!    machine-checked rules about the harness itself, read from living.toml
//!    (include_str! / toml, theSix style)
//! 9. `lint-rayon` — the rayon-boundary lint (src/lint_rayon.rs):
//!    `rayon::`/`par_*` inside an `async fn` body outside a spawn_blocking
//!    closure is a loud file:line failure ([contract.rayon_boundary])
//! 10. `policy` — in-process Rust port of the program's
//!     xtask_validate.py living.toml gate (src/policy.rs)
//!
//! The `lint-rayon` slot sits between `contract` and `policy`: a source-rule
//! gate closes the record before the record gate itself runs (policy last,
//! asserting coherence of everything above it).
//!
//! The fast scope — `ci --fast`, the pre-commit lane — is the compilation
//! prefix of the same list: slots 1–2 verbatim (fmt-check, clippy) and slot 3
//! in its compilation-only form (`cargo check --workspace --all-targets` —
//! the build the full `test` slot would then run). This is what makes
//! "hooks mirror CI" structural: both lanes are projections of one
//! declaration, machine-checked against the hook scripts and ci.yml in the
//! tests below.
//!
//! `--loom` extends the full scope to ALSO run the loom model tests (full
//! scheduling enumeration). `soak` is a separate duration-bounded subcommand,
//! default OFF in ci (machine load is shared; see docs/CONFORMANCE.md §6).

mod lint_rayon;
mod policy;

mod tasks;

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
    /// cargo machete — unused declared dependency gate (the DRS-G1 slot,
    /// after deny: the peer-repos' battery order — mitred's script runs
    /// machete directly after deny).
    Machete,
    /// loom compile gate (tests compile under the loom-tests feature).
    LoomCompile,
    /// xtest contract tests: living.toml machine-checked rules.
    Contract,
    /// The rayon-boundary lint (src/lint_rayon.rs): rayon never inside an
    /// async fn body except within a spawn_blocking closure block.
    LintRayon,
    /// living.toml policy gate (port of xtask_validate.py semantics).
    Policy,
    /// The workspace compile gate — the fast scope's third slot: the build
    /// the full `test` slot runs, verified without executing tests.
    Check,
    /// The gate: fmt-check → clippy → test → doc → deny → loom-compile → contract → policy.
    Ci,
    /// Strict rustdoc: warnings are errors, all features — the docs.rs
    /// posture lives here, not in a caller's environment.
    Doc,
    /// Duration-bounded capture+diff drift loop (default OFF in ci).
    Soak,
    /// Boot the throwaway seeded scan target for the security scanners
    /// (.github/workflows/security.yml, scripts/security/run-scans.sh):
    /// directus_api on `127.0.0.1:<port>` against a fixture-seeded sqlite,
    /// bounded hold, cleanup on every exit path.
    ScanTarget,
    /// Render the GitHub Pages static site (README architecture summary,
    /// COMPATIBILITY.md + quirk ledger, Track C M5 checklist progress).
    Pages,
    /// Emit the live attack-surface interchange (mitred.interchange.v1):
    /// open a sqlx pool DIRECTLY against the scan target's seeded sqlite
    /// (crates/schema registry introspection reads a live DB — no api boot),
    /// build the schema + governance snapshot, feed the pure interchange
    /// emitter, write the document. Deterministic; the fixture graduation
    /// test byte-matches the committed golden.
    EmitInterchange,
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
                "machete" if named.is_none() => named = Some(Self::Machete),
                "doc" if named.is_none() => named = Some(Self::Doc),
                "loom-compile" if named.is_none() => named = Some(Self::LoomCompile),
                "contract" if named.is_none() => named = Some(Self::Contract),
                "lint-rayon" if named.is_none() => named = Some(Self::LintRayon),
                "policy" if named.is_none() => named = Some(Self::Policy),
                "check" if named.is_none() => named = Some(Self::Check),
                "ci" if named.is_none() => named = Some(Self::Ci),
                "soak" if named.is_none() => named = Some(Self::Soak),
                "scan-target" if named.is_none() => named = Some(Self::ScanTarget),
                "emit-interchange" if named.is_none() => named = Some(Self::EmitInterchange),
                "pages" if named.is_none() => named = Some(Self::Pages),
                "--loom" => options.loom = true,
                "--fast" => options.fast = true,
                "--keep-alive" => options.keep_alive = true,
                "--secs" => options.secs_pending = true,
                "--port" => options.port_pending = true,
                "--binary" => options.binary_pending = true,
                "--db" => options.db_pending = true,
                "--out" => options.out_pending = true,
                "--out-pages" => options.out_pending_pages = true,
                "--base-url" => options.base_url_pending = true,
                "--generated-by" => options.generated_by_pending = true,
                other => {
                    if options.secs_pending {
                        options.secs = other
                            .parse()
                            .map_err(|_| format!("--secs {other:?} is not a number of seconds"))?;
                        options.secs_pending = false;
                    } else if options.port_pending {
                        options.scan_port = Some(
                            other
                                .parse()
                                .map_err(|_| format!("--port {other:?} is not a port number"))?,
                        );
                        options.port_pending = false;
                    } else if options.binary_pending {
                        if other.starts_with('-') {
                            return Err(format!("--binary expects a path before {other:?}"));
                        }
                        options.scan_binary = Some(other.to_owned());
                        options.binary_pending = false;
                    } else if options.db_pending {
                        if other.starts_with('-') {
                            return Err(format!("--db expects a path before {other:?}"));
                        }
                        options.emit_db = Some(other.to_owned());
                        options.db_pending = false;
                    } else if options.out_pending {
                        if other.starts_with('-') {
                            return Err(format!("--out expects a path before {other:?}"));
                        }
                        options.emit_out = Some(other.to_owned());
                        options.out_pending = false;
                    } else if options.base_url_pending {
                        if other.starts_with('-') {
                            return Err(format!("--base-url expects a url before {other:?}"));
                        }
                        options.emit_base_url = Some(other.to_owned());
                        options.base_url_pending = false;
                    } else if options.generated_by_pending {
                        if other.starts_with('-') {
                            return Err(format!(
                                "--generated-by expects a string before {other:?}"
                            ));
                        }
                        options.emit_generated_by = Some(other.to_owned());
                        options.generated_by_pending = false;
                    } else if options.out_pending_pages {
                        if other.starts_with('-') {
                            return Err(format!("--out-pages expects a path before {other:?}"));
                        }
                        options.pages_out = Some(other.to_owned());
                        options.out_pending_pages = false;
                    } else {
                        return Err(format!("unknown task or flag: {other}"));
                    }
                }
            }
        }
        let task = named.ok_or("no task given")?;
        if options.secs_pending
            || options.port_pending
            || options.binary_pending
            || options.db_pending
            || options.out_pending
            || options.base_url_pending
            || options.generated_by_pending
        {
            return Err(
            "a trailing --secs/--port/--binary/--db/--out/--out-pages/--base-url/--generated-by has no value"
                .to_owned(),
        );
        }
        if options.fast && task != Self::Ci {
            return Err("--fast is a scope of the ci gate (the pre-commit lane)".to_owned());
        }
        if options.fast && options.loom {
            return Err(
                "ci --fast is the compilation prefix; `--loom` belongs to the full \
                 gate: cargo xtask ci --loom"
                    .to_owned(),
            );
        }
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
            Self::Doc => ("doc", &["doc", "--no-deps", "--all-features"]),
            Self::Deny => ("deny", &["deny", "check"]),
            // In-process (the binary is spawned directly by run_machete):
            // `cargo machete` from a child of `cargo run` double-delivers the
            // subcommand name to the third-party subcommand binary (its walk
            // then errors on a nonexistent 'machete' path), so the slot
            // invokes the binary itself — the PRV gates' proven pattern.
            Self::Machete => ("machete", &[]),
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
            // runs in-process; `soak` delegates to the xtest binary;
            // `scan-target` boots + owns the api child (tasks/scan_target.rs);
            // `emit-interchange` opens the pool directly (tasks/emit_interchange.rs).
            Self::Ci => ("ci", &[]),
            Self::LintRayon
            | Self::Policy
            | Self::Soak
            | Self::ScanTarget
            | Self::EmitInterchange
            | Self::Pages => ("", &[]),
            Self::Check => ("check", &["check", "--workspace", "--all-targets"]),
        }
    }
}

/// Flags accepted alongside a task (`ci --fast`, `ci --loom`, `soak --secs N`,
/// `scan-target --secs N --port P --binary PATH`). Not `Copy`: the scan-target
/// value flags carry owned options.
#[derive(Debug, Default, Clone)]
struct Options {
    /// ci: run the compilation prefix (pre-commit lane) instead of the full
    /// ten-step gate.
    fast: bool,
    /// ci: run the loom model tests in addition to the compile gate.
    loom: bool,
    /// soak: reuse a running reference instead of booting a fresh one.
    keep_alive: bool,
    /// soak: wall-clock budget in seconds (xtask default 10). scan-target:
    /// maximum hold window in seconds (default `scan_target::DEFAULT_HOLD_SECS`).
    secs: u64,
    secs_pending: bool,
    /// scan-target: `--port` override (`None` → 8057).
    scan_port: Option<u16>,
    port_pending: bool,
    /// scan-target: `--binary PATH` — launch the prebuilt api binary directly
    /// instead of `cargo run -p directus_api` (CI artifact fast path).
    scan_binary: Option<String>,
    binary_pending: bool,
    /// emit-interchange: `--db PATH` — the sqlite file to open directly
    /// (`None` → `EMIT_INTERCHANGE_DB` env fallback → loud refusal).
    emit_db: Option<String>,
    db_pending: bool,
    /// emit-interchange: `--out PATH` — artifact destination
    /// (`None` → `EMIT_INTERCHANGE_OUT` env → `target/interchange.json`).
    emit_out: Option<String>,
    out_pending: bool,
    /// emit-interchange: `--base-url URL` — loud provenance only
    /// (`None` → `EMIT_INTERCHANGE_BASE_URL` env → the documented target).
    emit_base_url: Option<String>,
    base_url_pending: bool,
    /// pages: `--out PATH` — artifact destination
    /// (`None` → `target/pages-site`).
    pages_out: Option<String>,
    out_pending_pages: bool,
    /// emit-interchange: `--generated-by STR` — the document's run identity
    /// (`None` → the fixture golden's identity, the graduation default).
    emit_generated_by: Option<String>,
    generated_by_pending: bool,
}

const USAGE: &str = "usage: cargo xtask <fmt|fmt-check|check|clippy|test|doc|deny|loom-compile|contract|lint-rayon|policy|pages [--out-pages PATH]|ci [--fast] [--loom]|soak [--secs N] [--keep-alive]|scan-target [--secs N] [--port P] [--binary PATH]|emit-interchange --db PATH [--out PATH] [--base-url URL] [--generated-by STR]>";

impl Options {
    /// The pages artifact destination override (`--out-pages PATH`).
    fn pages_out(&self) -> Option<&str> {
        self.pages_out.as_deref()
    }
}

fn cargo_command() -> Command {
    Command::new(std::env::var_os("CARGO").unwrap_or_else(|| std::ffi::OsString::from("cargo")))
}

/// The doc gate's strictness is the runner's, not the caller's: rustdoc
/// must pass with warnings as errors whatever environment invoked the gate,
/// so no lane (hooks, CI, local) can pass with a weaker flag set.
const DOC_RUSTDOCFLAGS: (&str, &str) = ("RUSTDOCFLAGS", "-D warnings");

/// Run one cargo step; true on success.
fn execute(task: Task, cargo_args: &[&str]) -> bool {
    println!("[xtask] cargo {}", cargo_args.join(" "));
    let mut command = cargo_command();
    if task == Task::Doc {
        let (key, value) = DOC_RUSTDOCFLAGS;
        command.env(key, value);
    }
    match command.args(cargo_args).status() {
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

/// The gate is declared ONCE and both scopes are projections of this
/// declaration — CI, pre-push, and pre-commit cannot drift. Slots run in
/// order (fail-fast); the ten-step order/duty is pinned by
/// `gate_order_is_ten_steps` and the living.toml [contract.xtask] gate.
/// `doc` is slot 4: outside the fast compilation prefix (rustdoc is not the
/// pre-commit lane's build) yet ahead of the slow late slots, so documentation
/// regressions fail fast in the full gate. The `machete` slot (DRS-G1) sits
/// after `deny` — dependency health runs as one block (deny, then
/// unused-dep detection), matching the peer battery order (mitred's
/// `scripts/ci-battery.sh` slot 7). The `lint-rayon` slot sits between
/// `contract` and `policy`: a source-rule gate closes the record before the
/// record gate itself runs (policy last, asserting coherence of everything
/// above it).
const GATE_FULL: [(&str, Task); 10] = [
    ("fmt-check", Task::FmtCheck),
    ("clippy", Task::Clippy),
    ("test", Task::Test),
    ("doc", Task::Doc),
    ("deny", Task::Deny),
    ("machete", Task::Machete),
    ("loom-compile", Task::LoomCompile),
    ("contract", Task::Contract),
    ("lint-rayon", Task::LintRayon),
    ("policy", Task::Policy),
];

/// Gate scope: Full = the ten-step program gate (CI on push/PR + the
/// pre-push hook); Fast = its compilation prefix (the pre-commit hook).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GateScope {
    Full,
    Fast,
}

/// How many of the full gate's leading slots run verbatim in the fast scope
/// (fmt-check, clippy), and how many slots the fast scope runs altogether
/// (…plus the test slot in its compilation-only form).
const FAST_VERBATIM_SLOTS: usize = 2;
const FAST_DEPTH: usize = 3;

/// The compilation-only form of a full-gate slot, when one exists. `cargo
/// test --workspace` must first build every target the fast scope verifies
/// with `cargo check --workspace --all-targets` — one build, two scopes.
fn compilation_substep(task: Task) -> Option<Task> {
    match task {
        Task::Test => Some(Task::Check),
        _ => None,
    }
}

/// The gate steps for a scope, derived from the one declaration:
/// * Full — all ten slots verbatim;
/// * Fast — slots 1–2 verbatim (fmt-check, clippy), slot 3 (`test`) as its
///   compilation substep (`cargo check --workspace --all-targets`), and
///   nothing beyond: the remaining slots verify things the compilation prefix
///   cannot (tests actually run, the docs build, dependency health, loom,
///   contract, the rayon-boundary scan, policy).
fn gate_steps(scope: GateScope) -> Vec<(&'static str, Task)> {
    match scope {
        GateScope::Full => GATE_FULL.into_iter().collect(),
        GateScope::Fast => GATE_FULL
            .iter()
            .take(FAST_DEPTH)
            .enumerate()
            .map(|(slot, (name, task))| {
                if slot < FAST_VERBATIM_SLOTS {
                    (*name, *task)
                } else {
                    let substep = compilation_substep(*task).unwrap_or_else(|| {
                        panic!("fast prefix slot {name} has no compilation substep")
                    });
                    ("compile", substep)
                }
            })
            .collect(),
    }
}

/// The policy step, in-process (loud, exit-fail on violations). Notes —
/// loudly typed but non-fatal findings, e.g. the nonhost path class — are
/// printed on both outcomes: a note is still listed, never swallowed.
fn run_policy() -> bool {
    let record = workspace_root().join("living.toml");
    let report = policy::validate_living_toml(&record);
    if report.is_clean() {
        println!(
            "[xtask] POLICY GATE: PASS — record coherent, statuses loud, evidence resolvable."
        );
        for note in &report.notes {
            println!("[xtask] POLICY NOTE: {note}");
        }
        true
    } else {
        eprintln!("[xtask] POLICY GATE FAILED (living.toml):");
        for failure in &report.failures {
            eprintln!(" - {failure}");
        }
        for note in &report.notes {
            eprintln!(" - note: {note}");
        }
        false
    }
}

/// The rayon-boundary lint, in-process (loud file:line findings; exit-fail
/// on any). PASS messages carry the scan-scope summary so a green run is
/// auditable, not silent.
fn run_lint_rayon() -> bool {
    let root = workspace_root();
    let findings = lint_rayon::scan_workspace(&root);

    if findings.is_empty() {
        println!(
            "[xtask] LINT-RAYON: PASS — no rayon inside async contexts outside \
             spawn_blocking boundaries (crates/*/src + crates/*/benches + xtask/src)."
        );
        return true;
    }

    eprintln!("[xtask] LINT-RAYON FAILED — rayon use inside an async context:");
    for finding in &findings {
        eprintln!("[xtask]   - {}", finding.format());
    }
    eprintln!(
        "[xtask] rule: rayon must ride a spawn_blocking closure (the boundary pattern, \
         crates/xtest/src/loadgen.rs) — see living.toml [contract.rayon_boundary]"
    );
    false
}

/// The machete slot (DRS-G1): run the `cargo-machete` binary directly.
/// Deterministic on every lane: the binary takes no subcommand, so there is
/// no argv forwarding ambiguity from being a child of `cargo run`; `--skip-
/// target-dir` keeps the walk out of the (potentially huge) target tree.
/// Binary absent = loud failure with the install hint, never a silent skip.
fn run_machete() -> bool {
    println!("[xtask] cargo-machete (--skip-target-dir)");
    let status = Command::new("cargo-machete")
        .arg("--skip-target-dir")
        .status();
    match status {
        Ok(status) if status.success() => true,
        Ok(status) => {
            eprintln!(
                "[xtask] machete failed with exit status: {status} — fix the findings above \
                 ([package.metadata.cargo-machete].ignored carries the recorded feature-carrier \
                 classes with reasons)"
            );
            false
        }
        Err(error) => {
            eprintln!(
                "[xtask] could not spawn cargo-machete: {error} — install it: \
                 cargo install cargo-machete --locked (or taiki-e/install-action on CI)"
            );
            false
        }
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
fn run_soak(options: &Options) -> bool {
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

/// Run one task; the process exit verdict. Options are shared by reference —
/// the ci gate re-runs its slots against the same flags.
fn run(task: Task, options: &Options) -> bool {
    let (name, args) = task.cargo_args();
    if name != "ci" {
        return match task {
            Task::Policy => run_policy(),
            Task::LintRayon => run_lint_rayon(),
            Task::Machete => run_machete(),
            Task::Soak => run_soak(options),
            Task::ScanTarget => tasks::scan_target::run(options, &workspace_root()),
            Task::EmitInterchange => tasks::emit_interchange::run(options, &workspace_root()),
            Task::Pages => tasks::pages::run(options.pages_out(), &workspace_root()),
            _ => execute(task, args),
        };
    }

    // The gate: fail fast, loud. Both scopes are projections of the one
    // GATE_FULL declaration (see gate_steps); hooks and CI invoke them by
    // name — the invocation wiring is machine-checked in the tests.
    let scope = if options.fast {
        GateScope::Fast
    } else {
        GateScope::Full
    };
    let steps = gate_steps(scope);
    let lane = match scope {
        GateScope::Full => "full ten-step gate",
        GateScope::Fast => "fast lane — compilation prefix (pre-commit)",
    };
    let names: Vec<&str> = steps.iter().map(|(name, _)| *name).collect();
    println!(
        "[xtask] gate scope: {scope:?} — {lane}: {}",
        names.join(" → ")
    );
    for (name, task) in steps {
        if !run(task, options) {
            eprintln!("[xtask] CI gate ({lane}) FAILED at {name}");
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
        Ok((task, options)) if run(task, &options) => ExitCode::SUCCESS,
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
            (&["check"][..], Task::Check),
            (&["test"][..], Task::Test),
            (&["deny"][..], Task::Deny),
            (&["machete"][..], Task::Machete),
            (&["loom-compile"][..], Task::LoomCompile),
            (&["contract"][..], Task::Contract),
            (&["lint-rayon"][..], Task::LintRayon),
            (&["policy"][..], Task::Policy),
            (&["ci"][..], Task::Ci),
            (&["soak"][..], Task::Soak),
            (&["emit-interchange"][..], Task::EmitInterchange),
            (&["pages"][..], Task::Pages),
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
        assert!(!options.fast);

        let (task, options) = Task::parse(&args(&["ci", "--fast"])).unwrap();
        assert_eq!(task, Task::Ci);
        assert!(options.fast);
        assert!(!options.loom);

        let (task, options) = Task::parse(&args(&["soak", "--secs", "60"])).unwrap();
        assert_eq!(task, Task::Soak);
        assert_eq!(options.secs, 60);
        assert!(!options.loom);
        assert!(!options.fast);
    }

    #[test]
    fn rejects_bogus_and_ambiguous_invocations() {
        assert!(Task::parse(&args(&["deploy"])).is_err());
        assert!(Task::parse(&args(&[])).is_err());
        assert!(Task::parse(&args(&["test", "ci"])).is_err());
        assert!(Task::parse(&args(&["soak", "--secs", "abc"])).is_err());
        // --fast is a scope of the ci gate only, and never with --loom (the
        // loom model run belongs to the full gate).
        assert!(Task::parse(&args(&["fmt", "--fast"])).is_err());
        assert!(Task::parse(&args(&["ci", "--fast", "--loom"])).is_err());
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
            Task::Check,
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
        for task in [
            Task::LintRayon,
            Task::Policy,
            Task::Machete,
            Task::Soak,
            Task::ScanTarget,
            Task::EmitInterchange,
            Task::Pages,
        ] {
            assert_eq!(task.cargo_args().1, &[] as &[&str], "{task:?}");
        }
    }

    /// The gate runs the ten steps in conformance order; reordering is a
    /// deliberate review event, not an accident. Derived from the single
    /// GATE_FULL declaration — the same list CI and pre-push invoke. The
    /// machete slot (DRS-G1) rides slot 6, immediately after deny: peer
    /// battery order (mitred's scripts/ci-battery.sh), dependency health as
    /// one block. The rayon-boundary lint sits between contract and policy: a
    /// source-rule gate closes the record before the record gate itself runs,
    /// and the doc slot rides slot 4, before the slow late slots (module docs).
    #[test]
    fn gate_order_is_ten_steps() {
        let names: Vec<&str> = GATE_FULL.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "fmt-check",
                "clippy",
                "test",
                "doc",
                "deny",
                "machete",
                "loom-compile",
                "contract",
                "lint-rayon",
                "policy"
            ]
        );
        let tasks: Vec<Task> = GATE_FULL.iter().map(|(_, task)| *task).collect();
        assert_eq!(tasks.first().expect("non-empty"), &Task::FmtCheck);
        assert_eq!(tasks[3], Task::Doc, "doc is slot 4, before deny");
        assert_eq!(tasks[4], Task::Deny);
        assert_eq!(
            tasks[5],
            Task::Machete,
            "machete directly after deny (DRS-G1, peer battery order)"
        );
        assert_eq!(
            tasks[8],
            Task::LintRayon,
            "the rayon boundary is a gate, not a lint option"
        );
        assert_eq!(tasks.last().expect("non-empty"), &Task::Policy);
    }

    /// The doc gate's strictness is machine-pinned: the runner owns
    /// RUSTDOCFLAGS="-D warnings", so no lane can weaken it via the environment.
    #[test]
    fn doc_gate_owns_its_strictness() {
        assert_eq!(DOC_RUSTDOCFLAGS.0, "RUSTDOCFLAGS");
        assert_eq!(DOC_RUSTDOCFLAGS.1, "-D warnings");
        assert!(
            GATE_FULL
                .iter()
                .any(|(name, task)| *name == "doc" && *task == Task::Doc)
        );
    }

    /// The fast scope is the compilation prefix of the full gate, derived
    /// from the same declaration: slots 1–2 verbatim, slot 3 in its
    /// compilation-only form (`cargo check --workspace --all-targets` — the
    /// build the full `test` slot runs). This relation is what makes
    /// pre-commit a CI mirror structurally rather than by promise.
    #[test]
    fn fast_scope_is_the_compilation_prefix_of_the_full_gate() {
        let full = gate_steps(GateScope::Full);
        let fast = gate_steps(GateScope::Fast);
        assert_eq!(full.len(), 10, "the full gate is the ten-step gate");
        assert_eq!(fast.len(), FAST_DEPTH, "fast runs only the prefix");
        assert_eq!(
            fast[..FAST_VERBATIM_SLOTS],
            full[..FAST_VERBATIM_SLOTS],
            "fmt-check and clippy run verbatim in both scopes"
        );
        assert_eq!(
            full[FAST_VERBATIM_SLOTS],
            ("test", Task::Test),
            "slot 3 of the full gate is the test slot"
        );
        assert_eq!(
            fast[FAST_VERBATIM_SLOTS],
            ("compile", Task::Check),
            "the fast scope's third slot is the test slot's compilation-only form"
        );
    }

    /// Hooks and CI invoke the declared gates by NAME — never a re-listed
    /// step sequence. The invocations are pinned against the actual hook
    /// scripts, .github/workflows/ci.yml, and the living.toml
    /// [contract.githooks] declaration: one gate, three invocation sites,
    /// zero drifting copies.
    #[test]
    fn hooks_and_ci_invoke_the_declared_gates() {
        let root = workspace_root();
        let read = |relative: &str| -> String {
            std::fs::read_to_string(root.join(relative))
                .unwrap_or_else(|error| panic!("cannot read {relative}: {error}"))
        };
        let pre_commit = read(".githooks/pre-commit");
        let pre_push = read(".githooks/pre-push");
        let ci_yml = read(".github/workflows/ci.yml");
        let living = read("living.toml");

        // The living.toml [contract.githooks] declaration is the record of
        // what each site must invoke.
        let parsed: toml::Table = toml::from_str(&living).expect("living.toml parses as TOML");
        let hooks = parsed
            .get("contract")
            .and_then(|c| c.get("githooks"))
            .and_then(toml::Value::as_table)
            .expect("living.toml declares [contract.githooks]");
        let declared = |field: &str| -> String {
            hooks
                .get(field)
                .and_then(toml::Value::as_str)
                .unwrap_or_else(|| panic!("[contract.githooks].{field} must be a string"))
                .to_owned()
        };
        assert_eq!(declared("pre_commit"), "cargo xtask ci --fast");
        assert_eq!(declared("pre_push"), "cargo xtask ci");
        assert_eq!(declared("ci"), "cargo xtask ci");

        // pre-commit = the fast lane (and never the full gate as its lane).
        assert!(
            pre_commit.contains("cargo xtask ci --fast"),
            "pre-commit must invoke the fast gate verbatim"
        );
        for line in pre_commit.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("cargo xtask ci") {
                assert!(
                    trimmed.contains("--fast"),
                    "pre-commit execution lines must run the fast lane, found: {trimmed:?}"
                );
            }
        }

        // pre-push = the full gate, never the fast scope.
        assert!(
            pre_push.contains("cargo xtask ci"),
            "pre-push must invoke the full gate verbatim"
        );
        assert!(
            !pre_push.contains("--fast"),
            "pre-push runs the FULL ten-step gate; the fast scope is pre-commit's lane"
        );

        // CI = the full gate (same as pre-push; the remote cannot drift).
        assert!(
            ci_yml.contains("cargo xtask ci"),
            "ci.yml must invoke the cargo xtask ci gate"
        );
        assert!(
            !ci_yml.contains("--fast"),
            "CI runs the full gate; the fast scope is never the CI lane"
        );
    }
}
