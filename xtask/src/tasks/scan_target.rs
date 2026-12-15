//! `cargo xtask scan-target` — the throwaway scan-target bootstrap.
//!
//! Boots the Rust api (`directus_api`) on `127.0.0.1:<port>` (default 8057)
//! against a THROWAWAY seeded sqlite database, so the security scanners
//! (.github/workflows/security.yml, scripts/security/run-scans.sh) have a
//! deterministic, disposable target. Contract details:
//!
//! * The database is seeded via the SAME fixture APIs the conformance
//!   selftest uses — `directus_db::{Db, Sql}` + `execute_in_transaction`
//!   (`crates/api/tests/shadow_selftest.rs::SEED`/`SEED_ROWS` shape) — never
//!   via network mutation: the scans get a target that was never "grown" by
//!   whatever the scanner did in a previous run, and no shared instance is
//!   touched. The seed statements are mirrored from the selftest and pinned
//!   to it by a test ([`tests::seed_statements_mirror_the_selftest_fixture`]).
//! * The admin credential is minted the same way the selftest mints it: a
//!   fork-shaped HS256 session JWT signed with the fixture SECRET (a
//!   committed test constant — NOT a credential) against a seeded
//!   `directus_sessions` row. There is no login route yet (M4 seam —
//!   crates/api/src/state.rs), so the known-fixture-token path is the honest
//!   auth path for the scanners; it is minted per boot (deterministic bytes)
//!   and published in the state file, not hardcoded in any workflow.
//! * The child api process is owned for the task's lifetime; cleanup on exit
//!   is kill-on-drop plus tmpdir removal on ALL paths (boot failure, ping
//!   timeout, bounded hold expiry, unexpected child death).
//! * Everything a CI step needs afterwards is published under `target/`
//!   (gitignored, ephemeral per runner): `scan-target.state.json` (url,
//!   token, paths) and `scan-target.endpoints.json` (the seeded fixture
//!   surface → the scan-endpoint manifest, read from the xtest fixture
//!   registry `crates/xtest/fixtures/*.json`).
//!
//! The hold is BOUNDED by `--secs` (default [`DEFAULT_HOLD_SECS`]; 0 = hold
//! until the api exits on its own) so the server can never outlive the scan
//! it was booted for. Deterministic: same fixture seed ⇒ same bytes, same
//! token, same endpoint manifest, every boot.

use crate::{Options, cargo_command};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ─────────────────────────────────────────────────────────────────────────────
// Constants — the fixture identity (mirrors the selftest; see the mirror test)
// ─────────────────────────────────────────────────────────────────────────────

/// Default target port (the scan rung's port; 8055/8056/8060 are taken by the
/// shared program instances — see living.toml handover notes).
pub const DEFAULT_PORT: u16 = 8057;

/// The fixture SECRET — a committed test constant (shadow_selftest.rs), not a
/// credential. It signs the deterministic scan-session JWT.
pub const FIXTURE_SECRET: &str = "super-secret-test-key-0123456789abc";

const FIXTURE_USER_ID: &str = "user-admin";
const FIXTURE_ROLE_ID: &str = "role-admin";
/// Far-future unix ms for the seeded session row / JWT exp (selftest value).
const FAR_FUTURE_SESSION_MS: i64 = 4102444800000;
const FAR_FUTURE_JWT_EXP_S: i64 = 4102444800;

/// The seeded admin session id this boot mints the token for.
pub const SCAN_SESSION_ID: &str = "scan-target-session-1";

/// Default hold (seconds) — generous; CI scans set their own budget.
pub const DEFAULT_HOLD_SECS: u64 = 1800;

/// Default wait-for-ping budget (seconds).
const PING_TIMEOUT_SECS: u64 = 120;

// ─────────────────────────────────────────────────────────────────────────────
// The fixture seed — byte-identical mirror of the engine fixture shape used
// by crates/api/tests/shadow_selftest.rs (`SEED` + `SEED_ROWS`). The mirror
// test below pins each statement to the selftest text so the two cannot drift
// silently. NOTE: `scan-target` runs ONLY the read slice's tables; the
// aggregate mode-flag (`PARITY_CRASH_REPLICATION`) is left at its default —
// the fork-parity posture is the truth the scanners should see.
// ─────────────────────────────────────────────────────────────────────────────

const SEED: &[&str] = &[
    // bootstrap identity tables (subset the read slice consumes)
    "CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, singleton BOOLEAN DEFAULT 0, accountability VARCHAR(255), sort_field VARCHAR(64), status VARCHAR(100), note TEXT)",
    "CREATE TABLE directus_fields (id INTEGER PRIMARY KEY AUTOINCREMENT, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(64), searchable BOOLEAN DEFAULT 1)",
    "CREATE TABLE directus_relations (id INTEGER PRIMARY KEY AUTOINCREMENT, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64))",
    "CREATE TABLE directus_roles (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), parent VARCHAR(36))",
    "CREATE TABLE directus_users (id VARCHAR(36) PRIMARY KEY, status VARCHAR(255), role VARCHAR(36), token VARCHAR(255))",
    "CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, ip_access TEXT, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0)",
    "CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36))",
    "CREATE TABLE directus_sessions (token VARCHAR(255) PRIMARY KEY, user VARCHAR(36), expires INTEGER, ip VARCHAR(64), user_agent VARCHAR(255), share VARCHAR(36), origin VARCHAR(255), next_token VARCHAR(255), oauth_client VARCHAR(64))",
    "CREATE TABLE directus_permissions (id INTEGER PRIMARY KEY AUTOINCREMENT, policy VARCHAR(36), collection VARCHAR(64), action VARCHAR(10), fields TEXT, permissions TEXT)",
    // fixture user tables (parity-seed.py shape)
    "CREATE TABLE authors (id INTEGER PRIMARY KEY, name VARCHAR(255), country VARCHAR(255))",
    "CREATE TABLE blog_posts (id INTEGER PRIMARY KEY, title VARCHAR(255), views INTEGER, published BOOLEAN DEFAULT 0, author INTEGER)",
    "CREATE TABLE tags (id INTEGER PRIMARY KEY, tag VARCHAR(255))",
    "CREATE TABLE blog_posts_tags (id INTEGER PRIMARY KEY, post INTEGER, tag INTEGER)",
];

const SEED_ROWS: &[&str] = &[
    "INSERT INTO directus_collections (collection) VALUES ('authors'), ('blog_posts'), ('tags'), ('blog_posts_tags')",
    "INSERT INTO directus_relations (many_collection, many_field, one_collection, one_field, junction_field) VALUES ('blog_posts','author','authors',NULL,NULL), ('blog_posts_tags','post','blog_posts',NULL,NULL), ('blog_posts_tags','tag','tags',NULL,NULL)",
    "INSERT INTO directus_roles (id, name) VALUES ('role-admin', 'Administrator')",
    "INSERT INTO directus_users (id, status, role, token) VALUES ('user-admin', 'active', 'role-admin', 'static-admin-token')",
    "INSERT INTO directus_policies (id, admin_access, app_access) VALUES ('policy-admin', 1, 1)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin')",
    "INSERT INTO authors (id, name, country) VALUES (1, 'Ada', 'UK'), (2, 'Grace', 'US'), (3, 'Linus', 'FI'), (4, 'Margaret', 'US')",
    "INSERT INTO blog_posts (id, title, views, published, author) VALUES (1, 'parity alpha', 10, 1, 1), (2, 'parity beta', 20, 1, 2), (3, 'parity gamma', 30, 0, 1), (4, 'parity delta', 40, 1, 3), (5, 'parity epsilon', 50, 0, NULL)",
    "INSERT INTO tags (id, tag) VALUES (1, 'rust'), (2, 'parity'), (3, 'engine')",
    "INSERT INTO blog_posts_tags (post, tag) VALUES (1, 1), (1, 2), (2, 1), (2, 3)",
];

// ─────────────────────────────────────────────────────────────────────────────
// Deterministic configuration
// ─────────────────────────────────────────────────────────────────────────────

/// Fully resolved scan-target configuration (no env reads after this point —
/// the env/argv builders below are pure functions of this struct).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanTargetConfig {
    pub port: u16,
    pub hold_secs: u64,
    /// The api program launched as the direct child of this task. The child
    /// MUST be the binary itself — never `cargo run` (killing the cargo
    /// wrapper does not kill the api child and the cleanup would orphan the
    /// server). With `--binary`, this is the provided path and
    /// [`Self::needs_build`] is false; otherwise it is the workspace build
    /// output and the task builds it via cargo first ("cargo run
    /// -p directus_api" behavior, split into build + spawn so the exit
    /// cleanup owns the real pid).
    pub api_program: String,
    /// True when `api_program` is the cargo build output (build before spawn).
    pub needs_build: bool,
    pub tmpdir: PathBuf,
}

impl ScanTargetConfig {
    /// Loopback socket — the api binds 127.0.0.1 explicitly (never a wildcard).
    pub fn addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn db_path(&self) -> PathBuf {
        self.tmpdir.join("scan-target.db")
    }

    pub fn api_log(&self) -> PathBuf {
        self.tmpdir.join("api.log")
    }
}

/// Resolve the options into a config. The only env-consulting step; the
/// values the arg-building tests exercise (env overrides, argv) stay pure.
pub fn config_from(options: &Options, root: &Path) -> ScanTargetConfig {
    let tmpdir = root
        .join("target")
        .join("scan-target")
        .join(format!("boot-{}", unix_millis(SystemTime::now())));
    let provided = options.scan_binary.as_ref().map(|p| {
        let as_path = Path::new(p);
        let resolved = if as_path.is_absolute() {
            as_path.to_path_buf()
        } else {
            root.join(p)
        };
        resolved.display().to_string()
    });
    let (api_program, needs_build) = match provided {
        Some(path) => (path, false),
        None => (
            root.join("target")
                .join("debug")
                .join("directus_api")
                .display()
                .to_string(),
            true,
        ),
    };
    ScanTargetConfig {
        port: options.scan_port.unwrap_or(DEFAULT_PORT),
        // `--secs N` sets the maximum scan window; the window ends early the
        // moment the api exits. There is no unbounded mode by design — a scan
        // target that outlives its scan is the defect this bound prevents.
        hold_secs: if options.secs == 0 {
            DEFAULT_HOLD_SECS
        } else {
            options.secs
        },
        api_program,
        needs_build,
        tmpdir,
    }
}

fn unix_millis(t: SystemTime) -> u128 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or_default()
}

/// The child's env OVERRIDES — deterministic, exact (unit-tested). The parent
/// environment passes through unchanged; only these keys decide the api's
/// posture. NOTE: `DB_CLIENT=sqlite` is the Rust `Dialect::from_client`
/// spelling (crates/db/src/lib.rs) — the fork's knex runbook says `sqlite3`,
/// but this is the Rust api, not the fork dev server.
pub fn api_child_env(config: &ScanTargetConfig) -> Vec<(String, String)> {
    vec![
        ("HOST".to_owned(), "127.0.0.1".to_owned()),
        ("PORT".to_owned(), config.port.to_string()),
        ("SECRET".to_owned(), FIXTURE_SECRET.to_owned()),
        ("DB_CLIENT".to_owned(), "sqlite".to_owned()),
        (
            "DB_FILENAME".to_owned(),
            config.db_path().display().to_string(),
        ),
    ]
}

/// (program, args) for the api child — the binary itself, no wrapper (the
/// child pid is what the kill-on-exit cleanup owns).
pub fn api_child_args(config: &ScanTargetConfig) -> (String, Vec<String>) {
    let args: Vec<String> = Vec::new();
    (config.api_program.clone(), args)
}

// ─────────────────────────────────────────────────────────────────────────────
// Orchestration
// ─────────────────────────────────────────────────────────────────────────────

/// Kill-on-drop/exit-owner for the spawned api child.
struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.0.kill().is_ok() {
            let _ = self.0.wait(); // reap: the cleanup is complete
            println!("[scan-target] child api stopped (cleanup on exit)");
        }
        // kill Err = the child already exited (and was reaped) — nothing to clean.
    }
}

/// Throwaway tmpdir owner — removal on every drop path (boot failure, ping
/// timeout, bounded hold expiry, early return) so the throwaway is never left
/// behind by the process that created it.
struct TmpDirGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for TmpDirGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        match std::fs::remove_dir_all(&self.path) {
            Ok(()) => println!(
                "[scan-target] throwaway tmpdir removed: {}",
                self.path.display()
            ),
            Err(error) => println!(
                "[scan-target] tmpdir removal already handled ({}): {}",
                self.path.display(),
                error
            ),
        }
    }
}

/// Run the task. Returns the process exit verdict for `main`.
pub fn run(options: &Options, root: &Path) -> bool {
    let config = config_from(options, root);
    println!(
        "[scan-target] booting directus_api on {} (throwaway seeded sqlite; hold {}s)",
        config.base_url(),
        config.hold_secs
    );

    // The tmpdir guard owns removal on EVERY path from here on (boot refusal,
    // ping timeout, early child death, bounded hold expiry).
    std::fs::create_dir_all(&config.tmpdir).unwrap_or_else(|error| {
        panic!(
            "[scan-target] cannot create tmpdir {}: {error}",
            config.tmpdir.display()
        )
    });
    let tmp = TmpDirGuard {
        path: config.tmpdir.clone(),
        armed: true,
    };

    // Seed FIRST (before the api child exists): the DB file must exist and
    // carry the Directus tables before `Db::connect(..., mode=rw)` inside the
    // api will succeed (from_env → Db::connect on a `?mode=rw` sqlite file).
    let token = match seed_and_mint(&config) {
        Ok(token) => token,
        Err(error) => {
            eprintln!("[scan-target] seed failed: {error}");
            return false;
        }
    };

    write_endpoints_manifest(root);

    // PORT OWNERSHIP pre-flight: the target this task owns must not already be
    // served by another process (a leftover instance or — worse — someone
    // else's). A ping before boot means the scanners cannot know WHICH server
    // they are hitting, and wrong-target findings are worse than no scan.
    if http_ping(config.addr()) {
        eprintln!(
            "[scan-target] REFUSING AMBIGUOUS BOOT: {} already serves /server/ping \
             (pid unknown). Another instance (leftover of this task, or a foreign \
             process — e.g. a dev instance squatting the port) answers there. \
             Free the port or pass --port; scan-target only ever scans the \
             instance it booted itself.",
            config.base_url()
        );
        return false;
    }

    let (program, args) = api_child_args(&config);
    if config.needs_build {
        println!("[scan-target] building the api child binary (cargo build -q -p directus_api)");
        let build = cargo_command()
            .args(["build", "-q", "-p", "directus_api"])
            .status();
        match build {
            Ok(status) if status.success() => (),
            Ok(status) => {
                eprintln!(
                    "[scan-target] cargo build -p directus_api failed with {status}; cannot boot"
                );
                return false;
            }
            Err(error) => {
                eprintln!("[scan-target] could not spawn cargo build: {error}");
                return false;
            }
        }
    } else {
        println!("[scan-target] using prebuilt api binary: {program}");
    }
    if !Path::new(&program).exists() {
        eprintln!("[scan-target] api child binary does not exist: {program}");
        return false;
    }
    let log = std::fs::File::create(config.api_log()).unwrap_or_else(|error| {
        panic!(
            "[scan-target] cannot create api log {}: {error}",
            config.api_log().display()
        )
    });
    let log_err = log
        .try_clone()
        .expect("[scan-target] api log fd duplication failed");

    println!("[scan-target] spawning api: {program} {}", args.join(" "));
    // STATE VISIBILITY RACE CLOSURE: the state file is written BEFORE the child
    // can possibly bind the port. The first runner-vs-local failure taught this
    // the hard way — write_state_file after the boot-ping (the 0.6-era order)
    // let an external /server/ping succeed while the state file was not yet
    // visible, and the CI asserts raced it nondeterministically. Post-seed, all
    // state fields (url/token/db/log/program) are final. (tetanus R7: expect
    // with named invariant — the write itself panics loudly on failure).
    write_state_file(root, &config, token, &program, &args);
    let child = Command::new(&program)
        .args(&args)
        .envs(api_child_env(&config))
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .spawn()
        .unwrap_or_else(|error| panic!("[scan-target] cannot spawn api child {program}: {error}"));

    let mut child = ChildGuard(child);

    if !wait_for_pong(&config) {
        eprintln!(
            "[scan-target] no /server/ping within {PING_TIMEOUT_SECS}s — log tail:\n{}",
            log_tail(&config, 40)
        );
        drop(child);
        drop(tmp);
        return false;
    }

    // The scan window: hold until the bound expires or the api exits. A child
    // that dies DURING the window is a loud failure, never a clean exit —
    // the scanners would scan a target that no longer serves.
    // (state file was already published pre-spawn — see the race-closure note
    // above; no post-ping write remains.)
    let child_stayed = hold_until(&config, &mut child);
    if !child_stayed {
        eprintln!(
            "[scan-target] FAIL: the api child exited during the scan window \
             (status above) — refusing to report a healthy scan window; log tail:\n{}",
            log_tail(&config, 40)
        );
        drop(child);
        drop(tmp);
        return false;
    }

    println!("[scan-target] scan window over — cleaning up");
    drop(child);
    drop(tmp);
    true
}

/// Seed the throwaway sqlite via the fixture APIs and mint the admin JWT.
fn seed_and_mint(config: &ScanTargetConfig) -> Result<String, String> {
    // `?mode=rw` refuses to create files — create the empty sqlite file first
    // (the same reason the selftest's `sqlite::memory:` works while a file
    // backend needs an existing path).
    std::fs::File::create(config.db_path()).map_err(|error| {
        format!(
            "cannot create db file {}: {error}",
            config.db_path().display()
        )
    })?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("tokio runtime for seeding: {error}"))?;

    runtime.block_on(async move {
        let db = directus_db::Db::connect(
            directus_db::Dialect::Sqlite,
            &format!("sqlite:{}?mode=rw", config.db_path().display()),
        )
        .await
        .map_err(|error| format!("db connect: {error}"))?;

        // Same fixture APIs the selftest uses: raw statements in one
        // transaction — the throwaway DB is seeded, never network-mutated.
        let statements: Vec<directus_db::Sql> = SEED
            .iter()
            .chain(SEED_ROWS.iter())
            .map(|statement| directus_db::Sql::raw(*statement))
            .collect();
        db.execute_in_transaction(&statements)
            .await
            .map_err(|error| format!("seed transaction: {error}"))?;

        let session_row =
            format!("INSERT INTO directus_sessions (token, user, expires) VALUES ('{SCAN_SESSION_ID}', '{FIXTURE_USER_ID}', {FAR_FUTURE_SESSION_MS})");
        db.execute_in_transaction(&[directus_db::Sql::raw(&session_row)])
            .await
            .map_err(|error| format!("session row: {error}"))?;

        // Fork-shaped JWT — identical minting path to the selftest fixture
        // (crates/auth::sign_access_jwt). Key order matters for wire parity,
        // so build the map in the same order the selftest does.
        let mut claims = serde_json::Map::new();
        claims.insert("id".to_owned(), serde_json::json!(FIXTURE_USER_ID));
        claims.insert("role".to_owned(), serde_json::json!(FIXTURE_ROLE_ID));
        claims.insert("app_access".to_owned(), serde_json::json!(true));
        claims.insert("admin_access".to_owned(), serde_json::json!(true));
        claims.insert("iss".to_owned(), serde_json::json!("directus"));
        claims.insert("session".to_owned(), serde_json::json!(SCAN_SESSION_ID));
        claims.insert("exp".to_owned(), serde_json::json!(FAR_FUTURE_JWT_EXP_S));
        let token = directus_auth::jwt::sign_access_jwt(&claims, FIXTURE_SECRET);

        Ok(token)
    })
}

/// Raw HTTP GET /server/ping over a std TcpStream — no new dependency for the
/// wait loop (the api answers the literal `pong` body).
fn http_ping(addr: SocketAddr) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else {
        return false;
    };
    let request = format!("GET /server/ping HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).ok();
    let text = String::from_utf8_lossy(&buf);
    text.contains("200") && text.contains("pong")
}

fn wait_for_pong(config: &ScanTargetConfig) -> bool {
    let deadline = Instant::now() + Duration::from_secs(PING_TIMEOUT_SECS);
    loop {
        if http_ping(config.addr()) {
            println!("[scan-target] /server/ping answered — target ready");
            return true;
        }
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The scan window. Returns true when the child was alive the whole window
/// (or the window is unbounded and the child just exited cleanly); false when
/// the child exited EARLY (status logged) — a dead target mid-scan is a
/// failure of the boot promise, never a clean exit.
fn hold_until(config: &ScanTargetConfig, child: &mut ChildGuard) -> bool {
    let started = Instant::now();
    let budget = if config.hold_secs == 0 {
        None // 0 = hold until the api exits on its own
    } else {
        Some(Duration::from_secs(config.hold_secs))
    };
    loop {
        if let Ok(Some(status)) = child.0.try_wait() {
            println!("[scan-target] api child exited with status {status} (early)");
            return status.success();
        }
        // `if let` collapse is deliberate-when-clean? No: keep clippy satisfied.
        if let Some(budget) = budget
            && started.elapsed() >= budget
        {
            return true;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn log_tail(config: &ScanTargetConfig, lines: usize) -> String {
    let Ok(content) = std::fs::read_to_string(config.api_log()) else {
        return "<api log unreadable>".to_owned();
    };
    let all: Vec<&str> = content.lines().collect();
    let start = all.len().saturating_sub(lines);
    all[start..].join("\n")
}

// ─────────────────────────────────────────────────────────────────────────────
// Published artifacts (target/ — gitignored, survives for the CI scan steps)
// ─────────────────────────────────────────────────────────────────────────────

pub fn state_path(root: &Path) -> PathBuf {
    root.join("target").join("scan-target.state.json")
}

pub fn endpoints_path(root: &Path) -> PathBuf {
    root.join("target").join("scan-target.endpoints.json")
}

fn write_state_file(
    root: &Path,
    config: &ScanTargetConfig,
    token: String,
    program: &str,
    args: &[String],
) {
    let state = serde_json::json!({
        "schema": "directus-rs.scan-target/v1",
        "url": config.base_url(),
        "addr": format!("127.0.0.1:{}", config.port),
        "port": config.port,
        "token": token,
        "endpoints_file": endpoints_path(root),
        "db_path": config.db_path(),
        "api_log": config.api_log(),
        "hold_secs": config.hold_secs,
        "program": program,
        "program_args": args,
        "started_epoch_ms": unix_millis(SystemTime::now()),
        "fixture_secret_committed": true,
    });
    let path = state_path(root);
    let rendered = serde_json::to_string_pretty(&state).expect("state json serializes");
    std::fs::write(&path, rendered + "\n")
        .unwrap_or_else(|error| panic!("[scan-target] cannot write state {path:?}: {error}"));

    // The banner CI steps grep for — the target URL is printed exactly once,
    // loudly, plus the state/token pointers.
    println!("[scan-target] url: {}", config.base_url());
    println!(
        "[scan-target] state: {} (url/token/endpoints/paths)",
        path.display()
    );
    println!(
        "[scan-target] fixture token minted for session {SCAN_SESSION_ID:?} — known-fixture-token \
         auth path (no login route yet, M4 seam); NOT a credential holder in any workflow file"
    );
}

/// The seeded fixture surface as a scan-endpoint manifest — read from the
/// xtest fixture registry (`crates/xtest/fixtures/*.json`, the persisted
/// request grammar) so every scanner's endpoint list is derived, never
/// hand-typed.
fn write_endpoints_manifest(root: &Path) {
    let manifest = build_endpoints_manifest(root);
    let path = endpoints_path(root);
    let rendered = serde_json::to_string_pretty(&manifest).expect("endpoints manifest serializes");
    std::fs::write(&path, rendered + "\n")
        .unwrap_or_else(|error| panic!("[scan-target] cannot write endpoints {path:?}: {error}"));
    println!(
        "[scan-target] endpoint manifest: {} ({} endpoints, from crates/xtest/fixtures)",
        path.display(),
        manifest["endpoints"].as_array().map(Vec::len).unwrap_or(0)
    );
}

/// Read the fixture registry and build the manifest. Public for the unit
/// tests (pure disk read, no network).
pub fn build_endpoints_manifest(root: &Path) -> serde_json::Value {
    let fixtures_dir = root.join("crates").join("xtest").join("fixtures");
    let mut endpoints: Vec<serde_json::Value> = Vec::new();

    let mut entries: Vec<PathBuf> = std::fs::read_dir(&fixtures_dir)
        .map(|read| {
            read.filter_map(|entry| entry.ok().map(|e| e.path()))
                .collect()
        })
        .unwrap_or_default();
    entries.sort();

    for entry in &entries {
        if entry.extension().is_none_or(|ext| ext != "json") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(entry) else {
            continue;
        };
        let Ok(fixture) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        endpoints.push(serde_json::json!({
            "id": fixture.get("id").cloned().unwrap_or_default(),
            "surface": fixture.get("surface").cloned().unwrap_or_default(),
            "method": fixture.get("method").cloned().unwrap_or_default(),
            "path": fixture.get("path").cloned().unwrap_or_default(),
            "query": fixture.get("query").cloned().unwrap_or_default(),
            "body": fixture.get("body").cloned(),
            "auth": fixture.get("auth").cloned().unwrap_or_default(),
            "expect": fixture.get("expect").cloned(),
            "fixture_file": entry.strip_prefix(root).map(|p| p.display().to_string()).unwrap_or_default(),
        }));
    }

    serde_json::json!({
        "schema": "directus-rs.scan-endpoints/v1",
        "source": "crates/xtest/fixtures (the persisted request grammar / fixture registry)",
        "auth_note": "auth=admin fixtures need the scan-target state token (Authorization: Bearer); auth=anonymous are unauthenticated vectors",
        "endpoints": endpoints,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests — task parse, deterministic arg building, seed mirror pin. No network
// in tests: all unit-tested functions are pure (env/argv/json builders) or
// read repo files; `run` itself (spawns a server) is not unit-tested.
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Task, workspace_root};

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn parses_the_scan_target_task() {
        let (task, options) = Task::parse(&args(&["scan-target"])).unwrap();
        assert_eq!(task, Task::ScanTarget);
        assert_eq!(options.scan_port, None);
        assert_eq!(options.scan_binary, None);
    }

    #[test]
    fn parses_all_task_flags_together_with_ci_and_soak() {
        let (_, options) = Task::parse(&args(&["soak", "--secs", "60"])).unwrap();
        assert_eq!(options.secs, 60);
        let (_, options) = Task::parse(&args(&["ci", "--loom"])).unwrap();
        assert!(options.loom);
    }

    #[test]
    fn parses_scan_target_value_flags() {
        let (task, options) =
            Task::parse(&args(&["scan-target", "--secs", "20", "--port", "9123"])).unwrap();
        assert_eq!(task, Task::ScanTarget);
        assert_eq!(options.secs, 20);
        assert_eq!(options.scan_port, Some(9123));

        let (task, options) = Task::parse(&args(&[
            "scan-target",
            "--binary",
            "target/debug/directus_api",
            "--port",
            "8057",
        ]))
        .unwrap();
        assert_eq!(task, Task::ScanTarget);
        assert_eq!(
            options.scan_binary.as_deref(),
            Some("target/debug/directus_api")
        );
        assert_eq!(options.scan_port, Some(8057));
    }

    #[test]
    fn rejects_bogus_scan_target_invocations() {
        assert!(Task::parse(&args(&["scan-target", "--port"])).is_err());
        assert!(Task::parse(&args(&["scan-target", "--port", "x"])).is_err());
        assert!(Task::parse(&args(&["scan-target", "--binary"])).is_err());
        assert!(Task::parse(&args(&["scan-target", "extra-positional"])).is_err());
    }

    fn fixture_config() -> ScanTargetConfig {
        ScanTargetConfig {
            port: 8057,
            hold_secs: 60,
            api_program: "/tmp/directus-scan-target-8057-boot-0/api".to_owned(),
            needs_build: false,
            tmpdir: PathBuf::from("/tmp/directus-scan-target-8057-boot-0"),
        }
    }

    #[test]
    fn api_child_env_overrides_are_deterministic() {
        let config = fixture_config();
        assert_eq!(
            api_child_env(&config),
            vec![
                ("HOST".to_owned(), "127.0.0.1".to_owned()),
                ("PORT".to_owned(), "8057".to_owned()),
                ("SECRET".to_owned(), FIXTURE_SECRET.to_owned()),
                ("DB_CLIENT".to_owned(), "sqlite".to_owned()),
                (
                    "DB_FILENAME".to_owned(),
                    "/tmp/directus-scan-target-8057-boot-0/scan-target.db".to_owned()
                ),
            ]
        );
        // port override flows deterministically into PORT (and only PORT).
        let mut config = fixture_config();
        config.port = 9099;
        assert!(api_child_env(&config).contains(&("PORT".to_owned(), "9099".to_owned())));
    }

    #[test]
    fn api_child_args_are_deterministic() {
        // The child is the BINARY itself in both modes (never `cargo run` —
        // killing the cargo wrapper would orphan the api; the cleanup owns the
        // real pid).
        let config = fixture_config();
        let (program, args) = api_child_args(&config);
        assert_eq!(program, "/tmp/directus-scan-target-8057-boot-0/api");
        assert!(args.is_empty());
    }

    #[test]
    fn config_resolves_the_api_program_and_build_need() {
        let root = Path::new("/repo");
        // Default: the cargo build output, and the task builds it itself.
        let config = config_from(&Options::default(), root);
        assert_eq!(config.api_program, "/repo/target/debug/directus_api");
        assert!(config.needs_build);

        // --binary: the provided path wins and nothing is rebuilt.
        let options = Options {
            scan_binary: Some("target/release/directus_api".to_owned()),
            ..Default::default()
        };
        let config = config_from(&options, root);
        assert_eq!(config.api_program, "/repo/target/release/directus_api");
        assert!(!config.needs_build);

        let options = Options {
            scan_binary: Some("/artifact/directus_api".to_owned()),
            ..Default::default()
        };
        let config = config_from(&options, root);
        assert_eq!(config.api_program, "/artifact/directus_api");
        assert!(!config.needs_build);
    }

    /// The seed mirror is machine-checked against the selftest text: every
    /// statement `scan-target` writes must appear verbatim in
    /// crates/api/tests/shadow_selftest.rs, and the fixture identity consts
    /// must be the same strings. If the selftest shape changes, the mirror
    /// must be re-declared loudly.
    #[test]
    fn seed_statements_mirror_the_selftest_fixture() {
        let selftest =
            std::fs::read_to_string(workspace_root().join("crates/api/tests/shadow_selftest.rs"))
                .expect("selftest file must exist for the mirror test");

        for statement in SEED.iter().chain(SEED_ROWS.iter()) {
            assert!(
                selftest.contains(statement),
                "seed statement is NOT in the selftest fixture — re-mirror from \
                 crates/api/tests/shadow_selftest.rs:\n{statement}"
            );
        }
        assert!(selftest.contains(FIXTURE_SECRET), "fixture SECRET drifted");
        assert!(selftest.contains(FIXTURE_USER_ID), "fixture user drifted");
        assert!(selftest.contains(FIXTURE_ROLE_ID), "fixture role drifted");
        assert!(
            selftest.contains(&FAR_FUTURE_SESSION_MS.to_string()),
            "session expiry value drifted"
        );
    }

    #[test]
    fn endpoint_manifest_lists_every_fixture_and_nothing_else() {
        let root = workspace_root();
        let manifest = build_endpoints_manifest(&root);
        let endpoints = manifest["endpoints"].as_array().expect("endpoints array");

        let mut stems: Vec<String> = std::fs::read_dir(root.join("crates/xtest/fixtures"))
            .expect("fixture registry dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
            .map(|path| {
                path.file_stem()
                    .expect("stem")
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        stems.sort();

        let ids: Vec<String> = endpoints
            .iter()
            .map(|item| item["id"].as_str().expect("id").to_owned())
            .collect();

        assert_eq!(ids, stems, "manifest must cover the registry exactly");
        for item in endpoints {
            let method = item["method"].as_str().expect("method");
            assert!(
                method == "GET" || method == "POST",
                "fixture method {method:?} outside the matrix methods"
            );
            let path = item["path"].as_str().expect("path");
            assert!(path.starts_with('/'), "fixture path must be absolute");
        }
    }

    #[test]
    fn published_paths_are_deterministic_under_target() {
        let root = Path::new("/repo");
        assert_eq!(
            state_path(root),
            PathBuf::from("/repo/target/scan-target.state.json")
        );
        assert_eq!(
            endpoints_path(root),
            PathBuf::from("/repo/target/scan-target.endpoints.json")
        );
        let config = fixture_config();
        assert_eq!(config.base_url(), "http://127.0.0.1:8057");
        assert_eq!(
            config.db_path(),
            PathBuf::from("/tmp/directus-scan-target-8057-boot-0/scan-target.db")
        );
        assert_eq!(
            config.api_log(),
            PathBuf::from("/tmp/directus-scan-target-8057-boot-0/api.log")
        );
    }

    #[test]
    fn config_from_defaults_are_the_documented_scan_posture() {
        let options = Options::default();
        let config = config_from(&options, Path::new("/repo"));
        assert_eq!(config.port, DEFAULT_PORT, "default port must be 8057");
        assert_eq!(config.hold_secs, DEFAULT_HOLD_SECS);
        assert_eq!(config.api_program, "/repo/target/debug/directus_api");
        assert!(config.needs_build, "default builds via cargo first");
        assert!(
            config
                .tmpdir
                .starts_with(PathBuf::from("/repo/target/scan-target")),
            "tmpdir lives under target/ (gitignored)"
        );

        let (_, options) = Task::parse(&args(&["scan-target", "--secs", "30"])).expect("parses");
        let config = config_from(&options, Path::new("/repo"));
        assert_eq!(config.hold_secs, 30, "--secs sets the explicit window");
    }
}
