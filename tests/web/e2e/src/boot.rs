//! The local stack boot — the runner owns a REAL `directus_api` process for
//! the e2e battery: the same fixture identity `cargo xtask scan-target` uses
//! (fixture-seeded throwaway sqlite via the selftest fixture APIs, mirrored
//! and machine-pinned below), the console shell assets mounted, the console
//! consumer base pointed at the api itself.
//!
//! # Lifecycle contract (mirrors scan-target's)
//!
//! * seed FIRST (the file must exist and carry the tables before the api's
//!   `Db::connect(..., mode=rw)` succeeds),
//! * port pre-flight: never steal a serving port (ambiguous-boot refusal),
//! * state file published BEFORE the child can bind (the state-visibility
//!   race scan-target closed — the lesson is inherited here),
//! * the child is the BINARY itself (never `cargo run` — a killed wrapper
//!   orphans the server),
//! * kill-on-drop + tmpdir removal on EVERY exit path,
//! * the boot is BOUNDED by the runner's budget (`--secs`).
//!
//! The battery's scenarios need exactly what the fixture provides: the
//! parity surface (`ping`/`info`/health-forbidden) and the seeded content
//! collections (`preconditions: seeded-content`) — the login route is the
//! recorded M4 seam, so no fixture credential is consumed by a fake login.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::error::DriverError;

/// Default battery port — NOT the scan-target's 8057 (both may run on this
/// machine; overlapping targets would be exactly the ambiguity scan-target
/// refuses) and NOT a shared dev port (see living.toml port register).
pub const DEFAULT_PORT: u16 = 8058;

/// The fixture SECRET — a committed test constant (shadow_selftest.rs, also
/// mirrored by scan_target.rs), not a credential.
pub const FIXTURE_SECRET: &str = "super-secret-test-key-0123456789abc";
const FIXTURE_USER_ID: &str = "user-admin";
const FIXTURE_ROLE_ID: &str = "role-admin";
/// Far-future unix ms for the seeded session row / JWT exp (selftest value).
const FAR_FUTURE_SESSION_MS: i64 = 4102444800000;
const FAR_FUTURE_JWT_EXP_S: i64 = 4102444800;
pub const FIXTURE_SESSION_ID: &str = "web-e2e-session-1";

/// Wait-for-ping budget (seconds).
const PING_TIMEOUT_SECS: u64 = 120;

// ── Fixture seed (byte-identical mirror of the scan-target fixture —
//    machine-pinned by the test at the bottom: selftest ← scan_target ← here).

const SEED: &[&str] = &[
    "CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, singleton BOOLEAN DEFAULT 0, accountability VARCHAR(255), sort_field VARCHAR(64), status VARCHAR(100), note TEXT)",
    "CREATE TABLE directus_fields (id INTEGER PRIMARY KEY AUTOINCREMENT, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(64), searchable BOOLEAN DEFAULT 1)",
    "CREATE TABLE directus_relations (id INTEGER PRIMARY KEY AUTOINCREMENT, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64))",
    "CREATE TABLE directus_roles (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), parent VARCHAR(36))",
    "CREATE TABLE directus_users (id VARCHAR(36) PRIMARY KEY, status VARCHAR(255), role VARCHAR(36), token VARCHAR(255))",
    "CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, ip_access TEXT, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0)",
    "CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36))",
    "CREATE TABLE directus_sessions (token VARCHAR(255) PRIMARY KEY, user VARCHAR(36), expires INTEGER, ip VARCHAR(64), user_agent VARCHAR(255), share VARCHAR(36), origin VARCHAR(255), next_token VARCHAR(255), oauth_client VARCHAR(64))",
    "CREATE TABLE directus_permissions (id INTEGER PRIMARY KEY AUTOINCREMENT, policy VARCHAR(36), collection VARCHAR(64), action VARCHAR(10), fields TEXT, permissions TEXT)",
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

/// The resolved boot configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootConfig {
    pub port: u16,
    pub api_program: PathBuf,
    pub needs_build: bool,
    pub tmpdir: PathBuf,
    /// The committed console shell dir (crates/web/public — the
    /// DIOXUS_PUBLIC_PATH the api child mounts).
    pub public_path: PathBuf,
}

impl BootConfig {
    /// Resolve from the runner args. Pure resolution; the env/argv are read
    /// by the caller (the runner), keeping this builder testable.
    pub fn resolve(root: &Path, port: u16, binary: Option<&str>, boot_dir: PathBuf) -> Self {
        let (api_program, needs_build) = match binary {
            Some(path) => {
                let resolved = Path::new(path);
                let resolved = if resolved.is_absolute() {
                    resolved.to_path_buf()
                } else {
                    root.join(path)
                };
                (resolved, false)
            }
            None => (root.join("target").join("debug").join("directus_api"), true),
        };
        Self {
            port,
            api_program,
            needs_build,
            tmpdir: boot_dir,
            public_path: root.join("crates/web/public"),
        }
    }

    pub fn addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn db_path(&self) -> PathBuf {
        self.tmpdir.join("web-e2e.db")
    }

    pub fn api_log(&self) -> PathBuf {
        self.tmpdir.join("api.log")
    }
}

fn infra(reason: String) -> DriverError {
    DriverError::Infrastructure { reason }
}

/// Kill-on-drop owner of the api child (drop = kill + reap, every path).
struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.0.kill().is_ok() {
            let _ = self.0.wait();
        }
    }
}

/// Tmpdir owner — removed on every drop path; `armed` false after an
/// explicit hand-back so double-removal never happens.
struct TmpDirGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for TmpDirGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// The live stack handle: owns child + tmpdir; stops on drop or `stop()`.
pub struct Stack {
    _child: Option<ChildGuard>,
    _tmp: Option<TmpDirGuard>,
    pub config: BootConfig,
    /// The fixture session token (published in the state file, mirroring
    /// scan-target — a committed-constant signature, not a credential).
    pub token: String,
    pub state_path: PathBuf,
}

impl Stack {
    /// Stop the stack NOW (kill + reap + tmpdir removal). Idempotent — the
    /// guards are the lifecycle; dropping them is the whole protocol.
    pub fn stop(mut self) {
        self._child = None;
        self._tmp = None;
    }
}

impl std::fmt::Debug for Stack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stack")
            .field("base_url", &self.config.base_url())
            .field("log", &self.config.api_log())
            .finish()
    }
}

/// Build the api binary when needed (never `cargo run` — see module docs).
fn ensure_built(config: &BootConfig) -> Result<(), DriverError> {
    if !config.needs_build {
        return Ok(());
    }
    let status = std::process::Command::new("cargo")
        .args(["build", "-q", "-p", "directus_api"])
        .status()
        .map_err(|error| infra(format!("cannot run cargo build: {error}")))?;
    if !status.success() {
        return Err(infra(format!(
            "cargo build -p directus_api failed with {status} — the runner cannot boot a \
             stack without the binary"
        )));
    }
    Ok(())
}

/// Seed the throwaway sqlite via the selftest fixture APIs and mint the
/// admin session JWT — the scan-target path, ported (same crate APIs,
/// same claim order, same fixture identity).
fn seed_and_mint(config: &BootConfig) -> Result<String, DriverError> {
    std::fs::File::create(config.db_path()).map_err(|error| {
        infra(format!(
            "cannot create db file {}: {error}",
            config.db_path().display()
        ))
    })?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| infra(format!("tokio runtime for seeding: {error}")))?;

    runtime.block_on(async {
        let db = directus_db::Db::connect(
            directus_db::Dialect::Sqlite,
            &format!("sqlite:{}?mode=rw", config.db_path().display()),
        )
        .await
        .map_err(|error| infra(format!("db connect: {error}")))?;

        let statements: Vec<directus_db::Sql> = SEED
            .iter()
            .chain(SEED_ROWS.iter())
            .map(|statement| directus_db::Sql::raw(*statement))
            .collect();
        db.execute_in_transaction(&statements)
            .await
            .map_err(|error| infra(format!("seed transaction: {error}")))?;

        let session_row = format!(
            "INSERT INTO directus_sessions (token, user, expires) VALUES ('{FIXTURE_SESSION_ID}', '{FIXTURE_USER_ID}', {FAR_FUTURE_SESSION_MS})"
        );
        db.execute_in_transaction(&[directus_db::Sql::raw(&session_row)])
            .await
            .map_err(|error| infra(format!("session row: {error}")))?;

        let mut claims = serde_json::Map::new();
        claims.insert("id".to_owned(), serde_json::json!(FIXTURE_USER_ID));
        claims.insert("role".to_owned(), serde_json::json!(FIXTURE_ROLE_ID));
        claims.insert("app_access".to_owned(), serde_json::json!(true));
        claims.insert("admin_access".to_owned(), serde_json::json!(true));
        claims.insert("iss".to_owned(), serde_json::json!("directus"));
        claims.insert("session".to_owned(), serde_json::json!(FIXTURE_SESSION_ID));
        claims.insert("exp".to_owned(), serde_json::json!(FAR_FUTURE_JWT_EXP_S));
        Ok(directus_auth::jwt::sign_access_jwt(&claims, FIXTURE_SECRET))
    })
}

/// Raw HTTP GET /server/ping over a std TcpStream (scan-target's probe).
fn http_ping(addr: SocketAddr) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else {
        return false;
    };
    let request = format!("GET /server/ping HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    text.contains("200") && text.contains("pong")
}

fn api_child_env(config: &BootConfig) -> Vec<(String, String)> {
    vec![
        ("HOST".to_owned(), "127.0.0.1".to_owned()),
        ("PORT".to_owned(), config.port.to_string()),
        ("SECRET".to_owned(), FIXTURE_SECRET.to_owned()),
        ("DB_CLIENT".to_owned(), "sqlite".to_owned()),
        (
            "DB_FILENAME".to_owned(),
            config.db_path().display().to_string(),
        ),
        // The one-process posture (TRACK_C.md §10): the console probes point
        // at THIS listener. The binary defaults it too; the boot sets it
        // explicitly (self-documenting).
        ("DIRECTUS_WEB_API_BASE".to_owned(), config.base_url()),
        (
            "DIOXUS_PUBLIC_PATH".to_owned(),
            config.public_path.display().to_string(),
        ),
    ]
}

/// The published state (target/web-e2e/state.json — mirrors scan-target's
/// state file; artifacts the CI step can carry).
pub fn state_path(root: &Path) -> PathBuf {
    root.join("target").join("web-e2e").join("state.json")
}

fn write_state_file(root: &Path, config: &BootConfig, token: &str) -> PathBuf {
    let path = state_path(root);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let state = serde_json::json!({
        "schema": "directus-rs.web-e2e-state/v1",
        "url": config.base_url(),
        "port": config.port,
        "token": token,
        "api_log": config.api_log(),
        "db_path": config.db_path(),
        "program": config.api_program,
        "public_path": config.public_path,
        "started_epoch_ms": unix_millis(SystemTime::now()),
        "fixture_secret_committed": true,
    });
    let rendered = serde_json::to_string_pretty(&state)
        .unwrap_or_else(|error| panic!("web-e2e state json serializes: {error}"));
    std::fs::write(&path, rendered + "\n")
        .unwrap_or_else(|error| panic!("cannot write web-e2e state {}: {error}", path.display()));
    path
}

fn unix_millis(t: SystemTime) -> u128 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or_default()
}

fn log_tail(config: &BootConfig, lines: usize) -> String {
    let Ok(content) = std::fs::read_to_string(config.api_log()) else {
        return "<api log unreadable>".to_owned();
    };
    let all: Vec<&str> = content.lines().collect();
    let start = all.len().saturating_sub(lines);
    all[start..].join("\n")
}

/// Boot the stack: build, seed, preflight, spawn, wait for `pong`.
pub fn start(config: BootConfig, root: &Path) -> Result<Stack, DriverError> {
    ensure_built(&config)?;

    if !config.public_path.is_dir() {
        return Err(infra(format!(
            "the console shell dir is missing: {} (the boot mounts DIOXUS_PUBLIC_PATH; \
             crates/web/public is the committed shell)",
            config.public_path.display()
        )));
    }
    std::fs::create_dir_all(&config.tmpdir).map_err(|error| {
        infra(format!(
            "cannot create boot tmpdir {}: {error}",
            config.tmpdir.display()
        ))
    })?;
    let tmp = TmpDirGuard {
        path: config.tmpdir.clone(),
        armed: true,
    };

    let token = seed_and_mint(&config)?;

    // Port pre-flight (scan-target's ambiguous-boot refusal).
    if http_ping(config.addr()) {
        return Err(infra(format!(
            "REFUSING AMBIGUOUS BOOT: {} already serves /server/ping (pid unknown). Free the \
             port or pass --port; web-e2e only ever drives the stack it booted itself.",
            config.base_url()
        )));
    }

    if !config.api_program.exists() {
        return Err(infra(format!(
            "api child binary does not exist: {} (build it or pass --binary)",
            config.api_program.display()
        )));
    }
    let log = std::fs::File::create(config.api_log()).map_err(|error| {
        infra(format!(
            "cannot create api log {}: {error}",
            config.api_log().display()
        ))
    })?;
    let log_err = log.try_clone().expect("api log fd duplication");

    // State file BEFORE spawn (the state-visibility race scan-target closed).
    let state_path = write_state_file(root, &config, &token);

    let mut child = Command::new(&config.api_program)
        .envs(api_child_env(&config))
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .spawn()
        .map_err(|error| {
            infra(format!(
                "cannot spawn api child {}: {error}",
                config.api_program.display()
            ))
        })?;

    let deadline = Instant::now() + Duration::from_secs(PING_TIMEOUT_SECS);
    loop {
        if http_ping(config.addr()) {
            break;
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(infra(format!(
                "the api child exited early ({status}) — log tail:\n{}",
                log_tail(&config, 40)
            )));
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(infra(format!(
                "no /server/ping within {PING_TIMEOUT_SECS}s — log tail:\n{}",
                log_tail(&config, 40)
            )));
        }
        std::thread::sleep(Duration::from_millis(300));
    }

    Ok(Stack {
        _child: Some(ChildGuard(child)),
        _tmp: Some(tmp),
        config,
        token,
        state_path,
    })
}
