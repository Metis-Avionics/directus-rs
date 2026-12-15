//! Reference boot helper — starts the Node fork exactly per the runbook
//! (`/home/mint/directus/docs/PARITY_HARNESS.md` §1–§2):
//!
//! 1. FRESH sqlite file at the configured path (delete when `fresh`; capture
//!    runs MUST be fresh to be reproducible — ids increment otherwise).
//! 2. Spawn `pnpm dev` in `<reference>/api` with env only: DB_CLIENT=sqlite3,
//!    DB_FILENAME, SECRET, ADMIN_EMAIL, ADMIN_PASSWORD, TELEMETRY=false,
//!    SERVE_APP=false, NODE_ENV=development, PORT. CLI flags are ignored by the
//!    fork — env only (ledger rows 'admin creation' / 'bootstrap flags ignored').
//! 3. Poll `/server/ping` until `pong` (or loud timeout with the last log line).
//! 4. `pnpm cli bootstrap` (admin is created ONLY on a fresh install).
//! 5. `POST /auth/login` → admin access token.
//! 6. Seed via `python3 scripts/parity-seed.py` (BASE + TOKEN env, subprocess).
//!
//! The child is kept alive for the session; dropping [`ReferenceBoot`] kills
//! the process we spawned (pnpm forwards signals down its script tree).

use crate::error::{HarnessError, HarnessResult};
use crate::http::{self, RequestFrame};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
/// Boot configuration resolved from CLI/env (see `bin` for env names).
#[derive(Debug, Clone)]
pub struct BootConfig {
    /// Port for the reference API (harness default 8056; capture runs used 8060).
    pub port: u16,
    /// Sqlite file backing the dev instance.
    pub db_path: PathBuf,
    /// The reference fork checkout (`/home/mint/directus`).
    pub reference_dir: PathBuf,
    /// The bootstrap admin's email (the seed step's identity).
    pub admin_email: String,
    /// The bootstrap admin's password.
    pub admin_password: String,
    /// Delete the sqlite file first (fresh install ⇒ admin bootstrap).
    pub fresh: bool,
}

impl BootConfig {
    /// Defaults from the runbook, overridable by env (documented in bin main).
    pub fn from_env() -> HarnessResult<Self> {
        let port: u16 = std::env::var("XTEST_REFERENCE_PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(8056);
        let db_default = format!("/tmp/opencode/directus-dev-{port}.db");
        Ok(Self {
            port,
            db_path: PathBuf::from(std::env::var("XTEST_REFERENCE_DB").unwrap_or(db_default)),
            reference_dir: PathBuf::from(
                std::env::var("XTEST_REFERENCE_DIR").unwrap_or("/home/mint/directus".to_owned()),
            ),
            admin_email: std::env::var("ADMIN_EMAIL")
                .unwrap_or_else(|_| "admin@example.com".to_owned()),
            admin_password: std::env::var("ADMIN_PASSWORD")
                .unwrap_or_else(|_| "directusrspass".to_owned()),
            fresh: true,
        })
    }

    fn api_dir(&self) -> PathBuf {
        self.reference_dir.join("api")
    }

    /// `http://host:port` — the base every fixture request rides.
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr())
    }

    /// Bare `host:port` — what the HTTP client wants.
    pub fn addr(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }
}

/// A spawned child killed on drop (pnpm forwards signals down its script
/// tree; without this a failed boot leaves a live server on the port).
struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A running reference + its admin token.
pub struct ReferenceBoot {
    /// The configuration the reference booted with.
    pub config: BootConfig,
    /// Admin token from `/auth/login` (after fresh bootstrap + seed).
    pub admin_token: String,
    child: Option<ChildGuard>,
}

impl ReferenceBoot {
    /// Is something already serving `/server/ping` on this port? (Idempotent
    /// boot: a live reference is reused, loud error only if it does not pong.)
    pub fn already_up(config: &BootConfig) -> bool {
        http::ping(config.base_url().trim_start_matches("http://")).unwrap_or(false)
    }

    /// Boot (reuse when alive), bootstrap when fresh, login, seed.
    ///
    /// Ordering note (proven live — twice, the hard way):
    /// 1. `pnpm dev` REFUSES to start on a database without Directus tables
    ///    ("Database doesn't have Directus tables installed"), so
    ///    `pnpm cli bootstrap` runs BEFORE the dev server;
    /// 2. the fresh-file deletion must run BEFORE bootstrap, or bootstrap
    ///    finds last run's still-existing file, skips the admin creation
    ///    ("Database already initialized"), and deletes it out from under
    ///    itself afterwards.
    pub fn start(config: BootConfig) -> HarnessResult<Self> {
        let child = if ReferenceBoot::already_up(&config) {
            eprintln!(
                "[xtest] reference already live on {} — reusing (fresh flag ignored)",
                config.base_url()
            );
            None
        } else if config.fresh {
            fresh_delete_db(&config);
            bootstrap(&config)?;
            Some(spawn_dev(&config)?)
        } else {
            return Err(HarnessError::Boot {
                stage: "preflight",
                message: format!(
                    "reference at {} is down and fresh=false (refusing ambiguous boot)",
                    config.base_url()
                ),
            });
        };

        wait_for_pong(&config)?;
        let admin_token = login(&config)?;
        seed(&config, &admin_token)?;
        Ok(Self {
            config,
            admin_token,
            child,
        })
    }

    /// Process id of the spawned dev server (diagnostics; None when reused).
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(|guard| guard.0.id())
    }
}

/// Delete the sqlite file (+ journal/WAL/SHM sidecars) for a fresh install.
fn fresh_delete_db(config: &BootConfig) {
    for suffix in ["", "-journal", "-wal", "-shm"] {
        // Absent is already fresh; any other outcome is equally acceptable —
        // sqlite recreates the file, the bootstrap runs below.
        let _ = std::fs::remove_file(PathBuf::from(format!(
            "{}{suffix}",
            config.db_path.display()
        )));
    }
}

fn spawn_dev(config: &BootConfig) -> HarnessResult<ChildGuard> {
    let log_path = PathBuf::from(format!("/tmp/opencode/xtest-boot-{}.log", config.port));
    let log = std::fs::File::create(&log_path).map_err(|source| HarnessError::Boot {
        stage: "log",
        message: format!("cannot create {}: {source}", log_path.display()),
    })?;
    let log_err = log.try_clone().map_err(|source| HarnessError::Boot {
        stage: "log",
        message: format!("cannot clone {}: {source}", log_path.display()),
    })?;
    let envs = runbook_env(config);
    eprintln!(
        "[xtest] spawning `pnpm dev` in {} (port {}, db {}) — log {}",
        config.api_dir().display(),
        config.port,
        config.db_path.display(),
        log_path.display()
    );
    Command::new("pnpm")
        .arg("dev")
        .current_dir(config.api_dir())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", std::env::var("HOME").unwrap_or_default())
        .envs(envs)
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .spawn()
        .map_err(|source| HarnessError::Boot {
            stage: "spawn",
            message: format!("pnpm dev: {source}"),
        })
        .map(ChildGuard)
}

fn runbook_env(config: &BootConfig) -> Vec<(String, String)> {
    vec![
        ("DB_CLIENT".to_owned(), "sqlite3".to_owned()),
        (
            "DB_FILENAME".to_owned(),
            config.db_path.display().to_string(),
        ),
        (
            "SECRET".to_owned(),
            "super-secret-test-key-0123456789abc".to_owned(),
        ),
        ("ADMIN_EMAIL".to_owned(), config.admin_email.clone()),
        ("ADMIN_PASSWORD".to_owned(), config.admin_password.clone()),
        ("TELEMETRY".to_owned(), "false".to_owned()),
        ("SERVE_APP".to_owned(), "false".to_owned()),
        ("NODE_ENV".to_owned(), "development".to_owned()),
        ("PORT".to_owned(), config.port.to_string()),
    ]
}

fn tail_log(config: &BootConfig, lines: usize) -> String {
    let log_path = PathBuf::from(format!("/tmp/opencode/xtest-boot-{}.log", config.port));
    std::fs::read_to_string(&log_path)
        .map(|content| {
            let log_lines: Vec<&str> = content.lines().collect();
            let start = log_lines.len().saturating_sub(lines);
            log_lines[start..].join("\n")
        })
        .unwrap_or_else(|error| format!("<log unavailable: {error}>"))
}

fn wait_for_pong(config: &BootConfig) -> HarnessResult<()> {
    let deadline = Instant::now() + Duration::from_secs(240);
    loop {
        if http::ping(config.base_url().trim_start_matches("http://")).unwrap_or(false) {
            eprintln!("[xtest] reference answered /server/ping");
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(HarnessError::Boot {
                stage: "wait-for-pong",
                message: format!(
                    "no pong from {} after 240s; log tail:\n{}",
                    config.base_url(),
                    tail_log(config, 40)
                ),
            });
        }
        std::thread::sleep(Duration::from_millis(500));
        // Keep the harness loud while it waits.
        std::io::stderr().flush().ok();
    }
}

fn bootstrap(config: &BootConfig) -> HarnessResult<()> {
    eprintln!("[xtest] running `pnpm cli bootstrap` (fresh install ⇒ admin creation)");
    let output = Command::new("pnpm")
        .args(["cli", "bootstrap"])
        .current_dir(config.api_dir())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", std::env::var("HOME").unwrap_or_default())
        .envs(runbook_env(config))
        .output()
        .map_err(|source| HarnessError::Boot {
            stage: "bootstrap",
            message: format!("spawn: {source}"),
        })?;
    // Persist bootstrap output for post-mortems regardless of outcome.
    let log_path = PathBuf::from(format!("/tmp/opencode/xtest-bootstrap-{}.log", config.port));
    let _ = std::fs::write(
        &log_path,
        format!(
            "# exit: {:?}\n# stdout\n{}\n# stderr\n{}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    );
    let tail = |lines: &[u8]| -> String {
        let text = String::from_utf8_lossy(lines);
        text.lines()
            .rev()
            .find(|line| !line.is_empty())
            .unwrap_or("")
            .to_owned()
    };
    eprintln!(
        "[xtest] bootstrap exit {:?} — last line: {}",
        output.status.code(),
        tail(&output.stderr),
    );
    if !output.status.success() {
        return Err(HarnessError::Boot {
            stage: "bootstrap",
            message: format!(
                "exit {:?}\nstdout tail:\n{}\nstderr tail:\n{}",
                output.status.code(),
                String::from_utf8_lossy(&output.stdout[..output.stdout.len().min(2000)]),
                String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(2000)]),
            ),
        });
    }
    Ok(())
}

fn login(config: &BootConfig) -> HarnessResult<String> {
    let body = serde_json::json!({
        "email": config.admin_email,
        "password": config.admin_password,
    })
    .to_string();
    let frame = RequestFrame::post_json("/auth/login", body);
    let response = http::dispatch(
        config.base_url().trim_start_matches("http://"),
        &frame,
        http::DEFAULT_TIMEOUT_SECS,
    )?;
    let parsed: serde_json::Value =
        serde_json::from_str(&response.body).map_err(|error| HarnessError::Login {
            status: response.status,
            message: format!("login response is not JSON: {error}"),
        })?;
    if response.status != 200 {
        return Err(HarnessError::Login {
            status: response.status,
            message: response.body.chars().take(300).collect(),
        });
    }
    parsed
        .get("data")
        .and_then(|data| data.get("access_token"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| HarnessError::Login {
            status: 200,
            message: "no data.access_token in login response".to_owned(),
        })
}

fn seed(config: &BootConfig, token: &str) -> HarnessResult<()> {
    eprintln!("[xtest] seeding via scripts/parity-seed.py");
    let script = config.reference_dir.join("scripts/parity-seed.py");
    if !script.exists() {
        return Err(HarnessError::Seed {
            message: format!("seeder not found: {}", script.display()),
        });
    }
    let output = Command::new("python3")
        .arg(script)
        .current_dir(config.reference_dir.clone())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("BASE", config.base_url())
        .env("TOKEN", token)
        .output()
        .map_err(|source| HarnessError::Seed {
            message: format!("spawn python3: {source}"),
        })?;
    if !output.status.success() {
        return Err(HarnessError::Seed {
            message: format!(
                "exit {:?}\nstdout:\n{}\nstderr:\n{}",
                output.status.code(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ),
        });
    }
    eprintln!(
        "[xtest] seed output (tail): {}",
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .next_back()
            .unwrap_or("")
    );
    Ok(())
}
