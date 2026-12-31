//! `cargo xtask emit-interchange` — the live attack-surface interchange emitter.
//!
//! Emits the `mitred.interchange.v1` hypergraph document for the scan
//! target's registry by opening a sqlx pool DIRECTLY against the throwaway
//! seeded sqlite (`crates/schema` per-dialect introspection reads a live
//! DB) — no api boot needed: the registry merge is the same
//! [`directus_schema::registry::build_schema`] the api runs, only the HTTP
//! layer is absent. The schema + governance snapshot (policies/permissions
//! read from the `directus_*` tables the fixture seed writes) feeds the
//! existing pure emitter (`crates/schema::interchange::emit_hypergraph`),
//! whose bytes are written to `--out` verbatim (no trailing newline — the
//! exact bytes a golden or a CI artifact compares).
//!
//! Contract details:
//!
//! * **Deterministic**: same DB state ⇒ byte-identical document. The task
//!   proves it per run — it emits twice through the same pool and fails
//!   loudly on any drift — and the fixture graduation test below pins the
//!   seeded-DB emit to the committed byte golden
//!   (`crates/schema/tests/goldens/interchange/fixture-schema.v1.json`).
//!   THE live-graduation proof: emitter output on the REAL seeded registry
//!   == the committed fixture-shaped golden.
//! * **Surface scope**: user-land collections only (the
//!   `directus_*` system tables are the registry's machinery, not the
//!   attacked surface — `interchange_live::emits_as_surface`). Governance
//!   rows that name a filtered/unknown collection fail the emit with the
//!   emitter's typed unresolved-reference error — fail-closed, never a
//!   silently filtered graph.
//! * **No secrets**: the interchange carries structure and ids only (the
//!   emitter's no-secrets envelope — `CONTRACT.toml` \[invariants\]
//!   `no-secrets`); permission filter JSON and every value-bearing column
//!   never serialize.
//! * **`--base-url` is provenance, not payload**: the interchange
//!   contract's key set is pinned (contract/generated_by/license/nodes/
//!   edges); the target URL rides in the normalized findings' `target_ref`
//!   (the scanner side), and this task prints it loudly in its banner.
//! * Cleanup-free by construction: the task opens the pool read-only
//!   against a database owned by its creator (in CI: the scan-target boot
//!   step; in tests: a tempdir fixture), writes exactly one artifact, and
//!   exits — no child processes, no ports, nothing to clean up.

use crate::Options;
use directus_db::{Db, Dialect};
use directus_schema::interchange::{ContractLimits, parse_hypergraph};
use directus_schema::interchange_live::emit_interchange_from_live_db;
use std::path::{Path, PathBuf};

// ─────────────────────────────────────────────────────────────────────────────
// Constants — defaults and the fixture run identity
// ─────────────────────────────────────────────────────────────────────────────

/// Default recorded target (provenance only — never serialized; the golden
/// emit does not depend on it).
pub const DEFAULT_BASE_URL: &str = "http://127.0.0.1:8057";

/// Default output path (workspace-root relative) — `target/` is gitignored,
/// so a local invocation never dirties the tree; CI passes `--out` explicitly
/// for the watched artifact location.
pub const DEFAULT_OUT: &str = "target/interchange.json";

/// The run identity the committed fixture golden byte-pins
/// (`crates/schema/tests/goldens/interchange/fixture-schema.v1.json` was
/// recorded with exactly this `generated_by`). The task's default so the
/// fixture-DB emit byte-matches the golden; `--generated-by` overrides for
/// non-golden runs. If the golden test's identity changes there, this const
/// must move with it — the graduation test below fails loudly on drift.
pub const FIXTURE_GENERATED_BY: &str = "directus-schema::interchange emitter — shadow_selftest fixture registry seed (authors/blog_posts/tags/blog_posts_tags junction + policy-admin)";

// ─────────────────────────────────────────────────────────────────────────────
// Configuration (args > env > documented default; pure, unit-tested)
// ─────────────────────────────────────────────────────────────────────────────

/// Fully resolved emit-interchange configuration (no env reads after this
/// point — [`resolve_config`] is the only env-consulting step and stays
/// testable against a synthetic lookup).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmitInterchangeConfig {
    /// The sqlite database file to open directly (`?mode=rw` — a file that
    /// does not exist is a loud refusal, never an empty surprise db).
    pub db: PathBuf,
    /// Where the emitted bytes land (workspace-root relative absolute).
    pub out: PathBuf,
    /// The document's run identity (default [`FIXTURE_GENERATED_BY`]).
    pub generated_by: String,
    /// Provenance target (banner only — module docs).
    pub base_url: String,
}

/// One env-lookup indirection so the resolution is a pure function of
/// (argv options, env map) in tests — `resolve_config` passes
/// `std::env::var`.
fn env_lookup(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// Resolve the configuration: argv options win, then the
/// `EMIT_INTERCHANGE_{DB,OUT,BASE_URL}` env fallbacks, then the documented
/// defaults. `--db` has no default: without argv or
/// `EMIT_INTERCHANGE_DB` the task refuses loudly (an emit without a
/// named database is the ambiguity this posture refuses — scan-target
/// never emits a target it did not name).
pub fn resolve_config(
    options: &Options,
    root: &Path,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<EmitInterchangeConfig, String> {
    let db = if let Some(provided) = &options.emit_db {
        resolve_under(root, provided)
    } else if let Some(from_env) = lookup("EMIT_INTERCHANGE_DB") {
        resolve_under(root, &from_env)
    } else {
        return Err(
            "emit-interchange: no database given — pass --db <sqlite path> (or set \
             EMIT_INTERCHANGE_DB); a scan-target boot publishes its db_path in \
             target/scan-target.state.json"
                .to_owned(),
        );
    };

    let out = if let Some(provided) = &options.emit_out {
        resolve_under(root, provided)
    } else if let Some(from_env) = lookup("EMIT_INTERCHANGE_OUT") {
        resolve_under(root, &from_env)
    } else {
        resolve_under(root, DEFAULT_OUT)
    };

    let base_url = options
        .emit_base_url
        .clone()
        .or_else(|| lookup("EMIT_INTERCHANGE_BASE_URL"))
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_owned());

    let generated_by = options
        .emit_generated_by
        .clone()
        .unwrap_or_else(|| FIXTURE_GENERATED_BY.to_owned());

    Ok(EmitInterchangeConfig {
        db,
        out,
        generated_by,
        base_url,
    })
}

/// Relative paths resolve from the workspace root (gates never depend on
/// the invocation cwd — scan_target.rs convention); absolute paths are used
/// as-is.
fn resolve_under(root: &Path, provided: &str) -> PathBuf {
    let as_path = Path::new(provided);
    if as_path.is_absolute() {
        as_path.to_path_buf()
    } else {
        root.join(as_path)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Orchestration
// ─────────────────────────────────────────────────────────────────────────────

/// The task outcome — the emitted bytes plus the counts the CI banner and
/// the graduation test report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmitOutcome {
    /// The emitted document bytes (pretty-printed, no trailing newline).
    pub bytes: String,
    /// Node count of the emitted graph.
    pub nodes: usize,
    /// Edge count of the emitted graph.
    pub edges: usize,
}

/// Open the pool directly against `db` and emit. Deterministic per module
/// docs; the double-emit drift check (same pool, second pass must produce
/// byte-identical bytes) is the task's loud determinism proof. `write_out`
/// controls the artifact write; tests drive the core directly against the
/// seeded fixture.
pub fn run_emit(config: &EmitInterchangeConfig, write_out: bool) -> Result<EmitOutcome, String> {
    if !config.db.is_file() {
        return Err(format!(
            "emit-interchange: --db is not an existing sqlite file: {} \
             (the scan-target state publishes its throwaway db_path; sqlite ?mode=rw \
             refuses to create files)",
            config.db.display()
        ));
    }
    let url = format!("sqlite:{}?mode=rw", config.db.display());
    println!(
        "[emit-interchange] opening {} directly (no api boot — registry introspection reads the live DB)",
        url
    );
    println!(
        "[emit-interchange] provenance: target {} (banner only — the interchange \
         contract envelope is pinned; the URL rides the findings' target_ref)",
        config.base_url
    );

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("emit-interchange: tokio runtime: {error}"))?;

    let outcome = runtime.block_on(async {
        let db = Db::connect(Dialect::Sqlite, &url)
            .await
            .map_err(|error| format!("emit-interchange: db connect {url}: {error}"))?;

        let bytes =
            emit_interchange_from_live_db(&db, &config.generated_by, ContractLimits::default())
                .await
                .map_err(|error| format!("emit-interchange: {error}"))?;

        // Determinism proof per run: the second emit over the same pool
        // must be byte-identical. Registry row order never leaks (the
        // emitter canonicalizes), so drift here means the snapshot read is
        // nondeterministic — a loud failure, not a silent lottery.
        let again =
            emit_interchange_from_live_db(&db, &config.generated_by, ContractLimits::default())
                .await
                .map_err(|error| format!("emit-interchange: {error}"))?;
        if again != bytes {
            return Err(
                "emit-interchange: NONDETERMINISTIC registry snapshot — two emits over the \
                 same pool differ; the engine snapshot or the emitter drifted"
                    .to_owned(),
            );
        }

        let document =
            parse_hypergraph(&bytes).map_err(|error| format!("emit-interchange: {error}"))?;
        Ok(EmitOutcome {
            nodes: document.nodes.len(),
            edges: document.edges.len(),
            bytes,
        })
    })?;

    if write_out {
        if let Some(parent) = config.out.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|error| {
                format!(
                    "emit-interchange: cannot create {}: {error}",
                    parent.display()
                )
            })?;
        }
        std::fs::write(&config.out, &outcome.bytes).map_err(|error| {
            format!(
                "emit-interchange: cannot write {} (tetanus R7: artifact writes fail loudly): {error}",
                config.out.display()
            )
        })?;
        // File-determinism proof: re-read the artifact and compare — the
        // written bytes are exactly the emitted bytes, every time.
        let written = std::fs::read_to_string(&config.out)
            .map_err(|error| format!("emit-interchange: cannot re-read artifact: {error}"))?;
        assert_eq!(written, outcome.bytes, "artifact write is byte-exact");
    }

    println!(
        "[emit-interchange] interchange written: {} (determinism re-emit verified)",
        config.out.display()
    );

    Ok(outcome)
}

/// Run the task. Returns the process exit verdict for `main`.
pub fn run(options: &Options, root: &Path) -> bool {
    let config = match resolve_config(options, root, &env_lookup) {
        Ok(config) => config,
        Err(message) => {
            eprintln!("[emit-interchange] {message}");
            return false;
        }
    };
    println!(
        "[emit-interchange] emitting the live attack-surface interchange (mitred.interchange.v1):\n  db:           {}\n  out:          {}\n  generated_by: {}\n  base-url:     {}",
        config.db.display(),
        config.out.display(),
        config.generated_by,
        config.base_url
    );
    match run_emit(&config, true) {
        Ok(outcome) => {
            println!(
                "[emit-interchange] DONE — {} nodes, {} edges, {} bytes → {}",
                outcome.nodes,
                outcome.edges,
                outcome.bytes.len(),
                config.out.display()
            );
            true
        }
        Err(message) => {
            eprintln!("[emit-interchange] FAIL: {message}");
            false
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests — arg/env resolution, the fixture graduation (byte golden), and the
// seed mirror pin. The graduation IS the live-DB proof: the task core runs
// against a REAL seeded sqlite (the scan-target fixture seed) and must
// byte-match the committed golden.
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Task, workspace_root};
    use std::collections::BTreeMap;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|item| item.to_string()).collect()
    }

    fn no_env(_name: &str) -> Option<String> {
        None
    }

    fn env_map(pairs: &[(&'static str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: BTreeMap<String, String> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        move |name: &str| map.get(name).cloned()
    }

    // ── Arg/env resolution ───────────────────────────────────────────────

    #[test]
    fn parses_the_emit_interchange_task_and_flags() {
        let (task, options) = Task::parse(&args(&[
            "emit-interchange",
            "--db",
            "target/scan-target/x.db",
            "--out",
            "target/interchange.json",
        ]))
        .unwrap();
        assert_eq!(task, Task::EmitInterchange);
        assert_eq!(options.emit_db.as_deref(), Some("target/scan-target/x.db"));
        assert_eq!(options.emit_out.as_deref(), Some("target/interchange.json"));

        let (_, options) = Task::parse(&args(&[
            "emit-interchange",
            "--db",
            "x.db",
            "--base-url",
            "http://127.0.0.1:9001",
            "--generated-by",
            "probe run",
        ]))
        .unwrap();
        assert_eq!(
            options.emit_base_url.as_deref(),
            Some("http://127.0.0.1:9001")
        );
        assert_eq!(options.emit_generated_by.as_deref(), Some("probe run"));
    }

    #[test]
    fn rejects_bogus_emit_interchange_invocations() {
        assert!(Task::parse(&args(&["emit-interchange", "--db"])).is_err());
        assert!(Task::parse(&args(&["emit-interchange", "--db", "--out", "x"])).is_err());
        assert!(Task::parse(&args(&["emit-interchange", "--base-url"])).is_err());
        assert!(Task::parse(&args(&["emit-interchange", "--generated-by"])).is_err());
        assert!(Task::parse(&args(&["emit-interchange", "extra-positional"])).is_err());
        assert!(
            Task::parse(&args(&["emit-interchange"])).is_ok(),
            "the task parses; --db is resolved at config time (env/argv), not parse time"
        );
    }

    #[test]
    fn config_resolution_follows_args_then_env_then_defaults() {
        let root = Path::new("/repo");

        // Missing --db and no env: loud typed refusal (never an empty db).
        let error = resolve_config(&Options::default(), root, &no_env).unwrap_err();
        assert!(
            error.contains("--db"),
            "missing db must name the flag: {error}"
        );

        // Env fallbacks fill every unset slot with the documented defaults.
        let lookup = env_map(&[
            ("EMIT_INTERCHANGE_DB", "/throwaway/scan-target.db"),
            ("EMIT_INTERCHANGE_OUT", "artifacts/interchange.json"),
            ("EMIT_INTERCHANGE_BASE_URL", "http://127.0.0.1:9099"),
        ]);
        let config = resolve_config(&Options::default(), root, &lookup).expect("env-resolved");
        assert_eq!(config.db, PathBuf::from("/throwaway/scan-target.db"));
        assert_eq!(
            config.out,
            PathBuf::from("/repo/artifacts/interchange.json")
        );
        assert_eq!(config.base_url, "http://127.0.0.1:9099");
        assert_eq!(
            config.generated_by, FIXTURE_GENERATED_BY,
            "default identity = the golden's"
        );

        // Args win over env; relative paths resolve under the root; the
        // base-url DEFAULT is the documented scan-target target.
        let options = Options {
            emit_db: Some("scans/live.db".to_owned()),
            emit_out: Some("target/interchange.json".to_owned()),
            emit_base_url: Some("http://127.0.0.1:8057".to_owned()),
            ..Default::default()
        };
        let config = resolve_config(&options, root, &lookup).expect("argv-resolved");
        assert_eq!(config.db, PathBuf::from("/repo/scans/live.db"));
        assert_eq!(config.out, PathBuf::from("/repo/target/interchange.json"));
        assert_eq!(config.base_url, "http://127.0.0.1:8057");

        // Default out/base-url (no argv, no env) and a db supplied via env:
        // only the generated_by/out/base-url defaults are under test here.
        let lookup = env_map(&[("EMIT_INTERCHANGE_DB", "/throwaway/scan-target.db")]);
        let config = resolve_config(&Options::default(), root, &lookup).expect("db from env");
        assert_eq!(
            config.out,
            PathBuf::from("/repo/target/interchange.json"),
            "default out = {DEFAULT_OUT}"
        );
        assert_eq!(config.base_url, DEFAULT_BASE_URL);
        assert_eq!(config.generated_by, FIXTURE_GENERATED_BY);
    }

    // ── The fixture graduation (THE live-DB proof) ───────────────────────

    /// THE fixture seed — a byte-identical mirror of scan_target.rs's SEED +
    /// SEED_ROWS (the throwaway seeded sqlite's schema AND rows). Mirrored
    /// here so the graduation test can build the REAL fixture DB without
    /// touching the (foreign-owned) scan_target module; the mirror test
    /// below machine-pins the copy to scan_target.rs's committed text.
    const FIXTURE_SEED_CREATE: &[&str] = &[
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
        // scan-target AUTH_SEED login-path tables (2026-12-18 real-login
        // replacement; the ALTER TABLE user-column rows are not CREATE/
        // INSERT statements and the emitter's user-land scope excludes
        // directus_* machinery, so the golden is unchanged)
        "CREATE TABLE directus_shares (id VARCHAR(36) PRIMARY KEY, date_start INTEGER, date_end INTEGER)",
        "CREATE TABLE directus_settings (id INTEGER PRIMARY KEY AUTOINCREMENT, project_name VARCHAR(100) DEFAULT 'Directus', auth_login_attempts INTEGER DEFAULT 25)",
        "CREATE TABLE directus_activity (id INTEGER PRIMARY KEY AUTOINCREMENT, action VARCHAR(45) NOT NULL, user VARCHAR(36), timestamp INTEGER, ip VARCHAR(50), user_agent TEXT, collection VARCHAR(64), item VARCHAR(255), origin VARCHAR(255))",
    ];

    const FIXTURE_SEED_ROWS: &[&str] = &[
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
        "INSERT INTO directus_settings (auth_login_attempts) VALUES (25)",
    ];

    /// Every statement this test's seed copy writes must appear verbatim in
    /// the committed scan_target.rs text (the source of the CI's throwaway
    /// target) — the same mirror discipline scan_target.rs applies to the
    /// selftest fixture, chained one level: this copy ⊆ scan_target.rs ⊆
    /// shadow_selftest.rs.
    #[test]
    fn the_graduation_seed_mirrors_the_scan_target_seed() {
        let scan_target = include_str!("scan_target.rs");
        for statement in FIXTURE_SEED_CREATE.iter().chain(FIXTURE_SEED_ROWS.iter()) {
            assert!(
                scan_target.contains(statement),
                "graduation seed statement is NOT in scan_target.rs's committed \
                 fixture seed — re-mirror from xtask/src/tasks/scan_target.rs:\n{statement}"
            );
        }
        // The copy must carry the WHOLE seed, not a subset: scan_target.rs's
        // CREATE TABLEs and INSERT INTOs all appear in this file's copy too
        // (both directions of the containment pin).
        for statement in scan_target
            .lines()
            .map(str::trim)
            .filter(|line| {
                line.starts_with("\"CREATE TABLE ") || line.starts_with("\"INSERT INTO ")
            })
            .filter_map(|line| {
                let end = line.rfind('"')?;
                if end == 0 { None } else { Some(&line[1..end]) }
            })
        {
            assert!(
                FIXTURE_SEED_CREATE.contains(&statement) || FIXTURE_SEED_ROWS.contains(&statement),
                "scan_target.rs grew a fixture statement this file's mirror lacks — \
                 extend FIXTURE_SEED so the graduation covers the real seed:\n{statement}"
            );
        }
    }

    /// THE live-graduation proof: run the task core against the REAL seeded
    /// fixture sqlite (scan-target's throwaway DB, built by the seed copy
    /// above) and byte-match the committed golden. Emitter output on the
    /// live registry == the committed fixture-shaped golden, end to end.
    #[test]
    fn live_fixture_db_emit_byte_matches_the_committed_golden() {
        let dir =
            std::env::temp_dir().join(format!("xtask-emit-graduation-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("graduation scratch dir");
        let db_path = dir.join("fixture.db");

        std::fs::File::create(&db_path).expect("db file (sqlite ?mode=rw refuses to create)");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("graduation runtime");
        runtime.block_on(async {
            let db = Db::connect(
                Dialect::Sqlite,
                &format!("sqlite:{}?mode=rw", db_path.display()),
            )
            .await
            .expect("connect");
            let statements: Vec<directus_db::Sql> = FIXTURE_SEED_CREATE
                .iter()
                .chain(FIXTURE_SEED_ROWS.iter())
                .map(|statement| directus_db::Sql::raw(*statement))
                .collect();
            db.execute_in_transaction(&statements).await.expect("seed");
        });
        drop(runtime);

        let config = EmitInterchangeConfig {
            db: db_path.clone(),
            // A path under the scratch dir — the core writes the artifact;
            // the golden comparison reads the emitted BYTES, not the file.
            out: dir.join("interchange.json"),
            generated_by: FIXTURE_GENERATED_BY.to_owned(),
            base_url: DEFAULT_BASE_URL.to_owned(),
        };
        let outcome = run_emit(&config, true).expect("the fixture DB emits");

        // Written == emitted == golden, byte for byte (no trailing newline
        // anywhere).
        let written = std::fs::read_to_string(&config.out).expect("artifact");
        assert_eq!(outcome.bytes, written, "written bytes == emitted bytes");

        let golden_path = workspace_root()
            .join("crates")
            .join("schema")
            .join("tests")
            .join("goldens")
            .join("interchange")
            .join("fixture-schema.v1.json");
        let golden = std::fs::read_to_string(&golden_path)
            .expect("committed golden must exist (fixture graduation)");
        assert_eq!(
            outcome.bytes, golden,
            "THE GRADUATION: the live fixture-registry emit drifted from the \
             committed golden — coordinate with the interchange owners before \
             changing either side"
        );

        // The counts the watch CI asserts on the artifact.
        assert_eq!(outcome.nodes, 21, "golden graph: 21 nodes");
        assert_eq!(outcome.edges, 19, "golden graph: 19 edges");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The run identity must be the golden's own `generated_by` — the label
    /// is part of the document bytes, so identity drift is graduation drift.
    /// `include_str!` pins the committed golden at compile time.
    #[test]
    fn the_default_identity_is_the_goldens_generated_by() {
        let golden =
            include_str!("../../../crates/schema/tests/goldens/interchange/fixture-schema.v1.json");
        let document: serde_json::Value = serde_json::from_str(golden).expect("golden parses");
        assert_eq!(
            document["generated_by"].as_str(),
            Some(FIXTURE_GENERATED_BY),
            "the default run identity drifted from the committed golden's"
        );
    }

    /// A missing database is a loud typed refusal with the flag named —
    /// never an accidental empty-DB emit.
    #[test]
    fn a_missing_db_file_refuses_loudly() {
        let config = EmitInterchangeConfig {
            db: PathBuf::from("/nonexistent/emit-interchange-missing.db"),
            out: PathBuf::from("/nonexistent/interchange.json"),
            generated_by: FIXTURE_GENERATED_BY.to_owned(),
            base_url: DEFAULT_BASE_URL.to_owned(),
        };
        let error = run_emit(&config, false).unwrap_err();
        assert!(
            error.contains("--db is not an existing sqlite file") && error.contains("/nonexistent"),
            "refusal must name the flag and the path: {error}"
        );
    }
}
