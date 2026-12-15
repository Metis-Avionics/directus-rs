//! Policy gate — a Rust port of the Metis program's `xtask_validate.py`
//! semantics (`/home/mint/metis-program/xtask_validate.py`), applied to THIS
//! repo's living.toml point of record.
//!
//! Ported checks (loud failure on any violation — no soft statuses):
//! 1. Parses as TOML; required sections exist: `program`, `repos`,
//!    `changelog`, `handover_log`, `session_log`, `domains`, `frameworks` —
//!    plus this repo's own `[contract]` section (machine-checked harness rules).
//! 2. Every `[[domains.<group>]]` row carries `name`, `owner`, `spec`,
//!    `enforcement`, `status`.
//! 3. `status` ∈ {planned, in-progress, enforced}.
//! 4. `status == "enforced"` requires an `evidence` value that resolves to an
//!    existing path on disk (absolute as-is; relative to the repo root).
//!    (The program record resolves relative evidence from /home/mint; here the
//!    root is the repository root — same port, different base.)
//! 5. Every `repos.<key>.path` exists.
//! 6. `[handover_log].next_agent_instructions` non-empty; `[changelog].entries`
//!    and `[session_log].entries` present and non-empty.
//! 7. Framework rows: `id` present; controls carry `id`; loud statuses;
//!    enforced controls require evidence (presence only — faithful port).
//! 8. Repo-specific: `[program].program_record_hash` must equal the pinned
//!    program-record commit `72de746`
//!    (metis-program@git:"governance: testing-discipline domain..." — the
//!    ingested testing-discipline mandate this repo's gates implement).
//!
//! Port parity note: validate.py's `os.path.join(ROOT, ev)` for relative
//! evidence is exactly root-relative here; its "directus/…" special case is a
//! no-op of join(). Both are therefore one rule.

use std::path::Path;

/// The program-record commit this repo's record references (see module docs).
pub const PROGRAM_RECORD_HASH: &str = "72de746";

/// Loud status vocabulary — no soft statuses (validate.py `VALID`).
pub const VALID_STATUSES: [&str; 3] = ["planned", "in-progress", "enforced"];

const REQUIRED_SECTIONS: [&str; 8] = [
    "program",
    "repos",
    "contract",
    "changelog",
    "handover_log",
    "session_log",
    "domains",
    "frameworks",
];

/// The validator's outcome: every failure is one loud line.
#[derive(Debug, Default, PartialEq)]
pub struct PolicyReport {
    pub failures: Vec<String>,
}

impl PolicyReport {
    pub fn is_clean(&self) -> bool {
        self.failures.is_empty()
    }
}

/// Validate the TOML text of `living.toml` against `root` (the directory
/// relative evidence resolves from — the repo root).
pub fn validate_living_toml_text(text: &str, root: &Path) -> PolicyReport {
    let mut report = PolicyReport::default();
    let parsed: toml::Table = match toml::from_str(text) {
        Ok(table) => table,
        Err(error) => {
            report
                .failures
                .push(format!("living.toml does not parse as TOML: {error}"));
            return report;
        }
    };

    for section in REQUIRED_SECTIONS {
        if !parsed.contains_key(section) {
            report.failures.push(format!("missing section [{section}]"));
        }
    }

    // [program] — record identity.
    if let Some(program) = parsed.get("program").and_then(toml::Value::as_table) {
        let hash = program
            .get("program_record_hash")
            .and_then(toml::Value::as_str)
            .unwrap_or("");
        if hash != PROGRAM_RECORD_HASH {
            report.failures.push(format!(
                "[program].program_record_hash must reference the program record hash \
                 {PROGRAM_RECORD_HASH:?} (metis-program commit), got {hash:?}"
            ));
        }
        for field in ["name", "rule"] {
            if program
                .get(field)
                .and_then(toml::Value::as_str)
                .unwrap_or("")
                .is_empty()
            {
                report
                    .failures
                    .push(format!("[program].{field} must be non-empty"));
            }
        }
    }

    // [repos] — every declared path exists.
    for (key, repo) in parsed
        .get("repos")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flatten()
    {
        let path = repo
            .get("path")
            .and_then(toml::Value::as_str)
            .unwrap_or_default();
        if !Path::new(path).is_dir() {
            report
                .failures
                .push(format!("repos.{key}: path does not exist: {path}"));
        }
    }

    // [[domains.<group>]] — schema, loud statuses, evidence resolution.
    for (group, rows) in parsed
        .get("domains")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flatten()
    {
        for row in rows.as_array().into_iter().flatten() {
            let name = format!(
                "{group}/{}",
                row.get("name").and_then(toml::Value::as_str).unwrap_or("?")
            );
            for field in ["owner", "spec", "enforcement", "status"] {
                if row.get(field).is_none() {
                    report
                        .failures
                        .push(format!("domain {name}: missing '{field}'"));
                }
            }
            check_status_and_evidence(
                &mut report,
                &name,
                row.as_table().unwrap_or(&toml::Table::new()),
                root,
            );
        }
    }

    // [[frameworks]] — controls schema; evidence presence only (fair port).
    for fw in parsed
        .get("frameworks")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
    {
        let fw_id = fw.get("id").and_then(toml::Value::as_str).unwrap_or("");
        if fw_id.is_empty() {
            report.failures.push("framework missing id".to_owned());
        }
        for control in fw
            .get("controls")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(control_id) = control.get("id").and_then(toml::Value::as_str) else {
                report
                    .failures
                    .push(format!("framework {fw_id}: control missing id"));
                continue;
            };
            let status = control
                .get("status")
                .and_then(toml::Value::as_str)
                .unwrap_or("");
            if !VALID_STATUSES.contains(&status) {
                report.failures.push(format!(
                    "framework {fw_id} control {control_id}: bad status '{status}' (must be one of {VALID_STATUSES:?})"
                ));
            }
            if status == "enforced" && control.get("evidence").is_none() {
                report.failures.push(format!(
                    "framework {fw_id} control {control_id}: enforced needs evidence"
                ));
            }
        }
    }

    // [handover_log] / [changelog] / [session_log] — the handover habit,
    // machine-checked (validate.py checks 1, 2, 6).
    if parsed
        .get("handover_log")
        .and_then(|h| h.get("next_agent_instructions"))
        .and_then(toml::Value::as_str)
        .unwrap_or("")
        .trim()
        .is_empty()
    {
        report
            .failures
            .push("handover_log.next_agent_instructions empty".to_owned());
    }
    if entries_of(&parsed, "changelog").is_empty() {
        report.failures.push("changelog.entries empty".to_owned());
    }
    if entries_of(&parsed, "session_log").is_empty() {
        report.failures.push("session_log.entries empty".to_owned());
    }

    report
}

fn entries_of(parsed: &toml::Table, section: &str) -> Vec<String> {
    parsed
        .get(section)
        .and_then(|sec| sec.get("entries"))
        .and_then(toml::Value::as_table)
        .map(|entries| entries.keys().cloned().collect())
        .unwrap_or_default()
}

fn check_status_and_evidence(
    report: &mut PolicyReport,
    name: &str,
    row: &toml::Table,
    root: &Path,
) {
    let status = row
        .get("status")
        .and_then(toml::Value::as_str)
        .unwrap_or("");
    if !VALID_STATUSES.contains(&status) {
        report.failures.push(format!(
            "domain {name}: status '{status}' not in {VALID_STATUSES:?}"
        ));
    }
    if status == "enforced" {
        match row.get("evidence").and_then(toml::Value::as_str) {
            None => report.failures.push(format!(
                "domain {name}: status 'enforced' requires evidence link"
            )),
            Some(evidence) if evidence.starts_with('/') => {
                if !Path::new(evidence).exists() {
                    report.failures.push(format!(
                        "domain {name}: evidence target missing: {evidence}"
                    ));
                }
            }
            Some("") => report.failures.push(format!(
                "domain {name}: status 'enforced' requires evidence link"
            )),
            Some(evidence) if !evidence.trim().is_empty() => {
                // Absolute as-is; otherwise repo-root relative OR the program's
                // /home/mint convention (cross-repo evidence like
                // "directus/docs/...").
                let resolvable = Path::new(evidence).exists()
                    || (evidence.starts_with("directus/")
                        && Path::new("/home/mint").join(evidence).exists())
                    || root.join(evidence).exists();
                if !resolvable {
                    report.failures.push(format!(
                        "domain {name}: evidence target missing: {evidence:?} (root {})",
                        root.display()
                    ));
                }
            }
            Some(_) => report.failures.push(format!(
                "domain {name}: status 'enforced' requires evidence link"
            )),
        }
    }
}

/// Validate the record at `living_path` (its parent dir is the evidence root).
pub fn validate_living_toml(living_path: &Path) -> PolicyReport {
    let text = match std::fs::read_to_string(living_path) {
        Ok(text) => text,
        Err(error) => {
            let mut report = PolicyReport::default();
            report
                .failures
                .push(format!("cannot read {}: {error}", living_path.display()));
            return report;
        }
    };
    let root = living_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| Path::new("/").to_path_buf());
    validate_living_toml_text(&text, &root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Unique temp record per call (tests run on parallel threads; a shared
    /// file name would race).
    fn temp_record(text: &str) -> std::path::PathBuf {
        let unique = format!(
            "xtest-policy-{:?}-{}",
            std::thread::current().id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .subsec_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("living.toml");
        fs::write(&path, text).unwrap();
        path
    }

    fn ok_record() -> String {
        format!(
            r#"
[program]
name = "directus-rs"
program_record_hash = "{PROGRAM_RECORD_HASH}"
rule = "never fake"

[repos]
[repos.self]
path = "/home/mint/directus-rs"
role = "self"

[[domains.conformance]]
name = "row"
owner = "xtest"
spec = "spec"
enforcement = "gate"
status = "enforced"
evidence = "evidence-file.txt"

[[frameworks]]
id = "fw"
controls = []

[contract]
schema = 1

[changelog]
[changelog.entries]
"2026-12-15" = "created"

[handover_log]
next_agent_instructions = "read me"

[handover_log.entries]
"2026-12-15" = "handover"

[session_log.entries]
"2026-12-15T00:00:00Z" = "session"
"#
        )
    }

    #[test]
    fn accepts_the_well_formed_record() {
        let path = temp_record(&ok_record());
        // Evidence "evidence-file.txt" must resolve under the record's root.
        let evidence = path.parent().unwrap().join("evidence-file.txt");
        fs::write(&evidence, "exists").unwrap();
        let report = validate_living_toml(&path);
        assert!(report.is_clean(), "{:?}", report.failures);
    }

    #[test]
    fn fails_on_missing_sections_loudly() {
        let text = ok_record().replacen("[frameworks]", "[frameworks-removed]", 1);
        let report = validate_living_toml(&temp_record(&text));
        assert!(
            report
                .failures
                .iter()
                .any(|f| f.contains("missing section [frameworks]")),
            "{:?}",
            report.failures
        );
    }

    #[test]
    fn fails_on_wrong_program_hash() {
        let text = ok_record().replacen(
            &format!("program_record_hash = \"{PROGRAM_RECORD_HASH}\""),
            "program_record_hash = \"deadbee\"",
            1,
        );
        let report = validate_living_toml(&temp_record(&text));
        assert!(
            report
                .failures
                .iter()
                .any(|f| f.contains("program_record_hash")),
            "{:?}",
            report.failures
        );
    }

    #[test]
    fn enforced_requires_resolvable_evidence() {
        let text = ok_record().replacen(
            "evidence = \"evidence-file.txt\"",
            "evidence = \"no/such/file\"",
            1,
        );
        let report = validate_living_toml(&temp_record(&text));
        assert!(
            report
                .failures
                .iter()
                .any(|f| f.contains("evidence target missing")),
            "{:?}",
            report.failures
        );
    }

    #[test]
    fn soft_statuses_are_dead() {
        for soft in ["done", "wip", "shipped", ""] {
            let text = ok_record()
                .replace("status = \"enforced\"", &format!("status = \"{soft}\""))
                .replace("evidence = \"evidence-file.txt\"", "");
            let report = validate_living_toml(&temp_record(&text));
            assert!(
                report.failures.iter().any(|f| f.contains("not in")),
                "soft status {soft:?} must fail loudly: {:?}",
                report.failures
            );
        }
    }

    #[test]
    fn missing_domain_fields_fail() {
        let text = ok_record().replacen("enforcement = \"gate\"", "", 1);
        let report = validate_living_toml(&temp_record(&text));
        assert!(
            report
                .failures
                .iter()
                .any(|f| f.contains("missing 'enforcement'")),
            "{:?}",
            report.failures
        );
    }

    #[test]
    fn empty_handover_fails() {
        let text = ok_record().replacen(
            "next_agent_instructions = \"read me\"",
            "next_agent_instructions = \"\"",
            1,
        );
        let report = validate_living_toml(&temp_record(&text));
        assert!(
            report
                .failures
                .iter()
                .any(|f| f.contains("next_agent_instructions empty")),
            "{:?}",
            report.failures
        );
    }

    #[test]
    fn framework_control_without_id_fails() {
        let text =
            ok_record().replacen("controls = []", "controls = [{ status = \"enforced\" }]", 1);
        let report = validate_living_toml(&temp_record(&text));
        assert!(
            report
                .failures
                .iter()
                .any(|f| f.contains("control missing id")),
            "{:?}",
            report.failures
        );
    }

    #[test]
    fn repo_paths_must_exist() {
        let text = ok_record().replacen(
            "path = \"/home/mint/directus-rs\"",
            "path = \"/no/such/dir\"",
            1,
        );
        let report = validate_living_toml(&temp_record(&text));
        assert!(
            report
                .failures
                .iter()
                .any(|f| f.contains("path does not exist")),
            "{:?}",
            report.failures
        );
    }
}
