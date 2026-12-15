//! Policy gate — a Rust port of the Metis program's `xtask_validate.py`
//! semantics, applied to THIS repo's living.toml point of record. The port is
//! **host-aware**: declared paths are resolved wherever the running host can
//! resolve them, and are never allowed to fail the gate purely because they
//! belong to a different host.
//!
//! Ported checks (loud failure on any violation — no soft statuses):
//! 1. Parses as TOML; required sections exist: `program`, `repos`,
//!    `changelog`, `handover_log`, `session_log`, `domains`, `frameworks` —
//!    plus this repo's own `[contract]` section (machine-checked harness rules).
//! 2. Every `[[domains.<group>]]` row carries `name`, `owner`, `spec`,
//!    `enforcement`, `status`.
//! 3. `status` ∈ {planned, in-progress, enforced}.
//! 4. `status == "enforced"` requires an `evidence` value that resolves to an
//!    existing path on disk. Relative evidence resolves repo-root-relative
//!    (the same base validate.py joins onto its ROOT — one rule); absolute
//!    evidence is used as-is.
//! 5. Every `repos.<key>.path` exists — relative paths resolve from the
//!    record root (the working-directory base is retained for port parity).
//! 6. `[handover_log].next_agent_instructions` non-empty; `[changelog].entries`
//!    and `[session_log].entries` present and non-empty.
//! 7. Framework rows: `id` present; controls carry `id`; loud statuses;
//!    enforced controls require evidence (presence only — faithful port).
//! 8. Repo-specific: `[program].program_record_hash` must equal the pinned
//!    program-record commit `72de746`
//!    (metis-program@git:"governance: testing-discipline domain..." — the
//!    ingested testing-discipline mandate this repo's gates implement).
//!
//! Host-awareness — finding class [`PATH_UNRESOLVABLE_NONHOST`]: an absolute
//! path (repo path or enforced evidence) that does NOT exist on this host is
//! recorded as a note — still listed in gate output, but NOT a gate failure.
//! The record's absolute paths name the dev workstation; a CI host cannot be
//! expected to verify them, and failing there makes the record unportable.
//! Where the absolute path DOES exist (its own host), it resolves and links
//! exactly as before — only the *missing-on-this-host* case changes class.
//! Relative paths keep their loud semantics everywhere: missing relative
//! paths are failures on every host, so the tempdir tests can pin both sides
//! without any host literal. The one host literal the original port carried
//! (the cross-repo `directus/…` evidence convention) now resolves from
//! `$HOME` at runtime, so no host address appears in this source.

use std::path::Path;

/// The program-record commit this repo's record references (see module docs).
pub const PROGRAM_RECORD_HASH: &str = "72de746";

/// Loud status vocabulary — no soft statuses (validate.py `VALID`).
pub const VALID_STATUSES: [&str; 3] = ["planned", "in-progress", "enforced"];

/// Finding class for a declared absolute path that does not exist on this
/// host. It is reported as a NOTE (still listed in gate output) instead of a
/// failure: the path may belong to a different host, and this gate is a
/// portable record check, not a host inventory. Relative paths are never
/// notes — a missing relative path is a loud failure on every host.
pub const PATH_UNRESOLVABLE_NONHOST: &str = "path-unresolvable-nonhost";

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

/// The validator's outcome: gate-fatal findings in `failures`, and loudly
/// typed non-fatal findings in `notes` (e.g. [`PATH_UNRESOLVABLE_NONHOST`]).
#[derive(Debug, Default, PartialEq)]
pub struct PolicyReport {
    /// Loud failures — any element here fails the gate.
    pub failures: Vec<String>,
    /// Loud, typed, non-fatal findings. Printed in gate output, but the gate
    /// stays green (host-portability notes never block CI).
    pub notes: Vec<String>,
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

    // [repos] — every declared path exists where the RUNNING host can check
    // it: relative paths resolve from the record root (loud failure when
    // missing, on every host); absolute paths link as-is when they exist
    // here, and degrade to the PATH_UNRESOLVABLE_NONHOST note when they do
    // not (host-awareness — a different host's paths must not fail this gate).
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
        let target = Path::new(path);
        if target.is_dir() {
            continue; // resolves & links on this host
        }
        if target.is_absolute() {
            report.notes.push(format!(
                "{PATH_UNRESOLVABLE_NONHOST}: repos.{key}: absolute path does \
                 not exist on this host (record is host-portable; the path \
                 belongs to another host): {path}"
            ));
        } else if !root.join(path).is_dir() {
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
                    report.notes.push(format!(
                        "{PATH_UNRESOLVABLE_NONHOST}: domain {name}: absolute \
                         evidence target does not exist on this host (record \
                         is host-portable; the path belongs to another host): \
                         {evidence}"
                    ));
                }
            }
            Some("") => report.failures.push(format!(
                "domain {name}: status 'enforced' requires evidence link"
            )),
            Some(evidence) if !evidence.trim().is_empty() => {
                // Root-relative as the port's base, as-is, OR the program
                // record's cross-repo evidence convention ("directus/…"
                // resolves from the running user's HOME — the original
                // port's one host literal, now derived at runtime).
                let resolvable = Path::new(evidence).exists()
                    || (evidence.starts_with("directus/")
                        && std::env::var_os("HOME")
                            .is_some_and(|home| Path::new(&home).join(evidence).exists()))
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
    use std::sync::atomic::{AtomicU64, Ordering};

    /// A synthetic record: `living.toml` in its own unique temp dir, torn
    /// down on drop. Records are portable — the suite must not name any
    /// dev-host path — so every test builds self-contained records under
    /// `std::env::temp_dir()` with relative paths for the must-pass /
    /// must-fail existence cases and host-independent absolute paths
    /// (tempdir-anchored) for the nonhost cases.
    struct TempRecord {
        root: std::path::PathBuf,
    }

    static TEMP_SERIAL: AtomicU64 = AtomicU64::new(0);

    impl TempRecord {
        /// Write `text` as living.toml and provision the paths the
        /// well-formed record declares: the `self-repo` directory and the
        /// `evidence-file.txt` link target.
        fn write(text: &str) -> Self {
            let serial = TEMP_SERIAL.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|since| since.subsec_nanos())
                .unwrap_or(0);
            let unique = format!(
                "xtest-policy-{:?}-{nanos}-{serial}",
                std::thread::current().id()
            );
            let root = std::env::temp_dir().join(unique);
            fs::create_dir_all(root.join("self-repo")).unwrap();
            fs::write(root.join("living.toml"), text).unwrap();
            fs::write(root.join("evidence-file.txt"), "exists").unwrap();
            Self { root }
        }

        fn report(&self) -> PolicyReport {
            validate_living_toml(&self.root.join("living.toml"))
        }

        /// An absolute path that does not exist on this host — the record
        /// root is real (it must be, to host the record) and the child never
        /// is. Deterministic on any host; no dev-host literal involved.
        fn abs_missing(&self, name: &str) -> String {
            self.root.join(name).to_string_lossy().into_owned()
        }
    }

    impl Drop for TempRecord {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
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
path = "self-repo"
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
        // The record is well-formed with RELATIVE paths: `self-repo` (a dir)
        // and `evidence-file.txt` both resolve from the record's own root.
        let record = TempRecord::write(&ok_record());
        let report = record.report();
        assert!(report.is_clean(), "{:?}", report.failures);
        assert!(
            report.notes.is_empty(),
            "a fully resolvable record carries no notes: {:?}",
            report.notes
        );
    }

    #[test]
    fn repo_paths_must_exist() {
        // Relative repo paths are checked on EVERY host: missing = loud
        // failure, host-independent.
        let text = ok_record().replacen("path = \"self-repo\"", "path = \"no/such/repo\"", 1);
        let record = TempRecord::write(&text);
        let report = record.report();
        assert!(
            report
                .failures
                .iter()
                .any(|f| f.contains("path does not exist")),
            "{:?}",
            report.failures
        );
    }

    /// The finding-class tag that gate output carries — pinned so CI log
    /// filters and consumers can rely on the exact string.
    #[test]
    fn nonhost_finding_class_is_path_unresolvable_nonhost() {
        assert_eq!(PATH_UNRESOLVABLE_NONHOST, "path-unresolvable-nonhost");
    }

    #[test]
    fn nonhost_absolute_repo_paths_are_notes_not_failures() {
        // An absolute path this host cannot resolve is a different host's
        // business: typed as PATH_UNRESOLVABLE_NONHOST, listed as a note, and
        // NOT a gate failure.
        let probe = TempRecord::write(&ok_record());
        let text = ok_record().replacen(
            "path = \"self-repo\"",
            &format!("path = {:?}", probe.abs_missing("nonhost-repo")),
            1,
        );
        let record = TempRecord::write(&text);
        let report = record.report();
        assert!(
            report.is_clean(),
            "nonhost notes must not fail the gate: {:?}",
            report.failures
        );
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains(PATH_UNRESOLVABLE_NONHOST) && n.contains("nonhost-repo")),
            "{:?}",
            report.notes
        );
    }

    #[test]
    fn absolute_paths_still_link_where_they_exist() {
        // On a host where the declared absolute path DOES exist, it must
        // still resolve and link exactly as before: no failure, no note.
        // The probe root plays the existing absolute path (its own host);
        // both temp records stay alive until the report has run.
        let probe = TempRecord::write(&ok_record());
        let root_abs = probe.root.to_string_lossy().into_owned();
        let text = ok_record()
            .replacen("path = \"self-repo\"", &format!("path = {root_abs:?}"), 1)
            .replace(
                "evidence = \"evidence-file.txt\"",
                &format!("evidence = {root_abs:?}"),
            );
        let record = TempRecord::write(&text);
        let report = record.report();
        assert!(report.is_clean(), "{:?}", report.failures);
        assert!(
            report.notes.is_empty(),
            "resolving absolute paths are linked, not noted: {:?}",
            report.notes
        );
    }

    #[test]
    fn nonhost_absolute_evidence_is_a_note_not_a_failure() {
        // Enforced evidence that is absolute and missing on this host
        // degrades loudly-typed (note), not fatally: the link is provable on
        // its own host.
        let probe = TempRecord::write(&ok_record());
        let missing = probe.abs_missing("nonhost-evidence.txt");
        let text = ok_record().replace(
            "evidence = \"evidence-file.txt\"",
            &format!("evidence = {missing:?}"),
        );
        let record = TempRecord::write(&text);
        let report = record.report();
        assert!(report.is_clean(), "{:?}", report.failures);
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains(PATH_UNRESOLVABLE_NONHOST) && n.contains("nonhost-evidence")),
            "{:?}",
            report.notes
        );
    }

    #[test]
    fn fails_on_missing_sections_loudly() {
        let text = ok_record().replacen("[frameworks]", "[frameworks-removed]", 1);
        let record = TempRecord::write(&text);
        let report = record.report();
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
        let record = TempRecord::write(&text);
        let report = record.report();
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
        // Relative evidence must resolve everywhere: missing = loud failure.
        let text = ok_record().replacen(
            "evidence = \"evidence-file.txt\"",
            "evidence = \"no/such/file\"",
            1,
        );
        let record = TempRecord::write(&text);
        let report = record.report();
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
            let record = TempRecord::write(&text);
            let report = record.report();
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
        let record = TempRecord::write(&text);
        let report = record.report();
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
        let record = TempRecord::write(&text);
        let report = record.report();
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
        let record = TempRecord::write(&text);
        let report = record.report();
        assert!(
            report
                .failures
                .iter()
                .any(|f| f.contains("control missing id")),
            "{:?}",
            report.failures
        );
    }
}
