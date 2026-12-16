//! `xtask pages` — the GitHub Pages artifact generator (public identity).
//!
//! ONE static HTML page per doc surface, rendered from the repository docs
//! with the workspace's pinned pure-Rust markdown renderer
//! (`pulldown-cmark`, default-featureless — tables enabled, no client code,
//! no JS framework, no branding beyond the MIT notice and a nominative
//! Directus reference — the silent-discovery ruling). Pages:
//!
//! * `index.html` — the architecture summary, verbatim `README.md`;
//! * `compatibility.html` — `COMPATIBILITY.md` + the quirk ledger public
//!   extract, rendered as one page;
//! * `m5-progress.html` — the Track C checklist progress table: every
//!   `[[domains.interface]]` row living.toml's Track C section carries, with
//!   its loud status marker (`planned` | `in-progress` | `enforced`).
//!
//! Determinism contract: two invocations over the same inputs produce
//! byte-identical output (no clock, no locale, no iteration-order surface —
//! rows render in file order). Relative `.md` links inside the markdown
//! rewrite to the repository's web source URLs so the Pages copy never
//! 404s.

use std::path::{Path, PathBuf};

/// Repo-relative inputs (the Pages copy is low effort, static from repo
/// docs — governance resolution #3, metis-program living.toml).
const README: &str = "README.md";
const COMPATIBILITY: &str = "COMPATIBILITY.md";
const QUIRKS: &str = "docs/quirk-ledger-public.md";
const LIVING: &str = "living.toml";

/// The default artifact destination (`target/pages-site`). CI uploads this
/// path; `cargo xtask pages --out PATH` overrides it.
const DEFAULT_OUT: &str = "target/pages-site";

/// The repository web origin the `.md` link rewrite points to.
const DEFAULT_REPO_URL: &str = "https://github.com/Metis-Avionics/directus-rs";

/// Run the generator; the process' success verdict. `out_override`
/// (`--out-pages PATH`) renames the artifact directory. Loud on any
/// missing input: the site renders ONLY repo docs that exist byte-for-byte.
pub fn run(out_override: Option<&str>, root: &Path) -> bool {
    let out = match out_override {
        Some(path) => root.join(path),
        None => root.join(DEFAULT_OUT),
    };
    match build(&out, root, DEFAULT_REPO_URL) {
        Ok(pages) => {
            println!(
                "[xtask] PAGES: {pages} static pages → {} (deterministic bytes, no JS)",
                out.display()
            );
            true
        }
        Err(error) => {
            eprintln!("[xtask] PAGES FAILED: {error}");
            false
        }
    }
}

/// Render the three pages into `out`; returns the page count.
fn build(out: &Path, root: &Path, repo_url: &str) -> Result<usize, String> {
    let architecture = read(root.join(README))?;
    let architecture = markdown_html(&architecture, repo_url, None)?;
    let compatibility = read(root.join(COMPATIBILITY))?;
    let compatibility = markdown_html(&compatibility, repo_url, None)?;
    let quirks = read(root.join(QUIRKS))?;
    let quirks = markdown_html(&quirks, repo_url, Some("../"))?;
    let m5 = track_c_table(root)?;
    std::fs::create_dir_all(out).map_err(fs_error)?;

    write_page(
        &out.join("index.html"),
        "directus-rs — Rust strangler-fig migration of the Directus API",
        NAV,
        &architecture,
    )?;
    write_page(
        &out.join("compatibility.html"),
        "COMPATIBILITY — parity target, divergences, announced breaking changes",
        NAV,
        &format!("{compatibility}\n<hr>\n<h2>Quirk ledger — public extract</h2>\n{quirks}"),
    )?;
    write_page(
        &out.join("m5-progress.html"),
        "M5 checklist progress — Track C",
        NAV,
        &m5,
    )?;
    Ok(3)
}

/// Inline navigation shared by every page (`<nav>` links only, no JS).
const NAV: &str = "<nav><a href=\"index.html\">Architecture</a> · <a href=\"compatibility.html\">Compatibility &amp; quirk ledger</a> · <a href=\"m5-progress.html\">M5 checklist progress</a></nav>";

/// Read a repo-root-relative input file.
fn read(path: PathBuf) -> Result<String, String> {
    std::fs::read_to_string(&path).map_err(fs_error)
}

fn fs_error(error: std::io::Error) -> String {
    format!("page artifact: {error}")
}

/// Markdown → HTML fragment via the workspace renderer. Relative links
/// that leave the Pages tree (any `.md` target) rewrite to `repo_url`'s
/// source blob; `strip_prefix` drops the in-doc relative prefix of
/// subdirectory files.
fn markdown_html(source: &str, repo_url: &str, strip: Option<&str>) -> Result<String, String> {
    let mut options = pulldown_cmark::Options::empty();
    options.insert(pulldown_cmark::Options::ENABLE_TABLES);
    options.insert(pulldown_cmark::Options::ENABLE_STRIKETHROUGH);
    let parser = pulldown_cmark::Parser::new_ext(source, options).map(|event| match event {
        pulldown_cmark::Event::Start(pulldown_cmark::Tag::Link {
            link_type,
            dest_url,
            title,
            id,
        }) => pulldown_cmark::Event::Start(pulldown_cmark::Tag::Link {
            link_type,
            dest_url: rewrite_md_link(dest_url.to_string(), repo_url, strip).into(),
            title,
            id,
        }),
        event => event,
    });
    let mut buffer = String::new();
    pulldown_cmark::html::push_html(&mut buffer, parser);
    Ok(buffer)
}

/// Markdown link rewrite: a relative `.md` target (with optional `#anchor`)
/// becomes the repository source URL `{repo_url}/blob/main/…`; non-`.md`
/// targets and absolute URLs pass through untouched.
fn rewrite_md_link(dest_url: String, repo_url: &str, strip: Option<&str>) -> String {
    let fragment_split = dest_url.split_once('#');
    let file = match fragment_split {
        Some((file, _)) => file,
        None => dest_url.as_str(),
    };
    let is_relative = !dest_url.contains("://") && file.ends_with(".md");
    if !is_relative {
        return dest_url;
    }
    let file = match strip {
        Some(prefix) => file.strip_prefix(prefix).unwrap_or(file),
        None => file,
    };
    match fragment_split {
        Some((_, fragment)) => format!("{repo_url}/blob/main/{file}#{fragment}"),
        None => format!("{repo_url}/blob/main/{file}"),
    }
}

/// The Track C checklist progress table: every `[[domains.interface]]` row
/// of living.toml whose owner is a Track C wave, rendered with its loud
/// status marker. File order, no sorting — the record's order IS the
/// presentation order.
fn track_c_table(root: &Path) -> Result<String, String> {
    let living = toml::from_str::<toml::Table>(&read(root.join(LIVING))?)
        .map_err(|error| format!("living.toml parses: {error}"))?;
    let interfaces = living
        .get("domains")
        .and_then(|domains| domains.get("interface"))
        .and_then(toml::Value::as_array)
        .ok_or("living.toml: missing [domains.interface]")?;

    let mut rows = String::new();
    for row in interfaces.iter() {
        if owner_is_track_c(row) {
            rows.push_str(&track_c_row(row));
        }
    }
    if rows.is_empty() {
        return Err(
            "living.toml: no Track C rows found — the table would lie by omission".to_owned(),
        );
    }
    Ok(format!(
        "<p>Checklist progress markers from <code>living.toml</code> Track C \
         (the Track C console waves' interface rows). Statuses are the \
         program's loud vocabulary: <code>planned</code> | \
         <code>in-progress</code> | <code>enforced</code> — every \
         <code>enforced</code> claims a machine-checked gate in \
         <code>cargo xtask ci</code>.</p>\n<table>\n<thead><tr><th>Checklist row</th><th>Marker</th><th>What it gates (record verbatim)</th></tr></thead>\n<tbody>\n{rows}</tbody>\n</table>\n"
    ))
}

/// The Track C wave owns these rows — match the owner field's wave tag
/// ("track-c wave" / "Track C … wave"), never a heuristic on titles.
fn owner_is_track_c(row: &toml::Value) -> bool {
    row.get("owner")
        .and_then(toml::Value::as_str)
        .map(|owner| {
            owner
                .to_lowercase()
                .replace("track c", "track-c")
                .contains("track-c")
        })
        .unwrap_or(false)
}

/// One table row: name, loud status marker, what it gates (record
/// verbatim). No anchors, no metadata noise — plain static cells.
fn track_c_row(row: &toml::Value) -> String {
    let name = row.get("name").and_then(toml::Value::as_str).unwrap_or("?");
    let status = row
        .get("status")
        .and_then(toml::Value::as_str)
        .unwrap_or("?");
    let guarantee = row
        .get("guarantee")
        .and_then(toml::Value::as_str)
        .unwrap_or("");
    format!(
        "<tr><td>{}</td><td><code>{}</code></td><td>{}</td></tr>\n",
        escape_html(name),
        escape_html(status),
        escape_html(guarantee),
    )
}

/// Minimal HTML escaping for record fields interpolated into markup.
fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// One static page: the fixed shell (styles inline, MIT notice, nominative
/// Directus reference, provenance line), zero client code.
fn write_page(path: &Path, title: &str, nav: &str, body: &str) -> Result<(), String> {
    let page = format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>{title}</title>\n{STYLE}\n</head>\n<body>\n<header><h1>directus-rs</h1>\n{nav}</header>\n<main>\n{body}\n</main>\n<footer>\n<p><em>directus-rs</em> is an independent MIT-licensed Rust reimplementation of the Directus experience, distributed as an MSCL-1.0-GPL product derivative (notices: THIRD_PARTY_LICENSES.md); <em>Directus</em> is referenced nominatively as the behavioral source of truth. No affiliation, no endorsement, no product use of the name beyond factual reference.</p>\n<p>Static site — no JavaScript, no client code, generated from repository docs by <code>cargo xtask pages</code>.</p>\n</footer>\n</body>\n</html>\n"
    );
    std::fs::write(path, page).map_err(fs_error)
}

/// The single stylesheet (inline, tiny — silent-discovery posture).
const STYLE: &str = "<style>\nbody{font-family:ui-monospace,monospace;max-width:80ch;margin:1rem auto;padding:0 1rem;line-height:1.5;color:#1a1a1a;background:#fbfbfb}\nheader h1{margin:.2rem 0}\nnav a{margin-right:.6rem}\ncode{background:#eee;padding:.1em .3em}\ntable{border-collapse:collapse;width:100%}\nth,td{border:1px solid #ccc;padding:.3em .5em;text-align:left;vertical-align:top}\nfooter{margin-top:2rem;border-top:1px solid #ccc;padding-top:.8rem;font-size:.85em;color:#555}\n</style>";

#[cfg(test)]
mod tests {
    use super::*;

    /// Markdown renders with tables and rewrites relative .md links to the
    /// repository source URLs (the Pages copy never 404s).
    #[test]
    fn markdown_renders_tables_and_rewrites_md_links() {
        let html = markdown_html(
            "# H\n| a | b |\n|---|---|\n| 1 | 2 |\n\nsee [CONFORMANCE](docs/CONFORMANCE.md#s6)",
            DEFAULT_REPO_URL,
            None,
        )
        .expect("render");
        assert!(html.contains("<table>"));
        assert!(
            html.contains(
                "https://github.com/Metis-Avionics/directus-rs/blob/main/docs/CONFORMANCE.md#s6"
            ),
            "{html}"
        );
    }

    /// The quirk ledger's `../COMPATIBILITY.md`-style links honor the strip
    /// prefix and absolute links pass through untouched.
    #[test]
    fn link_rewrite_honors_strip_prefix_and_absolutes() {
        assert_eq!(
            rewrite_md_link(
                "../COMPATIBILITY.md#x".to_owned(),
                DEFAULT_REPO_URL,
                Some("../")
            ),
            format!("{DEFAULT_REPO_URL}/blob/main/COMPATIBILITY.md#x"),
        );
        assert_eq!(
            rewrite_md_link(
                "https://example.com/a.md".to_owned(),
                DEFAULT_REPO_URL,
                None
            ),
            "https://example.com/a.md"
        );
        assert_eq!(
            rewrite_md_link("docs/plain.txt".to_owned(), DEFAULT_REPO_URL, None),
            "docs/plain.txt",
            "non-.md targets never rewrite"
        );
    }

    /// The page shell is static, styled, no script, and carries the MIT +
    /// nominative posture lines.
    #[test]
    fn page_shell_is_static_and_carries_the_notice() {
        write_page(
            &std::env::temp_dir().join("xtask-pages-shell-test.html"),
            "t",
            NAV,
            "<p>body</p>",
        )
        .expect("write");
        let rendered =
            std::fs::read_to_string(std::env::temp_dir().join("xtask-pages-shell-test.html"))
                .expect("read");
        assert!(!rendered.contains("<script"), "no JS anywhere");
        assert!(rendered.contains("MIT"));
        assert!(rendered.contains("nominatively"));
        assert!(rendered.contains("Directus"));
    }

    /// Track C row selection keys on the owner wave tag, and the table
    /// carries every selected row with its loud marker.
    #[test]
    fn track_c_rows_key_on_owner_and_render_markers() {
        let parsed = toml::from_str::<toml::Table>(
            "[[domains.interface]]\nname = \"row one\"\nowner = \"directus_rs/web (track-c wave)\"\nstatus = \"in-progress\"\nguarantee = \"G\"\n\n[[domains.interface]]\nname = \"other\"\nowner = \"directus_rs/api\"\nstatus = \"enforced\"\nguarantee = \"H\"\n",
        )
        .expect("parse");
        let interfaces = parsed["domains"]["interface"].as_array().expect("array");
        let selected: Vec<String> = interfaces
            .iter()
            .filter(|row| owner_is_track_c(row))
            .map(track_c_row)
            .collect();
        assert_eq!(selected.len(), 1);
        assert!(
            selected[0].contains("<code>in-progress</code>"),
            "{}",
            selected[0]
        );
        assert!(selected[0].contains("row one"), "{}", selected[0]);
        assert!(selected[0].contains("<td>G</td>"), "{}", selected[0]);
    }
}
