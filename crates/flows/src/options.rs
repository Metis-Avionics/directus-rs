//! The `applyOptionsData` port — fork options templating before every op
//! dispatch (api/src/flows.ts:590 `applyOptionsData(options, optionData)`).
//!
//! Fork references:
//! * `packages/utils/shared/apply-options-data.ts` — full-tag regex
//!   `^\{\{\s*([^}\s]+)\s*\}\}$` returns the RESOLVED VALUE as-is (objects
//!   ride as objects); non-full strings go through micromustache
//!   `renderFn(explicit: true)`.
//! * `micromustache@8.0.3` — path resolution (dots + brackets),
//!   `explicit: true` stringify always appends the resolved value, so an
//!   unresolved tag renders the literal text `undefined`; the fork's
//!   resolveFn returns object values as `JSON.stringify`, `null` as the
//!   text `"null"` (typeof null === 'object'), and — for keys listed in
//!   `skipUndefinedKeys` — keeps the `{{ path }}` template text.
//!
//! Subset ledger (CONTRACT \[flow_chain\] `keyed_data` + \[version_planning\].
//! Subset ledger (CONTRACT \[flow_chain\] `keyed_data` + `[version_planning]`.
//! next): micromustache bracket edge syntax (`a['k']`, `a[0]`) is supported;
//! quoted-in-quoted or nested-bracket paths beyond that parse as plain
//! property names (fork's toPath treats the bracket content as a literal
//! prop as well — parity except exotic corner cases that fail loudly in
//! tests if they ever matter).

use serde_json::{Map, Value as Json};

/// Fork `get` (micromustache): resolve a dotted/bracket path into the scope.
/// Missing intermediate steps resolve to `None` (the fork's undefined).
pub fn get(scope: &Json, path: &str) -> Option<Json> {
    let props = to_path(path);
    let mut cursor = scope;
    for prop in &props {
        cursor = match cursor {
            Json::Object(map) => map.get(prop.as_str())?,
            Json::Array(items) => {
                let idx: usize = prop.parse().ok()?;
                items.get(idx)?
            }
            _ => return None,
        };
    }
    Some(cursor.clone())
}

/// micromustache `toPath` subset: split on dots outside brackets + bracket
/// segments (`$trigger.body`, `a.b`, `a[0].c`, `a['k']`).
fn to_path(path: &str) -> Vec<String> {
    let mut props = Vec::new();
    let mut chars = path.chars().peekable();
    let mut current = String::new();
    let mut pending_dot = false;

    while let Some(c) = chars.next() {
        match c {
            '.' => {
                // Dots right after a bracket close are separators, not
                // property content.
                if !current.is_empty() || !props.is_empty() {
                    push_prop(&mut props, &mut current, pending_dot);
                }
                pending_dot = false;
            }
            '[' => {
                push_prop(&mut props, &mut current, pending_dot);
                let mut bracket = String::new();
                for c in chars.by_ref() {
                    if c == ']' {
                        break;
                    }
                    bracket.push(c);
                }
                let key = bracket.trim_matches(|q| q == '\'' || q == '"');
                props.push(key.to_string());
                pending_dot = true;
            }
            _ => {
                current.push(c);
                pending_dot = false;
            }
        }
    }
    push_prop(&mut props, &mut current, pending_dot);
    props.retain(|p| !p.is_empty());
    props
}

fn push_prop(props: &mut Vec<String>, current: &mut String, _pending_dot: bool) {
    if !current.is_empty() {
        props.push(std::mem::take(current));
    }
}

/// Fork `applyOptionsData`: every top-level entry renders through
/// [`render_mustache`] with the same scope and per-key skip list.
pub fn apply_options_data(options: &Json, data: &Json, skip_undefined_keys: &[String]) -> Json {
    match options {
        Json::Object(entries) => Json::Object(
            entries
                .iter()
                .map(|(k, v)| {
                    let skip = skip_undefined_keys.iter().any(|s| s == k);
                    (k.clone(), render_mustache(v, data, skip))
                })
                .collect(),
        ),
        other => render_mustache(other, data, false),
    }
}

/// Fork `renderMustache`: strings through the full-tag/inline pipeline,
/// arrays and objects recursively, scalars ride as-is.
pub fn render_mustache(item: &Json, scope: &Json, skip_undefined: bool) -> Json {
    match item {
        Json::String(template) => render_string(template, scope, skip_undefined),
        Json::Array(items) => Json::Array(
            items
                .iter()
                .map(|i| render_mustache(i, scope, skip_undefined))
                .collect(),
        ),
        Json::Object(entries) => {
            let mut map = Map::new();
            for (k, v) in entries {
                map.insert(k.clone(), render_mustache(v, scope, skip_undefined));
            }
            Json::Object(map)
        }
        other => other.clone(),
    }
}

fn render_string(template: &str, scope: &Json, skip_undefined: bool) -> Json {
    // Full-tag: the resolved value rides AS-IS (objects stay objects).
    if let Some(path) = full_tag(template)
        && let Some(value) = get(scope, &path)
    {
        return value;
    }
    // Inline render (micromustache renderFn, explicit: true).
    Json::String(inline_render(template, scope, skip_undefined))
}

fn full_tag(template: &str) -> Option<String> {
    // Fork regex: ^\{\{\s*([^}\s]+)\s*\}\}$ — exactly one tag; surrounding
    // whitespace is consumed, the name itself may not contain whitespace
    // or a closing brace, and nothing may follow the tag.
    let rest = template.strip_prefix("{{")?;
    let rest = rest.trim_start();
    let name_len = rest
        .find(|c: char| c.is_whitespace() || c == '}')
        .unwrap_or(rest.len());
    let name = &rest[..name_len];
    if name.is_empty() || name.contains('}') {
        return None;
    }
    let after_name = rest[name_len..].trim_start();
    if after_name != "}}" {
        return None;
    }
    Some(name.to_string())
}

/// micromustache `renderFn { explicit: true }` port: every `{{ path }}` tag
/// is substituted (never dropped): resolved values inline per the fork's
/// resolveFn (objects/arrays/null → JSON text; the rest → their value);
/// unresolved tags render the literal text `undefined` unless the key is in
/// the skip list — then the `{{ path }}` template text survives.
fn inline_render(template: &str, scope: &Json, skip_undefined: bool) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find("{{") {
        let (head, after_open) = rest.split_at(open);
        out.push_str(head);
        let after_tag_start = &after_open[2..];
        match after_tag_start.find("}}") {
            Some(close) => {
                let name = after_tag_start[..close].trim();
                let path = name;
                match get(scope, path) {
                    Some(value) => out.push_str(&inline_value(&value, skip_undefined)),
                    None if skip_undefined => out.push_str(&format!("{{{{ {path} }}}}")),
                    None => out.push_str("undefined"),
                }
                rest = &after_tag_start[close + 2..];
            }
            None => {
                out.push_str(after_tag_start);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// Fork resolveFn: `typeof value === 'object' ? JSON.stringify(value) : value`
/// (typeof null === 'object' → the text `"null"`).
fn inline_value(value: &Json, skip_undefined: bool) -> String {
    let _ = skip_undefined;
    match value {
        Json::Object(_) | Json::Array(_) | Json::Null => value.to_string(),
        Json::String(s) => s.clone(),
        Json::Bool(b) => b.to_string(),
        Json::Number(n) => n.to_string(),
    }
}
