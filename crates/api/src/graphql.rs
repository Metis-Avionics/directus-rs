//! Full GraphQL rung (2026-12-25): `/graphql` (items schema) and
//! `/graphql/system` (system schema), differential-proven against
//! Node Directus 11.17.4.
//!
//! The schema is permission-filtered, oracle-shaped: a collection the
//! caller cannot read has NO root field, so querying it is a
//! validation error (`Cannot query field … on type "Query"`), never
//! an empty result or a 403. Execution reuses the REST item handlers
//! and management/read handlers, so the permission gate, validation
//! filters, writer gate and masking are the same code paths — GraphQL
//! is a projection/translation layer, not a second authorizer.
//!
//! Supported: query/mutation operations (named, `operationName`),
//! variables with defaults, aliases, fragments (named + inline),
//! `@skip`/`@include`, list/by-id/aggregated roots, filter/sort/
//! limit/offset/page/search/deep arguments, create/update/delete
//! item + batch mutations, system roots/mutations, `users_me`,
//! settings singleton, introspection subset (`__schema`, `__type`,
//! `__typename`). Fail-closed bounds: query size, selection depth,
//! root-field count. Subscriptions, persisted queries and batch
//! array bodies refuse typed (oracle: batch body is INVALID_PAYLOAD).

use crate::items::{self, Accountable};
use crate::management;
use crate::reads;
use crate::state::AppState;
use axum::Json;
use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use directus_core::error::DirectusError;
use directus_permissions::Accountability;
use directus_permissions::policy::{fetch_permissions, fetch_policies};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};

type GArg = (String, GValue, usize, usize);
type GDirective = (String, Vec<GArg>);

const MAX_QUERY_BYTES: usize = 100_000;
const MAX_DEPTH: usize = 15;
const MAX_ROOT_FIELDS: usize = 50;

// ── Lexer / parser ──────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Name(String),
    Int(i64),
    Float(f64),
    Str(String),
    Punct(char),
    Spread,
    Eof,
}

#[derive(Debug, Clone)]
struct Token {
    tok: Tok,
    line: usize,
    col: usize,
}

fn lex(src: &str) -> Result<Vec<Token>, (String, usize, usize)> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let (mut line, mut line_start) = (1usize, 0usize);
    let mut out = Vec::new();
    while i < bytes.len() {
        let c = bytes[i] as char;
        let col = i - line_start + 1;
        match c {
            '\n' => {
                line += 1;
                i += 1;
                line_start = i;
            }
            ' ' | '\t' | '\r' | ',' | '\u{feff}' => i += 1,
            '#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            '.' => {
                if src[i..].starts_with("...") {
                    out.push(Token {
                        tok: Tok::Spread,
                        line,
                        col,
                    });
                    i += 3;
                } else {
                    return Err((
                        "Syntax Error: Unexpected character: \".\".".to_owned(),
                        line,
                        col,
                    ));
                }
            }
            '{' | '}' | '(' | ')' | '[' | ']' | ':' | '$' | '@' | '!' | '=' | '|' | '&' => {
                out.push(Token {
                    tok: Tok::Punct(c),
                    line,
                    col,
                });
                i += 1;
            }
            '"' => {
                if src[i..].starts_with("\"\"\"") {
                    let end = src[i + 3..].find("\"\"\"").map(|e| i + 3 + e);
                    match end {
                        Some(end) => {
                            let text = src[i + 3..end].to_owned();
                            line += text.matches('\n').count();
                            if let Some(pos) = text.rfind('\n') {
                                line_start = i + 3 + pos + 1;
                            }
                            out.push(Token {
                                tok: Tok::Str(text),
                                line,
                                col,
                            });
                            i = end + 3;
                        }
                        None => {
                            return Err(("Syntax Error: Unterminated string.".into(), line, col));
                        }
                    }
                } else {
                    let mut j = i + 1;
                    let mut text = String::new();
                    loop {
                        if j >= bytes.len() || bytes[j] == b'\n' {
                            return Err(("Syntax Error: Unterminated string.".into(), line, col));
                        }
                        match bytes[j] {
                            b'"' => break,
                            b'\\' => {
                                j += 1;
                                match bytes.get(j) {
                                    Some(b'n') => text.push('\n'),
                                    Some(b't') => text.push('\t'),
                                    Some(b'r') => text.push('\r'),
                                    Some(b'b') => text.push('\u{8}'),
                                    Some(b'f') => text.push('\u{c}'),
                                    Some(b'/') => text.push('/'),
                                    Some(b'\\') => text.push('\\'),
                                    Some(b'"') => text.push('"'),
                                    Some(b'u') => {
                                        let hex = src.get(j + 1..j + 5).unwrap_or("");
                                        let cp = u32::from_str_radix(hex, 16).unwrap_or(0xfffd);
                                        text.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                                        j += 4;
                                    }
                                    _ => {
                                        return Err((
                                            "Syntax Error: Invalid escape sequence.".into(),
                                            line,
                                            col,
                                        ));
                                    }
                                }
                                j += 1;
                            }
                            _ => {
                                let ch_len =
                                    src[j..].chars().next().map(char::len_utf8).unwrap_or(1);
                                text.push_str(&src[j..j + ch_len]);
                                j += ch_len;
                            }
                        }
                    }
                    out.push(Token {
                        tok: Tok::Str(text),
                        line,
                        col,
                    });
                    i = j + 1;
                }
            }
            '-' | '0'..='9' => {
                let start = i;
                if c == '-' {
                    i += 1;
                }
                while i < bytes.len() && (bytes[i] as char).is_ascii_digit() {
                    i += 1;
                }
                let mut is_float = false;
                if i < bytes.len() && bytes[i] == b'.' {
                    is_float = true;
                    i += 1;
                    while i < bytes.len() && (bytes[i] as char).is_ascii_digit() {
                        i += 1;
                    }
                }
                if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
                    is_float = true;
                    i += 1;
                    if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
                        i += 1;
                    }
                    while i < bytes.len() && (bytes[i] as char).is_ascii_digit() {
                        i += 1;
                    }
                }
                let text = &src[start..i];
                if is_float {
                    out.push(Token {
                        tok: Tok::Float(text.parse().unwrap_or(0.0)),
                        line,
                        col,
                    });
                } else {
                    out.push(Token {
                        tok: Tok::Int(text.parse().unwrap_or(0)),
                        line,
                        col,
                    });
                }
            }
            _ if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                while i < bytes.len()
                    && ((bytes[i] as char).is_ascii_alphanumeric() || bytes[i] == b'_')
                {
                    i += 1;
                }
                out.push(Token {
                    tok: Tok::Name(src[start..i].to_owned()),
                    line,
                    col,
                });
            }
            _ => {
                return Err((
                    format!("Syntax Error: Unexpected character: {c:?}."),
                    line,
                    col,
                ));
            }
        }
    }
    out.push(Token {
        tok: Tok::Eof,
        line,
        col: i - line_start + 1,
    });
    Ok(out)
}

#[derive(Debug, Clone)]
enum GValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Enum(String),
    Var(String),
    List(Vec<GValue>),
    Object(Vec<(String, GValue, usize, usize)>),
}

#[derive(Debug, Clone)]
struct Field {
    alias: Option<String>,
    name: String,
    args: Vec<GArg>,
    directives: Vec<GDirective>,
    selection: Vec<Selection>,
    line: usize,
    col: usize,
}

impl Field {
    fn key(&self) -> &str {
        self.alias.as_deref().unwrap_or(&self.name)
    }
    fn arg(&self, name: &str) -> Option<&GValue> {
        self.args
            .iter()
            .find(|(n, _, _, _)| n == name)
            .map(|(_, v, _, _)| v)
    }
}

#[derive(Debug, Clone)]
enum Selection {
    Field(Field),
    FragmentSpread(String),
    InlineFragment(#[allow(dead_code)] Option<String>, Vec<Selection>),
}

#[derive(Debug, Clone)]
struct Operation {
    mutation: bool,
    name: Option<String>,
    var_defs: Vec<(String, Option<GValue>, bool)>, // name, default, required
    selection: Vec<Selection>,
}

#[derive(Debug, Default)]
struct Document {
    operations: Vec<Operation>,
    fragments: HashMap<String, (Option<String>, Vec<Selection>)>,
}

struct Parser {
    toks: Vec<Token>,
    pos: usize,
}

type PResult<T> = Result<T, (String, usize, usize)>;

impl Parser {
    fn peek(&self) -> &Token {
        &self.toks[self.pos.min(self.toks.len() - 1)]
    }
    fn next(&mut self) -> Token {
        let t = self.peek().clone();
        if self.pos < self.toks.len() - 1 {
            self.pos += 1;
        }
        t
    }
    fn describe(t: &Token) -> String {
        match &t.tok {
            Tok::Eof => "<EOF>".into(),
            Tok::Name(n) => format!("Name \"{n}\""),
            Tok::Int(n) => format!("Int \"{n}\""),
            Tok::Float(n) => format!("Float \"{n}\""),
            Tok::Str(_) => "String".into(),
            Tok::Punct(c) => format!("\"{c}\""),
            Tok::Spread => "\"...\"".into(),
        }
    }
    fn expect_punct(&mut self, c: char) -> PResult<()> {
        let t = self.next();
        if t.tok == Tok::Punct(c) {
            Ok(())
        } else {
            Err((
                format!(
                    "Syntax Error: Expected \"{c}\", found {}.",
                    Self::describe(&t)
                ),
                t.line,
                t.col,
            ))
        }
    }
    fn skip_punct(&mut self, c: char) -> bool {
        if self.peek().tok == Tok::Punct(c) {
            self.next();
            true
        } else {
            false
        }
    }
    fn expect_name(&mut self) -> PResult<(String, usize, usize)> {
        let t = self.next();
        match t.tok {
            Tok::Name(n) => Ok((n, t.line, t.col)),
            _ => Err((
                format!("Syntax Error: Expected Name, found {}.", Self::describe(&t)),
                t.line,
                t.col,
            )),
        }
    }
    fn parse_value(&mut self) -> PResult<GValue> {
        let t = self.next();
        match t.tok {
            Tok::Int(n) => Ok(GValue::Int(n)),
            Tok::Float(n) => Ok(GValue::Float(n)),
            Tok::Str(s) => Ok(GValue::Str(s)),
            Tok::Punct('$') => Ok(GValue::Var(self.expect_name()?.0)),
            Tok::Punct('[') => {
                let mut items = Vec::new();
                while !self.skip_punct(']') {
                    items.push(self.parse_value()?);
                }
                Ok(GValue::List(items))
            }
            Tok::Punct('{') => {
                let mut fields = Vec::new();
                while !self.skip_punct('}') {
                    let (name, line, col) = self.expect_name()?;
                    self.expect_punct(':')?;
                    fields.push((name, self.parse_value()?, line, col));
                }
                Ok(GValue::Object(fields))
            }
            Tok::Name(n) => Ok(match n.as_str() {
                "true" => GValue::Bool(true),
                "false" => GValue::Bool(false),
                "null" => GValue::Null,
                _ => GValue::Enum(n),
            }),
            _ => Err((
                format!("Syntax Error: Unexpected {}.", Self::describe(&t)),
                t.line,
                t.col,
            )),
        }
    }
    fn parse_args(&mut self) -> PResult<Vec<GArg>> {
        let mut args = Vec::new();
        if self.skip_punct('(') {
            while !self.skip_punct(')') {
                let (name, line, col) = self.expect_name()?;
                self.expect_punct(':')?;
                args.push((name, self.parse_value()?, line, col));
            }
        }
        Ok(args)
    }
    fn parse_directives(&mut self) -> PResult<Vec<GDirective>> {
        let mut dirs = Vec::new();
        while self.skip_punct('@') {
            let (name, _, _) = self.expect_name()?;
            dirs.push((name, self.parse_args()?));
        }
        Ok(dirs)
    }
    fn parse_selection_set(&mut self, depth: usize) -> PResult<Vec<Selection>> {
        if depth > MAX_DEPTH {
            let t = self.peek().clone();
            return Err((
                "GraphQL query exceeds maximum selection depth.".into(),
                t.line,
                t.col,
            ));
        }
        self.expect_punct('{')?;
        let mut selections = Vec::new();
        while !self.skip_punct('}') {
            if self.peek().tok == Tok::Spread {
                self.next();
                if matches!(&self.peek().tok, Tok::Name(n) if n == "on") {
                    self.next();
                    let (type_name, _, _) = self.expect_name()?;
                    let _ = self.parse_directives()?;
                    let inner = self.parse_selection_set(depth + 1)?;
                    selections.push(Selection::InlineFragment(Some(type_name), inner));
                } else if self.peek().tok == Tok::Punct('{') {
                    let inner = self.parse_selection_set(depth + 1)?;
                    selections.push(Selection::InlineFragment(None, inner));
                } else {
                    let (name, _, _) = self.expect_name()?;
                    let _ = self.parse_directives()?;
                    selections.push(Selection::FragmentSpread(name));
                }
                continue;
            }
            let (first, line, col) = self.expect_name()?;
            let (alias, name) = if self.skip_punct(':') {
                (Some(first), self.expect_name()?.0)
            } else {
                (None, first)
            };
            let args = self.parse_args()?;
            let directives = self.parse_directives()?;
            let selection = if self.peek().tok == Tok::Punct('{') {
                self.parse_selection_set(depth + 1)?
            } else {
                Vec::new()
            };
            selections.push(Selection::Field(Field {
                alias,
                name,
                args,
                directives,
                selection,
                line,
                col,
            }));
        }
        if selections.is_empty() {
            let t = self.peek().clone();
            return Err((
                "Syntax Error: Expected Name, found \"}\".".into(),
                t.line,
                t.col,
            ));
        }
        Ok(selections)
    }
    fn parse_type(&mut self) -> PResult<bool> {
        // Returns required (non-null outermost).
        if self.skip_punct('[') {
            let _ = self.parse_type()?;
            self.expect_punct(']')?;
        } else {
            let _ = self.expect_name()?;
        }
        Ok(self.skip_punct('!'))
    }
    fn parse_document(&mut self) -> PResult<Document> {
        let mut doc = Document::default();
        while self.peek().tok != Tok::Eof {
            if self.peek().tok == Tok::Punct('{') {
                let selection = self.parse_selection_set(0)?;
                doc.operations.push(Operation {
                    mutation: false,
                    name: None,
                    var_defs: Vec::new(),
                    selection,
                });
                continue;
            }
            let (keyword, line, col) = self.expect_name()?;
            match keyword.as_str() {
                "query" | "mutation" => {
                    let name = if matches!(self.peek().tok, Tok::Name(_)) {
                        Some(self.expect_name()?.0)
                    } else {
                        None
                    };
                    let mut var_defs = Vec::new();
                    if self.skip_punct('(') {
                        while !self.skip_punct(')') {
                            self.expect_punct('$')?;
                            let (var, _, _) = self.expect_name()?;
                            self.expect_punct(':')?;
                            let required = self.parse_type()?;
                            let default = if self.skip_punct('=') {
                                Some(self.parse_value()?)
                            } else {
                                None
                            };
                            let _ = self.parse_directives()?;
                            var_defs.push((var, default, required));
                        }
                    }
                    let _ = self.parse_directives()?;
                    let selection = self.parse_selection_set(0)?;
                    doc.operations.push(Operation {
                        mutation: keyword == "mutation",
                        name,
                        var_defs,
                        selection,
                    });
                }
                "fragment" => {
                    let (name, _, _) = self.expect_name()?;
                    let (on, l, c) = self.expect_name()?;
                    if on != "on" {
                        return Err((
                            format!("Syntax Error: Expected \"on\", found Name \"{on}\"."),
                            l,
                            c,
                        ));
                    }
                    let (type_name, _, _) = self.expect_name()?;
                    let _ = self.parse_directives()?;
                    let selection = self.parse_selection_set(0)?;
                    doc.fragments.insert(name, (Some(type_name), selection));
                }
                "subscription" => {
                    return Err((
                        "Subscriptions are not supported on this endpoint.".into(),
                        line,
                        col,
                    ));
                }
                other => {
                    return Err((
                        format!("Syntax Error: Unexpected Name \"{other}\"."),
                        line,
                        col,
                    ));
                }
            }
        }
        Ok(doc)
    }
}

// ── Schema visibility (permission-filtered, oracle-shaped) ─────────

/// System root name → table. Bare names on `/graphql/system`.
const SYSTEM_ROOTS: &[(&str, &str)] = &[
    ("users", "directus_users"),
    ("roles", "directus_roles"),
    ("policies", "directus_policies"),
    ("permissions", "directus_permissions"),
    ("access", "directus_access"),
    ("files", "directus_files"),
    ("folders", "directus_folders"),
    ("flows", "directus_flows"),
    ("operations", "directus_operations"),
    ("presets", "directus_presets"),
    ("translations", "directus_translations"),
    ("dashboards", "directus_dashboards"),
    ("panels", "directus_panels"),
    ("notifications", "directus_notifications"),
    ("shares", "directus_shares"),
    ("activity", "directus_activity"),
    ("revisions", "directus_revisions"),
    ("collections", "directus_collections"),
    ("fields", "directus_fields"),
    ("relations", "directus_relations"),
    ("settings", "directus_settings"),
    ("extensions", "directus_extensions"),
    ("versions", "directus_versions"),
    ("comments", "directus_comments"),
];

/// App-access readable system roots (fork system permissions subset).
const APP_SYSTEM_ROOTS: &[&str] = &[
    "users",
    "roles",
    "collections",
    "fields",
    "relations",
    "settings",
    "translations",
    "shares",
    "presets",
    "notifications",
    "activity",
    "comments",
];

/// App-access user field subset (fork system permission field list).
const APP_USER_FIELDS: &[&str] = &[
    "appearance",
    "avatar",
    "description",
    "email",
    "first_name",
    "id",
    "language",
    "last_name",
    "last_page",
    "location",
    "password",
    "provider",
    "role",
    "status",
    "tags",
    "tfa_secret",
    "theme_dark",
    "theme_light",
    "title",
];

#[derive(Clone, Default)]
struct Visibility {
    /// Items collections readable by the caller → visible fields
    /// (`None` = all fields).
    readable: BTreeMap<String, Option<BTreeSet<String>>>,
    /// All non-system active collections (mutation roots exist even
    /// without read access — oracle: plain create resolves then
    /// errors, it is not a validation failure).
    all_items: Vec<String>,
}

async fn visibility(state: &AppState, acc: &Accountability) -> Visibility {
    let (registry, _) = state.schema.schema();
    let all_items: Vec<String> = registry
        .collections
        .values()
        .filter(|c| {
            !directus_schema::system_data::is_system_collection(&c.collection) && c.is_active()
        })
        .map(|c| c.collection.clone())
        .collect();
    let mut readable = BTreeMap::new();
    if acc.admin {
        for name in &all_items {
            readable.insert(name.clone(), None);
        }
    } else if let Ok(policies) = fetch_policies(&state.db, acc).await
        && let Ok(rows) = fetch_permissions(&state.db, acc, &policies, "read", None).await
    {
        for row in rows {
            if !all_items.contains(&row.collection) {
                continue;
            }
            let Some(fields) = row.fields else { continue };
            if fields.is_empty() {
                continue;
            }
            let entry = readable
                .entry(row.collection)
                .or_insert_with(|| Some(BTreeSet::new()));
            if fields.iter().any(|f| f == "*") {
                *entry = None;
            } else if let Some(set) = entry {
                set.extend(fields);
            }
        }
    }
    Visibility {
        readable,
        all_items,
    }
}

fn system_root_visible(acc: &Accountability, root: &str) -> bool {
    if root == "users_me" {
        return acc.admin || acc.app;
    }
    if acc.admin {
        return SYSTEM_ROOTS.iter().any(|(n, _)| *n == root);
    }
    acc.app && APP_SYSTEM_ROOTS.contains(&root)
}

fn system_table(root: &str) -> Option<&'static str> {
    SYSTEM_ROOTS
        .iter()
        .find(|(n, _)| *n == root)
        .map(|(_, t)| *t)
}

/// Fields selectable on a collection type for this caller.
fn visible_fields(
    state: &AppState,
    vis: &Visibility,
    acc: &Accountability,
    system: bool,
    root_or_collection: &str,
) -> Vec<String> {
    let (registry, _) = state.schema.schema();
    let table = if system {
        system_table(root_or_collection).unwrap_or(root_or_collection)
    } else {
        root_or_collection
    };
    let mut fields: Vec<String> = registry
        .collection(table)
        .map(|c| c.field_order.clone())
        .unwrap_or_default();
    // Relation alias fields (o2m pointers) + joined arrays the REST
    // read-backs carry.
    for rel in &registry.relations {
        if rel.related_collection == table
            && let Some(one) = &rel.one_field
            && !fields.contains(one)
        {
            fields.push(one.clone());
        }
    }
    let joined: &[&str] = match table {
        "directus_users" => &["policies"],
        "directus_roles" => &["children", "policies", "users"],
        "directus_policies" => &["users", "roles"],
        "directus_flows" => &["operations"],
        "directus_collections" => &["meta", "schema"],
        _ => &[],
    };
    for j in joined {
        if !fields.iter().any(|f| f == j) {
            fields.push((*j).to_owned());
        }
    }
    if !system
        && !acc.admin
        && let Some(Some(allowed)) = vis.readable.get(table)
    {
        fields.retain(|f| allowed.contains(f));
    }
    if system && !acc.admin && table == "directus_users" {
        fields.retain(|f| APP_USER_FIELDS.contains(&f.as_str()) || f == "policies");
    }
    fields
}

// ── Errors ──────────────────────────────────────────────────────────

fn validation_response(message: &str, line: usize, col: usize) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({"errors":[{
            "message": "GraphQL validation error.",
            "extensions": {
                "errors": [{"message": message, "locations": [{"line": line, "column": col}]}],
                "code": "GRAPHQL_VALIDATION"
            }
        }]})),
    )
        .into_response()
}

fn invalid_payload_response(reason: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({"errors":[{
            "message": format!("Invalid payload. {reason}."),
            "extensions": {"reason": reason, "code": "INVALID_PAYLOAD"}
        }]})),
    )
        .into_response()
}

fn suggestion<'a>(name: &str, candidates: &[&'a str]) -> Option<&'a str> {
    fn jaro(a: &str, b: &str) -> f64 {
        let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
        if a.is_empty() || b.is_empty() {
            return 0.0;
        }
        let dist = (a.len().max(b.len()) / 2).saturating_sub(1);
        let (mut am, mut bm) = (vec![false; a.len()], vec![false; b.len()]);
        let mut matches = 0usize;
        for i in 0..a.len() {
            for j in i.saturating_sub(dist)..(i + dist + 1).min(b.len()) {
                if !bm[j] && a[i] == b[j] {
                    am[i] = true;
                    bm[j] = true;
                    matches += 1;
                    break;
                }
            }
        }
        if matches == 0 {
            return 0.0;
        }
        let mut transpositions = 0usize;
        let mut k = 0usize;
        for i in 0..a.len() {
            if am[i] {
                while !bm[k] {
                    k += 1;
                }
                if a[i] != b[k] {
                    transpositions += 1;
                }
                k += 1;
            }
        }
        let m = matches as f64;
        (m / a.len() as f64 + m / b.len() as f64 + (m - (transpositions / 2) as f64) / m) / 3.0
    }
    candidates
        .iter()
        .map(|c| (jaro(name, c), *c))
        .filter(|(score, _)| *score > 0.65)
        .max_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal))
        .map(|(_, c)| c)
}

fn cannot_query(field: &Field, type_name: &str, candidates: &[&str]) -> (String, usize, usize) {
    let mut msg = format!(
        "Cannot query field \"{}\" on type \"{type_name}\".",
        field.name
    );
    if let Some(s) = suggestion(&field.name, candidates) {
        msg.push_str(&format!(" Did you mean \"{s}\"?"));
    }
    (msg, field.line, field.col)
}

// ── Value resolution / projection ───────────────────────────────────

fn resolve_value(value: &GValue, vars: &Map<String, Value>) -> Value {
    match value {
        GValue::Null => Value::Null,
        GValue::Bool(b) => Value::Bool(*b),
        GValue::Int(n) => Value::Number((*n).into()),
        GValue::Float(n) => serde_json::Number::from_f64(*n)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        GValue::Str(s) | GValue::Enum(s) => Value::String(s.clone()),
        GValue::Var(name) => vars.get(name).cloned().unwrap_or(Value::Null),
        GValue::List(items) => Value::Array(items.iter().map(|v| resolve_value(v, vars)).collect()),
        GValue::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(k, v, _, _)| (k.clone(), resolve_value(v, vars)))
                .collect(),
        ),
    }
}

fn arg_value(field: &Field, name: &str, vars: &Map<String, Value>) -> Option<Value> {
    field.arg(name).map(|v| resolve_value(v, vars))
}

/// Expand fragments + apply @skip/@include. Returns flat fields.
fn expand(
    selections: &[Selection],
    doc: &Document,
    vars: &Map<String, Value>,
    depth: usize,
) -> Result<Vec<Field>, String> {
    if depth > MAX_DEPTH {
        return Err("GraphQL query exceeds maximum selection depth.".into());
    }
    let mut out = Vec::new();
    for sel in selections {
        match sel {
            Selection::Field(f) => {
                let mut skip = false;
                for (name, args) in &f.directives {
                    let if_val = args
                        .iter()
                        .find(|(n, _, _, _)| n == "if")
                        .map(|(_, v, _, _)| resolve_value(v, vars))
                        .unwrap_or(Value::Null);
                    match name.as_str() {
                        "skip" if if_val == Value::Bool(true) => skip = true,
                        "include" if if_val == Value::Bool(false) => skip = true,
                        "skip" | "include" => {}
                        other => return Err(format!("Unknown directive \"@{other}\".")),
                    }
                }
                if !skip {
                    out.push(f.clone());
                }
            }
            Selection::FragmentSpread(name) => {
                let Some((_, inner)) = doc.fragments.get(name) else {
                    return Err(format!("Unknown fragment \"{name}\"."));
                };
                out.extend(expand(inner, doc, vars, depth + 1)?);
            }
            Selection::InlineFragment(_, inner) => {
                out.extend(expand(inner, doc, vars, depth + 1)?);
            }
        }
    }
    Ok(out)
}

/// Project a REST row/object through a GraphQL selection set.
/// Primary-key `id` values stringify (oracle GraphQL ID rendering).
fn project(
    value: &Value,
    fields: &[Field],
    doc: &Document,
    vars: &Map<String, Value>,
    type_name: &str,
) -> Value {
    match value {
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| project(item, fields, doc, vars, type_name))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::new();
            for field in fields {
                if field.name == "__typename" {
                    out.insert(field.key().to_owned(), Value::String(type_name.to_owned()));
                    continue;
                }
                let raw = map.get(&field.name).cloned().unwrap_or(Value::Null);
                let inner = expand(&field.selection, doc, vars, 0).unwrap_or_default();
                let projected = if inner.is_empty() {
                    if ["count", "sum", "avg", "min", "max"].contains(&type_name) {
                        match &raw {
                            Value::String(text) => text
                                .parse::<i64>()
                                .map(|n| Value::Number(n.into()))
                                .or_else(|_| {
                                    text.parse::<f64>()
                                        .ok()
                                        .and_then(serde_json::Number::from_f64)
                                        .map(Value::Number)
                                        .ok_or(())
                                })
                                .unwrap_or_else(|()| raw.clone()),
                            other => other.clone(),
                        }
                    } else if field.name == "id" {
                        match &raw {
                            Value::Number(n) => Value::String(n.to_string()),
                            other => other.clone(),
                        }
                    } else {
                        raw
                    }
                } else {
                    project(&raw, &inner, doc, vars, &field.name)
                };
                out.insert(field.key().to_owned(), projected);
            }
            Value::Object(out)
        }
        Value::Null => Value::Null,
        other => other.clone(),
    }
}

/// REST field paths for a selection set (`author.id` style), so the
/// items engine returns exactly the gated fields asked for.
fn field_paths(
    fields: &[Field],
    doc: &Document,
    vars: &Map<String, Value>,
    prefix: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    for field in fields {
        if field.name == "__typename" {
            continue;
        }
        let path = if prefix.is_empty() {
            field.name.clone()
        } else {
            format!("{prefix}.{}", field.name)
        };
        let inner = expand(&field.selection, doc, vars, 0).unwrap_or_default();
        if inner.is_empty() {
            out.push(path);
        } else {
            out.extend(field_paths(&inner, doc, vars, &path));
        }
    }
    if out.is_empty() {
        out.push("id".into());
    }
    out
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b',' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Translate list arguments to the REST query string the items
/// handlers sanitize/gate (filter/sort/limit/offset/page/search/deep).
fn list_query(field: &Field, vars: &Map<String, Value>, fields: &[String]) -> String {
    let mut parts = vec![format!("fields={}", url_encode(&fields.join(",")))];
    for arg in ["filter", "deep"] {
        if let Some(v) = arg_value(field, arg, vars) {
            parts.push(format!("{arg}={}", url_encode(&v.to_string())));
        }
    }
    if let Some(sort) = arg_value(field, "sort", vars) {
        let list = match &sort {
            Value::Array(items) => items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(","),
            Value::String(s) => s.clone(),
            _ => String::new(),
        };
        if !list.is_empty() {
            parts.push(format!("sort={}", url_encode(&list)));
        }
    }
    for arg in ["limit", "offset", "page"] {
        if let Some(v) = arg_value(field, arg, vars)
            && let Some(n) = v.as_i64()
        {
            parts.push(format!("{arg}={n}"));
        }
    }
    if let Some(Value::String(search)) = arg_value(field, "search", vars) {
        parts.push(format!("search={}", url_encode(&search)));
    }
    parts.join("&")
}

/// Execution error carried into the GraphQL errors array.
#[derive(Debug, Clone)]
struct GqlError {
    code: String,
    message: String,
}

impl From<DirectusError> for GqlError {
    fn from(e: DirectusError) -> Self {
        Self {
            code: e.code().to_owned(),
            message: e.message(),
        }
    }
}

/// Extract `data` from a REST handler response, or its error.
async fn response_data(resp: Response) -> Result<Value, GqlError> {
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap_or_default();
    if status.is_success() {
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        return Ok(parsed.get("data").cloned().unwrap_or(parsed));
    }
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let first = parsed
        .get("errors")
        .and_then(|e| e.as_array())
        .and_then(|a| a.first())
        .cloned();
    let code = first
        .as_ref()
        .and_then(|e| e.get("extensions"))
        .and_then(|x| x.get("code"))
        .and_then(Value::as_str)
        .unwrap_or("INTERNAL_SERVER_ERROR")
        .to_owned();
    let message = first
        .as_ref()
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("An unexpected error occurred.")
        .to_owned();
    Err(GqlError { code, message })
}

// ── Validation ──────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
enum RootKind {
    Typename,
    Schema,
    Type,
    ItemsList(String),
    ItemsById(String),
    ItemsAggregated(String),
    ItemsCreate(String, bool),
    ItemsUpdate(String, bool),
    ItemsDelete(String, bool),
    SystemList(String),
    SystemById(String),
    SystemMe,
    SystemSettings,
    SystemCreate(String, bool),
    SystemUpdate(String, bool),
    SystemDelete(String, bool),
    SystemUpdateMe,
}

fn classify(
    field: &Field,
    mutation: bool,
    system: bool,
    vis: &Visibility,
    acc: &Accountability,
) -> Option<RootKind> {
    let name = field.name.as_str();
    if !mutation {
        match name {
            "__typename" => return Some(RootKind::Typename),
            "__schema" => return Some(RootKind::Schema),
            "__type" => return Some(RootKind::Type),
            _ => {}
        }
    }
    if system {
        if mutation {
            if name == "update_users_me" && (acc.admin || acc.app) {
                return Some(RootKind::SystemUpdateMe);
            }
            if !acc.admin {
                return None;
            }
            for (root, _) in SYSTEM_ROOTS {
                if name == format!("create_{root}_item") {
                    return Some(RootKind::SystemCreate((*root).into(), false));
                }
                if name == format!("create_{root}_items") {
                    return Some(RootKind::SystemCreate((*root).into(), true));
                }
                if name == format!("update_{root}_item") {
                    return Some(RootKind::SystemUpdate((*root).into(), false));
                }
                if name == format!("update_{root}_items") {
                    return Some(RootKind::SystemUpdate((*root).into(), true));
                }
                if name == format!("delete_{root}_item") {
                    return Some(RootKind::SystemDelete((*root).into(), false));
                }
                if name == format!("delete_{root}_items") {
                    return Some(RootKind::SystemDelete((*root).into(), true));
                }
            }
            return None;
        }
        if name == "users_me" {
            return system_root_visible(acc, "users_me").then_some(RootKind::SystemMe);
        }
        if name == "settings" {
            return system_root_visible(acc, "settings").then_some(RootKind::SystemSettings);
        }
        if let Some(root) = name.strip_suffix("_by_id")
            && system_root_visible(acc, root)
        {
            return Some(RootKind::SystemById(root.into()));
        }
        if system_root_visible(acc, name) {
            return Some(RootKind::SystemList(name.into()));
        }
        return None;
    }
    if mutation {
        for coll in &vis.all_items {
            if name == format!("create_{coll}_item") {
                return Some(RootKind::ItemsCreate(coll.clone(), false));
            }
            if name == format!("create_{coll}_items") {
                return Some(RootKind::ItemsCreate(coll.clone(), true));
            }
            if name == format!("update_{coll}_item") {
                return Some(RootKind::ItemsUpdate(coll.clone(), false));
            }
            if name == format!("update_{coll}_items") {
                return Some(RootKind::ItemsUpdate(coll.clone(), true));
            }
            if name == format!("delete_{coll}_item") {
                return Some(RootKind::ItemsDelete(coll.clone(), false));
            }
            if name == format!("delete_{coll}_items") {
                return Some(RootKind::ItemsDelete(coll.clone(), true));
            }
        }
        return None;
    }
    if vis.readable.contains_key(name) {
        return Some(RootKind::ItemsList(name.into()));
    }
    if let Some(coll) = name.strip_suffix("_by_id")
        && vis.readable.contains_key(coll)
    {
        return Some(RootKind::ItemsById(coll.into()));
    }
    if let Some(coll) = name.strip_suffix("_aggregated")
        && vis.readable.contains_key(coll)
    {
        return Some(RootKind::ItemsAggregated(coll.into()));
    }
    None
}

fn root_candidates(
    mutation: bool,
    system: bool,
    vis: &Visibility,
    acc: &Accountability,
) -> Vec<String> {
    let mut out = Vec::new();
    if system {
        if mutation {
            if acc.admin || acc.app {
                out.push("update_users_me".into());
            }
            if acc.admin {
                for (root, _) in SYSTEM_ROOTS {
                    out.push(format!("create_{root}_item"));
                }
            }
        } else {
            for (root, _) in SYSTEM_ROOTS {
                if system_root_visible(acc, root) {
                    out.push((*root).into());
                }
            }
            if system_root_visible(acc, "users_me") {
                out.push("users_me".into());
            }
        }
    } else if mutation {
        for coll in &vis.all_items {
            out.push(format!("create_{coll}_item"));
        }
    } else {
        for coll in vis.readable.keys() {
            out.push(coll.clone());
            out.push(format!("{coll}_by_id"));
            out.push(format!("{coll}_aggregated"));
        }
    }
    out
}

fn allowed_args(kind: &RootKind) -> (&'static [&'static str], &'static [&'static str]) {
    // (allowed, required)
    match kind {
        RootKind::ItemsList(_) | RootKind::SystemList(_) => (
            &[
                "filter", "sort", "limit", "offset", "page", "search", "deep",
            ],
            &[],
        ),
        RootKind::ItemsById(_) | RootKind::SystemById(_) => (&["id"], &["id"]),
        RootKind::ItemsAggregated(_) => (
            &[
                "filter", "sort", "limit", "offset", "page", "search", "groupBy",
            ],
            &[],
        ),
        RootKind::ItemsCreate(_, _) | RootKind::SystemCreate(_, _) => (&["data"], &["data"]),
        RootKind::ItemsUpdate(_, false) | RootKind::SystemUpdate(_, false) => {
            (&["id", "data"], &["id", "data"])
        }
        RootKind::ItemsUpdate(_, true) | RootKind::SystemUpdate(_, true) => {
            (&["ids", "data"], &["data"])
        }
        RootKind::ItemsDelete(_, false) | RootKind::SystemDelete(_, false) => (&["id"], &["id"]),
        RootKind::ItemsDelete(_, true) | RootKind::SystemDelete(_, true) => (&["ids"], &["ids"]),
        RootKind::SystemUpdateMe => (&["data"], &["data"]),
        RootKind::Type => (&["name"], &["name"]),
        _ => (&[], &[]),
    }
}

fn input_type_name(kind: &RootKind) -> String {
    match kind {
        RootKind::ItemsCreate(c, _) | RootKind::SystemCreate(c, _) => format!("create_{c}_input"),
        RootKind::ItemsUpdate(c, _) | RootKind::SystemUpdate(c, _) => format!("update_{c}_input"),
        RootKind::SystemUpdateMe => "update_users_input".into(),
        _ => "input".into(),
    }
}

/// Validate selection subfields against a collection type. Free-form
/// JSON/meta/schema subtrees are not field-checked (oracle types them
/// as JSON); relation fields recurse into the related collection.
#[allow(clippy::too_many_arguments)]
fn validate_selection(
    state: &AppState,
    vis: &Visibility,
    acc: &Accountability,
    system: bool,
    table: &str,
    type_name: &str,
    fields: &[Field],
    doc: &Document,
    vars: &Map<String, Value>,
) -> Result<(), (String, usize, usize)> {
    let allowed = visible_fields(state, vis, acc, system, table);
    let (registry, _) = state.schema.schema();
    for field in fields {
        if field.name == "__typename" {
            continue;
        }
        if !allowed.contains(&field.name) {
            let candidates: Vec<&str> = allowed.iter().map(String::as_str).collect();
            return Err(cannot_query(field, type_name, &candidates));
        }
        let inner =
            expand(&field.selection, doc, vars, 0).map_err(|m| (m, field.line, field.col))?;
        if !inner.is_empty()
            && let Some(related) = registry.related_collection_of(table, &field.name)
        {
            let related_system = directus_schema::system_data::is_system_collection(related);
            let related_root = related.strip_prefix("directus_").unwrap_or(related);
            validate_selection(
                state,
                vis,
                acc,
                related_system,
                if related_system {
                    related_root
                } else {
                    related
                },
                related,
                &inner,
                doc,
                vars,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_root(
    state: &AppState,
    vis: &Visibility,
    acc: &Accountability,
    system: bool,
    mutation: bool,
    field: &Field,
    doc: &Document,
    vars: &Map<String, Value>,
) -> Result<RootKind, (String, usize, usize)> {
    let Some(kind) = classify(field, mutation, system, vis, acc) else {
        // Oracle: root-field validation errors carry no suggestion.
        return Err(cannot_query(
            field,
            if mutation { "Mutation" } else { "Query" },
            &[],
        ));
    };
    let (allowed, required) = allowed_args(&kind);
    for (name, _, line, col) in &field.args {
        if !allowed.contains(&name.as_str()) {
            return Err((
                format!(
                    "Unknown argument \"{name}\" on field \"{}.{}\" .",
                    if mutation { "Mutation" } else { "Query" },
                    field.name
                )
                .replace(" .", "."),
                *line,
                *col,
            ));
        }
    }
    for req in required {
        if field.arg(req).is_none() {
            let type_spelling = match *req {
                "data" => format!("{}!", input_type_name(&kind)),
                "id" => "ID!".into(),
                "ids" => "[ID!]!".into(),
                "name" => "String!".into(),
                _ => "String!".into(),
            };
            return Err((
                format!(
                    "Field \"{}\" argument \"{req}\" of type \"{type_spelling}\" is required, but it was not provided.",
                    field.name
                ),
                field.line,
                field.col,
            ));
        }
    }
    // Data input keys must be defined fields (oracle validation).
    if let Some(GValue::Object(keys)) = field.arg("data") {
        let (table, sys) = match &kind {
            RootKind::ItemsCreate(c, _) | RootKind::ItemsUpdate(c, _) => (c.as_str(), false),
            RootKind::SystemCreate(r, _) | RootKind::SystemUpdate(r, _) => (r.as_str(), true),
            RootKind::SystemUpdateMe => ("users", true),
            _ => ("", system),
        };
        if !table.is_empty() {
            let (registry, _) = state.schema.schema();
            let physical = if sys {
                system_table(table).unwrap_or(table)
            } else {
                table
            };
            let defined: Vec<String> = registry
                .collection(physical)
                .map(|c| c.field_order.clone())
                .unwrap_or_default();
            for (key, _, line, col) in keys {
                if !defined.contains(key) {
                    let candidates: Vec<&str> = defined.iter().map(String::as_str).collect();
                    let mut msg = format!(
                        "Field \"{key}\" is not defined by type \"{}\".",
                        input_type_name(&kind)
                    );
                    if let Some(s) = suggestion(key, &candidates) {
                        msg.push_str(&format!(" Did you mean \"{s}\"?"));
                    }
                    return Err((msg, *line, *col));
                }
            }
        }
    }
    if let Some(GValue::List(items)) = field.arg("data") {
        for item in items {
            if let GValue::Object(keys) = item {
                let (table, sys) = match &kind {
                    RootKind::ItemsCreate(c, _) | RootKind::ItemsUpdate(c, _) => {
                        (c.as_str(), false)
                    }
                    RootKind::SystemCreate(r, _) | RootKind::SystemUpdate(r, _) => {
                        (r.as_str(), true)
                    }
                    _ => ("", system),
                };
                if !table.is_empty() {
                    let (registry, _) = state.schema.schema();
                    let physical = if sys {
                        system_table(table).unwrap_or(table)
                    } else {
                        table
                    };
                    let defined: Vec<String> = registry
                        .collection(physical)
                        .map(|c| c.field_order.clone())
                        .unwrap_or_default();
                    for (key, _, line, col) in keys {
                        if !defined.contains(key) {
                            let candidates: Vec<&str> =
                                defined.iter().map(String::as_str).collect();
                            let mut msg = format!(
                                "Field \"{key}\" is not defined by type \"{}\".",
                                input_type_name(&kind)
                            );
                            if let Some(s) = suggestion(key, &candidates) {
                                msg.push_str(&format!(" Did you mean \"{s}\"?"));
                            }
                            return Err((msg, *line, *col));
                        }
                    }
                }
            }
        }
    }
    // Subfield validation.
    let inner = expand(&field.selection, doc, vars, 0).map_err(|m| (m, field.line, field.col))?;
    match &kind {
        RootKind::ItemsList(c) | RootKind::ItemsById(c) => {
            validate_selection(state, vis, acc, false, c, c, &inner, doc, vars)?;
        }
        RootKind::ItemsCreate(c, _) | RootKind::ItemsUpdate(c, _) => {
            validate_selection(state, vis, acc, false, c, c, &inner, doc, vars)?;
        }
        RootKind::ItemsAggregated(c) => {
            let allowed = visible_fields(state, vis, acc, false, c);
            for f in &inner {
                if !["count", "sum", "avg", "min", "max", "group", "__typename"]
                    .contains(&f.name.as_str())
                {
                    return Err(cannot_query(
                        f,
                        &format!("{c}_aggregated"),
                        &["count", "sum", "avg", "min", "max", "group"],
                    ));
                }
                let sub = expand(&f.selection, doc, vars, 0).map_err(|m| (m, f.line, f.col))?;
                for s in &sub {
                    if s.name != "__typename" && !allowed.contains(&s.name) {
                        let candidates: Vec<&str> = allowed.iter().map(String::as_str).collect();
                        return Err(cannot_query(s, &format!("{c}_aggregated"), &candidates));
                    }
                }
            }
        }
        RootKind::SystemList(r) | RootKind::SystemById(r) => {
            validate_selection(state, vis, acc, true, r, r, &inner, doc, vars)?;
        }
        RootKind::SystemCreate(r, _) | RootKind::SystemUpdate(r, _) => {
            validate_selection(state, vis, acc, true, r, r, &inner, doc, vars)?;
        }
        RootKind::SystemMe | RootKind::SystemUpdateMe => {
            validate_selection(state, vis, acc, true, "users", "users", &inner, doc, vars)?;
        }
        RootKind::SystemSettings => {
            validate_selection(
                state, vis, acc, true, "settings", "settings", &inner, doc, vars,
            )?;
        }
        RootKind::ItemsDelete(_, batch) | RootKind::SystemDelete(_, batch) => {
            let want = if *batch { "ids" } else { "id" };
            for f in &inner {
                if f.name != want && f.name != "__typename" {
                    return Err(cannot_query(f, "delete_result", &[want]));
                }
            }
        }
        RootKind::Typename | RootKind::Schema | RootKind::Type => {}
    }
    Ok(kind)
}

// ── Execution ───────────────────────────────────────────────────────

fn key_string(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn forbidden_error() -> GqlError {
    GqlError {
        code: "FORBIDDEN".into(),
        message: "You don't have permission to access this.".into(),
    }
}

/// In-memory filter/sort/limit for system lists (handler data is
/// already privilege-filtered; this only narrows).
fn apply_list_args(mut rows: Vec<Value>, field: &Field, vars: &Map<String, Value>) -> Vec<Value> {
    if let Some(filter) = arg_value(field, "filter", vars) {
        rows.retain(|row| matches_filter(row, &filter));
    }
    if let Some(Value::String(search)) = arg_value(field, "search", vars) {
        let needle = search.to_lowercase();
        rows.retain(|row| row.to_string().to_lowercase().contains(&needle));
    }
    if let Some(sort) = arg_value(field, "sort", vars) {
        let keys: Vec<String> = match &sort {
            Value::Array(items) => items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            Value::String(s) => vec![s.clone()],
            _ => Vec::new(),
        };
        for key in keys.iter().rev() {
            let (desc, name) = match key.strip_prefix('-') {
                Some(rest) => (true, rest.to_owned()),
                None => (false, key.clone()),
            };
            rows.sort_by(|a, b| {
                let ord = compare_values(a.get(&name), b.get(&name));
                if desc { ord.reverse() } else { ord }
            });
        }
    }
    let offset = arg_value(field, "offset", vars)
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        .max(0) as usize;
    let page = arg_value(field, "page", vars).and_then(|v| v.as_i64());
    let limit = arg_value(field, "limit", vars).and_then(|v| v.as_i64());
    let start = match (page, limit) {
        (Some(p), Some(l)) if p > 0 && l > 0 => ((p - 1) * l) as usize,
        _ => offset,
    };
    if start > 0 {
        rows = rows.into_iter().skip(start).collect();
    }
    if let Some(l) = limit
        && l >= 0
    {
        rows.truncate(l as usize);
    }
    rows
}

fn compare_values(a: Option<&Value>, b: Option<&Value>) -> std::cmp::Ordering {
    match (a, b) {
        (Some(Value::Number(x)), Some(Value::Number(y))) => x
            .as_f64()
            .partial_cmp(&y.as_f64())
            .unwrap_or(std::cmp::Ordering::Equal),
        (Some(Value::String(x)), Some(Value::String(y))) => x.cmp(y),
        (Some(Value::Bool(x)), Some(Value::Bool(y))) => x.cmp(y),
        (None | Some(Value::Null), None | Some(Value::Null)) => std::cmp::Ordering::Equal,
        (None | Some(Value::Null), _) => std::cmp::Ordering::Less,
        (_, None | Some(Value::Null)) => std::cmp::Ordering::Greater,
        (x, y) => x.map(Value::to_string).cmp(&y.map(Value::to_string)),
    }
}

fn matches_filter(row: &Value, filter: &Value) -> bool {
    let Value::Object(map) = filter else {
        return true;
    };
    for (key, cond) in map {
        match key.as_str() {
            "_and" => {
                if let Value::Array(branches) = cond
                    && !branches.iter().all(|b| matches_filter(row, b))
                {
                    return false;
                }
            }
            "_or" => {
                if let Value::Array(branches) = cond
                    && !branches.iter().any(|b| matches_filter(row, b))
                {
                    return false;
                }
            }
            field => {
                let actual = row.get(field).cloned().unwrap_or(Value::Null);
                if let Value::Object(ops) = cond {
                    for (op, expected) in ops {
                        let ok = match op.as_str() {
                            "_eq" => &actual == expected,
                            "_neq" => &actual != expected,
                            "_null" => actual.is_null(),
                            "_nnull" => !actual.is_null(),
                            "_in" => expected.as_array().is_some_and(|a| a.contains(&actual)),
                            "_nin" => expected.as_array().is_some_and(|a| !a.contains(&actual)),
                            "_contains" => actual
                                .as_str()
                                .zip(expected.as_str())
                                .is_some_and(|(a, e)| a.contains(e)),
                            "_icontains" => actual
                                .as_str()
                                .zip(expected.as_str())
                                .is_some_and(|(a, e)| a.to_lowercase().contains(&e.to_lowercase())),
                            "_gt" => {
                                compare_values(Some(&actual), Some(expected))
                                    == std::cmp::Ordering::Greater
                            }
                            "_gte" => {
                                compare_values(Some(&actual), Some(expected))
                                    != std::cmp::Ordering::Less
                            }
                            "_lt" => {
                                compare_values(Some(&actual), Some(expected))
                                    == std::cmp::Ordering::Less
                            }
                            "_lte" => {
                                compare_values(Some(&actual), Some(expected))
                                    != std::cmp::Ordering::Greater
                            }
                            _ => false,
                        };
                        if !ok {
                            return false;
                        }
                    }
                } else if &actual != cond {
                    return false;
                }
            }
        }
    }
    true
}

async fn system_list_data(
    state: &AppState,
    acc: &Accountability,
    root: &str,
) -> Result<Value, GqlError> {
    let accountable = || Accountable(acc.clone());
    let resp = match root {
        "users" => reads::users_many(State(state.clone()), accountable()).await,
        "roles" => reads::roles_many(State(state.clone()), accountable()).await,
        "policies" => reads::policies_many(State(state.clone()), accountable()).await,
        "permissions" => reads::permissions_many(State(state.clone()), accountable()).await,
        "access" => reads::access_many(State(state.clone()), accountable()).await,
        "collections" => reads::collections_many(State(state.clone()), accountable()).await,
        "fields" => reads::fields_many(State(state.clone()), accountable()).await,
        "relations" => reads::relations_many(State(state.clone()), accountable()).await,
        "files" => management::files_many(State(state.clone()), accountable()).await,
        "folders" => management::folders_many(State(state.clone()), accountable()).await,
        "flows" => management::flows_many(State(state.clone()), accountable()).await,
        "operations" => management::operations_many(State(state.clone()), accountable()).await,
        "presets" => management::presets_many(State(state.clone()), accountable()).await,
        "translations" => management::translations_many(State(state.clone()), accountable()).await,
        "dashboards" => management::dashboards_many(State(state.clone()), accountable()).await,
        "notifications" => {
            management::notifications_many(State(state.clone()), accountable()).await
        }
        "shares" => management::shares_many(State(state.clone()), accountable()).await,
        "activity" => management::activity_many(State(state.clone()), accountable()).await,
        "revisions" => management::revisions_many(State(state.clone()), accountable()).await,
        other => {
            let table = system_table(other).ok_or_else(forbidden_error)?;
            management::require_admin_or_app(acc, table).map_err(GqlError::from)?;
            let rows = management::fetch_all(state, table)
                .await
                .map_err(GqlError::from)?;
            return Ok(Value::Array(
                rows.into_iter()
                    .map(|r| management::shaped(state, table, r))
                    .collect(),
            ));
        }
    };
    response_data(resp).await
}

fn scalar_type_name(registry_type: &str) -> &'static str {
    match registry_type {
        "integer" | "bigInteger" => "Int",
        "float" | "decimal" => "Float",
        "boolean" => "Boolean",
        "uuid" => "ID",
        "json" | "csv" => "JSON",
        "dateTime" | "timestamp" | "date" | "time" => "DateTime",
        _ => "String",
    }
}

#[allow(clippy::too_many_arguments)]
fn introspect_type(
    state: &AppState,
    vis: &Visibility,
    acc: &Accountability,
    system: bool,
    name: &str,
    inner: &[Field],
    doc: &Document,
    vars: &Map<String, Value>,
) -> Value {
    // Resolve the named type to (kind, field names with type names).
    let (registry, _) = state.schema.schema();
    let mut kind = "OBJECT";
    let mut fields: Vec<(String, String)> = Vec::new();
    if name == "Query" || name == "Mutation" {
        let mutation = name == "Mutation";
        for root in root_candidates(mutation, system, vis, acc) {
            fields.push((root.clone(), root));
        }
        if !mutation {
            fields.push(("__schema".into(), "__Schema".into()));
            fields.push(("__type".into(), "__Type".into()));
        }
    } else if let Some(coll) = registry.collection(name) {
        for f in &coll.field_order {
            let t = coll
                .fields
                .get(f)
                .map(|x| scalar_type_name(&x.r#type).to_owned())
                .unwrap_or_else(|| "String".into());
            fields.push((f.clone(), t));
        }
    } else if system && let Some(table) = system_table(name) {
        if let Some(coll) = registry.collection(table) {
            for f in &coll.field_order {
                let t = coll
                    .fields
                    .get(f)
                    .map(|x| scalar_type_name(&x.r#type).to_owned())
                    .unwrap_or_else(|| "String".into());
                fields.push((f.clone(), t));
            }
        }
    } else if [
        "String", "Int", "Float", "Boolean", "ID", "JSON", "DateTime",
    ]
    .contains(&name)
    {
        kind = "SCALAR";
    } else {
        return Value::Null;
    }
    let mut obj = Map::new();
    for field in inner {
        let value = match field.name.as_str() {
            "name" => Value::String(name.to_owned()),
            "kind" => Value::String(kind.into()),
            "description" => Value::Null,
            "fields" => {
                if kind != "OBJECT" {
                    Value::Null
                } else {
                    let sub = expand(&field.selection, doc, vars, 0).unwrap_or_default();
                    Value::Array(
                        fields
                            .iter()
                            .map(|(fname, ftype)| {
                                let mut entry = Map::new();
                                for sf in &sub {
                                    match sf.name.as_str() {
                                        "name" => {
                                            entry.insert(
                                                sf.key().into(),
                                                Value::String(fname.clone()),
                                            );
                                        }
                                        "description" => {
                                            entry.insert(sf.key().into(), Value::Null);
                                        }
                                        "args" => {
                                            entry.insert(sf.key().into(), Value::Array(Vec::new()));
                                        }
                                        "type" => {
                                            let tsub = expand(&sf.selection, doc, vars, 0)
                                                .unwrap_or_default();
                                            let mut t = Map::new();
                                            for tf in &tsub {
                                                match tf.name.as_str() {
                                                    "name" => {
                                                        t.insert(
                                                            tf.key().into(),
                                                            Value::String(ftype.clone()),
                                                        );
                                                    }
                                                    "kind" => {
                                                        t.insert(
                                                            tf.key().into(),
                                                            Value::String("OBJECT".into()),
                                                        );
                                                    }
                                                    _ => {
                                                        t.insert(tf.key().into(), Value::Null);
                                                    }
                                                }
                                            }
                                            entry.insert(sf.key().into(), Value::Object(t));
                                        }
                                        _ => {
                                            entry.insert(sf.key().into(), Value::Null);
                                        }
                                    }
                                }
                                Value::Object(entry)
                            })
                            .collect(),
                    )
                }
            }
            _ => Value::Null,
        };
        obj.insert(field.key().to_owned(), value);
    }
    Value::Object(obj)
}

fn introspect_schema(
    state: &AppState,
    vis: &Visibility,
    acc: &Accountability,
    system: bool,
    inner: &[Field],
    doc: &Document,
    vars: &Map<String, Value>,
) -> Value {
    let mut obj = Map::new();
    for field in inner {
        let value = match field.name.as_str() {
            "queryType" => {
                let sub = expand(&field.selection, doc, vars, 0).unwrap_or_default();
                introspect_type(state, vis, acc, system, "Query", &sub, doc, vars)
            }
            "mutationType" => {
                let sub = expand(&field.selection, doc, vars, 0).unwrap_or_default();
                introspect_type(state, vis, acc, system, "Mutation", &sub, doc, vars)
            }
            "subscriptionType" => Value::Null,
            "types" => {
                let sub = expand(&field.selection, doc, vars, 0).unwrap_or_default();
                let mut names: Vec<String> = vec!["Query".into(), "Mutation".into()];
                if system {
                    names.extend(
                        SYSTEM_ROOTS
                            .iter()
                            .filter(|(r, _)| system_root_visible(acc, r))
                            .map(|(r, _)| (*r).into()),
                    );
                } else {
                    names.extend(vis.readable.keys().cloned());
                }
                Value::Array(
                    names
                        .iter()
                        .map(|n| introspect_type(state, vis, acc, system, n, &sub, doc, vars))
                        .collect(),
                )
            }
            "directives" => Value::Array(Vec::new()),
            _ => Value::Null,
        };
        obj.insert(field.key().to_owned(), value);
    }
    Value::Object(obj)
}

#[allow(clippy::too_many_arguments)]
async fn execute_root(
    state: &AppState,
    vis: &Visibility,
    acc: &Accountability,
    system: bool,
    kind: &RootKind,
    field: &Field,
    doc: &Document,
    vars: &Map<String, Value>,
) -> Result<Value, GqlError> {
    let inner = expand(&field.selection, doc, vars, 0).map_err(|m| GqlError {
        code: "GRAPHQL_VALIDATION".into(),
        message: m,
    })?;
    match kind {
        RootKind::Typename => Ok(Value::String("Query".into())),
        RootKind::Schema => Ok(introspect_schema(
            state, vis, acc, system, &inner, doc, vars,
        )),
        RootKind::Type => {
            let name = arg_value(field, "name", vars)
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            Ok(introspect_type(
                state, vis, acc, system, &name, &inner, doc, vars,
            ))
        }
        RootKind::ItemsList(coll) => {
            let (registry, _) = state.schema.schema();
            let singleton = registry.collection(coll).is_some_and(|c| c.singleton);
            let paths = field_paths(&inner, doc, vars, "");
            let query = list_query(field, vars, &paths);
            let resp = items::handle_read_many(state, coll, &query, acc)
                .await
                .map_err(GqlError::from)?;
            let data = response_data(resp).await?;
            if singleton {
                let first = data
                    .as_array()
                    .and_then(|a| a.first().cloned())
                    .unwrap_or(Value::Null);
                Ok(project(&first, &inner, doc, vars, coll))
            } else {
                Ok(project(&data, &inner, doc, vars, coll))
            }
        }
        RootKind::ItemsById(coll) => {
            let id = arg_value(field, "id", vars)
                .and_then(|v| key_string(&v))
                .unwrap_or_default();
            let paths = field_paths(&inner, doc, vars, "");
            let query = format!("fields={}", url_encode(&paths.join(",")));
            let resp = items::handle_read_one(state, coll, &id, &query, acc)
                .await
                .map_err(GqlError::from)?;
            let data = response_data(resp).await?;
            Ok(project(&data, &inner, doc, vars, coll))
        }
        RootKind::ItemsAggregated(coll) => {
            let mut parts = vec!["fields=id".to_owned()];
            for f in &inner {
                if ["count", "sum", "avg", "min", "max"].contains(&f.name.as_str()) {
                    let sub = expand(&f.selection, doc, vars, 0).unwrap_or_default();
                    let names: Vec<String> = sub.iter().map(|s| s.name.clone()).collect();
                    if !names.is_empty() {
                        parts.push(format!(
                            "aggregate[{}]={}",
                            f.name,
                            url_encode(&names.join(","))
                        ));
                    }
                }
            }
            if let Some(group) = arg_value(field, "groupBy", vars) {
                let names: Vec<String> = match &group {
                    Value::Array(items) => items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect(),
                    Value::String(s) => vec![s.clone()],
                    _ => Vec::new(),
                };
                for name in names {
                    parts.push(format!("groupBy[]={}", url_encode(&name)));
                }
            }
            for arg in ["filter", "search"] {
                if let Some(v) = arg_value(field, arg, vars) {
                    let text = if arg == "search" {
                        v.as_str().unwrap_or_default().to_owned()
                    } else {
                        v.to_string()
                    };
                    parts.push(format!("{arg}={}", url_encode(&text)));
                }
            }
            for arg in ["limit", "offset"] {
                if let Some(n) = arg_value(field, arg, vars).and_then(|v| v.as_i64()) {
                    parts.push(format!("{arg}={n}"));
                }
            }
            let resp = items::handle_read_many(state, coll, &parts.join("&"), acc)
                .await
                .map_err(GqlError::from)?;
            let data = response_data(resp).await?;
            // Normalise group shape: REST rows may carry group fields
            // flat; GraphQL nests them under `group`.
            let group_names: Vec<String> = match arg_value(field, "groupBy", vars) {
                Some(Value::Array(items)) => items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect(),
                Some(Value::String(s)) => vec![s],
                _ => Vec::new(),
            };
            let normalised = match data {
                Value::Array(rows) => Value::Array(
                    rows.into_iter()
                        .map(|row| {
                            if let Value::Object(mut map) = row {
                                if !group_names.is_empty() && !map.contains_key("group") {
                                    let mut group = Map::new();
                                    for name in &group_names {
                                        if let Some(v) = map.remove(name) {
                                            group.insert(name.clone(), v);
                                        }
                                    }
                                    map.insert("group".into(), Value::Object(group));
                                }
                                Value::Object(map)
                            } else {
                                row
                            }
                        })
                        .collect(),
                ),
                other => other,
            };
            Ok(project(
                &normalised,
                &inner,
                doc,
                vars,
                &format!("{coll}_aggregated"),
            ))
        }
        RootKind::ItemsCreate(coll, batch) => {
            let data = arg_value(field, "data", vars).unwrap_or(Value::Null);
            if *batch {
                let rows = data.as_array().cloned().unwrap_or_else(|| vec![data]);
                let mut out = Vec::new();
                for row in &rows {
                    let resp = items::handle_create_one(state, coll, row, acc)
                        .await
                        .map_err(GqlError::from)?;
                    out.push(response_data(resp).await?);
                }
                Ok(project(&Value::Array(out), &inner, doc, vars, coll))
            } else {
                let resp = items::handle_create_one(state, coll, &data, acc)
                    .await
                    .map_err(GqlError::from)?;
                let created = response_data(resp).await?;
                Ok(project(&created, &inner, doc, vars, coll))
            }
        }
        RootKind::ItemsUpdate(coll, batch) => {
            let data = arg_value(field, "data", vars).unwrap_or(Value::Null);
            if *batch {
                let body = if data.is_array() {
                    data
                } else {
                    let ids = arg_value(field, "ids", vars).unwrap_or(Value::Array(Vec::new()));
                    serde_json::json!({"keys": ids, "data": data})
                };
                let resp = items::handle_update_many(state, coll, &body, acc)
                    .await
                    .map_err(GqlError::from)?;
                let updated = response_data(resp).await?;
                Ok(project(&updated, &inner, doc, vars, coll))
            } else {
                let id = arg_value(field, "id", vars)
                    .and_then(|v| key_string(&v))
                    .unwrap_or_default();
                let resp = items::handle_update_one(state, coll, &id, &data, acc)
                    .await
                    .map_err(GqlError::from)?;
                let updated = response_data(resp).await?;
                Ok(project(&updated, &inner, doc, vars, coll))
            }
        }
        RootKind::ItemsDelete(coll, batch) => {
            if *batch {
                let ids = arg_value(field, "ids", vars).unwrap_or(Value::Array(Vec::new()));
                let keys: Vec<String> = ids
                    .as_array()
                    .map(|a| a.iter().filter_map(key_string).collect())
                    .unwrap_or_default();
                let resp = items::handle_delete(state, coll, &keys, acc)
                    .await
                    .map_err(GqlError::from)?;
                let _ = response_data(resp).await?;
                let result = serde_json::json!({"ids": keys});
                Ok(project(&result, &inner, doc, vars, "delete_result"))
            } else {
                let id = arg_value(field, "id", vars)
                    .and_then(|v| key_string(&v))
                    .unwrap_or_default();
                let resp = items::handle_delete(state, coll, std::slice::from_ref(&id), acc)
                    .await
                    .map_err(GqlError::from)?;
                let _ = response_data(resp).await?;
                let result = serde_json::json!({"id": id});
                Ok(project(&result, &inner, doc, vars, "delete_result"))
            }
        }
        RootKind::SystemList(root) => {
            let data = system_list_data(state, acc, root).await?;
            let rows = data.as_array().cloned().unwrap_or_default();
            let rows = apply_list_args(rows, field, vars);
            Ok(project(&Value::Array(rows), &inner, doc, vars, root))
        }
        RootKind::SystemById(root) => {
            let id = arg_value(field, "id", vars)
                .and_then(|v| key_string(&v))
                .unwrap_or_default();
            if !acc.admin && root == "users" && acc.user.as_deref() != Some(id.as_str()) {
                return Err(forbidden_error());
            }
            if root == "collections" {
                let data = system_list_data(state, acc, root).await?;
                let found = data
                    .as_array()
                    .and_then(|rows| {
                        rows.iter()
                            .find(|r| {
                                r.get("collection").and_then(Value::as_str) == Some(id.as_str())
                            })
                            .cloned()
                    })
                    .ok_or_else(forbidden_error)?;
                return Ok(project(&found, &inner, doc, vars, root));
            }
            let table = system_table(root).ok_or_else(forbidden_error)?;
            let row = management::fetch_one(state, table, &id)
                .await
                .map_err(GqlError::from)?
                .ok_or_else(forbidden_error)?;
            let shaped = management::shaped(state, table, row);
            Ok(project(&shaped, &inner, doc, vars, root))
        }
        RootKind::SystemMe => {
            let resp = reads::users_me(State(state.clone()), Accountable(acc.clone())).await;
            let data = response_data(resp).await?;
            Ok(project(&data, &inner, doc, vars, "users"))
        }
        RootKind::SystemSettings => {
            let resp =
                management::settings_read(State(state.clone()), Accountable(acc.clone())).await;
            let data = response_data(resp).await?;
            Ok(project(&data, &inner, doc, vars, "settings"))
        }
        RootKind::SystemUpdateMe => {
            let data = arg_value(field, "data", vars).unwrap_or(Value::Null);
            let raw = serde_json::to_vec(&data).unwrap_or_default();
            let resp = management::users_me_update(
                State(state.clone()),
                Accountable(acc.clone()),
                axum::body::Bytes::from(raw),
            )
            .await;
            let updated = response_data(resp).await?;
            Ok(project(&updated, &inner, doc, vars, "users"))
        }
        RootKind::SystemCreate(root, batch) => {
            let table = system_table(root).ok_or_else(forbidden_error)?;
            let data = arg_value(field, "data", vars).unwrap_or(Value::Null);
            if *batch {
                let rows = data.as_array().cloned().unwrap_or_else(|| vec![data]);
                let mut out = Vec::new();
                for row in &rows {
                    let raw = serde_json::to_vec(row).unwrap_or_default();
                    let resp = management::create_impl(state, table, acc, &raw)
                        .await
                        .map_err(GqlError::from)?;
                    out.push(response_data(resp).await?);
                }
                Ok(project(&Value::Array(out), &inner, doc, vars, root))
            } else {
                let raw = serde_json::to_vec(&data).unwrap_or_default();
                let resp = management::create_impl(state, table, acc, &raw)
                    .await
                    .map_err(GqlError::from)?;
                let created = response_data(resp).await?;
                Ok(project(&created, &inner, doc, vars, root))
            }
        }
        RootKind::SystemUpdate(root, batch) => {
            let table = system_table(root).ok_or_else(forbidden_error)?;
            let data = arg_value(field, "data", vars).unwrap_or(Value::Null);
            if *batch {
                let ids = arg_value(field, "ids", vars).unwrap_or(Value::Array(Vec::new()));
                let keys: Vec<String> = ids
                    .as_array()
                    .map(|a| a.iter().filter_map(key_string).collect())
                    .unwrap_or_default();
                let mut out = Vec::new();
                for key in &keys {
                    let raw = serde_json::to_vec(&data).unwrap_or_default();
                    let resp = management::update_impl(state, table, key, acc, &raw)
                        .await
                        .map_err(GqlError::from)?;
                    out.push(response_data(resp).await?);
                }
                Ok(project(&Value::Array(out), &inner, doc, vars, root))
            } else {
                let id = arg_value(field, "id", vars)
                    .and_then(|v| key_string(&v))
                    .unwrap_or_default();
                let raw = serde_json::to_vec(&data).unwrap_or_default();
                let resp = management::update_impl(state, table, &id, acc, &raw)
                    .await
                    .map_err(GqlError::from)?;
                let updated = response_data(resp).await?;
                Ok(project(&updated, &inner, doc, vars, root))
            }
        }
        RootKind::SystemDelete(root, batch) => {
            let table = system_table(root).ok_or_else(forbidden_error)?;
            if *batch {
                let ids = arg_value(field, "ids", vars).unwrap_or(Value::Array(Vec::new()));
                let keys: Vec<String> = ids
                    .as_array()
                    .map(|a| a.iter().filter_map(key_string).collect())
                    .unwrap_or_default();
                for key in &keys {
                    let resp = management::delete_impl(state, table, key, acc)
                        .await
                        .map_err(GqlError::from)?;
                    let _ = response_data(resp).await?;
                }
                let result = serde_json::json!({"ids": keys});
                Ok(project(&result, &inner, doc, vars, "delete_result"))
            } else {
                let id = arg_value(field, "id", vars)
                    .and_then(|v| key_string(&v))
                    .unwrap_or_default();
                let resp = management::delete_impl(state, table, &id, acc)
                    .await
                    .map_err(GqlError::from)?;
                let _ = response_data(resp).await?;
                let result = serde_json::json!({"id": id});
                Ok(project(&result, &inner, doc, vars, "delete_result"))
            }
        }
    }
}

// ── Handler ─────────────────────────────────────────────────────────

async fn run_graphql(
    state: &AppState,
    acc: &Accountability,
    system: bool,
    query: &str,
    variables: &Map<String, Value>,
    operation_name: Option<&str>,
) -> Response {
    if query.len() > MAX_QUERY_BYTES {
        return invalid_payload_response("GraphQL query exceeds maximum size");
    }
    let toks = match lex(query) {
        Ok(t) => t,
        Err((msg, line, col)) => return validation_response(&msg, line, col),
    };
    let mut parser = Parser { toks, pos: 0 };
    let doc = match parser.parse_document() {
        Ok(d) => d,
        Err((msg, line, col)) => return validation_response(&msg, line, col),
    };
    let operation = match operation_name {
        Some(name) => doc
            .operations
            .iter()
            .find(|o| o.name.as_deref() == Some(name)),
        None if doc.operations.len() == 1 => doc.operations.first(),
        None => doc
            .operations
            .iter()
            .find(|o| o.name.is_none())
            .or_else(|| doc.operations.first()),
    };
    let Some(operation) = operation else {
        return validation_response(
            "Must provide operation name if query contains multiple operations.",
            1,
            1,
        );
    };
    // Variables: defaults under provided values; required enforced.
    let mut vars = Map::new();
    for (name, default, required) in &operation.var_defs {
        if let Some(v) = variables.get(name) {
            vars.insert(name.clone(), v.clone());
        } else if let Some(d) = default {
            vars.insert(name.clone(), resolve_value(d, variables));
        } else if *required {
            return validation_response(
                &format!("Variable \"${name}\" of required type was not provided."),
                1,
                1,
            );
        }
    }
    for (k, v) in variables {
        vars.entry(k.clone()).or_insert_with(|| v.clone());
    }
    let roots = match expand(&operation.selection, &doc, &vars, 0) {
        Ok(r) => r,
        Err(m) => return validation_response(&m, 1, 1),
    };
    if roots.len() > MAX_ROOT_FIELDS {
        return invalid_payload_response("GraphQL query exceeds maximum root fields");
    }
    let vis = visibility(state, acc).await;
    // Validation phase: every root checked before any execution
    // (oracle: invalid document executes nothing).
    let mut kinds = Vec::new();
    for field in &roots {
        match validate_root(
            state,
            &vis,
            acc,
            system,
            operation.mutation,
            field,
            &doc,
            &vars,
        ) {
            Ok(kind) => kinds.push(kind),
            Err((msg, line, col)) => return validation_response(&msg, line, col),
        }
    }
    let mut data = Map::new();
    let mut errors: Vec<Value> = Vec::new();
    for (field, kind) in roots.iter().zip(kinds.iter()) {
        match execute_root(state, &vis, acc, system, kind, field, &doc, &vars).await {
            Ok(value) => {
                data.insert(field.key().to_owned(), value);
            }
            Err(e) => {
                // Oracle quirk: non-admin items mutations that the gate
                // refuses surface as a bare INTERNAL_SERVER_ERROR with
                // no data key (resolver throws outside the field).
                if !system && operation.mutation && !acc.admin && e.code == "FORBIDDEN" {
                    return Json(serde_json::json!({"errors":[{
                        "message": "An unexpected error occurred.",
                        "extensions": {"code": "INTERNAL_SERVER_ERROR"}
                    }]}))
                    .into_response();
                }
                data.insert(field.key().to_owned(), Value::Null);
                errors.push(serde_json::json!({
                    "message": e.message,
                    "extensions": {"code": e.code},
                    "locations": [{"line": field.line, "column": field.col}],
                    "path": [field.key()],
                }));
            }
        }
    }
    let mut payload = Map::new();
    payload.insert("data".into(), Value::Object(data));
    if !errors.is_empty() {
        payload.insert("errors".into(), Value::Array(errors));
    }
    Json(Value::Object(payload)).into_response()
}

/// `POST /graphql` + `POST /graphql/system`.
pub async fn graphql(
    State(state): State<AppState>,
    uri: axum::http::Uri,
    acc: Accountable,
    raw: axum::body::Bytes,
) -> Response {
    let system = uri.path().ends_with("/system");
    let body = match crate::body::strict_json_body(&raw) {
        Ok(v) => v,
        Err(e) => return items::error_response(&e),
    };
    let Some(query) = body.get("query").and_then(Value::as_str) else {
        return invalid_payload_response("Must provide query string");
    };
    let variables = body
        .get("variables")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let operation_name = body.get("operationName").and_then(Value::as_str);
    run_graphql(&state, &acc.0, system, query, &variables, operation_name).await
}

/// `GET /graphql?query=…&variables=…&operationName=…` (fork serves
/// GraphQL over GET for queries).
pub async fn graphql_get(
    State(state): State<AppState>,
    uri: axum::http::Uri,
    RawQuery(raw_query): RawQuery,
    acc: Accountable,
) -> Response {
    let system = uri.path().ends_with("/system");
    let params = directus_query::qs::parse_qs(raw_query.as_deref().unwrap_or(""));
    let query = params
        .get("query")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    if query.is_empty() {
        return invalid_payload_response("Must provide query string");
    }
    let variables = params
        .get("variables")
        .and_then(Value::as_str)
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    let operation_name = params
        .get("operationName")
        .and_then(Value::as_str)
        .map(str::to_owned);
    run_graphql(
        &state,
        &acc.0,
        system,
        &query,
        &variables,
        operation_name.as_deref(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(src: &str) -> Document {
        let mut p = Parser {
            toks: lex(src).expect("lex"),
            pos: 0,
        };
        p.parse_document().expect("parse")
    }

    #[test]
    fn parses_alias_args_variables_fragments() {
        let doc = parse(
            "query Q($c: String = \"IE\") { a: authors(filter: {country: {_eq: $c}}, limit: 2) { ...F } } fragment F on authors { id name }",
        );
        assert_eq!(doc.operations.len(), 1);
        assert_eq!(doc.operations[0].name.as_deref(), Some("Q"));
        assert!(doc.fragments.contains_key("F"));
        let roots = expand(&doc.operations[0].selection, &doc, &Map::new(), 0).expect("expand");
        assert_eq!(roots[0].key(), "a");
        let inner = expand(&roots[0].selection, &doc, &Map::new(), 0).expect("inner");
        assert_eq!(inner.len(), 2);
    }

    #[test]
    fn syntax_error_names_eof() {
        let mut p = Parser {
            toks: lex("{ authors { ").expect("lex"),
            pos: 0,
        };
        let err = p.parse_document().expect_err("must fail");
        assert!(err.0.contains("<EOF>"), "{}", err.0);
    }

    #[test]
    fn skip_include_directives() {
        let doc = parse("{ authors { id name @skip(if: true) country @include(if: false) } }");
        let roots = expand(&doc.operations[0].selection, &doc, &Map::new(), 0).expect("expand");
        let inner = expand(&roots[0].selection, &doc, &Map::new(), 0).expect("inner");
        assert_eq!(inner.len(), 1);
        assert_eq!(inner[0].name, "id");
    }

    #[test]
    fn projection_stringifies_id_only() {
        let doc = parse("{ authors { id views } }");
        let roots = expand(&doc.operations[0].selection, &doc, &Map::new(), 0).expect("expand");
        let inner = expand(&roots[0].selection, &doc, &Map::new(), 0).expect("inner");
        let row = serde_json::json!({"id": 7, "views": 10});
        let out = project(&row, &inner, &doc, &Map::new(), "authors");
        assert_eq!(out, serde_json::json!({"id": "7", "views": 10}));
    }

    #[test]
    fn suggestion_finds_near_field() {
        assert_eq!(suggestion("nope", &["id", "name", "country"]), Some("name"));
    }
}
