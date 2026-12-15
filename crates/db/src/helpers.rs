//! Dialect helper port from the fork (`api/src/database/helpers/*`).
//!
//! * **Capabilities** — `capabilities/dialects/{postgres,sqlite}.ts`: max
//!   bindings, parameter deduplication and GROUP BY column-position support.
//! * **JSON paths** — `fn/json/postgres-json-path.ts` (bind-parameterized
//!   `->`/`->>` chains) and `fn/json/convert-json-path.ts` (SQLite `$`-notation
//!   for `json_extract`), plus `fn/json/parse-function.ts` path validation
//!   (`parseJsonPath` allowlist, depth cap `MAX_JSON_QUERY_DEPTH = 10`).
//! * **`json()` lowering** — `fn/dialects/{postgres,sqlite}.ts` `FnHelper.json`.
//!
//! Geometry (`helpers/st`), sequence and the date-function family land with
//! their first consuming feature (function fields / geospatial filters) — the
//! items-read fixture never calls them; unsupported helpers report a typed
//! error rather than emitting wrong SQL.

use crate::Dialect;
use crate::SqlDialect;

// ── Capabilities (fork: helpers/capabilities/dialects/*) ─────────────────────

/// Per-engine capability snapshot, mirroring the fork's CapabilitiesHelper
/// defaults overridden per dialect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    /// Whether GROUP BY may reference an output column's position.
    pub supports_column_position_in_group_by: bool,
    /// Whether the engine tolerates the same parameter bound twice.
    pub supports_deduplication_of_parameters: bool,
    /// The parameter cap the engine enforces.
    pub max_bindings: u32,
}

impl Dialect {
    /// The capabilities the fork fixes per engine for the dialects we serve.
    pub fn capabilities(&self) -> Option<Capabilities> {
        match self {
            Self::Postgres => Some(Capabilities {
                // https://www.postgresql.org/docs/8.3/sql-select.html#SQL-GROUPBY
                supports_column_position_in_group_by: true,
                // pg infers parameter types from the first reference context, so
                // reusing one parameter in differently-typed contexts is unsafe.
                supports_deduplication_of_parameters: false,
                // https://www.postgresql.org/docs/current/protocol-message-formats.html#PROTOCOL-MESSAGE-FORMATS-BIND
                max_bindings: 65_535,
            }),
            Self::Sqlite => Some(Capabilities {
                supports_column_position_in_group_by: false,
                supports_deduplication_of_parameters: true,
                // https://www.sqlite.org/limits.html#max_variable_number
                max_bindings: 32_766,
            }),
            _ => None,
        }
    }
}

// ── JSON path building (fork: helpers/fn/json/*) ────────────────────────────

/// lodash `toPath` port, restricted to the shapes `parse_json_path` admits
/// (allowlisted charset: letters/digits/`_`/`.`/`[`/`]` — no quotes or escapes).
/// Observed lodash semantics (verified against the fork's installed `lodash-es`
/// `_stringToPath.js` and its own test suites):
/// * a leading `.` emits one empty leading segment,
/// * `.`, `[`, `]` are separators — unless `[N]` wraps *digits* exactly, which
///   emits `N` as its own segment and consumes both brackets,
/// * every other bracket pair is transparent (its contents scan like the rest).
pub fn to_path(path: &str) -> Vec<String> {
    let mut parts: Vec<String> = Vec::new();
    let mut current = String::new();
    let bytes = path.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let ch = bytes[i] as char;

        // Digit-bracket form: `[N]` — N is emitted as its own segment.
        if ch == '[' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b']' && j > i + 1 {
                parts.push(std::mem::take(&mut current));
                parts.push(path[i + 1..j].to_owned());
                i = j + 1;
                continue;
            }
        }

        if matches!(ch, '.' | '[' | ']') {
            parts.push(std::mem::take(&mut current));
            i += 1;
            continue;
        }

        current.push(ch);
        i += 1;
    }

    parts.push(current);
    parts
}

/// `isArrayIndex` port: a non-negative integer whose decimal form round-trips
/// (`"05"` is *not* an index). Injection guard for the inlined pg literal.
fn is_array_index(part: &str) -> bool {
    part.parse::<f64>()
        .ok()
        .filter(|value| *value >= 0.0 && value.fract() == 0.0 && format!("{value}") == *part)
        .is_some()
}

/// `buildPostgresJsonPath` port (fork: `fn/json/postgres-json-path.ts`).
///
/// Returns the operator template plus its binds — array indices are inlined as
/// SQL literals because the pg driver cannot pick the `jsonb->integer`
/// overload for bind parameters; the allowlist in [`parse_json_path`] makes
/// that injection-safe.
pub fn build_postgres_json_path(path: &str, as_text: bool) -> (String, Vec<serde_json::Value>) {
    let parts = to_path(path);

    // Index of the final non-empty segment, which takes the asText operator.
    let mut last_index = parts.len() as i64 - 1;
    while last_index >= 0 && parts[last_index as usize].is_empty() {
        last_index -= 1;
    }

    let mut template = String::new();
    let mut binds = Vec::new();

    for (i, part) in parts.iter().enumerate() {
        if (i as i64) > last_index {
            break;
        }

        if part.is_empty() {
            continue;
        }

        let operator = if i as i64 == last_index && as_text {
            "->>"
        } else {
            "->"
        };

        if is_array_index(part) {
            template.push_str(operator);
            template.push_str(part);
        } else {
            template.push_str(operator);
            template.push('?');
            binds.push(serde_json::Value::String(part.clone()));
        }
    }

    (template, binds)
}

/// `convertToJsonPath` port: dot-notation `$.a.b[0]` accepted by SQLite's
/// `json_extract` (used verbatim in the `?` bind — no injection surface).
pub fn convert_to_json_path(path: &str) -> String {
    let parts = to_path(path);
    let mut result = String::from("$");

    for part in parts {
        if part.is_empty() {
            continue;
        }

        if is_array_index(&part) {
            result.push('[');
            result.push_str(&part);
            result.push(']');
        } else {
            result.push('.');
            result.push_str(&part);
        }
    }

    result
}

/// `MAX_JSON_QUERY_DEPTH` default (fork: `packages/env/src/constants/defaults.ts`).
pub const MAX_JSON_QUERY_DEPTH: u32 = 10;

/// Unsupported JSON path expression (`InvalidQueryError` reason, fork-exact).
pub const INVALID_JSON_PATH_REASON: &str = "Invalid JSON path: unsupported path expression";

/// `parseJsonPath` port: normalizes to leading-dot form and rejects recursive
/// descent, special JSONPath characters, negative indexes and depth overflow
/// with the fork's exact `InvalidQueryError` reasons.
pub fn parse_json_path(path: &str) -> Result<String, String> {
    let normalized = if path.starts_with('[') {
        format!("[{path}")
    } else {
        format!(".{path}")
    };

    // Reject: empty brackets ([]), recursive descent (..), special JSONPath
    // characters (*?@$), and negative array indexes ([-). Fork regex:
    // /\[\]|\.\.|[*?@$]|\[-/
    let has_forbidden = normalized.contains("[]")
        || normalized.contains("..")
        || normalized.contains("[-")
        || normalized
            .chars()
            .any(|ch| matches!(ch, '*' | '?' | '@' | '$'));

    if has_forbidden {
        return Err(INVALID_JSON_PATH_REASON.to_owned());
    }

    // Allowlist: Unicode letters/numbers/emoji, ASCII word characters, dots,
    // and square brackets. (Fork: /^[\p{L}\p{N}\p{Extended_Pictographic}\w.[\]]+$/u)
    if !normalized
        .chars()
        .all(|ch| ch.is_alphanumeric() || ch == '_' || ch == '.' || ch == '[' || ch == ']')
    {
        return Err(INVALID_JSON_PATH_REASON.to_owned());
    }

    let depth = calculate_json_path_depth(&normalized);

    if depth > MAX_JSON_QUERY_DEPTH {
        return Err(format!(
            "JSON path depth ({depth}) exceeds allowed maximum of {MAX_JSON_QUERY_DEPTH}"
        ));
    }

    Ok(normalized)
}

/// `calculateJsonPathDepth` port: property or array access count.
pub fn calculate_json_path_depth(path: &str) -> u32 {
    path.chars().filter(|ch| *ch == '.' || *ch == '[').count() as u32
}

/// `parseJsonFunction` port: `json(metadata, color)` → field + validated path.
/// Error strings are the fork's exact `InvalidQueryError` reasons.
pub fn parse_json_function(function: &str) -> Result<(String, String), String> {
    const INVALID_SYNTAX: &str = "Invalid json() syntax";

    let without_prefix = function.strip_prefix("json(").ok_or(INVALID_SYNTAX)?;
    let content = without_prefix.strip_suffix(')').ok_or(INVALID_SYNTAX)?;
    let content = content.trim();

    if content.is_empty() {
        return Err(INVALID_SYNTAX.to_owned());
    }

    let comma = content
        .find(',')
        .ok_or("Invalid json() syntax: requires json(field, path) format")?;

    if comma == 0 {
        return Err("Invalid json() syntax: missing field name".to_owned());
    }

    let field = content[..comma].trim().to_owned();
    let path_content = content[comma + 1..].trim();

    if path_content.is_empty() {
        return Err("Invalid json() syntax: missing path".to_owned());
    }

    let path = parse_json_path(path_content)?;

    Ok((field, path))
}

// ── json() lowering (fork: helpers/fn/dialects/*) ────────────────────────────

/// Quote each dot-separated segment of a qualified name (`table.column`),
/// matching knex's `??` behavior on dotted strings.
pub fn quote_qualified(dialect: Dialect, parts: &[&str]) -> String {
    parts
        .iter()
        .map(|part| dialect.quote_identifier(part))
        .collect::<Vec<_>>()
        .join(".")
}

/// The `json()` column expression the fork emits for a JSON field.
///
/// Postgres (fork: `fn/dialects/postgres.ts`): `<qualified>::<json|jsonb><->>-chain>`
/// with the chain's binds; `jsonReturnType: 'numeric'` additionally casts the
/// whole expression `::numeric` (parenthesized so the cast binds the whole
/// expression).
///
/// SQLite (fork: `fn/dialects/sqlite.ts`): `json_extract(<qualified>, '<$path>')`
/// — path travels as a bind (`?`), keeping the fragment inject-free.
///
/// `db_type` selects the postgres cast exactly like the fork does from
/// `fieldSchema.dbType`.
pub fn json_column_expression(
    dialect: Dialect,
    table: &str,
    column: &str,
    options: JsonOptions<'_>,
) -> Result<crate::Sql, JsonHelperError> {
    match dialect {
        Dialect::Postgres => {
            let cast = if options.db_type == Some("jsonb") {
                "jsonb"
            } else {
                "json"
            };

            let as_text = options.return_type.is_some();
            let (template, binds) = build_postgres_json_path(options.json_path, as_text);

            let mut text = quote_qualified(dialect, &[table, column]);
            text.push_str("::");
            text.push_str(cast);
            text.push_str(&template);

            if matches!(options.return_type, Some(JsonReturnType::Numeric)) {
                // ->> returns text; cast to numeric for numeric comparisons.
                // Parentheses bind the cast to the whole expression.
                text.insert(0, '(');
                text.push_str(")::numeric");
            }

            Ok(crate::Sql { text, binds })
        }
        Dialect::Sqlite => {
            let json_path = convert_to_json_path(options.json_path);
            let mut sql = crate::Sql::raw("json_extract(");
            sql.text
                .push_str(&quote_qualified(dialect, &[table, column]));
            sql.text.push_str(", ?)");
            sql.binds.push(serde_json::Value::String(json_path));
            Ok(sql)
        }
        other => Err(JsonHelperError::UnsupportedDialect {
            dialect: other.as_client().to_owned(),
        }),
    }
}

/// `FnHelperOptions` subset the items-read engine needs.
#[derive(Debug, Clone, Copy)]
pub struct JsonOptions<'a> {
    /// Field's SQL column type (`json` / `jsonb`); only read for postgres.
    pub db_type: Option<&'a str>,
    /// Normalized JSON path (`parse_json_path` output).
    pub json_path: &'a str,
    /// The return shape the comparison needs, when a JSON path is involved.
    pub return_type: Option<JsonReturnType>,
}

#[derive(Debug, Clone, Copy)]
/// The return shape a JSON-path comparison needs (dialect-dependent cast).
pub enum JsonReturnType {
    /// WHERE/ORDER BY comparisons (`->>` on postgres).
    Text,
    /// Numeric comparisons (extra `::numeric` cast on postgres).
    Numeric,
}

/// Typed helper errors (surface as `InvalidQueryError`/NotImplemented at the
/// API boundary with the reason preserved).
#[derive(Debug, thiserror::Error)]
pub enum JsonHelperError {
    #[error("\"{collection}.{column}\" is not a JSON field")]
    /// The addressed field is not a JSON/jsonb column at all.
    NotAJsonField {
        /// The collection of the non-JSON field.
        collection: String,
        /// The field whose SQL type is not json/jsonb.
        column: String,
    },
    #[error("{0}")]
    /// The JSON path failed validation/normalization, with the reason.
    InvalidPath(String),
    #[error("unsupported dialect for this operation: {dialect}")]
    /// The dialect has no JSON-path strategy for this shape.
    UnsupportedDialect {
        /// The dialect lacking a JSON-path strategy.
        dialect: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Dialect;
    use serde_json::json;

    // The fork's own test suite, fn/json/postgres-json-path.test.ts.
    #[test]
    fn postgres_json_path_examples_match_fork() {
        #[track_caller]
        fn check(path: &str, template: &str, binds: &[serde_json::Value]) {
            let (actual_template, actual_binds) = build_postgres_json_path(path, false);
            assert_eq!(actual_template, template, "path {path}");
            assert_eq!(actual_binds, binds, "path {path}");
        }

        check(".color", "->?", &[json!("color")]);
        check(".user.name", "->?->?", &[json!("user"), json!("name")]);
        check(
            ".data.settings.theme",
            "->?->?->?",
            &[json!("data"), json!("settings"), json!("theme")],
        );
        check(".items[0]", "->?->0", &[json!("items")]);
        check(".items[5]", "->?->5", &[json!("items")]);
        check(".items[123]", "->?->123", &[json!("items")]);
        check(
            ".items[0].name",
            "->?->0->?",
            &[json!("items"), json!("name")],
        );
        check(
            ".data.items[0].name",
            "->?->?->0->?",
            &[json!("data"), json!("items"), json!("name")],
        );
        check(
            ".users[0].profile.email",
            "->?->0->?->?",
            &[json!("users"), json!("profile"), json!("email")],
        );
        check(".matrix[0][1]", "->?->0->1", &[json!("matrix")]);
        check(".data[0][1][2]", "->?->0->1->2", &[json!("data")]);
        check(".color.", "->?", &[json!("color")]);

        // asText variants from the same suite.
        let (template, binds) = build_postgres_json_path(".color", true);
        assert_eq!(template, "->>?");
        assert_eq!(binds, &[json!("color")]);

        let (template, binds) = build_postgres_json_path(".settings.theme", true);
        assert_eq!(template, "->?->>?");
        assert_eq!(binds, &[json!("settings"), json!("theme")]);

        let (template, binds) = build_postgres_json_path(".items[0].name", true);
        assert_eq!(template, "->?->0->>?");
        assert_eq!(binds, &[json!("items"), json!("name")]);

        let (template, binds) = build_postgres_json_path(".items[0]", true);
        assert_eq!(template, "->?->>0");
        assert_eq!(binds, &[json!("items")]);
    }

    // The fork's own test suite, fn/json/convert-json-path.test.ts.
    #[test]
    fn sqlite_json_path_examples_match_fork() {
        assert_eq!(convert_to_json_path(".color"), "$.color");
        assert_eq!(convert_to_json_path(".user.name"), "$.user.name");
        assert_eq!(convert_to_json_path(".items[0]"), "$.items[0]");
        assert_eq!(convert_to_json_path(".items[123]"), "$.items[123]");
        assert_eq!(convert_to_json_path("[0]"), "$[0]");
        assert_eq!(convert_to_json_path(".items[0].name"), "$.items[0].name");
        assert_eq!(convert_to_json_path(".matrix[0][1]"), "$.matrix[0][1]");
        assert_eq!(convert_to_json_path(".a.b.c.d"), "$.a.b.c.d");
        assert_eq!(convert_to_json_path(".test123.value"), "$.test123.value");
        assert_eq!(convert_to_json_path(".0"), "$[0]");
        assert_eq!(convert_to_json_path(".author."), "$.author");
        assert_eq!(convert_to_json_path(".a..b"), "$.a.b");
        assert_eq!(convert_to_json_path("a[.b]"), "$.a.b");
    }

    #[test]
    fn array_index_detection_round_trips_decimal_form() {
        assert!(is_array_index("0"));
        assert!(is_array_index("123"));
        assert!(!is_array_index("05"));
        assert!(!is_array_index("-1"));
        assert!(!is_array_index("1.5"));
        assert!(!is_array_index("name"));
    }

    #[test]
    fn json_path_rejection_reasons_are_fork_exact() {
        assert_eq!(parse_json_path("color"), Ok(".color".to_string()));
        assert_eq!(
            parse_json_path("set..theme").unwrap_err(),
            "Invalid JSON path: unsupported path expression"
        );
        assert_eq!(
            parse_json_path("a[0].*").unwrap_err(),
            "Invalid JSON path: unsupported path expression"
        );
        assert_eq!(
            parse_json_path("a[-0]").unwrap_err(),
            "Invalid JSON path: unsupported path expression"
        );
        // Depth over the env cap reports the exact message shape (path without a
        // leading dot so normalization does not double-dot).
        let deep = "x.x.x.x.x.x.x.x.x.x.x";
        let error = parse_json_path(deep).unwrap_err();
        assert_eq!(error, "JSON path depth (11) exceeds allowed maximum of 10");
    }

    #[test]
    fn parse_json_function_matches_fork_errors() {
        assert_eq!(
            parse_json_function("json(metadata, color)").expect("two-arg json() parses like fork"),
            ("metadata".to_string(), ".color".to_string())
        );
        assert_eq!(
            parse_json_function("json(data, items[0].name)")
                .expect("nested-path json() parses like fork"),
            ("data".to_string(), ".items[0].name".to_string())
        );
        assert!(
            parse_json_function("count(books)")
                .unwrap_err()
                .starts_with("Invalid json()")
        );
        assert_eq!(
            parse_json_function("json()").unwrap_err(),
            "Invalid json() syntax"
        );
        assert_eq!(
            parse_json_function("json(x)").unwrap_err(),
            "Invalid json() syntax: requires json(field, path) format"
        );
    }

    #[test]
    fn json_column_expression_matches_fork_codegen() {
        // postgres jsonb, text return: qualified cast + arrow chain binds.
        let sql = json_column_expression(
            Dialect::Postgres,
            "blog",
            "metadata",
            JsonOptions {
                db_type: Some("jsonb"),
                json_path: ".settings.theme",
                return_type: Some(JsonReturnType::Text),
            },
        )
        .expect("fork-matching codegen builds for postgres jsonb/text");
        assert_eq!(sql.text, r#""blog"."metadata"::jsonb->?->>?"#);
        assert_eq!(sql.binds, vec![json!("settings"), json!("theme")]);

        // numeric return wraps the whole expression before the cast.
        let sql = json_column_expression(
            Dialect::Postgres,
            "blog",
            "metadata",
            JsonOptions {
                db_type: Some("json"),
                json_path: ".score",
                return_type: Some(JsonReturnType::Numeric),
            },
        )
        .expect("fork-matching codegen builds for postgres json/numeric");
        assert_eq!(sql.text, r#"("blog"."metadata"::json->>?)::numeric"#);

        // sqlite uses json_extract with the path as a bind.
        let sql = json_column_expression(
            Dialect::Sqlite,
            "blog",
            "metadata",
            JsonOptions {
                db_type: None,
                json_path: ".data.items[0].name",
                return_type: None,
            },
        )
        .expect("fork-matching codegen builds for sqlite defaults");
        assert_eq!(sql.text, r#"json_extract("blog"."metadata", ?)"#);
        assert_eq!(sql.binds, vec![json!("$.data.items[0].name")]);
    }

    #[test]
    fn capabilities_match_fork_dialect_overrides() {
        let postgres = Dialect::Postgres
            .capabilities()
            .expect("postgres dialect defines capabilities");
        assert!(postgres.supports_column_position_in_group_by);
        assert!(!postgres.supports_deduplication_of_parameters);
        assert_eq!(postgres.max_bindings, 65_535);

        let sqlite = Dialect::Sqlite
            .capabilities()
            .expect("sqlite dialect defines capabilities");
        assert!(!sqlite.supports_column_position_in_group_by);
        assert!(sqlite.supports_deduplication_of_parameters);
        assert_eq!(sqlite.max_bindings, 32_766);

        assert!(Dialect::MySql.capabilities().is_none());
    }

    #[test]
    fn quoted_qualified_names_split_on_dots_like_knex() {
        assert_eq!(
            quote_qualified(Dialect::Postgres, &["blog_posts", "author"]),
            "\"blog_posts\".\"author\""
        );
        assert_eq!(quote_qualified(Dialect::Sqlite, &["t", "a"]), "\"t\".\"a\"");
    }
}
