//! SQL fragments with per-dialect placeholder numbering.
//!
//! Port of the knex `Raw` + bindings contract the fork's helpers produce
//! (`api/src/database/helpers/*`): SQL text may embed identifiers, quoted by
//! [`crate::SqlDialect::quote_identifier`], and placeholder marks that resolve
//! to bind parameters — **never interpolated user input** (see
//! `CONTRACT.toml` for the machine-checked invariant).

use crate::Dialect;
use serde_json::Value;

/// Cast suffix for a value bind inside a comparison against a column family.
///
/// The fork's knex/pg driver sends value params **untyped** and the postgres
/// server infers the parameter type from the compared column, so `uuid = ?`
/// binds a JS string cleanly. sqlx instead declares `&str` as TEXT, which the
/// server rejects for uuid-family columns (`operator does not exist: uuid =
/// text`). The engine mirrors the knex semantics server-side: on postgres,
/// comparisons riding such columns append the column-family cast so the text
/// bind coerces exactly as the untyped driver param does. Other dialects return
/// the empty suffix (sqlite stores the same values with TEXT affinity and the
/// bare comparison is already the fork's exact behavior there).
///
/// Append AFTER [`Sql::push_bind`] so the suffix lands on the placeholder
/// (`… "user" = <placeholder>::uuid`).
pub fn cast_suffix(dialect: Dialect, column_type: &str) -> String {
    match dialect {
        Dialect::Postgres => format!("::{column_type}"),
        _ => String::new(),
    }
}

/// A SQL fragment: raw text (identifiers/keywords/markup only) plus an ordered
/// bind list. Mirrors knex's `Raw(text, bindings)` shape the fork lowers to.
/// The dialect fills in placeholders at lowering time so postgres renders
/// `$1, $2, …` while sqlite renders repeated `?` — same fragment, same binding
/// order (fork: `api/src/database/index.ts` knex client selection).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Sql {
    /// Raw SQL text, with placeholder slots expressed as the `?` convention
    /// (resolved per dialect in [`Sql::resolve`]).
    pub text: String,
    /// Bind values in the order their placeholders appear.
    pub binds: Vec<Value>,
}

impl Sql {
    /// The all-fragment: every lane empty, no conditions, no bindings.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Fragment with an initial raw text (no placeholders).
    pub fn raw(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            binds: Vec::new(),
        }
    }

    /// Append a raw chunk (identifier already quoted by the caller).
    pub fn push_raw(&mut self, text: &str) {
        self.text.push_str(text);
    }

    /// Append a chunk of an existing fragment *and* inherit its bindings.
    /// `?` placeholders inside `other` stay in the combined `?` numbering.
    pub fn push_fragment(&mut self, other: &Sql) {
        self.text.push_str(&other.text);
        self.binds.extend(other.binds.iter().cloned());
    }

    /// Append a bind placeholder and record the value.
    pub fn push_bind(&mut self, value: Value) {
        self.text.push('?');
        self.binds.push(value);
    }

    /// True when the fragment carries no text and no binds.
    pub fn is_empty(&self) -> bool {
        self.text.is_empty() && self.binds.is_empty()
    }

    /// Resolve `?` placeholders against a dialect into executable SQL where
    /// binds render as the dialect's positional markers. Postgres numbers
    /// sequentially (`$1`); sqlite repeats `?`; every `?` must have a bind.
    pub fn resolve(&self, placeholder: impl Fn(usize) -> String) -> String {
        let mut out = String::with_capacity(self.text.len() + self.binds.len() * 2);
        let mut index = 0usize;

        for ch in self.text.chars() {
            if ch == '?' {
                index += 1;
                out.push_str(&placeholder(index));
            } else {
                out.push(ch);
            }
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cast_suffix_mirrors_the_untyped_knex_param_per_dialect() {
        // knex/node-pg sends untyped params → the server infers the compared
        // column family; sqlx declares TEXT so postgres needs the explicit cast
        // while sqlite (the selftest/fixture dialect) stays bare.
        assert_eq!(cast_suffix(Dialect::Postgres, "uuid"), "::uuid");
        assert_eq!(
            cast_suffix(Dialect::Postgres, "timestamptz"),
            "::timestamptz"
        );
        assert_eq!(cast_suffix(Dialect::Sqlite, "uuid"), "");
        assert_eq!(cast_suffix(Dialect::Postgres, "uuid"), "::uuid");
    }

    #[test]
    fn fragments_resolve_placeholders_per_dialect() {
        let mut fragment = Sql::raw("SELECT * FROM t WHERE a = ");
        fragment.push_bind(json!(1));
        fragment.push_raw(" AND b = ");
        fragment.push_bind(json!("two"));

        let postgres = fragment.resolve(|i| format!("${i}"));
        assert_eq!(postgres, "SELECT * FROM t WHERE a = $1 AND b = $2");

        let sqlite = fragment.resolve(|_| "?".to_string());
        assert_eq!(sqlite, "SELECT * FROM t WHERE a = ? AND b = ?");
        assert_eq!(fragment.binds, vec![json!(1), json!("two")]);
    }

    #[test]
    fn pushing_a_fragment_inherits_bind_order() {
        let mut left = Sql::raw("SELECT ");
        let mut inner = Sql::empty();
        inner.push_bind(json!({"json": "path"}));
        left.push_raw("json_extract(a, ");
        left.push_fragment(&inner);
        left.push_raw(")");

        assert_eq!(left.text, "SELECT json_extract(a, ?)");
        assert_eq!(left.binds.len(), 1);
    }

    #[test]
    fn empty_fragments_are_detectable() {
        assert!(Sql::empty().is_empty());
        assert!(!Sql::raw("x").is_empty());
    }
}
