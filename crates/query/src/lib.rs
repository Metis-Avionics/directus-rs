//! `directus-query` — the query AST the items-read engine lowers to SQL.
//!
//! Mirrors the `Query` object of `packages/types/src/query.ts` of the
//! reference fork. Strings (from `fields`, `group`, …) become typed nodes; the
//! filter tree keeps its `_eq`/`_and`-style payloads as JSON values because
//! the M0 conformance target is the *shape*, and the fork's own filter parser
//! is the oracle for lowering (M1, docs/CONFORMANCE.md).
//!
//! Sorting: upstream `sort` strings (`field`, `-field`) parse into
//! [`SortItem`]s. Direction/null-treatment suffixes (`:asc`, `:desc`,
//! null-placement) must be diffed against the fork's `apply-query` lowering at
//! M1 before accepting more spellings — this crate only parses the two forms
//! its tests pin.

use serde_json::Value;
use std::collections::BTreeMap;

/// A requested output field, possibly relational or aliased.
#[derive(Debug, Clone, PartialEq)]
pub enum Field {
    /// `"title"` — a plain column on the queried collection.
    Plain(String),
    /// `"id:primaryKey"` — requested under a different output key.
    Aliased { field: String, alias: String },
    /// `"author.name"` — nested under a relational field.
    Nested { field: String, children: Vec<Field> },
}

impl Field {
    /// Parse one upstream `fields` entry (`"title"`, `"id:total"`,
    /// `"author.name"`). Deep-object syntax (`fields[author][name]`) is
    /// normalized to dotted form by URL decoding before reaching here.
    pub fn parse(entry: &str) -> Result<Self, FieldParseError> {
        if entry.is_empty() {
            return Err(FieldParseError::Empty);
        }

        // Alias: the first colon separates field from output key.
        if let Some((field, alias)) = entry.split_once(':') {
            let (field, alias) = (field.trim(), alias.trim());
            if field.is_empty() || alias.is_empty() {
                return Err(FieldParseError::EmptyAlias(entry.to_owned()));
            }
            return Ok(Self::Aliased {
                field: field.to_owned(),
                alias: alias.to_owned(),
            });
        }

        // Relational: everything before the first '.' is the foreign key.
        if let Some((field, rest)) = entry.split_once('.') {
            let (field, rest) = (field.trim(), rest.trim());
            if field.is_empty() || rest.is_empty() {
                return Err(FieldParseError::EmptyRelation(entry.to_owned()));
            }
            let children = rest
                .split('.')
                .map(str::trim)
                .map(str::to_owned)
                .map(Field::Plain)
                .collect();
            return Ok(Self::Nested {
                field: field.to_owned(),
                children,
            });
        }

        Ok(Self::Plain(entry.to_owned()))
    }
}

/// Errors from [`Field::parse`]; surface as `InvalidQueryError` at the API
/// boundary with the offending entry in the reason.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FieldParseError {
    #[error("empty field name")]
    Empty,
    #[error("field/alias pair is empty in `{0}`")]
    EmptyAlias(String),
    #[error("relational field path is empty in `{0}`")]
    EmptyRelation(String),
}

/// Parse an upstream `sort` string (`"title,-date_created"`). Empty segments
/// (e.g. trailing commas) are rejected — upstream query validation surfaces
/// the same as `InvalidQueryError` at the API boundary.
///
/// Conformance note: direction/null-placement suffixes (`:asc`, `:desc`,
/// nulls-first/last spellings) are diffed against the fork's `apply-query`
/// lowering at M1 before this parser accepts them.
pub fn parse_sort(raw: &str) -> Result<Vec<SortItem>, SortParseError> {
    raw.split(',')
        .map(str::trim)
        .map(|item| {
            if item.is_empty() {
                return Err(SortParseError::EmptyItem);
            }
            let (field, direction) = match item.strip_prefix('-') {
                Some(field) => match field {
                    "" | "-" => return Err(SortParseError::BareDirectionMarker),
                    field => (field, SortDirection::Desc),
                },
                None => (item, SortDirection::Asc),
            };
            Ok(SortItem {
                field: field.to_owned(),
                direction,
            })
        })
        .collect()
}

/// Errors from [`parse_sort`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SortParseError {
    #[error("empty sort item")]
    EmptyItem,
    #[error("sort item contains a bare direction marker")]
    BareDirectionMarker,
}

/// Sort direction of one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDirection {
    Asc,
    Desc,
}

/// One sort key: `-date_created` → `{ field: "date_created", direction: Desc }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortItem {
    pub field: String,
    pub direction: SortDirection,
}

/// One filter operator node; `field` plus the operator payload. The fork's
/// operator set is broader than this skeleton — extend against the fork's
/// `apply-query` lowering, never speculatively.
#[derive(Debug, Clone, PartialEq)]
pub enum FilterNode {
    Eq { field: String, value: Value },
    Neq { field: String, value: Value },
    In { field: String, values: Vec<Value> },
    Gt { field: String, value: Value },
    Gte { field: String, value: Value },
    Lt { field: String, value: Value },
    Lte { field: String, value: Value },
    Contains { field: String, value: Value },
    IsNull { field: String },
    Not(Box<FilterNode>),
    And(Vec<FilterNode>),
    Or(Vec<FilterNode>),
}

impl FilterNode {
    /// Number of leaf comparisons — a cheap size metric used by the M2 cache
    /// tier to keep filter complexity bounded.
    pub fn leaf_count(&self) -> usize {
        match self {
            Self::Eq { .. }
            | Self::Neq { .. }
            | Self::In { .. }
            | Self::Gt { .. }
            | Self::Gte { .. }
            | Self::Lt { .. }
            | Self::Lte { .. }
            | Self::Contains { .. }
            | Self::IsNull { .. } => 1,
            Self::Not(inner) => inner.leaf_count(),
            Self::And(children) | Self::Or(children) => {
                children.iter().map(FilterNode::leaf_count).sum()
            }
        }
    }
}

/// Upstream `Aggregate`: per-operation field lists. Every list may be absent.
#[derive(Debug, Clone, PartialEq)]
pub struct Aggregate {
    pub count: Option<Vec<String>>,
    pub count_distinct: Option<Vec<String>>,
    pub count_all: Option<Vec<String>>,
    pub avg: Option<Vec<String>>,
    pub avg_distinct: Option<Vec<String>>,
    pub sum: Option<Vec<String>>,
    pub sum_distinct: Option<Vec<String>>,
    pub min: Option<Vec<String>>,
    pub max: Option<Vec<String>>,
}

/// The typed shape of a request's query parameters.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Query {
    pub fields: Vec<Field>,
    pub sort: Vec<SortItem>,
    pub filter: Option<FilterNode>,
    pub limit: Option<u32>,
    pub offset: Option<u64>,
    /// `page` is offset sugar upstream; engines see `offset()` at SQL time.
    pub page: Option<u64>,
    pub search: Option<String>,
    pub group: Vec<String>,
    pub aggregate: Option<Aggregate>,
    /// `alias` map of output keys to field paths.
    pub alias: BTreeMap<String, String>,
}

impl Query {
    /// Effective offset, applying page arithmetic: `page=2, limit=25` → 25.
    /// Upstream applies the same sugar in `apply-query`; here it is explicit
    /// and testable.
    pub fn effective_offset(&self) -> u64 {
        let from_page = self
            .page
            .zip(self.limit)
            .map(|(page, limit)| page.saturating_sub(1) * limit as u64);
        self.offset.or(from_page).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn field_parsing_covers_plain_alias_and_nested() {
        assert_eq!(Field::parse("title").unwrap(), Field::Plain("title".into()));
        assert_eq!(
            Field::parse("id:primaryKey").unwrap(),
            Field::Aliased {
                field: "id".into(),
                alias: "primaryKey".into(),
            }
        );
        assert_eq!(
            Field::parse("author.name").unwrap(),
            Field::Nested {
                field: "author".into(),
                children: vec![Field::Plain("name".into())],
            }
        );
        assert_eq!(
            Field::parse("author.posts.title").unwrap(),
            Field::Nested {
                field: "author".into(),
                children: vec![Field::Plain("posts".into()), Field::Plain("title".into()),],
            }
        );
        assert_eq!(Field::parse(""), Err(FieldParseError::Empty));
        assert!(Field::parse("id:").is_err());
        assert!(Field::parse(".name").is_err());
    }

    #[test]
    fn sort_parsing_uses_leading_minus_for_descending() {
        let items = parse_sort("-date_created,title").unwrap();
        assert_eq!(
            items,
            vec![
                SortItem {
                    field: "date_created".into(),
                    direction: SortDirection::Desc,
                },
                SortItem {
                    field: "title".into(),
                    direction: SortDirection::Asc,
                },
            ]
        );
        assert_eq!(parse_sort("-"), Err(SortParseError::BareDirectionMarker));
        assert_eq!(parse_sort("title,"), Err(SortParseError::EmptyItem));
    }

    #[test]
    fn filter_leaves_are_counted_through_nesting() {
        let filter = FilterNode::And(vec![
            FilterNode::Eq {
                field: "status".into(),
                value: json!("published"),
            },
            FilterNode::Or(vec![
                FilterNode::IsNull {
                    field: "editor".into(),
                },
                FilterNode::Not(Box::new(FilterNode::Contains {
                    field: "title".into(),
                    value: json!("draft"),
                })),
            ]),
            FilterNode::In {
                field: "author".into(),
                values: vec![json!("a"), json!("b")],
            },
        ]);

        assert_eq!(filter.leaf_count(), 4);
    }

    /// `page`/`limit` sugar must not shift offsets when `offset` is given.
    #[test]
    fn effective_offset_applies_page_sugar() {
        let mut query = Query {
            page: Some(3),
            limit: Some(25),
            ..Default::default()
        };
        assert_eq!(query.effective_offset(), 50);

        query.offset = Some(10);
        assert_eq!(query.effective_offset(), 10);

        let bare = Query::default();
        assert_eq!(bare.effective_offset(), 0);
    }
}
