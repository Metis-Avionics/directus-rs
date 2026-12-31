//! `directus-query` — the query engine of the items-read port.
//!
//! Mirrors the fork's read pipeline (`api/src/`):
//!
//! * [`qs`] — the express `qs` parser subset (nested bracket keys, numeric
//!   arrays, `[]` appends) the request query strings arrive through,
//! * [`params`] — the `sanitize-query.ts` + `validate-query.ts` port with the
//!   fork's byte-exact `InvalidQuery` reasons (meta allowlist, limit/offset
//!   number checks, filter validation) plus the filter-tree flattening the
//!   gate consumes,
//! * [`lower_selection`] — `parse-fields` + `convert-wildcards` port
//!   (wildcard expansion in capture order, alias resolution),
//! * [`lower`] — `get-db-query`/`apply-query` SQL lowering (operators, search,
//!   sort, pagination, aggregates, `deep-map-response` alias nesting),
//! * [`engine`] — the facade the API layer drives (read/readOne/meta/create).
//!
//! Deviations are documented per module (o2m/m2m children, function fields,
//! `_some`/`_none` filters raise the NotImplemented valve; `AggregateParity`
//! mode selection lives in the permissions gate).

pub mod engine;
pub mod lower;
pub mod lower_selection;
pub mod params;
pub mod qs;

pub use lower_selection::{
    RelationKind, Selection, SelectionChild, SelectionLeaf, apply_deep_selection, expand_fields,
    parse_selection, resolve_relation,
};
pub use params::{
    Aggregate, AggregateValue, ItemsQuery, QUERY_LIMIT_DEFAULT, QUERY_LIMIT_HARD_MAX,
    QUERY_LIMIT_MAX_UNSET, QueryLimits, SortItem, flatten_filter, sanitize_query,
};
pub use qs::parse_qs;

/// Row alias parity with the fork (`Item` = row map).
pub type Item = serde_json::Map<String, serde_json::Value>;
/// The SQL-authoritative row shape: whatever the repository returns, unshaped.
pub type Row = Item;
