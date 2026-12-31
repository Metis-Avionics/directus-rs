//! Field map — the `processAst` input that decides which collections/fields a
//! query touches (`field-map-from-ast.ts` + `extract-fields-from-query.ts` +
//! `extract-paths-from-query.ts` ports).
//!
//! Fork facts preserved (capture-verified against the :8061 reference):
//! * filter tree paths flatten **without splitting dotted keys**:
//!   `?filter[tags.tag][_in]=…` stays ONE flat segment `tags.tag` (the fork's
//!   parse keeps dotted keys flat), which then fails field existence on the
//!   queried collection — that is the m2m through-filter 403 message
//!   `field "tags.tag"` (PARITY_HARNESS.md §3),
//! * filter+sort paths land in the `read` group; selection, aggregate and
//!   group land in `other`,
//! * every path segment resolves a relational hop via `getRelationInfo`
//!   (m2o `author.name` records `country` under the `author` entry of the
//!   *authors* collection — captured `?filter[author][country][_eq]=US` 200),
//! * the aggregate **crash shape**: when an aggregate operation value is a
//!   JSON *object* (bracket-nested `aggregate[op][field]=…`), the fork's path
//!   extractor throws `TypeError: fields is not iterable` → 500
//!   INTERNAL_SERVER_ERROR (byte-replicated at the API boundary per parity
//!   mode `parity.crash_replication`, orchestrator directive 2026-12-15).

use crate::DirectusError;
use crate::policy::PermissionRow;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Aggregate input: `{ operation: fields }` as delivered by the query
/// sanitizer (strings already split to arrays).
/// Aggregate input in REQUEST order (`Object.entries` parity).
pub type AggregateInput = Vec<(String, AggregateValue)>;

/// Per-operation aggregate value — arrays execute; objects are the fork's
/// crash shape (PARITY_HARNESS.md §3, quirk 5).
#[derive(Debug, Clone, PartialEq)]
pub enum AggregateValue {
    /// The executable shape: field names (split out of a string or listed).
    Fields(Vec<String>),
    /// Non-iterable shape (`{sum: {views: …}}`) — the fork-byte 500 trigger.
    InvalidObject(Value),
}

impl AggregateValue {
    /// Classifies a raw `aggregate` query value into the fork's three shapes.
    pub fn from_query_value(value: &Value) -> Self {
        match value {
            Value::Array(items) => Self::Fields(
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect(),
            ),
            Value::String(text) => {
                Self::Fields(text.split(',').map(|part| part.trim().to_owned()).collect())
            }
            other => Self::InvalidObject(other.clone()),
        }
    }
}

/// One path entry: the collection the path resolves into + fields touched.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PathEntry {
    /// The collection the path resolves into.
    pub collection: String,
    /// The field names touched at that path.
    pub fields: BTreeSet<String>,
}

/// `{ read: entries, other: entries }` — key is the dot-joined query path
/// (the root path is the empty string). Structurally the fork's `FieldMap`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FieldMap {
    /// Paths under the read group (what accountability may see).
    pub read: BTreeMap<String, PathEntry>,
    /// Paths under every other group (filter, aggregate, sort, …).
    pub other: BTreeMap<String, PathEntry>,
}

impl FieldMap {
    fn entry(&mut self, group: Group, path: &str, collection: &str) -> &mut PathEntry {
        let map = match group {
            Group::Read => &mut self.read,
            Group::Other => &mut self.other,
        };
        map.entry(path.to_owned()).or_insert_with(|| PathEntry {
            collection: collection.to_owned(),
            fields: BTreeSet::new(),
        })
    }

    /// Every distinct collection referenced across both groups
    /// (`collections-in-field-map.ts`).
    pub fn collections(&self) -> BTreeSet<String> {
        let mut collections = BTreeSet::new();

        for entry in self.read.values().chain(self.other.values()) {
            collections.insert(entry.collection.clone());
        }

        collections
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Group {
    Read,
    Other,
}

/// The fields path input, pre-flattened the way the fork flattens:
///
/// * `filter_paths`: `flattenFilter(query.filter)` output — segment lists with
///   dotted keys preserved as single segments and operator keys dropped,
/// * `sort_parts`: `extract-paths-from-query` sort handling — `-` stripped,
///   alias/json resolved upstream, `.`-split (sort is the only dotted-splitter),
/// * `aggregate`/`group`: fields, optionally dot-split (group/aggregate
///   standardization in the fork),
/// * `selection`: root + nested child fields, each anchored at its path
///   (`extractFieldsFromChildren`: root children at path `''` → other group).
#[derive(Debug, Clone, Default)]
pub struct FieldMapQuery {
    /// Selection paths (fields the response wants).
    pub selection: Vec<SelectionPath>,
    /// Filter paths, each dot-split.
    pub filter_paths: Vec<Vec<String>>,
    /// Sort parts, dot-split (the only dotted-splitter, like the fork).
    pub sort_parts: Vec<Vec<String>>,
    /// Aggregate input in request order, if requested.
    pub aggregate: Option<AggregateInput>,
    /// Group-by fields.
    pub group: Vec<String>,
}

/// A selection path: fields requested at `path` (relative to the queried
/// collection). Nested m2o `author.name` becomes path `['author']`,
/// fields `['name']` — the relation hop resolves via the schema.
#[derive(Debug, Clone, Default)]
pub struct SelectionPath {
    /// The relation hops from the queried collection (empty at the root).
    pub path: Vec<String>,
    /// The field names requested at that path.
    pub fields: Vec<String>,
}

/// Outcome of building the field map: either the map, or the fork
/// aggregate-crash detection.
#[derive(Debug, Clone, PartialEq)]
pub enum FieldMapOutcome {
    /// A built field map.
    Map(FieldMap),
    /// `TypeError: fields is not iterable` — the fork's aggregate extractor
    /// crash shape.
    ForkAggregateCrash,
}

/// Relational hop resolution (`getRelationInfo` subset): the related
/// collection for `collection.field` in EITHER direction (m2o many-side →
/// one-side, o2m via `one_field`).
pub trait RelationResolver {
    /// The related collection for `collection.field`, `None` when not a relation.
    fn related_of(&self, collection: &str, field: &str) -> Option<String>;
}

impl RelationResolver for () {
    fn related_of(&self, _collection: &str, _field: &str) -> Option<String> {
        None
    }
}

/// `fieldMapFromAst` port: children + query paths.
pub fn field_map_from_query(
    resolver: &dyn RelationResolver,
    collection: &str,
    query: &FieldMapQuery,
) -> FieldMapOutcome {
    let mut map = FieldMap::default();

    // ── extractFieldsFromChildren: selection paths (other group) ────────────
    for child in &query.selection {
        let mut context = collection.to_owned();

        for (index, segment) in child.path.iter().enumerate() {
            // Each ancestor segment is itself requested (the fork adds the
            // child fieldKey as a field of the parent path).
            let prefix = child.path[..index].join(".");
            map.entry(Group::Other, &prefix, &context)
                .fields
                .insert(segment.clone());

            context = resolver
                .related_of(&context, segment)
                .unwrap_or_else(|| context.clone());
        }

        let prefix = child.path.join(".");
        map.entry(Group::Other, &prefix, &context)
            .fields
            .extend(child.fields.iter().cloned());
    }

    // ── extract-paths-from-query + extractFieldsFromQuery ───────────────────
    let mut filter_and_sort: Vec<Vec<String>> = Vec::new();

    // Filter (read-only paths).
    for path in &query.filter_paths {
        if walk_paths(&mut map, Group::Read, resolver, collection, path).is_some() {
            return FieldMapOutcome::ForkAggregateCrash;
        }
        filter_and_sort.push(path.clone());
    }
    let _ = filter_and_sort;

    // Sort (read-only paths; `-` stripped and alias/json resolved upstream).
    for path in &query.sort_parts {
        if walk_paths(&mut map, Group::Read, resolver, collection, path).is_some() {
            return FieldMapOutcome::ForkAggregateCrash;
        }
    }

    // Aggregate (other paths; `*` skipped as a FIELD; objects crash).
    // The root entry itself is always anchored when an aggregate is
    // present (2026-12-25 C1): selection is dropped for aggregates, so
    // `aggregate[count]=*` otherwise produced an EMPTY field map — no
    // collection was ever permission-checked and anonymous callers read
    // existence + cardinality of any collection. An anchored root entry
    // with no fields still requires a read-permission row for the
    // collection (validate_path_permissions), exactly like a plain read,
    // without demanding a specific field grant for count(*).
    if let Some(aggregate) = &query.aggregate
        && !aggregate.is_empty()
    {
        map.entry(Group::Other, "", collection);
        for (_operation, value) in aggregate {
            match value {
                AggregateValue::InvalidObject(_) => return FieldMapOutcome::ForkAggregateCrash,
                AggregateValue::Fields(fields) => {
                    for field in fields {
                        if field == "*" {
                            continue;
                        }
                        record_split(&mut map, Group::Other, resolver, collection, field);
                    }
                }
            }
        }
    }

    // Group (other paths).
    for field in &query.group {
        record_split(&mut map, Group::Other, resolver, collection, field);
    }

    FieldMapOutcome::Map(map)
}

/// `extractFieldsFromQuery`'s per-path walk: each segment is recorded as a
/// field of the entry at its accumulated path, hopping the collection when the
/// schema resolves a relation. Dotted segments (`tags.tag`) stay whole.
fn walk_paths(
    map: &mut FieldMap,
    group: Group,
    resolver: &dyn RelationResolver,
    collection: &str,
    path: &[String],
) -> Option<()> {
    let mut context = collection.to_owned();
    let mut accumulated: Vec<String> = Vec::new();

    for segment in path {
        let prefix = accumulated.join(".");
        let entry = map.entry(group, &prefix, &context);
        entry.fields.insert(segment.clone());

        accumulated.push(segment.clone());

        if let Some(related) = resolver.related_of(&context, segment) {
            context = related;
        }
    }

    None
}

/// Aggregate/group fields: the fork standardizes them as dot-joined single
/// fields (`field.split('.')` pushed as one path) — the leaf field of the
/// queried collection.
fn record_split(
    map: &mut FieldMap,
    group: Group,
    resolver: &dyn RelationResolver,
    collection: &str,
    field: &str,
) {
    // The fork pushes field.split('.') — nested aggregate/group paths are not
    // supported but standardized in validation.
    map.entry(group, "", collection)
        .fields
        .insert(field.to_owned());
    let _ = resolver;
}

/// `validatePathExistence` port (`validate-path-existence.ts`).
pub fn validate_path_existence(
    _path: &str,
    outcome_path: &str,
    collection: &str,
    fields: &BTreeSet<String>,
    schema_collections: &dyn Fn(&str) -> Option<BTreeSet<String>>,
) -> Result<(), DirectusError> {
    let Some(known) = schema_collections(collection) else {
        return Err(create_collection_forbidden_error(outcome_path, collection));
    };

    let non_existent: Vec<String> = fields
        .iter()
        .filter(|field| !known.contains(field.as_str()))
        .cloned()
        .collect();

    if !non_existent.is_empty() {
        return Err(create_fields_forbidden_error(
            outcome_path,
            collection,
            &non_existent,
        ));
    }

    Ok(())
}

/// `createCollectionForbiddenError` port — byte-exact reason.
pub fn create_collection_forbidden_error(_path: &str, collection: &str) -> DirectusError {
    DirectusError::Forbidden {
        reason: Some(format!(
            "You don't have permission to access collection \"{collection}\" or it does not exist. Queried in root."
        )),
    }
}

/// `createFieldsForbiddenError` port — byte-exact reason, singular/plural and
/// the `", "` field join.
pub fn create_fields_forbidden_error(
    _path: &str,
    collection: &str,
    fields: &[String],
) -> DirectusError {
    let field_str = fields
        .iter()
        .map(|field| format!("\"{field}\""))
        .collect::<Vec<_>>()
        .join(", ");

    let reason = if fields.len() == 1 {
        format!(
            "You don't have permission to access field {field_str} in collection \"{collection}\" or it does not exist. Queried in root."
        )
    } else {
        format!(
            "You don't have permission to access fields {field_str} in collection \"{collection}\" or they do not exist. Queried in root."
        )
    };

    DirectusError::Forbidden {
        reason: Some(reason),
    }
}

/// `validatePathPermissions` port: no permission rows for the collection →
/// collection Forbidden; requested fields outside the allowed union → fields
/// Forbidden (byte-exact reasons).
pub fn validate_path_permissions(
    outcome_path: &str,
    collection: &str,
    fields: &BTreeSet<String>,
    permissions: &[PermissionRow],
) -> Result<(), DirectusError> {
    let permissions_for_collection: Vec<&PermissionRow> = permissions
        .iter()
        .filter(|row| row.collection == collection)
        .collect();

    if permissions_for_collection.is_empty() {
        return Err(create_collection_forbidden_error(outcome_path, collection));
    }

    // A fieldless entry (aggregate count(*), C1) still needs a row that
    // grants SOMETHING: a read row with fields NULL/empty grants no
    // fields and no plain read, so it must not authorise cardinality.
    if fields.is_empty()
        && !permissions_for_collection
            .iter()
            .any(|row| row.fields.as_ref().is_some_and(|fields| !fields.is_empty()))
    {
        return Err(create_collection_forbidden_error(outcome_path, collection));
    }

    let mut allowed: BTreeSet<String> = BTreeSet::new();

    for row in &permissions_for_collection {
        let Some(row_fields) = &row.fields else {
            continue;
        };

        for field in row_fields {
            if field == "*" {
                return Ok(());
            }
            allowed.insert(field.clone());
        }
    }

    let forbidden: Vec<String> = fields
        .iter()
        .filter(|field| !allowed.contains(field.as_str()))
        .cloned()
        .collect();

    if !forbidden.is_empty() {
        return Err(create_fields_forbidden_error(
            outcome_path,
            collection,
            &forbidden,
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Fixture relations: blog_posts.author -> authors (m2o), authors has no
    /// reverse alias.
    struct FixtureResolver;

    impl RelationResolver for FixtureResolver {
        fn related_of(&self, collection: &str, field: &str) -> Option<String> {
            match (collection, field) {
                ("blog_posts", "author") => Some("authors".to_owned()),
                _ => None,
            }
        }
    }

    /// Captured `?filter[author][country][_eq]=US` (200): `country` lands under
    /// the `author` path entry whose collection resolves to `authors`.
    #[test]
    fn relational_filter_hops_the_collection() {
        let query = FieldMapQuery {
            filter_paths: vec![vec!["author".to_owned(), "country".to_owned()]],
            ..Default::default()
        };

        let FieldMapOutcome::Map(map) =
            field_map_from_query(&FixtureResolver, "blog_posts", &query)
        else {
            panic!("map expected");
        };

        let root = &map.read[""];
        assert_eq!(root.collection, "blog_posts");
        assert!(root.fields.contains("author"));

        let author = &map.read["author"];
        assert_eq!(author.collection, "authors");
        assert!(author.fields.contains("country"));
    }

    /// The captured m2m through-filter 403: dotted key stays ONE flat segment
    /// (`tags.tag` is not a relation on blog_posts → no hop → existence fail).
    #[test]
    fn filter_paths_stay_flat_on_dotted_keys() {
        let query = FieldMapQuery {
            filter_paths: vec![vec!["tags.tag".to_owned()]],
            ..Default::default()
        };

        let FieldMapOutcome::Map(map) =
            field_map_from_query(&FixtureResolver, "blog_posts", &query)
        else {
            panic!("map expected");
        };

        let root = &map.read[""];
        assert!(root.fields.contains("tags.tag"));
        assert!(!map.read.contains_key("tags"));
    }

    #[test]
    fn selection_fields_go_to_the_other_group_with_relation_hops() {
        // fields=title,author.name: root gets title + author; 'author' path
        // entry (authors) gets name.
        let query = FieldMapQuery {
            selection: vec![
                SelectionPath {
                    path: vec![],
                    fields: vec!["title".to_owned(), "author".to_owned()],
                },
                SelectionPath {
                    path: vec!["author".to_owned()],
                    fields: vec!["name".to_owned()],
                },
            ],
            ..Default::default()
        };

        let FieldMapOutcome::Map(map) =
            field_map_from_query(&FixtureResolver, "blog_posts", &query)
        else {
            panic!("map expected");
        };

        let root = &map.other[""];
        assert!(root.fields.contains("title"));
        assert!(root.fields.contains("author"));

        let author = &map.other["author"];
        assert_eq!(author.collection, "authors");
        assert!(author.fields.contains("name"));
    }

    #[test]
    fn aggregate_invalid_object_reports_the_fork_crash_shape() {
        let aggregate: AggregateInput = vec![(
            "sum".to_owned(),
            AggregateValue::from_query_value(&json!({ "views": "x" })),
        )];

        let outcome = field_map_from_query(
            &FixtureResolver,
            "blog_posts",
            &FieldMapQuery {
                aggregate: Some(aggregate),
                ..Default::default()
            },
        );

        assert!(matches!(outcome, FieldMapOutcome::ForkAggregateCrash));

        // Array-valued aggregates flow through; wildcards skip entries.
        let aggregate: AggregateInput = vec![(
            "sum".to_owned(),
            AggregateValue::Fields(vec!["views".into(), "*".into()]),
        )];

        let outcome = field_map_from_query(
            &FixtureResolver,
            "blog_posts",
            &FieldMapQuery {
                aggregate: Some(aggregate),
                ..Default::default()
            },
        );

        let FieldMapOutcome::Map(map) = outcome else {
            panic!("map expected");
        };
        let root = &map.other[""];
        assert!(root.fields.contains("views"));
        assert!(!root.fields.contains("*"));
    }

    /// C1 (2026-12-25): count(*) anchors the root entry so the gate
    /// requires a read-permission row even though `*` names no field.
    #[test]
    fn aggregate_count_star_anchors_root_entry() {
        let aggregate: AggregateInput =
            vec![("count".to_owned(), AggregateValue::Fields(vec!["*".into()]))];
        let outcome = field_map_from_query(
            &FixtureResolver,
            "blog_posts",
            &FieldMapQuery {
                aggregate: Some(aggregate),
                ..Default::default()
            },
        );
        let FieldMapOutcome::Map(map) = outcome else {
            panic!("map expected");
        };
        let root = &map.other[""];
        assert_eq!(root.collection, "blog_posts");
        assert!(root.fields.is_empty());
        assert!(map.collections().contains("blog_posts"));
        // No permission rows -> collection forbidden, same as plain read.
        let error = validate_path_permissions("", "blog_posts", &root.fields, &[]).unwrap_err();
        assert_eq!(error.status(), 403);
        // A read row granting no fields does not authorise count either.
        let fieldless = vec![PermissionRow {
            policy: "p".into(),
            collection: "blog_posts".into(),
            action: "read".into(),
            fields: None,
            permissions: None,
            validation: None,
            raw: Default::default(),
        }];
        assert!(validate_path_permissions("", "blog_posts", &root.fields, &fieldless).is_err());
    }

    #[test]
    fn collections_in_field_map_dedupe_both_groups() {
        let query = FieldMapQuery {
            selection: vec![SelectionPath {
                path: vec![],
                fields: vec!["id".to_owned()],
            }],
            filter_paths: vec![vec!["author".into(), "country".into()]],
            ..Default::default()
        };

        let FieldMapOutcome::Map(map) =
            field_map_from_query(&FixtureResolver, "blog_posts", &query)
        else {
            panic!("map expected");
        };

        let collections = map.collections();
        assert!(collections.contains("blog_posts"));
        assert!(collections.contains("authors"));
    }

    /// Fork-exact error messages (captured golden bytes).
    #[test]
    fn forbidden_error_reasons_match_captured_bytes() {
        let error = create_fields_forbidden_error("", "blog_posts", &["tags.tag".to_owned()]);
        assert_eq!(
            error.message(),
            r#"You don't have permission to access field "tags.tag" in collection "blog_posts" or it does not exist. Queried in root."#
        );

        let error = create_fields_forbidden_error("", "blog_posts", &["oops".to_owned()]);
        assert_eq!(
            error.message(),
            r#"You don't have permission to access field "oops" in collection "blog_posts" or it does not exist. Queried in root."#
        );

        let error = create_fields_forbidden_error("", "c", &["a".into(), "b".into()]);
        assert_eq!(
            error.message(),
            r#"You don't have permission to access fields "a", "b" in collection "c" or they do not exist. Queried in root."#
        );

        let error = create_collection_forbidden_error("", "does_not_exist");
        assert_eq!(
            error.message(),
            r#"You don't have permission to access collection "does_not_exist" or it does not exist. Queried in root."#
        );
    }

    #[test]
    fn wildcard_projection_grants_everything() {
        let rows = vec![PermissionRow {
            policy: "p".into(),
            collection: "blog_posts".into(),
            action: "read".into(),
            fields: Some(vec!["*".into()]),
            permissions: None,
            validation: None,
            raw: Default::default(),
        }];

        let mut fields = BTreeSet::new();
        fields.insert("anything".to_owned());
        assert!(validate_path_permissions("", "blog_posts", &fields, &rows).is_ok());
    }

    #[test]
    fn missing_permission_rows_reject_the_collection() {
        let rows = vec![PermissionRow {
            policy: "p".into(),
            collection: "other".into(),
            action: "read".into(),
            fields: Some(vec!["*".into()]),
            permissions: None,
            validation: None,
            raw: Default::default(),
        }];

        let mut fields = BTreeSet::new();
        fields.insert("title".to_owned());
        let error = validate_path_permissions("", "blog_posts", &fields, &rows).unwrap_err();
        assert!(
            error
                .message()
                .starts_with(r#"You don't have permission to access collection "blog_posts""#)
        );
    }
}
