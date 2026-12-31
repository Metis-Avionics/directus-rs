//! Selection parsing — `get-ast-from-query` + `parse-fields` +
//! `convert-wildcards` port for the read engine.
//!
//! Capture-verified behaviors:
//! * missing `fields` defaults to `['*']`,
//! * `*` expands to the collection's physical field order + alias keys,
//! * `*.*` expands RELATIONAL fields first, then scalars, then aliases
//!   (capture: `{"author":{…},"id":…,"title":…}` order),
//! * `aggregate`/`group` queries drop the fields list (fork get-ast rules),
//! * alias map (`alias[total]=views`, `fields=total`) renames outputs,
//! * one m2o nesting level is supported natively; deeper/o2m shapes raise the
//!   NotImplemented valve.

use crate::params::ItemsQuery;
use directus_core::error::DirectusError;
use directus_schema::{RegistryCollection, RegistrySchema};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// The relational shape of a selection child (served vs valve).
pub enum RelationKind {
    /// The served shape at M1: a many-side field resolved to its one-side.
    ManyToOne,
    /// Not natively served at M1 (valve).
    OneToMany,
    /// Not natively served at M1 (valve).
    ManyToMany,
}

/// A scalar leaf requested under `output` (alias-aware).
#[derive(Debug, Clone, PartialEq)]
pub struct SelectionLeaf {
    /// The SQL column (quoted/aliased at render).
    pub column: String,
    /// The output key the response uses.
    pub output: String,
}

/// One relational child field with its child selection.
#[derive(Debug, Clone, PartialEq)]
pub struct SelectionChild {
    /// The relational field on the queried collection.
    pub field: String,
    /// The collection the relation resolves into.
    pub related_collection: String,
    /// The relation's shape.
    pub relation_kind: RelationKind,
    /// The scalar selection under the child.
    pub children: Vec<SelectionLeaf>,
    /// Deep sub-parameters (`get-deep-query` output, keys without `_`).
    pub deep: Map<String, Value>,
}

/// The root selection of a read.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Selection {
    /// The root's scalar leaves.
    pub leaves: Vec<SelectionLeaf>,
    /// The root's relational children.
    pub children: Vec<SelectionChild>,
    /// Requested-key order for output shaping (`trackRootFieldOrder` port):
    /// `Leaf(i)`/`Child(i)` reference the vecs in request order — for `*.*`
    /// this puts relational children BEFORE the scalar columns (capture).
    pub order: Vec<SelectionOrder>,
}

#[derive(Debug, Clone, PartialEq)]
/// One requested-key, in request order (the shaper consumes it to output
/// fields in the order the capture records).
pub enum SelectionOrder {
    /// Reference into [`Selection::leaves`].
    Leaf(usize),
    /// Reference into [`Selection::children`].
    Child(usize),
}

/// `get-deep-query` port subset: `deep[<relationalField>][<_param>]` trees
/// attach their sub-parameters (without the `_` prefix) to the matching child
/// selection — `_filter`, `_fields`, `_limit`, `_offset`, `_sort`.
pub fn apply_deep_selection(mut selection: Selection, deep: Option<&Value>) -> Selection {
    let Some(Value::Object(deep_map)) = deep else {
        return selection;
    };

    for (field, subtree) in deep_map {
        let Some(subtree_object) = subtree.as_object() else {
            continue;
        };
        let params = subtree_object;

        let mut sub_query = Map::new();

        for (key, value) in params {
            let Some(param) = key.strip_prefix('_') else {
                continue;
            };

            // _fields normalizes to the child leaf names
            let normalized = if param == "fields" {
                match value {
                    Value::Object(fields_map) => {
                        // deep[author][_fields][name]=name (express shape)
                        Value::String(fields_map.keys().cloned().collect::<Vec<_>>().join(","))
                    }
                    Value::String(text) => Value::String(text.clone()),
                    other => other.clone(),
                }
            } else {
                value.clone()
            };

            sub_query.insert(param.to_owned(), normalized);
        }

        if let Some(child) = selection
            .children
            .iter_mut()
            .find(|child| child.field == *field)
        {
            child.deep = sub_query;
        }
    }

    selection
}

/// `getRelation` subset: relation resolution in either direction.
pub fn resolve_relation(
    schema: &RegistrySchema,
    collection: &str,
    field: &str,
) -> Option<(String, RelationKind)> {
    for relation in &schema.relations {
        if relation.collection == collection && relation.field == field {
            return Some((relation.related_collection.clone(), RelationKind::ManyToOne));
        }

        if relation.related_collection == collection && relation.one_field.as_deref() == Some(field)
        {
            return Some((relation.collection.clone(), RelationKind::OneToMany));
        }
    }

    None
}

/// `parseFields` + `convertWildcards` entry point. Returns `None` when the
/// query carries aggregates/group (the root selection is aggregate-shaped).
pub fn parse_selection(
    schema: &RegistrySchema,
    collection: &str,
    query: &ItemsQuery,
) -> Result<Option<Selection>, DirectusError> {
    let Some(meta) = schema.collection(collection) else {
        return Err(collection_forbidden(collection));
    };

    let aggregate_present = query
        .aggregate
        .as_ref()
        .is_some_and(|aggregate| !aggregate.is_empty());
    let group_present = query.group.as_ref().is_some_and(|group| !group.is_empty());

    if aggregate_present {
        // fork: fields = [] when aggregating (aggregate-only shapes).
        if !group_present {
            return Ok(None);
        }
        // Aggregate + group: selection falls through to the group fields.
        let group_fields = query.group.clone().expect("group present");
        return expand_and_build(schema, collection, meta, group_fields, &alias_map(query))
            .map(Some);
    }

    let fields = query.fields.clone().unwrap_or_else(|| vec!["*".to_owned()]);

    expand_and_build(schema, collection, meta, fields, &alias_map(query)).map(Some)
}

fn collection_forbidden(collection: &str) -> DirectusError {
    DirectusError::Forbidden {
        reason: Some(format!(
            "You don't have permission to access collection \"{collection}\" or it does not exist. Queried in root."
        )),
    }
}

fn alias_map(query: &ItemsQuery) -> Map<String, Value> {
    query
        .alias
        .as_ref()
        .map(|alias| {
            alias
                .iter()
                .map(|(key, value)| (key.clone(), Value::String(value.clone())))
                .collect()
        })
        .unwrap_or_default()
}

fn expand_and_build(
    schema: &RegistrySchema,
    collection: &str,
    meta: &RegistryCollection,
    fields: Vec<String>,
    alias: &Map<String, Value>,
) -> Result<Selection, DirectusError> {
    let fields = dedupe(fields);
    let expanded = expand_wildcards(schema, collection, meta, fields, alias)?;
    build_selection(schema, collection, &expanded, alias)
}

/// Public wildcard expansion of a raw fields list (the API gate runs
/// `convertWildcards` before `processAst` — get-ast-from-query order).
/// Child wildcards (`field.*`) expand against the RELATED collection; scalar
/// dotted wildcards (`id.*`) reduce to the scalar.
pub fn expand_fields(
    schema: &RegistrySchema,
    collection: &str,
    fields: Vec<String>,
    alias: &Map<String, Value>,
) -> Result<Vec<String>, DirectusError> {
    let Some(meta) = schema.collection(collection) else {
        return Err(collection_forbidden(collection));
    };

    let expanded = expand_wildcards(schema, collection, meta, dedupe(fields), alias)?;
    let mut output = Vec::with_capacity(expanded.len());

    for field in expanded {
        if let Some((root, rest)) = field.split_once('.')
            && rest == "*"
        {
            let expanded = resolve_relation(schema, collection, root).and_then(|(related, _)| {
                schema.collection(&related).map(|related_meta| {
                    related_meta
                        .field_order
                        .iter()
                        .map(|child_field| format!("{root}.{child_field}"))
                        .collect::<Vec<_>>()
                })
            });

            match expanded {
                Some(children) => output.extend(children),
                // Non-relational dotted wildcard reduces to the scalar
                // (capture: `*.*` yields plain scalar columns).
                None => output.push(root.to_owned()),
            }

            continue;
        }

        output.push(field);
    }

    Ok(output)
}

fn dedupe(items: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut ordered = Vec::with_capacity(items.len());

    for item in items {
        if seen.insert(item.clone()) {
            ordered.push(item);
        }
    }

    ordered
}

/// `convertWildcards` port — `*` and `*.<rest>` expansion in capture order.
fn expand_wildcards(
    schema: &RegistrySchema,
    collection: &str,
    meta: &RegistryCollection,
    mut fields: Vec<String>,
    alias: &Map<String, Value>,
) -> Result<Vec<String>, DirectusError> {
    let mut index = 0;

    while index < fields.len() {
        let field = fields[index].clone();

        if !field.contains('*') {
            index += 1;
            continue;
        }

        if field == "*" {
            // fork: `*` → fieldsInCollection + alias keys.
            let mut replacement = meta.field_order.clone();
            replacement.extend(alias.keys().cloned().collect::<Vec<_>>());
            fields.splice(index..index + 1, replacement);
            continue;
        }

        let mut parts = field.split('.');
        let first = parts.next().unwrap_or("");

        if first == "*" {
            // `*.<rest>` → relational fields first, then scalars, then aliases
            // (capture-verified output order for `*.*`).
            let rest: Vec<String> = parts.map(str::to_owned).collect();

            if rest.is_empty() {
                index += 1;
                continue;
            }

            let relational = relational_field_names(schema, collection, meta);
            let suffix = rest.join(".");

            let mut replacement: Vec<String> = Vec::new();

            for relational_field in &relational {
                replacement.push(format!("{relational_field}.{suffix}"));
            }

            for scalar in &meta.field_order {
                if !relational.contains(scalar) {
                    replacement.push(format!("{scalar}.{suffix}"));
                }
            }

            for alias_key in alias.keys() {
                replacement.push(alias_key.clone());
            }

            fields.splice(index..index + 1, replacement);
            continue;
        }

        // `field.*` (child wildcard) stays for the child selection to expand
        // against the RELATED collection's fields.
        index += 1;
    }

    Ok(fields)
}

/// Relations exposed by wildcard expansion for a collection (m2o fields +
/// o2m alias fields; m2m junction links without a one_field are not visible,
/// matching the fork's traversability rule for the fixture relations).
fn relational_field_names(
    schema: &RegistrySchema,
    collection: &str,
    meta: &RegistryCollection,
) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let mut seen = BTreeSet::new();

    for relation in &schema.relations {
        if relation.collection == collection && seen.insert(relation.field.clone()) {
            names.push(relation.field.clone());
        }

        if relation.related_collection == collection
            && let Some(one_field) = &relation.one_field
            && seen.insert(one_field.clone())
        {
            names.push(one_field.clone());
        }
    }

    // Stable order follows the collection's field order (fork: relations
    // order filtered to traversable+allowed; the registry keeps field order).
    meta.field_order
        .iter()
        .filter(|name| seen.contains(*name) || names.contains(name))
        .cloned()
        .collect::<Vec<_>>()
        .into_iter()
        .collect()
}

/// `parseFields` subset: dotted paths become one-level children; only m2o
/// children lower natively.
fn build_selection(
    schema: &RegistrySchema,
    collection: &str,
    fields: &[String],
    alias: &Map<String, Value>,
) -> Result<Selection, DirectusError> {
    let mut selection = Selection::default();

    for field in fields {
        let trimmed = field.trim();

        if trimmed.is_empty() {
            return Err(DirectusError::InvalidQuery {
                reason: "Fields cannot be an empty string".into(),
            });
        }

        let resolved = alias
            .get(trimmed)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| trimmed.to_owned());

        if is_function_field(&resolved) {
            // count(...) / json(...) / year(...) — function fields are the
            // M1 valve boundary (fall through to the Node rung).
            return Err(DirectusError::NotImplemented);
        }

        let mut segments = resolved.split('.');
        let root = segments.next().unwrap_or(trimmed);
        let rest: Vec<&str> = segments.collect();

        if rest.is_empty() {
            let index = selection.leaves.len();
            selection.leaves.push(SelectionLeaf {
                column: root.to_owned(),
                output: trimmed.to_owned(),
            });
            record_order(&mut selection, FieldKey::Leaf(leaf_key(trimmed)), index);
            continue;
        }

        let Some((related, kind)) = resolve_relation(schema, collection, root) else {
            // Non-relational root with a child wildcard: the fork's parse
            // reduces `{scalar}.{*}` to the scalar (capture: `*.*` yields the
            // plain scalar columns). Other nested shapes error like the fork's
            // parseFields.
            if rest == ["*"] {
                let index = selection.leaves.len();
                selection.leaves.push(SelectionLeaf {
                    column: root.to_owned(),
                    output: root.to_owned(),
                });
                record_order(&mut selection, FieldKey::Leaf(leaf_key(root)), index);
                continue;
            }

            return Err(DirectusError::InvalidQuery {
                reason: format!("Field \"{trim}\" is not a relational field", trim = trimmed),
            });
        };

        if rest.len() > 1 || kind != RelationKind::ManyToOne {
            // o2m/m2m children and deeper nesting are out of the native slice.
            return Err(DirectusError::NotImplemented);
        }

        let mut child = SelectionChild {
            field: root.to_owned(),
            related_collection: related.clone(),
            relation_kind: kind,
            children: Vec::new(),
            deep: Map::new(),
        };

        let related_meta = schema
            .collection(&related)
            .ok_or_else(|| collection_forbidden(&related))?;

        // Child wildcard: expand to the related collection's field order
        // (fork parseFields resolves `field.*` against the child schema).
        let child_leaves: Vec<String> = if rest == ["*"] {
            related_meta.field_order.clone()
        } else {
            rest.iter().map(|leaf| leaf.to_string()).collect()
        };

        for leaf in child_leaves {
            let column = alias
                .get(leaf.as_str())
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| leaf.clone());

            if is_function_field(&column) {
                return Err(DirectusError::NotImplemented);
            }

            if !related_meta.fields.contains_key(&column) {
                return Err(DirectusError::InvalidQuery {
                    reason: format!(
                        "Field \"{column}\" does not exist in collection \"{related}\""
                    ),
                });
            }

            child.children.push(SelectionLeaf {
                column,
                output: leaf,
            });
        }

        if child.children.is_empty() {
            // `author.*` resolved to nothing: no child fields requested
            return Err(DirectusError::NotImplemented);
        }

        match selection
            .children
            .iter_mut()
            .enumerate()
            .find(|(_index, candidate)| candidate.field == child.field)
        {
            Some((index, existing)) => {
                existing.children.extend(child.children);
                record_order(&mut selection, FieldKey::Child(child.field.clone()), index);
            }
            None => {
                let index = selection.children.len();
                let field = child.field.clone();
                selection.children.push(child);
                record_order(&mut selection, FieldKey::Child(field), index);
            }
        }
    }

    // Capture-derived wire order: alias-resolved outputs follow the non-alias
    // leaves (fork `fields=total,title` + `alias[total]=views` renders
    // `{"title":…,"total":…}` — capture fields_alias).
    reorder_aliases_last(&mut selection, alias);

    Ok(selection)
}

fn reorder_aliases_last(selection: &mut Selection, alias: &Map<String, Value>) {
    let alias_keys: Vec<String> = alias.keys().cloned().collect();

    if alias_keys.is_empty() || selection.order.is_empty() {
        return;
    }

    let mut non_alias_order: Vec<SelectionOrder> = Vec::new();
    let mut alias_order: Vec<SelectionOrder> = Vec::new();

    for entry in selection.order.drain(..) {
        let is_alias = match &entry {
            SelectionOrder::Leaf(index) => selection
                .leaves
                .get(*index)
                .is_some_and(|leaf| alias_keys.contains(&leaf.output)),
            SelectionOrder::Child(_) => false,
        };

        if is_alias {
            alias_order.push(entry);
        } else {
            non_alias_order.push(entry);
        }
    }

    selection.order = non_alias_order;
    selection.order.append(&mut alias_order);
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FieldKey {
    Leaf(String),
    Child(String),
}

/// Track the first-insertion order per requested key (dedupe keeps the first
/// position — the fork's rootFieldIndex map).
fn record_order(selection: &mut Selection, key: FieldKey, index: usize) {
    let already = selection
        .order
        .iter()
        .any(|entry| match (entry, key_ref(&key)) {
            (SelectionOrder::Leaf(existing), FieldKey::Leaf(key)) => {
                selection.leaves[*existing].output == *key
            }
            (SelectionOrder::Child(existing), FieldKey::Child(key)) => {
                selection.children[*existing].field == *key
            }
            _ => false,
        });

    if !already {
        selection.order.push(match key {
            FieldKey::Leaf(_) => SelectionOrder::Leaf(index),
            FieldKey::Child(_) => SelectionOrder::Child(index),
        });
    }
}

fn key_ref(key: &FieldKey) -> &FieldKey {
    key
}

fn leaf_key(output: &str) -> String {
    // leaf_key names by OUTPUT key (the alias name), so a field requested
    // through an alias output key dedupes correctly.
    output.to_owned()
}

fn is_function_field(value: &str) -> bool {
    value.contains('(') && value.ends_with(')')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::ItemsQuery;
    use directus_schema::RegistryField;

    fn schema() -> RegistrySchema {
        use std::collections::BTreeMap;

        let field = |name: &str| RegistryField {
            field: name.to_owned(),
            r#type: "string".to_owned(),
            db_type: Some("varchar(255)".into()),
            default_value: Value::Null,
            nullable: true,
            generated: false,
            special: Vec::new(),
            alias: false,
            searchable: true,
        };

        let int_field = |name: &str| RegistryField {
            r#type: "integer".to_owned(),
            db_type: Some("INTEGER".into()),
            ..field(name)
        };

        let mut fields = BTreeMap::new();
        fields.insert("id".to_owned(), int_field("id"));
        fields.insert("title".to_owned(), field("title"));
        fields.insert("views".to_owned(), int_field("views"));
        fields.insert("published".to_owned(), field("published"));
        fields.insert("author".to_owned(), int_field("author"));

        let mut collection = RegistryCollection {
            collection: "blog_posts".into(),
            primary: "id".into(),
            singleton: false,
            note: Value::Null,
            sort_field: None,
            accountability: "all".into(),
            status: "active".into(),
            fields,
            field_order: vec![
                "id".into(),
                "title".into(),
                "views".into(),
                "published".into(),
                "author".into(),
            ],
        };
        let _ = &mut collection;

        let mut authors_fields = BTreeMap::new();
        authors_fields.insert("id".to_owned(), int_field("id"));
        authors_fields.insert("name".to_owned(), field("name"));
        authors_fields.insert("country".to_owned(), field("country"));

        RegistrySchema {
            collections: BTreeMap::from([
                (
                    "blog_posts".to_owned(),
                    std::sync::Arc::new(collection.clone()),
                ),
                (
                    "authors".to_owned(),
                    std::sync::Arc::new(RegistryCollection {
                        collection: "authors".into(),
                        primary: "id".into(),
                        singleton: false,
                        note: Value::Null,
                        sort_field: None,
                        accountability: "all".into(),
                        status: "active".into(),
                        fields: authors_fields,
                        field_order: vec!["id".into(), "name".into(), "country".into()],
                    }),
                ),
            ]),
            relations: vec![directus_schema::RegistryRelation {
                collection: "blog_posts".into(),
                field: "author".into(),
                related_collection: "authors".into(),
                one_field: None,
                junction_field: None,
                meta: Map::new(),
            }],
        }
    }

    #[test]
    fn missing_fields_defaults_to_wildcard() {
        let schema = schema();
        let query = ItemsQuery::default();
        let selection = parse_selection(&schema, "blog_posts", &query)
            .expect("fixture schema parses")
            .expect("non-aggregate query yields a selection");
        let outputs: Vec<String> = selection
            .leaves
            .iter()
            .map(|leaf| leaf.output.clone())
            .collect();
        assert_eq!(outputs, vec!["id", "title", "views", "published", "author"]);
    }

    #[test]
    fn deep_wildcard_lists_relational_children_first() {
        let schema = schema();
        let query = ItemsQuery {
            fields: Some(vec!["*.*".into()]),
            ..Default::default()
        };

        let selection = parse_selection(&schema, "blog_posts", &query)
            .expect("fixture schema parses")
            .expect("non-aggregate query yields a selection");

        // Root leaves keep the scalar fields in schema order (no author col).
        let outputs: Vec<String> = selection
            .leaves
            .iter()
            .map(|leaf| leaf.output.clone())
            .collect();
        assert_eq!(outputs, vec!["id", "title", "views", "published"]);

        // The relational child comes first after expansion and carries the
        // related collection's field order.
        assert_eq!(selection.children.len(), 1);
        assert_eq!(selection.children[0].field, "author");
        assert_eq!(selection.children[0].related_collection, "authors");
        assert_eq!(
            selection.children[0]
                .children
                .iter()
                .map(|leaf| leaf.output.clone())
                .collect::<Vec<_>>(),
            vec!["id", "name", "country"]
        );
    }

    #[test]
    fn alias_map_renames_outputs() {
        let schema = schema();
        let query = ItemsQuery {
            fields: Some(vec!["total".into(), "title".into()]),
            // alias[total]=views
            alias: Some(
                [("total".to_owned(), "views".to_owned())]
                    .into_iter()
                    .collect(),
            ),
            ..Default::default()
        };

        let selection = parse_selection(&schema, "blog_posts", &query)
            .expect("fixture schema parses")
            .expect("non-aggregate query yields a selection");
        assert_eq!(selection.leaves.len(), 2);
        assert_eq!(selection.leaves[0].column, "views");
        assert_eq!(selection.leaves[0].output, "total");
        assert_eq!(selection.leaves[1].column, "title");
        assert_eq!(selection.leaves[1].output, "title");
    }

    #[test]
    fn m2o_nested_child_resolves() {
        let schema = schema();
        let query = ItemsQuery {
            fields: Some(vec!["title".into(), "author.name".into()]),
            ..Default::default()
        };

        let selection = parse_selection(&schema, "blog_posts", &query)
            .expect("fixture schema parses")
            .expect("non-aggregate query yields a selection");
        assert_eq!(selection.leaves.len(), 1);
        assert_eq!(selection.leaves[0].column, "title");
        assert_eq!(selection.children[0].field, "author");
        assert_eq!(selection.children[0].children[0].column, "name");
    }

    #[test]
    fn o2m_nested_children_raise_the_valve() {
        let mut schema = schema();
        schema.relations.push(directus_schema::RegistryRelation {
            collection: "comments".into(),
            field: "post".into(),
            related_collection: "blog_posts".into(),
            one_field: Some("comments".into()),
            junction_field: None,
            meta: Map::new(),
        });
        // give the o2m alias a field slot
        std::sync::Arc::make_mut(
            schema
                .collections
                .get_mut("blog_posts")
                .expect("blog_posts exists in the fixture registry"),
        )
        .fields
        .insert(
            "comments".to_owned(),
            RegistryField {
                field: "comments".into(),
                r#type: "alias".into(),
                db_type: None,
                default_value: Value::Null,
                nullable: true,
                generated: false,
                special: vec!["o2m".into()],
                alias: true,
                searchable: false,
            },
        );
        std::sync::Arc::make_mut(
            schema
                .collections
                .get_mut("blog_posts")
                .expect("blog_posts exists in the fixture registry"),
        )
        .field_order
        .push("comments".into());

        let query = ItemsQuery {
            fields: Some(vec!["comments.id".into()]),
            ..Default::default()
        };

        assert!(matches!(
            parse_selection(&schema, "blog_posts", &query),
            Err(DirectusError::NotImplemented)
        ));
    }

    #[test]
    fn aggregates_drop_the_selection() {
        use crate::params::{Aggregate, AggregateValue};
        let schema = schema();
        let query = ItemsQuery {
            aggregate: Some(Aggregate::from([(
                "sum".to_owned(),
                AggregateValue::Fields(vec!["views".into()]),
            )])),
            ..Default::default()
        };

        assert!(
            parse_selection(&schema, "blog_posts", &query)
                .expect("fixture schema parses")
                .is_none()
        );
    }
}
