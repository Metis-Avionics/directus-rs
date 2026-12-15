//! Gate integration: the fixture DB carries the fork's policy/permission rows
//! (empty `directus_permissions` on a fresh bootstrap — admin allowed, public
//! denied with the captured byte reasons).

use directus_core::error::DirectusError;
use directus_db::{Db, Sql};
use directus_permissions::Accountability;
use directus_permissions::field_map::{
    AggregateInput, AggregateValue, FieldMapQuery, RelationResolver, SelectionPath,
};
use directus_permissions::gate::{AggregateParity, GateContext, process_ast};
use std::collections::BTreeMap;

struct BlogResolver;

impl RelationResolver for BlogResolver {
    fn related_of(&self, collection: &str, field: &str) -> Option<&str> {
        match (collection, field) {
            ("blog_posts", "author") => Some("authors"),
            _ => None,
        }
    }
}

async fn fixture_db() -> Db {
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite");

    db.execute_in_transaction(&[
        Sql::raw("CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36))"),
        Sql::raw("CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, ip_access TEXT, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0)"),
        Sql::raw("CREATE TABLE directus_permissions (id INTEGER PRIMARY KEY AUTOINCREMENT, policy VARCHAR(36), collection VARCHAR(64), action VARCHAR(10), fields TEXT, permissions TEXT)"),
        Sql::raw("INSERT INTO directus_access (id, policy) VALUES ('acc-public', 'policy-public')"),
        Sql::raw("INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin')"),
        Sql::raw("INSERT INTO directus_policies (id, admin_access) VALUES ('policy-public', 0)"),
        Sql::raw("INSERT INTO directus_policies (id, admin_access) VALUES ('policy-admin', 1)"),
    ])
    .await
    .expect("seed");

    db
}

fn admin_accountability() -> Accountability {
    Accountability::from_identity(
        Some("user-admin".into()),
        Some("role-admin".into()),
        vec!["role-admin".into()],
        true,
        true,
        None,
        "127.0.0.1",
    )
}

fn public_accountability() -> Accountability {
    Accountability::public("127.0.0.1")
}

fn schema_lookup(collection: &str) -> std::collections::BTreeSet<String> {
    match collection {
        "blog_posts" => ["id", "title", "views", "published", "author"]
            .iter()
            .map(|field| field.to_string())
            .collect(),
        "authors" => ["id", "name", "country"]
            .iter()
            .map(|f| f.to_string())
            .collect(),
        _ => Default::default(),
    }
}


fn context() -> GateContext<'static> {
    GateContext {
        resolver: &BlogResolver,
        collection_status: &|collection: &str| collection_status(collection),
        schema_fields: &|collection: &str| Some(schema_lookup(collection)),
    }
}

fn collection_status(collection: &str) -> Option<String> {
    match collection {
        "blog_posts" | "authors" => Some("active".to_owned()),
        "archived_thing" => Some("archived".to_owned()),
        _ => None,
    }
}

#[tokio::test]
async fn admin_passes_with_existence_checks_only() {
    let db = fixture_db().await;
    let query = FieldMapQuery {
        selection: vec![SelectionPath {
            path: vec![],
            fields: vec!["title".into()],
        }],
        ..Default::default()
    };

    let outcome = process_ast(
        &db,
        &context(),
        &admin_accountability(),
        "read",
        "blog_posts",
        &query,
        AggregateParity::ReplicateForkBytes,
    )
    .await
    .expect("admin gate passes");

    assert!(
        outcome.rows.is_empty(),
        "admin flows carry no permission rows"
    );
}

#[tokio::test]
async fn unknown_field_rejects_even_for_admin_with_captured_bytes() {
    let db = fixture_db().await;
    let query = FieldMapQuery {
        filter_paths: vec![vec!["oops".into()]],
        ..Default::default()
    };

    let error = process_ast(
        &db,
        &context(),
        &admin_accountability(),
        "read",
        "blog_posts",
        &query,
        AggregateParity::ReplicateForkBytes,
    )
    .await
    .expect_err("unknown field");

    assert!(matches!(error, DirectusError::Forbidden { .. }));
    assert_eq!(
        error.message(),
        r#"You don't have permission to access field "oops" in collection "blog_posts" or it does not exist. Queried in root."#
    );
}

#[tokio::test]
async fn public_reads_reject_with_the_captured_collection_reason() {
    let db = fixture_db().await;
    let query = FieldMapQuery {
        selection: vec![SelectionPath {
            path: vec![],
            fields: vec!["id".into()],
        }],
        ..Default::default()
    };

    let error = process_ast(
        &db,
        &context(),
        &public_accountability(),
        "read",
        "blog_posts",
        &query,
        AggregateParity::ReplicateForkBytes,
    )
    .await
    .expect_err("public has no permission rows");

    assert!(matches!(error, DirectusError::Forbidden { .. }));
    assert_eq!(
        error.message(),
        r#"You don't have permission to access collection "blog_posts" or it does not exist. Queried in root."#
    );
}

#[tokio::test]
async fn aggregate_crash_shape_replicates_and_correct_mode_serves() {
    let db = fixture_db().await;
    let mut aggregate: AggregateInput = BTreeMap::new();
    aggregate.insert(
        "sum".to_owned(),
        AggregateValue::from_query_value(&serde_json::json!({"views": "x"})),
    );

    let query = FieldMapQuery {
        aggregate: Some(aggregate),
        ..Default::default()
    };

    // ReplicateForkBytes (the harness golden mode): fork-byte 500 signal.
    let error = process_ast(
        &db,
        &context(),
        &admin_accountability(),
        "read",
        "blog_posts",
        &query,
        AggregateParity::ReplicateForkBytes,
    )
    .await
    .expect_err("crash replication");
    assert!(matches!(error, DirectusError::Internal));

    // CorrectAggregate parity mode: the extractor tolerates the shape.
    let outcome = process_ast(
        &db,
        &context(),
        &admin_accountability(),
        "read",
        "blog_posts",
        &query,
        AggregateParity::CorrectAggregate,
    )
    .await
    .expect("correct-aggregate mode");
    assert!(outcome.rows.is_empty());
}

#[tokio::test]
async fn mode_flag_parses_from_config() {
    use directus_permissions::gate::AggregateParity;
    assert_eq!(
        AggregateParity::from_config_flag(true),
        AggregateParity::ReplicateForkBytes
    );
    assert_eq!(
        AggregateParity::from_config_flag(false),
        AggregateParity::CorrectAggregate
    );
}

#[tokio::test]
async fn inactive_collections_reject_with_collection_inactive() {
    // The fork asserts the *addressed* collection in its collection-active
    // middleware (independent of the field map).
    let error =
        directus_permissions::gate::assert_collection_active("archived_thing", &|collection| {
            collection_status(collection)
        })
        .expect_err("inactive collection");

    assert!(matches!(
        error,
        DirectusError::CollectionInactive { collection } if collection == "archived_thing"
    ));
}

#[tokio::test]
async fn m2m_through_filter_rejects_with_the_captured_field_reason() {
    let db = fixture_db().await;
    let query = FieldMapQuery {
        filter_paths: vec![vec!["tags.tag".into()]],
        ..Default::default()
    };

    let error = process_ast(
        &db,
        &context(),
        &admin_accountability(),
        "read",
        "blog_posts",
        &query,
        AggregateParity::ReplicateForkBytes,
    )
    .await
    .expect_err("m2m through filter");

    assert_eq!(
        error.message(),
        r#"You don't have permission to access field "tags.tag" in collection "blog_posts" or it does not exist. Queried in root."#
    );
}
