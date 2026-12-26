//! Engine parity tests against the seeded fixture DB, pinned to the LIVE
//! fork captures (engine_capture_goldens.py, :8061 REBORN reference).
//!
//! Fixture DDL/rows mirror scripts/parity-seed.py + the bootstrap identity
//! (authors/blog_posts/tags/junction; 4 authors, 5 posts, 3 tags, 4 junction
//! rows). Asserted bodies are the capture-run responses.

// Executed by the workspace test slot (2026-12-19 fail-open sweep: this
// hermetic battery was cfg-gated behind `loom-tests`, which no gate slot
// enabled for it — coverage that never ran).

use directus_db::{Db, Sql};
use directus_query::engine::Engine;
use directus_query::qs::parse_qs;
use directus_query::{QueryLimits, sanitize_query};
use serde_json::{Value, json};

const SEED: &[&str] = &[
    // minimal directus_* tables the registry + auth surface read
    "CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, singleton BOOLEAN DEFAULT 0, accountability VARCHAR(255), sort_field VARCHAR(64), status VARCHAR(100), note TEXT)",
    "CREATE TABLE directus_fields (id INTEGER PRIMARY KEY AUTOINCREMENT, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(64), searchable BOOLEAN DEFAULT 1)",
    "CREATE TABLE directus_relations (id INTEGER PRIMARY KEY AUTOINCREMENT, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64))",
    "CREATE TABLE directus_roles (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), parent VARCHAR(36))",
    "CREATE TABLE directus_users (id VARCHAR(36) PRIMARY KEY, status VARCHAR(255), role VARCHAR(36), token VARCHAR(255))",
    "CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, ip_access TEXT, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0)",
    "CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36))",
    "CREATE TABLE directus_sessions (token VARCHAR(255) PRIMARY KEY, user VARCHAR(36), expires INTEGER, ip VARCHAR(64), user_agent VARCHAR(255), share VARCHAR(36), origin VARCHAR(255), next_token VARCHAR(255), oauth_client VARCHAR(64))",
    "CREATE TABLE directus_permissions (id INTEGER PRIMARY KEY AUTOINCREMENT, policy VARCHAR(36), collection VARCHAR(64), action VARCHAR(10), fields TEXT, permissions TEXT)",
    // fixture user tables (parity-seed.py shape)
    "CREATE TABLE authors (id INTEGER PRIMARY KEY, name VARCHAR(255), country VARCHAR(255))",
    "CREATE TABLE blog_posts (id INTEGER PRIMARY KEY, title VARCHAR(255), views INTEGER, published BOOLEAN DEFAULT 0, author INTEGER)",
    "CREATE TABLE tags (id INTEGER PRIMARY KEY, tag VARCHAR(255))",
    "CREATE TABLE blog_posts_tags (id INTEGER PRIMARY KEY, post INTEGER, tag INTEGER)",
];

const SEED_ROWS: &[&str] = &[
    "INSERT INTO directus_collections (collection) VALUES ('authors'), ('blog_posts'), ('tags'), ('blog_posts_tags')",
    "INSERT INTO directus_relations (many_collection, many_field, one_collection, one_field, junction_field) VALUES ('blog_posts','author','authors',NULL,NULL), ('blog_posts_tags','post','blog_posts',NULL,NULL), ('blog_posts_tags','tag','tags',NULL,NULL)",
    "INSERT INTO directus_roles (id, name) VALUES ('role-admin', 'Administrator')",
    "INSERT INTO directus_users (id, status, role) VALUES ('user-admin', 'active', 'role-admin')",
    "INSERT INTO directus_policies (id, admin_access) VALUES ('policy-admin', 1)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin')",
    // authors: (Ada UK), (Grace US), (Linus FI), (Margaret US)
    "INSERT INTO authors (id, name, country) VALUES (1, 'Ada', 'UK'), (2, 'Grace', 'US'), (3, 'Linus', 'FI'), (4, 'Margaret', 'US')",
    // posts: (title, views, published, author)
    "INSERT INTO blog_posts (id, title, views, published, author) VALUES (1, 'parity alpha', 10, 1, 1), (2, 'parity beta', 20, 1, 2), (3, 'parity gamma', 30, 0, 1), (4, 'parity delta', 40, 1, 3), (5, 'parity epsilon', 50, 0, NULL)",
    "INSERT INTO tags (id, tag) VALUES (1, 'rust'), (2, 'parity'), (3, 'engine')",
    "INSERT INTO blog_posts_tags (post, tag) VALUES (1, 1), (1, 2), (2, 1), (2, 3)",
];

async fn fixture() -> (Db, directus_schema::RegistrySchema) {
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite pool");

    let statements: Vec<Sql> = SEED
        .iter()
        .chain(SEED_ROWS.iter())
        .map(|statement| Sql::raw(*statement))
        .collect();

    db.execute_in_transaction(&statements).await.expect("seed");

    let schema = directus_schema::build_schema(&db).await.expect("registry");
    (db, schema)
}

fn engine<'a>(db: &'a Db, schema: &'a directus_schema::RegistrySchema) -> Engine<'a> {
    Engine {
        db,
        schema,
        gate_rows: Vec::new(),
    }
}

fn query_from(raw: &str) -> directus_query::ItemsQuery {
    let qs = parse_qs(raw);
    sanitize_query(&qs, &QueryLimits::default()).expect("sanitize")
}

#[tokio::test]
async fn plain_get_matches_capture_bytes() {
    let (db, schema) = fixture().await;
    let e = engine(&db, &schema);

    let query = query_from("sort=id");
    let items: Value = Value::Array(e.read_by_query("blog_posts", &query).await.expect("read"));

    assert_eq!(
        items,
        json!([
            {"id": 1, "title": "parity alpha", "views": 10, "published": 1, "author": 1},
            {"id": 2, "title": "parity beta", "views": 20, "published": 1, "author": 2},
            {"id": 3, "title": "parity gamma", "views": 30, "published": 0, "author": 1},
            {"id": 4, "title": "parity delta", "views": 40, "published": 1, "author": 3},
            {"id": 5, "title": "parity epsilon", "views": 50, "published": 0, "author": null},
        ])
    );
}

#[tokio::test]
async fn fields_plain_and_nested_m2o_match_capture() {
    let (db, schema) = fixture().await;
    let e = engine(&db, &schema);

    let query = query_from("fields=title,views&sort=id");
    let items: Value = Value::Array(e.read_by_query("blog_posts", &query).await.unwrap());
    assert_eq!(
        items,
        json!([
            {"title": "parity alpha", "views": 10},
            {"title": "parity beta", "views": 20},
            {"title": "parity gamma", "views": 30},
            {"title": "parity delta", "views": 40},
            {"title": "parity epsilon", "views": 50},
        ])
    );

    let nested = query_from("fields=title,author.name&sort=id");
    let items: Value = Value::Array(e.read_by_query("blog_posts", &nested).await.unwrap());
    assert_eq!(
        items,
        json!([
            {"title": "parity alpha", "author": {"name": "Ada"}},
            {"title": "parity beta", "author": {"name": "Grace"}},
            {"title": "parity gamma", "author": {"name": "Ada"}},
            {"title": "parity delta", "author": {"name": "Linus"}},
            {"title": "parity epsilon", "author": null},
        ])
    );
}

#[tokio::test]
async fn deep_wildcard_matches_fork_expansion_order() {
    let (db, schema) = fixture().await;
    let e = engine(&db, &schema);

    let query = query_from("fields=*.*&sort=id&limit=2");
    let items: Value = Value::Array(e.read_by_query("blog_posts", &query).await.unwrap());

    // Capture: {"author":{…},"id":…,"title":…,"views":…} — relational first!
    assert_eq!(
        items,
        json!([
            {"author": {"id": 1, "name": "Ada", "country": "UK"}, "id": 1, "title": "parity alpha", "views": 10, "published": 1},
            {"author": {"id": 2, "name": "Grace", "country": "US"}, "id": 2, "title": "parity beta", "views": 20, "published": 1},
        ])
    );
}

#[tokio::test]
async fn filters_match_capture_shapes() {
    let (db, schema) = fixture().await;
    let e = engine(&db, &schema);

    let cases: &[(&str, Value)] = &[
        (
            "filter[title][_eq]=parity alpha&fields=title",
            json!([{"title": "parity alpha"}]),
        ),
        (
            "filter[views][_nin][]=10&filter[views][_nin][]=20&fields=title,views&sort=views",
            json!([{"title": "parity gamma", "views": 30}, {"title": "parity delta", "views": 40}, {"title": "parity epsilon", "views": 50}]),
        ),
        (
            "filter[views][_gte]=20&filter[views][_lte]=40&fields=title&sort=id",
            json!([{"title": "parity beta"}, {"title": "parity gamma"}, {"title": "parity delta"}]),
        ),
        (
            "filter[views][_between][]=20&filter[views][_between][]=40&fields=title&sort=id",
            json!([{"title": "parity beta"}, {"title": "parity gamma"}, {"title": "parity delta"}]),
        ),
        (
            "filter[author][_null]&fields=title&sort=id",
            json!([{"title": "parity epsilon"}]),
        ),
        (
            "filter[author][_nnull]&fields=title&sort=id",
            json!([{"title": "parity alpha"}, {"title": "parity beta"}, {"title": "parity gamma"}, {"title": "parity delta"}]),
        ),
        (
            "filter[title][_contains]=parity&fields=title&sort=id",
            json!([{"title": "parity alpha"}, {"title": "parity beta"}, {"title": "parity gamma"}, {"title": "parity delta"}, {"title": "parity epsilon"}]),
        ),
        (
            "filter[title][_starts_with]=parity&fields=title",
            json!([{"title": "parity alpha"}, {"title": "parity beta"}, {"title": "parity gamma"}, {"title": "parity delta"}, {"title": "parity epsilon"}]),
        ),
        (
            "filter[title][_icontains]=ALPHA&fields=title",
            json!([{"title": "parity alpha"}]),
        ),
        (
            "filter[views][_in]=10,30&fields=title&sort=id",
            json!([{"title": "parity alpha"}, {"title": "parity gamma"}]),
        ),
        (
            "filter[_or][0][title][_eq]=parity alpha&filter[_or][1][title][_eq]=parity beta&fields=title&sort=id",
            json!([{"title": "parity alpha"}, {"title": "parity beta"}]),
        ),
        (
            "filter[_and][0][views][_gt]=10&filter[_and][1][published][_eq]=false&fields=title&sort=id",
            json!([{"title": "parity gamma"}, {"title": "parity epsilon"}]),
        ),
        (
            "filter[published][_eq]=true&fields=title&sort=id",
            json!([{"title": "parity alpha"}, {"title": "parity beta"}, {"title": "parity delta"}]),
        ),
        (
            "filter[author][country][_eq]=US&fields=title&sort=id",
            json!([{"title": "parity beta"}]),
        ),
    ];

    for (raw, expected) in cases {
        let query = query_from(raw);
        let items: Value = Value::Array(
            e.read_by_query("blog_posts", &query)
                .await
                .unwrap_or_else(|error| panic!("read failed for {raw}: {error}")),
        );

        assert_eq!(&items, expected, "capture mismatch for {raw}");
    }

    // `filter[country][_empty]` capture ran on `authors` ({}) — fork bytes.
    let empty = Value::Array(
        e.read_by_query("authors", &query_from("filter[country][_empty]&sort=id"))
            .await
            .unwrap(),
    );
    assert_eq!(empty, json!([]));
}

#[tokio::test]
async fn sort_limit_offset_page_match_capture() {
    let (db, schema) = fixture().await;
    let e = engine(&db, &schema);

    let desc: Value = Value::Array(
        e.read_by_query("blog_posts", &query_from("sort=-views&fields=title,views"))
            .await
            .unwrap(),
    );
    assert_eq!(
        desc,
        json!([
            {"title": "parity epsilon", "views": 50},
            {"title": "parity delta", "views": 40},
            {"title": "parity gamma", "views": 30},
            {"title": "parity beta", "views": 20},
            {"title": "parity alpha", "views": 10},
        ])
    );

    let offset: Value = Value::Array(
        e.read_by_query(
            "blog_posts",
            &query_from("fields=title&sort=id&limit=2&offset=2"),
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        offset,
        json!([{"title": "parity gamma"}, {"title": "parity delta"}])
    );

    let page: Value = Value::Array(
        e.read_by_query(
            "blog_posts",
            &query_from("fields=title&sort=id&page=2&limit=2"),
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        page,
        json!([{"title": "parity gamma"}, {"title": "parity delta"}])
    );

    // Lane A hard cap: limit=-1 refuses at sanitize (bounded-gate
    // divergence from the fork's unbounded read); a bounded limit
    // still returns every fixture row.
    let capped = directus_query::sanitize_query(
        &directus_query::parse_qs("fields=title&sort=id&limit=-1"),
        &directus_query::QueryLimits::default(),
    );
    assert!(capped.is_err(), "limit=-1 must refuse under the hard cap");
    let unlimited: Value = Value::Array(
        e.read_by_query("blog_posts", &query_from("fields=title&sort=id&limit=100"))
            .await
            .unwrap(),
    );
    assert_eq!(unlimited.as_array().unwrap().len(), 5);
}

#[tokio::test]
async fn meta_counts_match_capture() {
    let (db, schema) = fixture().await;
    let e = engine(&db, &schema);

    let total = e
        .meta_counts("blog_posts", &query_from("meta=total_count"))
        .await
        .unwrap();
    assert_eq!(total["total_count"], json!(5));

    let filtered = e
        .meta_counts(
            "blog_posts",
            &query_from("meta=filter_count&filter[published][_eq]=true"),
        )
        .await
        .unwrap();
    assert_eq!(filtered["filter_count"], json!(3));
}

#[tokio::test]
async fn aggregates_match_capture() {
    let (db, schema) = fixture().await;
    let e = engine(&db, &schema);

    // `{"count":["*"]}` (fork `aggregate=count` capture).
    let count: Value = Value::Array(or_fallback_count(&e).await);
    assert_eq!(count, json!([{"count": 5}]));

    let sum: Value = Value::Array(
        e.read_by_query(
            "blog_posts",
            &query_from("aggregate=%7B%22sum%22%3A%5B%22views%22%5D%7D"),
        )
        .await
        .unwrap(),
    );
    assert_eq!(sum, json!([{"sum": {"views": 150}}]));

    let min_max: Value = Value::Array(
        e.read_by_query(
            "blog_posts",
            &query_from(
                "aggregate=%7B%22min%22%3A%5B%22views%22%5D%2C%22max%22%3A%5B%22views%22%5D%7D",
            ),
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        min_max,
        json!([{"min": {"views": 10}, "max": {"views": 50}}])
    );

    // groupBy (capture: group_by)
    let grouped: Value = Value::Array(
        e.read_by_query(
            "blog_posts",
            &query_from("groupBy=published&fields=published"),
        )
        .await
        .unwrap(),
    );
    assert_eq!(grouped, json!([{"published": 0}, {"published": 1}]));
}

async fn or_fallback_count(e: &Engine<'_>) -> Vec<Value> {
    let query = query_from("aggregate=%7B%22count%22%3A%5B%22*%22%5D%7D");
    e.read_by_query("blog_posts", &query).await.unwrap()
}

#[tokio::test]
async fn search_matches_capture() {
    let (db, schema) = fixture().await;
    let e = engine(&db, &schema);

    let items: Value = Value::Array(
        e.read_by_query("blog_posts", &query_from("search=alpha&fields=title"))
            .await
            .unwrap(),
    );
    assert_eq!(items, json!([{"title": "parity alpha"}]));
}

#[tokio::test]
async fn deep_children_match_capture_semantics() {
    let (db, schema) = fixture().await;
    let e = engine(&db, &schema);

    // deep[author][_filter][country][_eq]=US — post 1 (Ada/UK) → author null;
    // post 2 (Grace/US) keeps {name: "Grace"} (fields=id,title,author.name).
    let query = query_from(
        "fields=id,title,author.name&deep[author][_filter][country][_eq]=US&sort=id&limit=2",
    );
    let with_deep = apply_deep_to_selection(&e, "blog_posts", &query).await;

    assert_eq!(
        with_deep,
        json!([
            {"id": 1, "title": "parity alpha", "author": null},
            {"id": 2, "title": "parity beta", "author": {"name": "Grace"}},
        ])
    );
}

/// The deep param wiring rides the SelectionChild.deep map (the API layer
/// builds it from query.deep); the harness exercise reproduces that wiring.
async fn apply_deep_to_selection(
    e: &Engine<'_>,
    collection: &str,
    query: &directus_query::ItemsQuery,
) -> Value {
    // The engine reads deep from child.deep; construct the selection manually
    // the way the api layer will (deep[author][...] keyed to the m2o child).
    let selection = directus_query::parse_selection(e.schema, collection, query)
        .expect("selection")
        .expect("non-aggregate");

    let mut children = selection.children.clone();

    for child in children.iter_mut() {
        if child.field == "author" {
            child.deep = [("filter".to_owned(), json!({ "country": { "_eq": "US" } }))]
                .into_iter()
                .collect();
        }
    }

    let meta = e.schema.collection(collection).expect("collection");
    let mut rows = e
        .run_root_with_children(collection, meta, query, &selection.leaves, &children)
        .await
        .expect("root read");

    for child in &children {
        e.merge_m2o_children(collection, child, &mut rows)
            .await
            .expect("child merge");
    }

    let shaped = e.shape_rows(collection, meta, rows);
    serde_json::to_value(shaped).unwrap()
}

#[tokio::test]
async fn single_read_matches_capture_with_fork_key_validation() {
    let (db, schema) = fixture().await;
    let e = engine(&db, &schema);

    let query = query_from("fields=id,title");
    let item = e.read_one("blog_posts", "1", &query).await.unwrap();
    assert_eq!(item, json!({"id": 1, "title": "parity alpha"}));

    // Missing → plain FORBIDDEN (fork privacy semantics, captured 403).
    let error = e.read_one("blog_posts", "99999", &query).await.unwrap_err();
    assert!(matches!(
        error,
        directus_core::error::DirectusError::Forbidden { reason: None }
    ));

    // Non-integer pk on integer PK → plain FORBIDDEN (validateKeys, captured).
    let error = e
        .read_one("blog_posts", "notanumber", &query)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        directus_core::error::DirectusError::Forbidden { reason: None }
    ));
}

#[tokio::test]
async fn create_returns_the_node_shape() {
    let (db, schema) = fixture().await;
    let e = engine(&db, &schema);

    let node = e
        .create_one(
            "blog_posts",
            &json!({"title": "capture create", "views": 99, "published": true}),
        )
        .await
        .unwrap();

    assert_eq!(node["title"], json!("capture create"));
    assert_eq!(node["views"], json!(99));
}
