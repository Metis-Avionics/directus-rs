//! Registry integration: build the schema from a fixture-shaped sqlite DB
//! (mirrors the seeded reference shape from scripts/parity-seed.py + fork
//! bootstrap). Runs fully in-memory and deterministic.

use directus_db::Db;
use directus_db::Sql;
use directus_schema::{RegistrySchema, build_schema, is_system_collection};
use serde_json::json;

async fn fixture_db() -> Db {
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite");

    let seed = [
        // system tables the registry reads (subset of the fork's bootstrap)
        "CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, icon VARCHAR(30), note TEXT, display_template TEXT, hidden BOOLEAN DEFAULT 0, singleton BOOLEAN DEFAULT 0, accountability VARCHAR(255) DEFAULT 'all', sort_field VARCHAR(64), status VARCHAR(100) DEFAULT 'active')",
        "CREATE TABLE directus_fields (id INTEGER PRIMARY KEY AUTOINCREMENT, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(64), searchable BOOLEAN DEFAULT 1, no_data VARCHAR(10))",
        "CREATE TABLE directus_relations (id INTEGER PRIMARY KEY AUTOINCREMENT, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64), sort_field VARCHAR(64))",
        // fixture user tables (parity-seed.py shape)
        "CREATE TABLE authors (id INTEGER PRIMARY KEY, name VARCHAR(255), country VARCHAR(255))",
        "CREATE TABLE blog_posts (id INTEGER PRIMARY KEY, title VARCHAR(255), views INTEGER, published BOOLEAN DEFAULT 0, author INTEGER)",
        "CREATE TABLE tags (id INTEGER PRIMARY KEY, tag VARCHAR(255))",
        "CREATE TABLE blog_posts_tags (id INTEGER PRIMARY KEY, post INTEGER, tag INTEGER)",
    ];
    db.execute_in_transaction(&seed.iter().map(|s| Sql::raw(*s)).collect::<Vec<_>>())
        .await
        .expect("seed ddl");

    db.execute_in_transaction(&[
        Sql::raw(
            "INSERT INTO directus_collections (collection, singleton, accountability, status) VALUES ('authors', 0, 'all', 'active')",
        ),
        Sql::raw(
            "INSERT INTO directus_collections (collection, singleton, accountability, status) VALUES ('blog_posts', 0, 'all', 'active')",
        ),
        Sql::raw("INSERT INTO directus_fields (collection, field, special) VALUES ('blog_posts', 'id', null)"),
        Sql::raw("INSERT INTO directus_relations (many_collection, many_field, one_collection, one_field) VALUES ('blog_posts', 'author', 'authors', null)"),
        Sql::raw("INSERT INTO directus_relations (many_collection, many_field, one_collection, one_field, junction_field) VALUES ('blog_posts_tags', 'post', 'blog_posts', null, null)"),
        Sql::raw("INSERT INTO directus_relations (many_collection, many_field, one_collection, one_field, junction_field) VALUES ('blog_posts_tags', 'tag', 'tags', null, null)"),
    ])
    .await
    .expect("seed rows");

    db
}

#[tokio::test]
async fn fixture_shape_resolves_like_the_fork_schema() {
    let db = fixture_db().await;
    let schema: RegistrySchema = build_schema(&db).await.expect("registry build");

    let blog = schema
        .collection("blog_posts")
        .expect("blog_posts collection");
    assert_eq!(blog.primary, "id");
    assert_eq!(blog.status, "active");
    assert_eq!(blog.accountability, "all");
    assert!(!blog.singleton);

    let title = blog.fields.get("title").expect("title field");
    assert_eq!(title.r#type, "string");
    assert_eq!(title.db_type.as_deref(), Some("VARCHAR(255)"));

    let views = blog.fields.get("views").expect("views field");
    assert_eq!(views.r#type, "integer");

    // directus_fields meta row overlays the physical id column.
    let id = blog.fields.get("id").expect("id field");
    assert!(
        id.special.is_empty(),
        "directus_fields special null -> empty"
    );

    // Relation resolution, m2o direction.
    assert_eq!(
        schema.related_collection_of("blog_posts", "author"),
        Some("authors")
    );
    // o2m reverse (one_field only set on the fork's relation when meta has it).
    assert_eq!(
        schema.related_collection_of("authors", "does_not_exist"),
        None
    );

    let relations = schema.relations_for("blog_posts");
    assert_eq!(relations.len(), 1);
    assert_eq!(relations[0].related_collection, "authors");

    // System collections exist via the static rows (subset check, fork order).
    assert!(schema.collection("directus_users").is_some());
    assert!(schema.collection("directus_settings").is_some());
    assert!(schema.collections.contains_key("directus_fields"));
    // The 33 static rows must each resolve even without backing tables, and
    // is_system_collection mirrors the fork gate.
    for name in [
        "directus_access",
        "directus_settings",
        "directus_oauth_tokens",
    ] {
        assert!(is_system_collection(name), "{name}");
        assert!(schema.collection(name).is_some(), "{name}");
    }

    // Unknown names are neither system nor resolved.
    assert!(!is_system_collection("does_not_exist"));
    assert!(!is_system_collection("directus_nope"));
}

#[tokio::test]
async fn registry_respects_archived_collections_meta() {
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite");

    db.execute_in_transaction(&[
        Sql::raw("CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, singleton BOOLEAN DEFAULT 0, accountability VARCHAR(255), status VARCHAR(100))"),
        Sql::raw("CREATE TABLE directus_fields (id INTEGER PRIMARY KEY AUTOINCREMENT, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(64), searchable BOOLEAN DEFAULT 1)"),
        Sql::raw("CREATE TABLE directus_relations (id INTEGER PRIMARY KEY AUTOINCREMENT, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64))"),
        Sql::raw("CREATE TABLE items (id INTEGER PRIMARY KEY, title VARCHAR(10), meta VARCHAR(20))"),
        Sql::raw("INSERT INTO directus_collections (collection, status) VALUES ('items', 'archived')"),
        // alias field: no physical column, special in ALIAS_TYPES -> enters as alias
        Sql::raw("INSERT INTO directus_fields (collection, field, special) VALUES ('items', 'thumbs', 'o2m')"),
    ])
    .await
    .expect("seed");

    let schema = build_schema(&db).await.expect("build");

    let items = schema.collection("items").expect("items");
    assert!(!items.is_active(), "archived collection reports inactive");
    let thumbs = items.fields.get("thumbs").expect("alias field");
    assert!(thumbs.alias);
    assert_eq!(thumbs.r#type, "alias");
    assert!(thumbs.db_type.is_none());
}

/// Cache seam: reads serve until invalidate() bumps the generation.
#[tokio::test]
async fn schema_registry_resolves_through_a_generation_seal() {
    let db = fixture_db().await;
    let registry = directus_schema::SchemaRegistry::connect(&db)
        .await
        .expect("registry");

    let (schema, generation) = registry.schema();
    assert_eq!(generation, registry.current_generation());
    assert!(schema.collection("blog_posts").is_some());

    // Same generation on repeat reads.
    let (_, generation_again) = registry.schema();
    assert_eq!(generation, generation_again);

    // Invalidate bumps and re-seals; a read under the new generation is fresh.
    let new_generation = registry.invalidate(&db).await.expect("invalidate");
    assert!(new_generation > generation);
    let (_, rebuilt) = registry.schema();
    assert_eq!(rebuilt, new_generation);
    // The fork's json default-value merge keeps the schema identical here.
    let rebuilt_schema = registry.schema().0;
    assert_eq!(
        rebuilt_schema
            .collection("blog_posts")
            .map(|c| c.primary.clone()),
        Some("id".to_string())
    );
    assert_eq!(
        serde_json::to_value(json!({"gen": new_generation})).unwrap()["gen"],
        new_generation
    );
}

/// Round-five scoped refresh differential: `invalidate_created` must land
/// exactly the entry a full `build_schema` produces (same merge, scoped
/// inputs), for a physical collection with field meta and for a meta-only
/// collection (absent in both).
#[tokio::test]
async fn scoped_refresh_matches_full_rebuild_entry_for_entry() {
    let db = fixture_db().await;
    let registry = directus_schema::SchemaRegistry::connect(&db)
        .await
        .expect("registry");

    db.execute_in_transaction(&[
        Sql::raw(
            "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT, pinned BOOLEAN DEFAULT 0)",
        ),
        Sql::raw(
            "INSERT INTO directus_collections (collection, singleton, accountability, status, note) VALUES ('notes', 0, 'all', 'active', 'hi')",
        ),
        Sql::raw(
            "INSERT INTO directus_fields (collection, field, special, searchable) VALUES ('notes', 'body', null, 0)",
        ),
        Sql::raw(
            "INSERT INTO directus_fields (collection, field, special) VALUES ('notes', 'thumbs', 'o2m')",
        ),
        // meta-only: no physical table
        Sql::raw(
            "INSERT INTO directus_collections (collection, singleton, accountability, status) VALUES ('folderish', 0, 'all', 'active')",
        ),
    ])
    .await
    .expect("create notes + folderish");

    registry
        .invalidate_created(&db, &["notes".to_owned(), "folderish".to_owned()])
        .await
        .expect("scoped refresh");

    let (scoped, _) = registry.schema();
    let full = build_schema(&db).await.expect("full rebuild");
    assert_eq!(
        scoped.collection("notes"),
        full.collection("notes"),
        "scoped entry must equal full-rebuild entry"
    );
    assert_eq!(scoped.collection("folderish"), None);
    assert_eq!(full.collection("folderish"), None);
    // Untouched entries survive the scoped refresh.
    assert_eq!(
        scoped.collection("blog_posts"),
        full.collection("blog_posts")
    );
    assert_eq!(scoped.relations.len(), full.relations.len());
}

/// Round-five coalescing: many concurrent scoped invalidates after
/// concurrent creates all succeed and every created collection resolves;
/// no waiter serves a snapshot missing its own write.
#[tokio::test]
async fn concurrent_scoped_invalidates_all_cover_their_writes() {
    // File-backed (WAL) like production: shared-cache in-memory sqlite
    // answers concurrent DDL with "database schema is locked", which is
    // a fixture artifact, not the registry's contract.
    let path = std::env::temp_dir().join(format!(
        "directus-round5-registry-{}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let db = Db::connect(
        directus_db::Dialect::Sqlite,
        &format!("sqlite:{}?mode=rwc", path.display()),
    )
    .await
    .expect("sqlite file");
    db.execute_in_transaction(&[
        Sql::raw("CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, singleton BOOLEAN DEFAULT 0, accountability VARCHAR(255), status VARCHAR(100))"),
        Sql::raw("CREATE TABLE directus_fields (id INTEGER PRIMARY KEY AUTOINCREMENT, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(64), searchable BOOLEAN DEFAULT 1)"),
        Sql::raw("CREATE TABLE directus_relations (id INTEGER PRIMARY KEY AUTOINCREMENT, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64))"),
    ])
    .await
    .expect("seed system tables");
    let registry = std::sync::Arc::new(
        directus_schema::SchemaRegistry::connect(&db)
            .await
            .expect("registry"),
    );

    let mut tasks = Vec::new();
    for i in 0..16 {
        let db = db.clone();
        let registry = registry.clone();
        tasks.push(tokio::spawn(async move {
            let name = format!("conc_{i}");
            db.execute_in_transaction(&[Sql::raw(format!(
                "CREATE TABLE {name} (id INTEGER PRIMARY KEY)"
            ))])
            .await
            .expect("ddl");
            registry
                .invalidate_created(&db, std::slice::from_ref(&name))
                .await
                .expect("invalidate_created");
            assert!(
                registry.schema().0.collection(&name).is_some(),
                "{name} must resolve after its invalidate returns"
            );
        }));
    }
    for task in tasks {
        task.await.expect("task");
    }
    let (schema, _) = registry.schema();
    for i in 0..16 {
        assert!(schema.collection(&format!("conc_{i}")).is_some());
    }
    let _ = std::fs::remove_file(&path);
}
