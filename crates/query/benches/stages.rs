//! Stage bench battery — the perf-wave criterion stages over the query
//! engine, each an isolated input set with deterministic seeds.
//!
//! Stages (the read pipeline in engine order, isolated from the DB):
//!
//! * `qs/parse` — [`parse_qs`] over every fixture query string in the
//!   crates/xtest fixture registry (the canonical matrix, loaded from the
//!   registry at bench startup — same authority the contract gate proves
//!   byte-frozen) plus a deterministic deep-`_or` stress line.
//! * `params/sanitize` — [`sanitize_query`] over the parsed fixture queries.
//! * `selection/expand` — [`parse_selection`] (+ wildcard expansion +
//!   [`apply_deep_selection`]) over the fixture queries against the live
//!   fixture-schema registry.
//! * `lower/pg` · `lower/sqlite` — SQL lowering with NO database: the exact
//!   statement assembly `Engine::run_root_with_children` performs (columns →
//!   `build_where` → search → sort → limit), stopping at [`Statement::into_sql`].
//!   Both dialect variants, unmerged and permission-merged inputs.
//! * `rowshape/decode` — [`shaped_items`] + [`shape_payload_value`] over
//!   synthetically generated row maps (LCG-seeded, deterministic) matching the
//!   fixture selection shapes incl. `->` nested join keys and JSON strings.
//! * `gate/eval` — [`process_ast`] (admin existence-validation path and the
//!   non-admin permission path) against the in-memory fixture DB — the gate's
//!   own evaluation stage, not the handler translation (run_gate stays the
//!   single handler authority; the inputs here are its FieldMapQuery shapes).
//!
//! Determinism: input sets are fixed at startup; the synthetic row generator
//! is a const-seeded LCG. Fixture queries the sanitizer legitimately rejects
//! (the meta-restriction quirk, removed POST form) are filtered from pure-CPU
//! stages — the bench measures the served read pipeline, and 404/400 shapes
//! are E2E-router-bench measurements, not engine stages. The async gate stage
//! drives block_on over a thread-local current-thread runtime (constant small
//! overhead, recorded honestly in the session notes). Budget: 3 s measurement
//! / 1 s warm-up per bench — bounded on the shared machine.
//!
//! Run: `cargo bench -p directus-query --bench stages`.

use criterion::{BenchmarkId, Criterion, Throughput};
use criterion::{criterion_group, criterion_main};
use directus_db::{Db, Dialect, RowMap, Sql};
use directus_permissions::field_map::{
    AggregateValue as GateAggregateValue, FieldMapQuery, RelationResolver, SelectionPath,
};
use directus_permissions::gate::{AggregateParity, GateContext, process_ast};
use directus_permissions::{Accountability, DirectusError};
use directus_query::lower::{Statement, build_where, render_search_group, shaped_items};
use directus_query::lower_selection::{apply_deep_selection, expand_fields, parse_selection};
use directus_query::params::{ItemsQuery, QueryLimits, flatten_filter, sanitize_query};
use directus_query::qs::parse_qs;
use directus_schema::{RegistryField, RegistrySchema, SchemaRegistry};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

criterion_group! {
    name = stages;
    config = Criterion::default()
        .measurement_time(Duration::from_secs(3))
        .warm_up_time(Duration::from_secs(1));
    targets = bench_qs_parse, bench_params_sanitize, bench_selection, bench_lower,
              bench_row_shape, bench_gate_eval
}
criterion_main!(stages);

const COLLECTION: &str = "blog_posts";

// ── fixture registry inputs (the canonical matrix authority) ────────────────

fn fixtures_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../xtest/fixtures")
}

/// Load the fixture registry (the matrix bytes the contract gate proves). A
/// bench that cannot resolve its authority fails loudly at startup — no
/// silent empty input sets. Returns (id, raw query) pairs, sorted by id.
fn load_fixture_queries() -> Vec<(String, String)> {
    let mut entries = std::fs::read_dir(fixtures_dir())
        .expect("crates/xtest/fixtures registry present (contract gate proves it)")
        .map(|entry| entry.expect("readable fixture dir").path())
        .filter(|path| path.extension().is_some_and(|e| e == "json"))
        .map(|path| {
            let raw = std::fs::read_to_string(&path).expect("fixture readable");
            let value: Value = serde_json::from_str(&raw).expect("fixture json");
            (
                value
                    .get("id")
                    .and_then(Value::as_str)
                    .expect("fixture id")
                    .to_owned(),
                value
                    .get("query")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
            )
        })
        .collect::<Vec<_>>();
    entries.sort();
    entries
}

/// Deterministic deep `_or` stress line: 8-way disjunction with nested
/// operator trees — the shape request fuzzing drives.
fn deep_or_stress() -> String {
    [
        "filter[_or][0][title][_eq]=parity alpha",
        "filter[_or][1][views][_gte]=10",
        "filter[_or][2][_and][0][views][_lte]=40",
        "filter[_or][2][_and][1][published][_eq]=true",
        "filter[_or][3][title][_contains]=parity",
        "filter[_or][4][author][name][_in][]=Ada",
        "filter[_or][4][author][name][_in][]=Grace",
        "filter[_or][5][views][_between][]=10",
    ]
    .join("&")
}

// ── fixture DB bootstrap (the shadow_selftest seed shape) ───────────────────

const SEED: &[&str] = &[
    "CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, singleton BOOLEAN DEFAULT 0, accountability VARCHAR(255), sort_field VARCHAR(64), status VARCHAR(100), note TEXT)",
    "CREATE TABLE directus_fields (id INTEGER PRIMARY KEY AUTOINCREMENT, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(64), searchable BOOLEAN DEFAULT 1)",
    "CREATE TABLE directus_relations (id INTEGER PRIMARY KEY AUTOINCREMENT, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64))",
    "CREATE TABLE directus_roles (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), parent VARCHAR(36))",
    "CREATE TABLE directus_users (id VARCHAR(36) PRIMARY KEY, status VARCHAR(255), role VARCHAR(36), token VARCHAR(255))",
    "CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, ip_access TEXT, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0)",
    "CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36))",
    "CREATE TABLE directus_sessions (token VARCHAR(255) PRIMARY KEY, user VARCHAR(36), expires INTEGER, ip VARCHAR(64), user_agent VARCHAR(255), share VARCHAR(36), origin VARCHAR(255), next_token VARCHAR(255), oauth_client VARCHAR(64))",
    "CREATE TABLE directus_permissions (id INTEGER PRIMARY KEY AUTOINCREMENT, policy VARCHAR(36), collection VARCHAR(64), action VARCHAR(10), fields TEXT, permissions TEXT)",
    "CREATE TABLE authors (id INTEGER PRIMARY KEY, name VARCHAR(255), country VARCHAR(255))",
    "CREATE TABLE blog_posts (id INTEGER PRIMARY KEY, title VARCHAR(255), views INTEGER, published BOOLEAN DEFAULT 0, author INTEGER)",
    "CREATE TABLE tags (id INTEGER PRIMARY KEY, tag VARCHAR(255))",
    "CREATE TABLE blog_posts_tags (id INTEGER PRIMARY KEY, post INTEGER, tag INTEGER)",
];

const SEED_ROWS: &[&str] = &[
    "INSERT INTO directus_collections (collection) VALUES ('authors'), ('blog_posts'), ('tags'), ('blog_posts_tags')",
    "INSERT INTO directus_relations (many_collection, many_field, one_collection, one_field, junction_field) VALUES ('blog_posts','author','authors',NULL,NULL), ('blog_posts_tags','post','blog_posts',NULL,NULL), ('blog_posts_tags','tag','tags',NULL,NULL)",
    "INSERT INTO directus_roles (id, name) VALUES ('role-read', 'Reader'), ('role-admin', 'Administrator')",
    "INSERT INTO directus_users (id, status, role, token) VALUES ('user-admin', 'active', 'role-admin', 'static-admin-token'), ('user-read', 'active', 'role-read', 'static-read-token')",
    "INSERT INTO directus_policies (id, admin_access, app_access) VALUES ('policy-admin', 1, 1), ('policy-read', 0, 1)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin'), ('acc-read', 'role-read', 'policy-read')",
    // The non-admin permission rows the gate's fetch path reads (read action,
    // both fixture collections, full field access, no filter constraint).
    "INSERT INTO directus_permissions (policy, collection, action, fields, permissions) VALUES ('policy-read', 'blog_posts', 'read', '*', NULL), ('policy-read', 'authors', 'read', '*', NULL), ('policy-admin', 'blog_posts', 'read', '*', NULL), ('policy-admin', 'authors', 'read', '*', NULL)",
    "INSERT INTO authors (id, name, country) VALUES (1, 'Ada', 'UK'), (2, 'Grace', 'US'), (3, 'Linus', 'FI'), (4, 'Margaret', 'US')",
    "INSERT INTO blog_posts (id, title, views, published, author) VALUES (1, 'parity alpha', 10, 1, 1), (2, 'parity beta', 20, 1, 2), (3, 'parity gamma', 30, 0, 1), (4, 'parity delta', 40, 1, 3), (5, 'parity epsilon', 50, 0, NULL)",
    "INSERT INTO tags (id, tag) VALUES (1, 'rust'), (2, 'parity'), (3, 'engine')",
    "INSERT INTO blog_posts_tags (post, tag) VALUES (1, 1), (1, 2), (2, 1), (2, 3)",
];

/// Booted fixture context: in-memory sqlite + live schema registry (the same
/// shape the shadow selftest seeds). The registry rides an Arc — `.schema()`
/// clones are pointer-cheap, so bench closures can carry it freely.
struct FixtureDb {
    db: Db,
    registry: Arc<SchemaRegistry>,
}

impl FixtureDb {
    fn boot() -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("bench bootstrap runtime");

        let (db, registry) = runtime.block_on(async {
            let db = Db::connect(Dialect::Sqlite, "sqlite::memory:")
                .await
                .expect("in-memory sqlite pool");

            let statements: Vec<Sql> = SEED
                .iter()
                .chain(SEED_ROWS.iter())
                .map(|statement| Sql::raw(*statement))
                .collect();
            db.execute_in_transaction(&statements)
                .await
                .expect("bench seed");

            let registry = SchemaRegistry::connect(&db).await.expect("registry");
            (db, std::sync::Arc::new(registry))
        });

        Self { db, registry }
    }

    fn schema(&self) -> Arc<RegistrySchema> {
        let (schema, _generation) = self.registry.schema();
        schema
    }
}

/// Handler-order sanitization of the fixture queries (the pure-CPU read
/// pipeline): parse_qs → sanitize_query → default/expand fields. Queries the
/// sanitizer rejects (the meta quirk + removed route form) are skipped here —
/// their cost is measured end-to-end by the router bench, not by these stages.
fn sanitized_read_inputs(schema: &RegistrySchema) -> Vec<(String, ItemsQuery)> {
    load_fixture_queries()
        .into_iter()
        .map(|(id, query)| (id, parse_qs(&query)))
        .filter_map(|(id, raw)| {
            sanitize_query(&raw, &QueryLimits::default())
                .ok()
                .map(|q| (id, q))
        })
        .map(|(id, mut query)| {
            if query.fields.is_none() {
                query.fields = Some(vec!["*".to_owned()]);
            }
            let alias: Map<String, Value> = query
                .alias
                .as_ref()
                .map(|a| {
                    a.iter()
                        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                        .collect()
                })
                .unwrap_or_default();

            if let Some(fields) = query.fields.clone() {
                match expand_fields(schema, COLLECTION, fields, &alias) {
                    Ok(expanded) => query.fields = Some(expanded),
                    Err(_) => return (id, query),
                }
            }
            (id, query)
        })
        .collect()
}

// ── stage 1: qs parse ───────────────────────────────────────────────────────

fn bench_qs_parse(c: &mut Criterion) {
    let mut inputs: Vec<(String, String)> = load_fixture_queries();
    inputs.push(("deep_or_stress".to_owned(), deep_or_stress()));
    inputs.push((
        "filter_eq_canonical".to_owned(),
        "filter%5Btitle%5D%5B_eq%5D=parity%20alpha".to_owned(),
    ));

    let mut group = c.benchmark_group("qs");

    // Whole-matrix batch: one iteration = every fixture query parsed once.
    group.throughput(Throughput::Elements(inputs.len() as u64));
    group.bench_function("parse/matrix", |b| {
        b.iter(|| {
            for (_, query) in &inputs {
                let parsed = parse_qs(query);
                std::hint::black_box(parsed);
            }
        })
    });

    // The stress input isolated (nested descent + repeated-key arrays).
    let stress = deep_or_stress();
    std::hint::black_box(parse_qs(&stress)); // warm the LCG-less path once
    group.bench_function("parse/deep_or_stress", |b| {
        b.iter(|| std::hint::black_box(parse_qs(stress.as_str())))
    });
    group.finish();
}

// ── stage 2: params sanitize ────────────────────────────────────────────────

fn bench_params_sanitize(c: &mut Criterion) {
    let inputs = load_fixture_queries();
    let raws: Vec<(String, Map<String, Value>)> = inputs
        .iter()
        .chain(std::iter::once(&(
            "deep_or_stress".to_owned(),
            deep_or_stress(),
        )))
        .map(|(id, query)| (id.clone(), parse_qs(query)))
        .collect();

    let limits = QueryLimits::default();
    let mut group = c.benchmark_group("params");
    group.throughput(Throughput::Elements(raws.len() as u64));

    group.bench_function("sanitize_query/matrix", |b| {
        b.iter(|| {
            for (_, raw) in &raws {
                let _ = std::hint::black_box(sanitize_query(raw, &limits));
            }
        })
    });

    // Filter-path flattening over the stress tree (the gate's filter walk).
    let stress_query = sanitize_query(&parse_qs(&deep_or_stress()), &QueryLimits::default())
        .expect("stress query sanitizes");
    if let Some(filter) = stress_query.filter.clone() {
        group.bench_function("flatten_filter/deep_or", |b| {
            b.iter(|| std::hint::black_box(flatten_filter(&filter)))
        });
    }
    group.finish();
}

// ── stage 3: selection parse + deep application ─────────────────────────────

fn bench_selection(c: &mut Criterion) {
    let fixture_db = FixtureDb::boot();
    let schema = fixture_db.schema();

    let inputs = sanitized_read_inputs(&schema);

    let mut group = c.benchmark_group("selection");
    group.throughput(Throughput::Elements(inputs.len() as u64));

    group.bench_function("parse_selection/fixture-matrix", |b| {
        b.iter(|| {
            for (_, query) in &inputs {
                let _ = std::hint::black_box(parse_selection(&schema, COLLECTION, query));
            }
        })
    });

    group.bench_function("apply_deep_selection/nested", |b| {
        b.iter(|| {
            for (_, query) in &inputs {
                if let Ok(Some(selection)) = parse_selection(&schema, COLLECTION, query) {
                    let deeped = apply_deep_selection(selection, query.deep.as_ref());
                    std::hint::black_box(deeped);
                }
            }
        })
    });
    group.finish();
}

// ── stage 4: SQL lowering (pg + sqlite, no DB) ──────────────────────────────

/// Mirror of `Engine::run_root_with_children`' statement assembly — the exact
/// lowering stage, isolated from `fetch_rows` (that step IS the DB, not the
/// lowering). Kept in lockstep with engine.rs's order (columns → where →
/// search → sort → limit); a divergence there is a bench bug, not a crate bug.
fn lower_statement(
    dialect: Dialect,
    schema: &RegistrySchema,
    query: &ItemsQuery,
    leaves: &[directus_query::lower_selection::SelectionLeaf],
) -> Result<Sql, DirectusError> {
    let Some(meta) = schema.collection(COLLECTION) else {
        return Err(DirectusError::Forbidden { reason: None });
    };
    let mut statement = Statement::new(dialect);

    statement.set_from(COLLECTION);

    let mut selected: BTreeSet<String> = BTreeSet::new();
    for leaf in leaves {
        let Some(column) = meta.fields.get(&leaf.column) else {
            return Err(DirectusError::InvalidQuery {
                reason: format!("Unknown field \"{}\"", leaf.column),
            });
        };
        selected.insert(leaf.output.clone());
        statement.select_column(COLLECTION, &column.field, Some(&leaf.output));
    }
    if statement.columns_empty() {
        statement.select_column(COLLECTION, &meta.primary, Some(&meta.primary));
    }

    build_where(
        &mut statement,
        schema,
        COLLECTION,
        meta,
        query.filter.as_ref(),
        None,
    )?;

    if let Some(search) = &query.search {
        render_search_group(&mut statement, COLLECTION, meta, search, None)?;
    }

    if let Some(sort_entries) = &query.sort {
        for entry in sort_entries {
            let trimmed = entry.trim();
            let (field, desc) = match trimmed.strip_prefix('-') {
                Some(field) => (field, true),
                None => (trimmed, false),
            };
            if field.is_empty() {
                continue;
            }
            let parts: Vec<String> = field.split('.').map(str::to_owned).collect();
            let column = statement.column_for_path(schema, COLLECTION, &parts)?;
            statement.order_by(column, desc);
        }
    }

    statement.limit_offset(query.effective_limit(), Some(query.effective_offset()));

    Ok(statement.into_sql())
}

fn bench_lower(c: &mut Criterion) {
    let fixture_db = FixtureDb::boot();
    let schema = fixture_db.schema();

    let inputs = sanitized_read_inputs(&schema);

    // Permission-merged variants: the gate hands the engine its filter merged
    // with each permission row — the non-admin posture of the same matrix.
    let permission_filter = serde_json::json!({ "published": { "_eq": true } });
    let merged: Vec<(String, ItemsQuery)> = inputs
        .iter()
        .map(|(id, query)| {
            let mut merged = query.clone();
            merged.filter = Some(serde_json::json!({
                "_and": [
                    query.filter.clone().unwrap_or_else(|| Value::Object(Map::new())),
                    permission_filter.clone(),
                ]
            }));
            (id.clone(), merged)
        })
        .collect();

    let mut group = c.benchmark_group("lower");
    group.throughput(Throughput::Elements(inputs.len() as u64));

    for (name, dialect) in [("pg", Dialect::Postgres), ("sqlite", Dialect::Sqlite)] {
        group.bench_function(name, |b| {
            b.iter(|| {
                for (_, query) in &inputs {
                    if let Ok(Some(selection)) = parse_selection(&schema, COLLECTION, query) {
                        let sql = lower_statement(dialect, &schema, query, &selection.leaves);
                        let _ = std::hint::black_box(sql);
                    }
                }
            })
        });
    }

    drop(group);

    let mut merged_group = c.benchmark_group("lower_permission_merged");
    merged_group.throughput(Throughput::Elements(merged.len() as u64));
    for (name, dialect) in [("pg", Dialect::Postgres), ("sqlite", Dialect::Sqlite)] {
        merged_group.bench_function(name, |b| {
            b.iter(|| {
                for (_, query) in &merged {
                    if let Ok(Some(selection)) = parse_selection(&schema, COLLECTION, query) {
                        let sql = lower_statement(dialect, &schema, query, &selection.leaves);
                        let _ = std::hint::black_box(sql);
                    }
                }
            })
        });
    }
    drop(merged_group);
}

// ── stage 5: row-shape decode ───────────────────────────────────────────────

const ROW_SHAPE_SIZES: [usize; 3] = [5, 100, 1000];

/// LCG (minstd) — const-seeded, deterministic synthesis of row payloads.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(48_271).wrapping_add(0x3039_0000_0000);
        self.0
    }
}

/// Rows shaped like the blog_posts + authors join: scalar keys plus `->`
/// nested join keys and a JSON-string column (the decode's two hot branches).
fn synthetic_rows(rows: usize, seed: u64) -> Vec<RowMap> {
    let mut lcg = Lcg(seed);
    let mut out = Vec::with_capacity(rows);

    for i in 0..rows {
        let mut row = Map::new();
        row.insert("id".to_owned(), Value::from(i as i64));
        row.insert("title".to_owned(), Value::String(format!("parity row {i}")));
        row.insert("views".to_owned(), Value::from((lcg.next() % 100) as i64));
        row.insert(
            "published".to_owned(),
            Value::Bool(lcg.next().is_multiple_of(2)),
        );
        row.insert(
            "author->id".to_owned(),
            Value::from((lcg.next() % 4) as i64),
        );
        row.insert(
            "author->name".to_owned(),
            Value::String(format!("author {}", lcg.next() % 4)),
        );
        row.insert(
            "meta_json".to_owned(),
            Value::String(format!("{{\"revision\":{}}}", lcg.next() % 10_000)),
        );
        out.push(row);
    }

    out
}

fn json_registry_field() -> RegistryField {
    RegistryField {
        field: "meta_json".to_owned(),
        r#type: "json".to_owned(),
        db_type: Some("json".to_owned()),
        default_value: Value::Null,
        nullable: true,
        generated: false,
        special: vec![],
        alias: false,
        searchable: true,
    }
}

fn bench_row_shape(c: &mut Criterion) {
    // Sizes: the fixture set is 5 rows; the matrix load shapes run to a page
    // (100) and an unbounded scan (1000). Distinct const seeds per size keep
    // every run deterministic AND independent.
    for (index, rows) in ROW_SHAPE_SIZES.into_iter().enumerate() {
        let source = synthetic_rows(rows, 0x2c1b_3c6d + index as u64);
        let json_field = json_registry_field();

        let mut group = c.benchmark_group("rowshape");

        group.bench_function(BenchmarkId::new("shaped_items", rows), |b| {
            b.iter(|| std::hint::black_box(shaped_items(source.clone())))
        });

        // JSON-string decode branch (fork payload cast-json) over the shaped
        // output: the field arrives pre-shaped from the selection stage.
        group.bench_function(BenchmarkId::new("shape_payload_json", rows), |b| {
            b.iter(|| {
                let mut items = shaped_items(source.clone());
                for item in &mut items {
                    if let Some(map) = item.as_object_mut()
                        && let Some(Value::String(text)) = map.get("meta_json")
                    {
                        let mut value = Value::String(text.clone());
                        directus_query::lower::shape_payload_value(Some(&json_field), &mut value);
                        map.insert("meta_json".to_owned(), value);
                    }
                }
                std::hint::black_box(items)
            })
        });
        group.finish();
    }
}

// ── stage 6: permission-gate eval ───────────────────────────────────────────

/// The gate's FieldMapQuery input shape (direct: run_gate's translation stays
/// the single handler authority — these are its representative shapes).
fn gate_input_queries() -> Vec<(String, FieldMapQuery)> {
    let admin = FieldMapQuery {
        selection: vec![SelectionPath {
            path: vec![],
            fields: vec!["*".to_owned(), "author".to_owned()],
        }],
        filter_paths: vec![],
        sort_parts: vec![vec!["id".to_owned()]],
        aggregate: None,
        group: vec![],
    };

    let filtered = FieldMapQuery {
        selection: vec![SelectionPath {
            path: vec![],
            fields: vec!["title".to_owned(), "views".to_owned()],
        }],
        filter_paths: vec![
            vec!["published".to_owned()],
            vec!["views".to_owned()],
            vec!["author".to_owned()],
        ],
        sort_parts: vec![vec!["views".to_owned()]],
        aggregate: None,
        group: vec![],
    };

    let relational = FieldMapQuery {
        selection: vec![
            SelectionPath {
                path: vec![],
                fields: vec!["*".to_owned()],
            },
            SelectionPath {
                path: vec!["author".to_owned()],
                fields: vec!["name".to_owned()],
            },
        ],
        filter_paths: vec![vec!["title".to_owned()]],
        sort_parts: vec![vec!["author".to_owned(), "name".to_owned()]],
        aggregate: None,
        group: vec![],
    };

    let aggregate = FieldMapQuery {
        selection: vec![],
        filter_paths: vec![],
        sort_parts: vec![],
        aggregate: Some(vec![(
            "sum".to_owned(),
            GateAggregateValue::Fields(vec!["views".to_owned()]),
        )]),
        group: vec!["author".to_owned()],
    };

    vec![
        ("admin_shape".to_owned(), admin),
        ("filtered_shape".to_owned(), filtered),
        ("relational_shape".to_owned(), relational),
        ("aggregate_shape".to_owned(), aggregate),
    ]
}

struct SchemaResolver {
    schema: Arc<RegistrySchema>,
}

impl RelationResolver for SchemaResolver {
    fn related_of(&self, collection: &str, field: &str) -> Option<String> {
        self.schema
            .related_collection_of(collection, field)
            .map(str::to_owned)
    }
}

fn accountability(user: &str, role: &str, admin: bool) -> Accountability {
    Accountability {
        user: Some(user.to_owned()),
        role: Some(role.to_owned()),
        roles: vec![role.to_owned()],
        admin,
        app: true,
        ip: "127.0.0.1".to_owned(),
        session: None,
        share: None,
    }
}

fn bench_gate_eval(c: &mut Criterion) {
    let fixture_db = FixtureDb::boot();
    let schema = fixture_db.schema();
    let db = fixture_db.db.clone();
    let resolver = SchemaResolver {
        schema: schema.clone(),
    };

    let inputs = gate_input_queries();
    let admin = accountability("user-admin", "role-admin", true);
    let non_admin = accountability("user-read", "role-read", false);

    // One current-thread runtime per benchmark thread (criterion runs benches
    // on one thread here): block_on drives the gate's async fetches — a small
    // constant overhead recorded honestly in docs/SESSION_NOTES.
    thread_local! {
        static RUNTIME: Option<tokio::runtime::Runtime> = Some(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("gate bench runtime"),
        );
    }

    // The gate context rides locally-bound closures (GateContext borrows them
    // for the whole bench scope — they must outlive every run block).
    let collection_status = |collection: &str| -> Option<String> {
        schema
            .collection(collection)
            .map(|meta| meta.status.clone())
    };
    let schema_fields = |collection: &str| -> Option<BTreeSet<String>> {
        schema.collection(collection).map(|meta| {
            meta.field_order
                .iter()
                .chain(meta.fields.keys())
                .cloned()
                .collect::<BTreeSet<String>>()
        })
    };
    let context = GateContext {
        resolver: &resolver,
        collection_status: &collection_status,
        schema_fields: &schema_fields,
    };

    let mut group = c.benchmark_group("gate");
    group.throughput(Throughput::Elements(inputs.len() as u64));

    // Admin: existence validation only — the gate's floor cost.
    group.bench_function("process_ast/admin/matrix", |b| {
        b.iter(|| {
            RUNTIME.with(|runtime| {
                let runtime = runtime.as_ref().expect("runtime");
                runtime.block_on(async {
                    for (id, query) in &inputs {
                        let outcome = process_ast(
                            &db,
                            &context,
                            &admin,
                            "read",
                            COLLECTION,
                            query,
                            AggregateParity::ReplicateForkBytes,
                        )
                        .await;
                        let _ = std::hint::black_box((id, outcome));
                    }
                })
            })
        })
    });

    // Non-admin: policies + permissions fetch, then per-path field
    // validation — the gate's real production cost.
    group.bench_function("process_ast/non_admin/matrix", |b| {
        b.iter(|| {
            RUNTIME.with(|runtime| {
                let runtime = runtime.as_ref().expect("runtime");
                runtime.block_on(async {
                    for (id, query) in &inputs {
                        let outcome = process_ast(
                            &db,
                            &context,
                            &non_admin,
                            "read",
                            COLLECTION,
                            query,
                            AggregateParity::ReplicateForkBytes,
                        )
                        .await;
                        let _ = std::hint::black_box((id, outcome));
                    }
                })
            })
        })
    });
    group.finish();
}
