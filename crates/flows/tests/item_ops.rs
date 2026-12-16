//! The item-op battery — fork `api/src/operations/item-*` byte shapes over
//! the typed [`ItemStore`] seam: option normalization (the fork's
//! `optionToObject` THROW, the lodash no-op matrix, the zod-shaped gates),
//! the permission arms, the single-key scalar returns, and the valve
//! posture (an unwired store routes the ladder; a wired one rejects as the
//! fork's service classes). The REAL store ([`DbItemStore`]) rides the same
//! batteries against a seeded sqlite registry — the rung's items write
//! path end-to-end through the op layer.

use async_trait::async_trait;
use directus_core::error::DirectusError;
use directus_flows::engine::{
    BuiltinFlowEngine, FlowDefinition, FlowRunResult, FlowWalkError, OpStatus, OperationContext,
    OperationNode, run_builtin_flow,
};
use directus_flows::ops::items::{
    DbItemStore, ItemStore, RoleAccountabilityError, RunAccountability,
};
use serde_json::{Map, Value as Json, json};
use std::sync::{Arc, Mutex};

// ── harness ─────────────────────────────────────────────────────────────────

fn flow_of(node: OperationNode) -> FlowDefinition {
    FlowDefinition {
        id: "f1".into(),
        trigger: "webhook".into(),
        options: json!({}),
        accountability: None,
        operation: Some(0),
        nodes: vec![node],
    }
}

fn node(op_type: &str, extra: &[(&str, Json)]) -> OperationNode {
    let mut map = Map::new();
    for (key, value) in extra {
        map.insert((*key).into(), value.clone());
    }
    OperationNode {
        id: format!("op-{op_type}"),
        op_type: op_type.into(),
        key: "k1".into(),
        options: Json::Object(map),
        resolve: None,
        reject: None,
    }
}

/// The run accountability keyed under `$accountability` (the fork's
/// handler-context accountability JSON).
const RUN_ACCOUNTABILITY_JSON: &str =
    r#"{"user":"u1","role":"r1","roles":["r1"],"admin":false,"app":false,"ip":"127.0.0.1"}"#;

fn run_accountability() -> Option<Json> {
    serde_json::from_str(RUN_ACCOUNTABILITY_JSON).ok()
}

/// Runs one op node over the engine; the (status, keyed outcome) pair back.
/// A reject rides the SAME key (the fork's keyed-data convention).
async fn run_op(
    engine: &BuiltinFlowEngine,
    op_type: &str,
    extra: &[(&str, Json)],
    data: Json,
    accountability: Option<Json>,
) -> (OpStatus, Json) {
    let context = OperationContext {
        env: json!({}),
        accountability,
        flow_id: Some("f1".into()),
    };
    match run_builtin_flow(engine, &flow_of(node(op_type, extra)), data, &context)
        .await
        .expect("walk")
    {
        FlowRunResult::Run(run) => (
            run.last_status,
            run.keyed_data.get("k1").cloned().unwrap_or(Json::Null),
        ),
        other => panic!("unexpected walk shape for {op_type}: {other:?}"),
    }
}

// ── the fake store: recording + canned semantics ────────────────────────────

/// (roles, admin, app) — the resolved accountability mark the batteries
/// assert per store call.
type AccountabilityMark = Option<(Vec<String>, bool, bool)>;

/// One raw recorded store call (method, collection, payload, the mark).
type SeenRecord = (&'static str, String, Json, AccountabilityMark);

/// The projected row the batteries read (collection, payload, mark) —
/// method-filtered by `seen_of`.
type SeenOfRow = (String, Json, AccountabilityMark);

#[derive(Default)]
struct FakeStore {
    /// Every store call: (method, collection, payload-or-null, the resolved
    /// accountability's (roles, admin, app) or None).
    seen: Mutex<Vec<SeenRecord>>,
}

impl FakeStore {
    fn new() -> Self {
        Self::default()
    }

    fn record(
        &self,
        method: &'static str,
        collection: &str,
        payload: Json,
        accountability: Option<&RunAccountability>,
    ) {
        self.seen.lock().expect("seen").push((
            method,
            collection.to_owned(),
            payload,
            accountability.map(|run| (run.roles.clone(), run.admin, run.app)),
        ));
    }

    /// (method, collection, payload, resolved-accountability-mark) rows.
    fn seen_of(&self, method: &str) -> Vec<SeenOfRow> {
        self.seen
            .lock()
            .expect("seen")
            .iter()
            .filter(|(m, _, _, _)| *m == method)
            .map(|(_, c, p, r)| (c.clone(), p.clone(), r.clone()))
            .collect()
    }

    fn has_no_calls(&self) -> bool {
        self.seen.lock().expect("seen").is_empty()
    }
}

#[async_trait]
impl ItemStore for FakeStore {
    async fn role_accountability(
        &self,
        role: &str,
        _ip: Option<&str>,
    ) -> Result<(Vec<String>, bool, bool), RoleAccountabilityError> {
        self.record("role_accountability", role, Json::Null, None);
        Ok((vec![role.to_owned(), "r-parent".to_owned()], true, false))
    }

    async fn read_by_query(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        _query: &Map<String, Json>,
    ) -> Result<Vec<Json>, DirectusError> {
        self.record("read_by_query", collection, Json::Null, accountability);
        Ok(vec![
            json!({"id": 1, "name": "Ada"}),
            json!({"id": 2, "name": "Grace"}),
        ])
    }

    async fn read_many(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        _keys: &[Json],
        _query: &Map<String, Json>,
    ) -> Result<Vec<Json>, DirectusError> {
        self.record("read_many", collection, Json::Null, accountability);
        Ok(vec![json!({"id": 1}), json!({"id": 2})])
    }

    async fn read_one(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        _key: &Json,
        _query: &Map<String, Json>,
    ) -> Result<Json, DirectusError> {
        self.record("read_one", collection, Json::Null, accountability);
        Ok(json!({"id": 1, "name": "Ada"}))
    }

    async fn create_many(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        payloads: &[Json],
    ) -> Result<Vec<Json>, DirectusError> {
        self.record(
            "create_many",
            collection,
            Json::Array(payloads.to_vec()),
            accountability,
        );
        // The created-keys shape the REAL battery asserts end-to-end; here
        // the canned keys carry the fork's createMany shape.
        Ok(payloads.iter().map(|_| json!("created-key")).collect())
    }

    async fn update_many(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        keys: &[Json],
        _payload: &Json,
    ) -> Result<Vec<Json>, DirectusError> {
        self.record(
            "update_many",
            collection,
            Json::Array(keys.to_vec()),
            accountability,
        );
        Ok(keys.to_vec())
    }

    async fn update_by_query(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        _query: &Map<String, Json>,
        _payload: &Json,
    ) -> Result<Vec<Json>, DirectusError> {
        self.record("update_by_query", collection, Json::Null, accountability);
        Ok(vec![json!("kq1"), json!("kq2")])
    }

    async fn update_batch(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        payloads: &[Json],
    ) -> Result<Vec<Json>, DirectusError> {
        self.record(
            "update_batch",
            collection,
            Json::Array(payloads.to_vec()),
            accountability,
        );
        Ok(vec!["b1".into()])
    }

    async fn delete_many(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        keys: &[Json],
    ) -> Result<Vec<Json>, DirectusError> {
        self.record(
            "delete_many",
            collection,
            Json::Array(keys.to_vec()),
            accountability,
        );
        Ok(keys.to_vec())
    }

    async fn delete_by_query(
        &self,
        collection: &str,
        accountability: Option<&RunAccountability>,
        _query: &Map<String, Json>,
    ) -> Result<Vec<Json>, DirectusError> {
        self.record("delete_by_query", collection, Json::Null, accountability);
        Ok(vec![json!("q1")])
    }
}

fn engine_with(store: Arc<dyn ItemStore>) -> BuiltinFlowEngine {
    let surface = directus_flows::ops::OpsSurface::default().with_items(store);
    BuiltinFlowEngine::with_ops(surface, None)
}

async fn run_fake(
    store: &Arc<FakeStore>,
    op_type: &str,
    extra: &[(&str, Json)],
) -> (OpStatus, Json) {
    let engine = engine_with(Arc::clone(store) as Arc<dyn ItemStore>);
    run_op(&engine, op_type, extra, json!({}), run_accountability()).await
}

fn payload(value: Json) -> (&'static str, Json) {
    ("payload", value)
}

/// The collection option row (the name + value pair the batteries share).
fn collection() -> (&'static str, Json) {
    ("collection", json!("articles"))
}

// ── the registry posture (the un-valve) ─────────────────────────────────────

/// The 7→3 valve table: the four item ids are OFF the valve; the fork's
/// remaining seams (ai-* + json-web-token) stay.
#[test]
fn item_ops_leave_the_valve() {
    let valved = directus_flows::ops::VALVED_OPERATION_TYPES.as_slice();
    assert_eq!(valved.len(), 3, "7→3: {valved:?}");
    assert!(!valved.contains(&"item-create"), "{valved:?}");
    assert!(!valved.contains(&"item-read"), "{valved:?}");
    assert!(!valved.contains(&"item-update"), "{valved:?}");
    assert!(!valved.contains(&"item-delete"), "{valved:?}");
}

/// The unwired registry still resolves the item ids as REAL ops — their
/// store calls route the valve (the fork's `unknown` outcome would mean a
/// REGISTRY miss; these must never fall back to that byte). The no-op
/// options (item-create's absent payload, item-delete's nothing-to-target)
/// resolve `null` WITHOUT a store call — the fork's service-free posture —
/// so the probes carry options that DO reach the store.
#[tokio::test(flavor = "multi_thread")]
async fn unwired_store_routes_the_valve_not_unknown() {
    let engine = BuiltinFlowEngine::fork_default();

    // item-create: a real payload reaches create_many → the valve.
    let error = run_builtin_flow(
        &engine,
        &flow_of(node(
            "item-create",
            &[collection(), ("payload", json!({"title": "t"}))],
        )),
        json!({}),
        &OperationContext::default(),
    )
    .await
    .expect_err("the unwired store valves");
    assert!(
        matches!(error, FlowWalkError::Valve(_)),
        "must route the NotImplemented valve, got {error:?}"
    );

    // The no-op option rides null WITHOUT a store call (fork service-free).
    let run = run_builtin_flow(
        &engine,
        &flow_of(node("item-create", &[collection()])),
        json!({}),
        &OperationContext::default(),
    )
    .await
    .expect("walks");
    match run {
        FlowRunResult::Run(run) => {
            assert_eq!(run.last_status, OpStatus::Resolve);
            assert_eq!(run.keyed_data.get("k1"), Some(&Json::Null));
        }
        other => panic!("unexpected walk: {other:?}"),
    }

    let probes: [(&str, Vec<(&str, Json)>); 3] = [
        ("item-read", vec![("collection", json!("articles"))]),
        (
            "item-update",
            vec![
                ("collection", json!("articles")),
                ("key", json!("1")),
                ("payload", json!({"t": 1})),
            ],
        ),
        (
            "item-delete",
            vec![("collection", json!("articles")), ("key", json!("1"))],
        ),
    ];
    for (op_type, extra) in probes {
        let error = run_builtin_flow(
            &engine,
            &flow_of(node(op_type, &extra)),
            json!({}),
            &OperationContext::default(),
        )
        .await
        .expect_err("the unwired store valves");
        assert!(
            matches!(error, FlowWalkError::Valve(_)),
            "{op_type} over the unwired store must route the NotImplemented valve, got {error:?}"
        );
    }
}

// ── item-create (fork `api/src/operations/item-create/index.ts`) ────────────

#[tokio::test(flavor = "multi_thread")]
async fn create_falsy_payload_rides_null_without_a_store_call() {
    // fork `optionToObject(payload) ?? null` → `!payloadObject` → null: a
    // NULL payload resolves null with NO createMany.
    let store = Arc::new(FakeStore::new());
    let (status, data) =
        run_fake(&store, "item-create", &[collection(), payload(Json::Null)]).await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, Json::Null);
    assert!(store.has_no_calls());

    // fork `optionToObject(null)` → `?? null` on the ABSENT option: the
    // same null ride.
    let store = Arc::new(FakeStore::new());
    let (status, data) = run_fake(&store, "item-create", &[collection()]).await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, Json::Null);
    assert!(store.has_no_calls());
}

/// fork: `optionToObject` parses a JSON-string payload (a throw on invalid
/// text RIDES THE OP — the probe's `Unexpected token` shape, our ledgered
/// wording).
#[tokio::test(flavor = "multi_thread")]
async fn create_string_payloads_parse_and_throw() {
    let store = Arc::new(FakeStore::new());

    let (status, _) = run_fake(
        &store,
        "item-create",
        &[collection(), payload(json!("not-json"))],
    )
    .await;
    assert_eq!(
        status,
        OpStatus::Reject,
        "the fork's parse throw becomes the reject"
    );
    let calls = store.seen_of("create_many");
    assert!(calls.is_empty(), "the throw happens BEFORE any store call");

    let store = Arc::new(FakeStore::new());
    let (status, data) = run_fake(
        &store,
        "item-create",
        &[collection(), payload(json!("{ \"title\": \"hi\" }"))],
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    // createMany(toArray(payloadObject)) — a parsed OBJECT toArray-wraps to
    // the one-row batch; the keys ride back.
    assert_eq!(data, json!(["created-key"]));
    let (collection, seen_payload, _resolved) = store
        .seen_of("create_many")
        .into_iter()
        .next()
        .expect("create called");
    assert_eq!(collection, "articles");
    assert_eq!(seen_payload, json!([{"title": "hi"}]));
}

/// The permission arms (`getAccountabilityForRole` matrix) through the op.
#[tokio::test(flavor = "multi_thread")]
async fn create_permission_arms() {
    let store = Arc::new(FakeStore::new());
    let (status, data) = run_fake(
        &store,
        "item-create",
        &[collection(), payload(json!({"title": "t"}))],
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, json!(["created-key"]));
    let (_, _, resolved) = store
        .seen_of("create_many")
        .into_iter()
        .next()
        .expect("call");
    // The run accountability rides through (the fork keeps the trigger's).
    assert_eq!(resolved, Some((vec!["r1".to_owned()], false, false)));

    // `$full` — the system accountability (admin+app, no user/role).
    let store = Arc::new(FakeStore::new());
    let (status, _) = run_fake(
        &store,
        "item-create",
        &[
            collection(),
            payload(json!({"title": "t"})),
            ("permissions", json!("$full")),
        ],
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    let (_, _, resolved) = store
        .seen_of("create_many")
        .into_iter()
        .next()
        .expect("call");
    assert_eq!(resolved, Some((Vec::new(), true, true)));

    // `$public` — the default anonymous one (empty tree, no access).
    let store = Arc::new(FakeStore::new());
    let (status, _) = run_fake(
        &store,
        "item-create",
        &[
            collection(),
            payload(json!({"title": "t"})),
            ("permissions", json!("$public")),
        ],
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    let (_, _, resolved) = store
        .seen_of("create_many")
        .into_iter()
        .next()
        .expect("call");
    assert_eq!(resolved, Some((Vec::new(), false, false)));

    // A role uuid — `getAccountabilityForRole(role)`: the roles tree +
    // global access ride the RESOLVED accountability (user stays null).
    let store = Arc::new(FakeStore::new());
    let (status, _) = run_fake(
        &store,
        "item-create",
        &[
            collection(),
            payload(json!({"title": "t"})),
            ("permissions", json!("role-uuid")),
        ],
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    let (role_calls, (_, _, resolved)) = {
        let roles = store.seen_of("role_accountability");
        let mut creates = store.seen_of("create_many");
        (roles.len(), creates.pop().unwrap())
    };
    assert_eq!(role_calls, 1);
    assert_eq!(
        resolved,
        Some((
            vec!["role-uuid".to_owned(), "r-parent".to_owned()],
            true,
            false
        ))
    );

    // THE FORK PLAIN-ERROR BYTE: a missing role throws the plain `new
    // Error` — the ledgered engine-convention row (never a 503 class).
    struct MissingRoleStore;
    #[async_trait]
    impl ItemStore for MissingRoleStore {
        async fn role_accountability(
            &self,
            role: &str,
            _ip: Option<&str>,
        ) -> Result<(Vec<String>, bool, bool), RoleAccountabilityError> {
            Err(RoleAccountabilityError::RoleNotConfigured {
                role: role.to_owned(),
            })
        }
        async fn read_by_query(
            &self,
            _c: &str,
            _a: Option<&RunAccountability>,
            _q: &Map<String, Json>,
        ) -> Result<Vec<Json>, DirectusError> {
            Ok(Vec::new())
        }
        async fn read_many(
            &self,
            _c: &str,
            _a: Option<&RunAccountability>,
            _k: &[Json],
            _q: &Map<String, Json>,
        ) -> Result<Vec<Json>, DirectusError> {
            Ok(Vec::new())
        }
        async fn read_one(
            &self,
            _c: &str,
            _a: Option<&RunAccountability>,
            _k: &Json,
            _q: &Map<String, Json>,
        ) -> Result<Json, DirectusError> {
            Ok(Json::Null)
        }
        async fn create_many(
            &self,
            _c: &str,
            _a: Option<&RunAccountability>,
            _p: &[Json],
        ) -> Result<Vec<Json>, DirectusError> {
            Ok(Vec::new())
        }
        async fn update_many(
            &self,
            _c: &str,
            _a: Option<&RunAccountability>,
            _k: &[Json],
            _p: &Json,
        ) -> Result<Vec<Json>, DirectusError> {
            Ok(Vec::new())
        }
        async fn update_by_query(
            &self,
            _c: &str,
            _a: Option<&RunAccountability>,
            _q: &Map<String, Json>,
            _p: &Json,
        ) -> Result<Vec<Json>, DirectusError> {
            Ok(Vec::new())
        }
        async fn update_batch(
            &self,
            _c: &str,
            _a: Option<&RunAccountability>,
            _p: &[Json],
        ) -> Result<Vec<Json>, DirectusError> {
            Ok(Vec::new())
        }
        async fn delete_many(
            &self,
            _c: &str,
            _a: Option<&RunAccountability>,
            _k: &[Json],
        ) -> Result<Vec<Json>, DirectusError> {
            Ok(Vec::new())
        }
        async fn delete_by_query(
            &self,
            _c: &str,
            _a: Option<&RunAccountability>,
            _q: &Map<String, Json>,
        ) -> Result<Vec<Json>, DirectusError> {
            Ok(Vec::new())
        }
    }

    let missing = Arc::new(MissingRoleStore);
    let engine = engine_with(missing);
    let (status, data) = run_op(
        &engine,
        "item-create",
        &[
            collection(),
            payload(json!({"title": "t"})),
            ("permissions", json!("gone-role")),
        ],
        json!({}),
        run_accountability(),
    )
    .await;
    assert_eq!(status, OpStatus::Reject);
    assert_eq!(
        data,
        json!({
            "name": "Error",
            "message": "Configured role \"gone-role\" isn't a valid role ID or doesn't exist."
        })
    );
}

// ── item-read (fork `api/src/operations/item-read/index.ts`) ────────────────

#[tokio::test(flavor = "multi_thread")]
async fn read_key_matrix() {
    let store = Arc::new(FakeStore::new());
    // fork: no key → readByQuery → the rows ARRAY.
    let (status, data) = run_fake(&store, "item-read", &[collection()]).await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(
        data,
        json!([{"id": 1, "name": "Ada"}, {"id": 2, "name": "Grace"}])
    );

    // fork: ONE key → readOne → the ROW.
    let store = Arc::new(FakeStore::new());
    let (status, data) = run_fake(&store, "item-read", &[collection(), ("key", json!("1"))]).await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, json!({"id": 1, "name": "Ada"}));

    // fork: an EMPTY key/list → readByQuery.
    let store = Arc::new(FakeStore::new());
    let (status, data) = run_fake(&store, "item-read", &[collection(), ("key", json!(""))]).await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(
        data,
        json!([{"id": 1, "name": "Ada"}, {"id": 2, "name": "Grace"}])
    );

    // fork: a comma-split string key → readMany (toArray).
    let store = Arc::new(FakeStore::new());
    let (status, data) =
        run_fake(&store, "item-read", &[collection(), ("key", json!("1,2"))]).await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, json!([{"id": 1}, {"id": 2}]));
    let rows = store.seen_of("read_many");
    assert_eq!(rows.len(), 1);

    // fork: multiple keys → readMany → the rows array.
    let store = Arc::new(FakeStore::new());
    let (status, data) =
        run_fake(&store, "item-read", &[collection(), ("key", json!([1, 2]))]).await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, json!([{"id": 1}, {"id": 2}]));
}

/// fork: `query ? optionToObject(query) : {}` — strings parse; invalid
/// text throws; scalars/arrays sanitize keyless (the projection rides).
#[tokio::test(flavor = "multi_thread")]
async fn read_query_normalization() {
    let store = Arc::new(FakeStore::new());
    let (status, data) = run_fake(
        &store,
        "item-read",
        &[collection(), ("query", json!("{ \"fields\": [\"id\"] }"))],
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(
        data,
        json!([{"id": 1, "name": "Ada"}, {"id": 2, "name": "Grace"}])
    );

    let store = Arc::new(FakeStore::new());
    let (status, _) = run_fake(
        &store,
        "item-read",
        &[collection(), ("query", json!("limit=5"))],
    )
    .await;
    assert_eq!(
        status,
        OpStatus::Reject,
        "an invalid JSON-text query throws"
    );
    assert!(store.seen_of("read_by_query").is_empty());

    let store = Arc::new(FakeStore::new());
    let (status, data) = run_fake(&store, "item-read", &[collection(), ("query", json!(5))]).await;
    assert_eq!(status, OpStatus::Resolve, "scalars sanitize keyless");
    assert_eq!(
        data,
        json!([{"id": 1, "name": "Ada"}, {"id": 2, "name": "Grace"}])
    );
}

// ── item-update (fork `api/src/operations/item-update/index.ts`) ────────────

#[tokio::test(flavor = "multi_thread")]
async fn update_zod_gates_ride_the_fork_reasons() {
    let store = Arc::new(FakeStore::new());
    // The keys arm: a non-string/number element carries the union line.
    let (status, data) = run_fake(
        &store,
        "item-update",
        &[
            collection(),
            ("key", json!([true])),
            payload(json!({"title": "t"})),
        ],
    )
    .await;
    assert_eq!(status, OpStatus::Reject);
    assert_eq!(data["code"], json!("INVALID_PAYLOAD"));
    assert_eq!(
        data["extensions"]["reason"],
        json!(
            "Invalid input: expected string, received boolean at \"keys[0]\" or Invalid input: expected number, received boolean at \"keys[0]\""
        )
    );

    // The query arm: a parsed NUMBER query fails the record arm.
    let store = Arc::new(FakeStore::new());
    let (status, data) = run_fake(
        &store,
        "item-update",
        &[
            collection(),
            ("query", json!("5")),
            payload(json!({"title": "t"})),
        ],
    )
    .await;
    assert_eq!(status, OpStatus::Reject);
    assert_eq!(
        data["extensions"]["reason"],
        json!("Invalid input: expected record, received number at \"query\"")
    );

    // Cross-field: keys + query.
    let store = Arc::new(FakeStore::new());
    let (status, data) = run_fake(
        &store,
        "item-update",
        &[
            collection(),
            ("key", json!("1")),
            ("query", json!({"filter": false})),
            payload(json!({"title": "t"})),
        ],
    )
    .await;
    assert_eq!(status, OpStatus::Reject);
    assert_eq!(
        data["extensions"]["reason"],
        json!("Cannot use both \"key\" and \"query\"")
    );

    // Batch payload + key/query.
    let store = Arc::new(FakeStore::new());
    let (status, data) = run_fake(
        &store,
        "item-update",
        &[
            collection(),
            ("key", json!("1")),
            payload(json!([{"title": "t"}])),
        ],
    )
    .await;
    assert_eq!(status, OpStatus::Reject);
    assert_eq!(
        data["extensions"]["reason"],
        json!("Cannot use \"key\" or \"query\" with a batch payload")
    );
}

/// The fork's no-op matrix — `!payloadObject || isEmpty(payloadObject) ||
/// (!isBatch && !hasKeys && !hasQuery)` → null (lodash semantics: numbers,
/// booleans and empty arrays are "empty").
#[tokio::test(flavor = "multi_thread")]
async fn update_noop_matrix_rides_lodash_isempty() {
    // The zod gate rides BEFORE the no-op matrix (fork option order): a
    // payload that is truthy-but-not-a-record/array RIDES the union row —
    // the lodash probe's numbers/booleans reject here, NOT as no-ops.
    for (scalar_payload, received) in [(json!(5), "number"), (json!(false), "boolean")] {
        let store = Arc::new(FakeStore::new());
        let (status, data) = run_fake(
            &store,
            "item-update",
            &[
                collection(),
                payload(scalar_payload.clone()),
                ("key", json!("1")),
            ],
        )
        .await;
        assert_eq!(
            status,
            OpStatus::Reject,
            "{scalar_payload} → the zod union row"
        );
        assert_eq!(
            data["extensions"]["reason"],
            json!(format!(
                "Invalid input: expected record, received {received} at \"payload\" or Invalid input: expected array, received {received} at \"payload\""
            )),
            "{scalar_payload} → the union line"
        );
        assert!(store.has_no_calls());
    }

    // The no-op matrix over the zod-clean falsy/empty shapes → null.
    // null and {} ride the no-op with a key present (non-batch; the cross
    // -field rows come first but do not fire without key+query combos).
    for empty_payload in [json!(null), json!({})] {
        let store = Arc::new(FakeStore::new());
        let (status, data) = run_fake(
            &store,
            "item-update",
            &[
                collection(),
                payload(empty_payload.clone()),
                ("key", json!("1")),
            ],
        )
        .await;
        assert_eq!(
            status,
            OpStatus::Resolve,
            "{empty_payload} → the fork's no-op"
        );
        assert_eq!(data, Json::Null, "{empty_payload} → null");
        assert!(store.has_no_calls(), "no store call on the no-op");
    }

    // An EMPTY BATCH array rides the no-op WITHOUT a key (a batch + a key
    // is the fork's cross-field row instead, asserted in the gates battery).
    let store = Arc::new(FakeStore::new());
    let (status, data) = run_fake(&store, "item-update", &[collection(), payload(json!([]))]).await;
    assert_eq!(status, OpStatus::Resolve, "[] → the fork's keyless no-op");
    assert_eq!(data, Json::Null);
    assert!(store.has_no_calls(), "no store call on the no-op");

    // No keys and no query → null even with a payload.
    let store = Arc::new(FakeStore::new());
    let (status, data) = run_fake(
        &store,
        "item-update",
        &[collection(), payload(json!({"t": 1}))],
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, Json::Null);
    assert!(store.has_no_calls());
}

/// The dispatch shapes + the single-key scalar return.
#[tokio::test(flavor = "multi_thread")]
async fn update_dispatch_and_scalar_return() {
    // Single key → the fork's updateOne shim: the SCALAR key returns.
    let store = Arc::new(FakeStore::new());
    let (status, data) = run_fake(
        &store,
        "item-update",
        &[
            collection(),
            ("key", json!("7")),
            payload(json!({"title": "t"})),
        ],
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, json!("7"));

    // Multi-key → the key array.
    let store = Arc::new(FakeStore::new());
    let (status, data) = run_fake(
        &store,
        "item-update",
        &[
            collection(),
            ("key", json!([7, 8])),
            payload(json!({"title": "t"})),
        ],
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, json!([7, 8]));

    // Query → updateByQuery.
    let store = Arc::new(FakeStore::new());
    let (status, data) = run_fake(
        &store,
        "item-update",
        &[
            collection(),
            ("query", json!({"filter": {"active": true}})),
            payload(json!({"title": "t"})),
        ],
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, json!(["kq1", "kq2"]));

    // Batch payload → updateBatch.
    let store = Arc::new(FakeStore::new());
    let (status, data) = run_fake(
        &store,
        "item-update",
        &[collection(), payload(json!([{"id": "9", "title": "t"}]))],
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, json!(["b1"]));
}

// ── item-delete (fork `api/src/operations/item-delete/index.ts`) ────────────

#[tokio::test(flavor = "multi_thread")]
async fn delete_gates_matrix_and_returns() {
    let store = Arc::new(FakeStore::new());
    // Nothing targeted → the fork's no-op null (`!hasKeys && !hasQuery`).
    let (status, data) = run_fake(&store, "item-delete", &[collection()]).await;
    assert_eq!(
        status,
        OpStatus::Resolve,
        "the fork's nothing-to-target null"
    );
    assert_eq!(data, Json::Null);
    assert!(store.has_no_calls(), "no store call on the no-op");

    let store = Arc::new(FakeStore::new());
    let (status, data) =
        run_fake(&store, "item-delete", &[collection(), ("key", json!("3"))]).await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, json!("3"), "the fork's deleteOne scalar shim");

    let store = Arc::new(FakeStore::new());
    let (status, data) = run_fake(
        &store,
        "item-delete",
        &[collection(), ("key", json!([3, 4]))],
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(data, json!([3, 4]));

    // keys + query → the cross-field row.
    let store = Arc::new(FakeStore::new());
    let (status, data) = run_fake(
        &store,
        "item-delete",
        &[
            collection(),
            ("key", json!("1")),
            ("query", json!({"filter": true})),
        ],
    )
    .await;
    assert_eq!(status, OpStatus::Reject);
    assert_eq!(
        data["extensions"]["reason"],
        json!("Cannot use both \"key\" and \"query\"")
    );

    // The query path rides deleteByQuery.
    let store = Arc::new(FakeStore::new());
    let (status, _) = run_fake(
        &store,
        "item-delete",
        &[collection(), ("query", json!({"filter": true}))],
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(store.seen_of("delete_by_query").len(), 1);
}

// ── the valve/dispatch conventions ──────────────────────────────────────────

/// A store `NotImplemented` rides OUT of the engine (the notification op's
/// dispatch convention); other store errors reject as their class rows.
struct ValveScriptStore {
    script: DirectusError,
}

#[async_trait]
impl ItemStore for ValveScriptStore {
    async fn role_accountability(
        &self,
        _role: &str,
        _ip: Option<&str>,
    ) -> Result<(Vec<String>, bool, bool), RoleAccountabilityError> {
        Err(RoleAccountabilityError::Store(self.script.clone()))
    }
    async fn read_by_query(
        &self,
        _c: &str,
        _a: Option<&RunAccountability>,
        _q: &Map<String, Json>,
    ) -> Result<Vec<Json>, DirectusError> {
        Err(self.script.clone())
    }
    async fn read_many(
        &self,
        _c: &str,
        _a: Option<&RunAccountability>,
        _k: &[Json],
        _q: &Map<String, Json>,
    ) -> Result<Vec<Json>, DirectusError> {
        Err(self.script.clone())
    }
    async fn read_one(
        &self,
        _c: &str,
        _a: Option<&RunAccountability>,
        _k: &Json,
        _q: &Map<String, Json>,
    ) -> Result<Json, DirectusError> {
        Err(self.script.clone())
    }
    async fn create_many(
        &self,
        _c: &str,
        _a: Option<&RunAccountability>,
        _p: &[Json],
    ) -> Result<Vec<Json>, DirectusError> {
        Err(self.script.clone())
    }
    async fn update_many(
        &self,
        _c: &str,
        _a: Option<&RunAccountability>,
        _k: &[Json],
        _p: &Json,
    ) -> Result<Vec<Json>, DirectusError> {
        Err(self.script.clone())
    }
    async fn update_by_query(
        &self,
        _c: &str,
        _a: Option<&RunAccountability>,
        _q: &Map<String, Json>,
        _p: &Json,
    ) -> Result<Vec<Json>, DirectusError> {
        Err(self.script.clone())
    }
    async fn update_batch(
        &self,
        _c: &str,
        _a: Option<&RunAccountability>,
        _p: &[Json],
    ) -> Result<Vec<Json>, DirectusError> {
        Err(self.script.clone())
    }
    async fn delete_many(
        &self,
        _c: &str,
        _a: Option<&RunAccountability>,
        _k: &[Json],
    ) -> Result<Vec<Json>, DirectusError> {
        Err(self.script.clone())
    }
    async fn delete_by_query(
        &self,
        _c: &str,
        _a: Option<&RunAccountability>,
        _q: &Map<String, Json>,
    ) -> Result<Vec<Json>, DirectusError> {
        Err(self.script.clone())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn store_not_implemented_routes_the_ladder() {
    let store = Arc::new(ValveScriptStore {
        script: DirectusError::NotImplemented,
    });
    let engine = engine_with(store);

    let error = run_builtin_flow(
        &engine,
        &flow_of(node("item-read", &[collection(), ("key", json!("1"))])),
        json!({}),
        &OperationContext::default(),
    )
    .await
    .expect_err("the valve routes out");

    assert!(
        matches!(error, FlowWalkError::Valve(_)),
        "NotImplemented is a LADDER error, never a chain reject: {error:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn store_forbidden_rejects_as_the_class_row() {
    let store = Arc::new(ValveScriptStore {
        script: DirectusError::Forbidden { reason: None },
    });
    let engine = engine_with(store);

    let (status, data) = run_op(
        &engine,
        "item-read",
        &[collection(), ("key", json!("1"))],
        json!({}),
        run_accountability(),
    )
    .await;

    assert_eq!(status, OpStatus::Reject);
    assert_eq!(
        data,
        json!({"name": "DirectusError", "message": "You don't have permission to access this.", "code": "FORBIDDEN", "status": 403})
    );
}

// ── the REAL store battery (DbItemStore + sqlite) — the un-valve END-TO-END ─

const FIXTURE_DDL: &[&str] = &[
    "CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, singleton BOOLEAN DEFAULT 0, accountability VARCHAR(255), sort_field VARCHAR(64), status VARCHAR(100), note TEXT)",
    "CREATE TABLE directus_fields (id INTEGER PRIMARY KEY AUTOINCREMENT, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(64), searchable BOOLEAN DEFAULT 1)",
    "CREATE TABLE directus_relations (id INTEGER PRIMARY KEY AUTOINCREMENT, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64))",
    "CREATE TABLE directus_roles (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), parent VARCHAR(36))",
    "CREATE TABLE directus_users (id VARCHAR(36) PRIMARY KEY, status VARCHAR(255), role VARCHAR(36), token VARCHAR(255))",
    "CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, ip_access TEXT, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0)",
    "CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36))",
    "CREATE TABLE directus_permissions (id INTEGER PRIMARY KEY AUTOINCREMENT, policy VARCHAR(36), collection VARCHAR(64), action VARCHAR(10), fields TEXT, permissions TEXT)",
    "CREATE TABLE articles (id INTEGER PRIMARY KEY AUTOINCREMENT, title VARCHAR(255) NOT NULL, body TEXT)",
];

const FIXTURE_SEED: &[&str] = &[
    "INSERT INTO directus_collections (collection) VALUES ('articles')",
    "INSERT INTO directus_roles (id, name) VALUES ('role-admin', 'Administrator')",
    "INSERT INTO directus_users (id, status, role) VALUES ('user-admin', 'active', 'role-admin')",
    "INSERT INTO directus_policies (id, admin_access, app_access) VALUES ('policy-admin', 1, 1)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin')",
    // A public policy with NO create/update/delete access (the gate deny).
    "INSERT INTO directus_policies (id, admin_access, app_access) VALUES ('policy-public', 0, 1)",
    "INSERT INTO directus_access (id, policy) VALUES ('acc-public', 'policy-public')",
];

async fn store_fixture() -> (directus_db::Db, Arc<directus_schema::SchemaRegistry>) {
    let db = directus_db::Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite pool");

    let statements: Vec<directus_db::Sql> = FIXTURE_DDL
        .iter()
        .chain(FIXTURE_SEED.iter())
        .map(|statement| directus_db::Sql::raw(*statement))
        .collect();

    db.execute_in_transaction(&statements).await.expect("seed");

    let registry = directus_schema::SchemaRegistry::connect(&db)
        .await
        .expect("registry");
    (db, Arc::new(registry))
}

async fn real_engine() -> BuiltinFlowEngine {
    let (db, registry) = store_fixture().await;
    let store = DbItemStore::new(db, registry);
    engine_with(Arc::new(store))
}

/// The create→read→update→delete chain END-TO-END under the system
/// accountability ($full) — the un-valve's fork-shape round trip.
#[tokio::test(flavor = "multi_thread")]
async fn real_store_crud_round_trip_under_full() {
    let engine = real_engine().await;
    let system = json!({"admin": true, "app": true});

    // CREATE — a JSON-string payload parses at the op layer (the fork's
    // optionToObject). The keys return.
    let (status, keys) = run_op(
        &engine,
        "item-create",
        &[
            collection(),
            payload(json!("{ \"title\": \"flow valve\", \"body\": \"v1\" }")),
            ("permissions", json!("$full")),
        ],
        json!({}),
        Some(system.clone()),
    )
    .await;
    assert_eq!(status, OpStatus::Resolve, "create over the real store");
    let created = keys.as_array().expect("keys array");
    assert_eq!(created.len(), 1);

    // READ — the single-key read returns the row.
    let (status, row) = run_op(
        &engine,
        "item-read",
        &[
            collection(),
            ("key", created[0].clone()),
            ("permissions", json!("$full")),
        ],
        json!({}),
        Some(system.clone()),
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(row["title"], json!("flow valve"));
    assert_eq!(row["body"], json!("v1"));

    // UPDATE — the key list rides updateMany; the row reflects the write.
    let (status, updated) = run_op(
        &engine,
        "item-update",
        &[
            collection(),
            ("key", created[0].clone()),
            payload(json!({"body": "v2"})),
            ("permissions", json!("$full")),
        ],
        json!({}),
        Some(system.clone()),
    )
    .await;
    eprintln!("DEBUG UPDATE: status={status:?} updated={updated}");
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(
        updated, created[0],
        "the input key returns (single-key scalar)"
    );

    let (status, row) = run_op(
        &engine,
        "item-read",
        &[
            collection(),
            ("key", created[0].clone()),
            ("permissions", json!("$full")),
        ],
        json!({}),
        Some(system.clone()),
    )
    .await;
    assert_eq!(row["body"], json!("v2"), "the update wrote");
    let _ = status;

    // DELETE — the scalar key returns; the row is gone.
    let (status, deleted) = run_op(
        &engine,
        "item-delete",
        &[
            collection(),
            ("key", created[0].clone()),
            ("permissions", json!("$full")),
        ],
        json!({}),
        Some(system.clone()),
    )
    .await;
    assert_eq!(status, OpStatus::Resolve);
    assert_eq!(deleted, created[0]);

    let (status, row) = run_op(
        &engine,
        "item-read",
        &[
            collection(),
            ("key", created[0].clone()),
            ("permissions", json!("$full")),
        ],
        json!({}),
        Some(system.clone()),
    )
    .await;
    assert_eq!(
        status,
        OpStatus::Reject,
        "the deleted row rides the privacy byte"
    );
    assert_eq!(
        row["code"],
        json!("FORBIDDEN"),
        "the fork's readOne not-found byte"
    );
}

/// The gate denies a create the accountability cannot run (the fork's
/// validateAccess row).
#[tokio::test(flavor = "multi_thread")]
async fn real_store_denies_ungated_creates() {
    let engine = real_engine().await;
    // The public posture (no accountability): the default anonymous run —
    // the fixture carries no anonymous permission rows → the gate denies.
    let (status, data) = run_op(
        &engine,
        "item-create",
        &[
            collection(),
            payload(json!({"title": "denied"})),
            ("permissions", json!("$public")),
        ],
        json!({}),
        None,
    )
    .await;

    assert_eq!(status, OpStatus::Reject);
    assert_eq!(
        data["code"],
        json!("FORBIDDEN"),
        "the rung's gate byte for an ungated create: {data}"
    );
}

/// The fork's scalar-payload corner: `toArray(5)` rides the service edge —
/// the rung's write byte is the engine's `InvalidPayload` row ([items
/// .divergences] item_scalar_service_payload), never fork-faked.
#[tokio::test(flavor = "multi_thread")]
async fn real_store_scalar_payload_rides_the_typed_row() {
    let engine = real_engine().await;
    let (status, data) = run_op(
        &engine,
        "item-create",
        &[
            collection(),
            payload(json!(7)),
            ("permissions", json!("$full")),
        ],
        json!({}),
        Some(json!({"admin": true, "app": true})),
    )
    .await;

    assert_eq!(status, OpStatus::Reject, "our ledgered row: {data}");
    assert_eq!(data["code"], json!("INVALID_PAYLOAD"));
    assert_eq!(
        data["message"],
        json!("Invalid payload. No data was provided.")
    );
}

/// The unknown-collection byte (the rung's collection-forbidden shape).
#[tokio::test(flavor = "multi_thread")]
async fn real_store_unknown_collection_is_forbidden() {
    let engine = real_engine().await;
    let (status, data) = run_op(
        &engine,
        "item-read",
        &[
            ("collection", json!("gone")),
            ("permissions", json!("$full")),
        ],
        json!({}),
        Some(json!({"admin": true, "app": true})),
    )
    .await;

    assert_eq!(status, OpStatus::Reject);
    assert_eq!(
        data["message"],
        json!(
            "You don't have permission to access collection \"gone\" or it does not exist. Queried in root."
        )
    );
}
