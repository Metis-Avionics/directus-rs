//! WebSockets + GraphQL subscriptions rung (2026-12-25):
//! handshake auth, subscribe init + event dispatch, permission
//! filtering (row filter + field mask + no-access refusal),
//! heartbeat ping/pong, GraphQL subscription next frames, typed
//! refusals. Real loopback TCP + tungstenite client; hermetic
//! sqlite seed mirroring the item update/delete fixture.

use directus_api::state::{ApiConfig, AppState, WsAuthMode};
use directus_db::{Db, Sql};
use directus_schema::SchemaRegistry;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message;

const SECRET: &str = "ws-subs-fixture-secret";
const ADMIN: &str = "ws-admin-token";
const READER: &str = "ws-reader-token";
const PLAIN: &str = "ws-plain-token";

const SEED: &[&str] = &[
    "CREATE TABLE directus_collections (collection VARCHAR(64) PRIMARY KEY, singleton BOOLEAN DEFAULT 0, accountability VARCHAR(255), sort_field VARCHAR(64), status VARCHAR(100), note TEXT)",
    "CREATE TABLE directus_fields (id INTEGER PRIMARY KEY AUTOINCREMENT, collection VARCHAR(64), field VARCHAR(64), special VARCHAR(64), searchable BOOLEAN DEFAULT 1)",
    "CREATE TABLE directus_relations (id INTEGER PRIMARY KEY AUTOINCREMENT, many_collection VARCHAR(64), many_field VARCHAR(64), one_collection VARCHAR(64), one_field VARCHAR(64), junction_field VARCHAR(64))",
    "CREATE TABLE directus_roles (id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), parent VARCHAR(36))",
    "CREATE TABLE directus_users (id VARCHAR(36) PRIMARY KEY, status VARCHAR(255), role VARCHAR(36), token VARCHAR(255))",
    "CREATE TABLE directus_policies (id VARCHAR(36) PRIMARY KEY, name VARCHAR(100), ip_access TEXT, admin_access BOOLEAN DEFAULT 0, app_access BOOLEAN DEFAULT 0)",
    "CREATE TABLE directus_access (id VARCHAR(36) PRIMARY KEY, role VARCHAR(36), user VARCHAR(36), policy VARCHAR(36))",
    "CREATE TABLE directus_sessions (token VARCHAR(255) PRIMARY KEY, user VARCHAR(36), expires INTEGER, ip VARCHAR(64), user_agent VARCHAR(255), share VARCHAR(36), origin VARCHAR(255), next_token VARCHAR(255), oauth_client VARCHAR(64))",
    "CREATE TABLE directus_permissions (id INTEGER PRIMARY KEY AUTOINCREMENT, policy VARCHAR(36) NOT NULL, collection VARCHAR(64) NOT NULL, action VARCHAR(255) NOT NULL, fields TEXT, permissions JSON, validation JSON)",
    "CREATE TABLE posts (id INTEGER PRIMARY KEY, title VARCHAR(255), views INTEGER, secret VARCHAR(255))",
    "INSERT INTO directus_collections (collection, status) VALUES ('posts', 'active')",
    "INSERT INTO directus_roles (id, name) VALUES ('role-admin', 'Administrator'), ('role-reader', 'Reader'), ('role-plain', 'Plain')",
    "INSERT INTO directus_users (id, status, role, token) VALUES ('user-admin', 'active', 'role-admin', 'ws-admin-token'), ('user-reader', 'active', 'role-reader', 'ws-reader-token'), ('user-plain', 'active', 'role-plain', 'ws-plain-token')",
    "INSERT INTO directus_policies (id, name, admin_access, app_access) VALUES ('policy-admin', 'Administrator', 1, 1), ('policy-reader', 'Reader', 0, 1), ('policy-plain', 'Plain', 0, 0)",
    "INSERT INTO directus_access (id, role, policy) VALUES ('acc-admin', 'role-admin', 'policy-admin'), ('acc-reader', 'role-reader', 'policy-reader'), ('acc-plain', 'role-plain', 'policy-plain')",
    // Reader: read posts id,title,views (NOT secret), row filter views >= 10.
    "INSERT INTO directus_permissions (policy, collection, action, fields, permissions, validation) VALUES ('policy-reader', 'posts', 'read', 'id,title,views', '{\"views\":{\"_gte\":10}}', NULL)",
    "INSERT INTO posts (id, title, views, secret) VALUES (1, 'one', 5, 's1'), (2, 'two', 20, 's2')",
];

async fn serve(collection: &str, configure: impl FnOnce(&mut ApiConfig)) -> String {
    // Unique collection per test: the event bus is process-wide,
    // parallel tests must not hear each other's mutations.
    let db = Db::connect(directus_db::Dialect::Sqlite, "sqlite::memory:")
        .await
        .expect("sqlite pool");
    let statements: Vec<Sql> = SEED
        .iter()
        .map(|s| Sql::raw(s.replace("posts", collection)))
        .collect();
    db.execute_in_transaction(&statements).await.expect("seed");
    let registry = Arc::new(SchemaRegistry::connect(&db).await.expect("registry"));
    let mut config = ApiConfig::fork_login_defaults(SECRET);
    config.websockets_enabled = true;
    config.ws_heartbeat_period_secs = 30;
    configure(&mut config);
    let app = directus_api::router(AppState {
        db,
        schema: registry,
        config,
        login_attempts_limiter: directus_auth::login::LoginAttemptsLimiter::default(),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .expect("serve");
    });
    format!("127.0.0.1:{}", addr.port())
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect(url: &str) -> Ws {
    let (ws, _) = tokio_tungstenite::connect_async(url)
        .await
        .expect("ws connect");
    ws
}

async fn send(ws: &mut Ws, value: Value) {
    ws.send(Message::Text(value.to_string().into()))
        .await
        .expect("send");
}

/// Next JSON text frame, skipping protocol ping/pong; None on
/// close/timeout.
async fn recv_json(ws: &mut Ws) -> Option<Value> {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => {
                return serde_json::from_str(&text).ok();
            }
            Ok(Some(Ok(Message::Ping(_)))) | Ok(Some(Ok(Message::Pong(_)))) => continue,
            _ => return None,
        }
    }
}

async fn http(
    base: &str,
    method: &str,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> (u16, Value) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(base).await.expect("tcp");
    let payload = body.map(|b| b.to_string()).unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nhost: {base}\r\nauthorization: Bearer {token}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.expect("read");
    let status: u16 = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or_default();
    // Chunked bodies: take the JSON object span.
    let start = body.find('{').unwrap_or(0);
    let end = body.rfind('}').map(|i| i + 1).unwrap_or(body.len());
    let parsed = serde_json::from_str(&body[start..end]).unwrap_or(Value::Null);
    (status, parsed)
}

#[tokio::test]
async fn rest_handshake_subscribe_dispatch_permission_filtering() {
    let base = serve("posts_a", |_| {}).await;

    // Reader handshake auth + subscribe: init is row-filtered
    // (views>=10 only) and field-masked (no secret).
    let mut reader = connect(&format!("ws://{base}/websocket")).await;
    send(
        &mut reader,
        json!({"type":"auth","access_token":READER,"uid":"a1"}),
    )
    .await;
    let frame = recv_json(&mut reader).await.expect("auth ok");
    assert_eq!(frame["type"], "auth");
    assert_eq!(frame["status"], "ok");
    assert_eq!(frame["uid"], "a1");

    send(
        &mut reader,
        json!({"type":"subscribe","collection":"posts_a","uid":"s1"}),
    )
    .await;
    let frame = recv_json(&mut reader).await.expect("init");
    assert_eq!(frame["type"], "subscription", "init frame: {frame}");
    assert_eq!(frame["event"], "init");
    assert_eq!(frame["uid"], "s1");
    let data = frame["data"].as_array().expect("init data array");
    assert_eq!(data.len(), 1, "row filter: {frame}");
    assert_eq!(data[0]["title"], "two");
    assert!(data[0].get("secret").is_none(), "field mask: {frame}");

    // Admin creates a visible row (views 30) and a filtered row
    // (views 1): reader receives only the visible create.
    let (status, _) = http(
        &base,
        "POST",
        "/items/posts_a",
        ADMIN,
        Some(json!({"id":3,"title":"three","views":30,"secret":"s3"})),
    )
    .await;
    assert_eq!(status, 200);
    let frame = recv_json(&mut reader).await.expect("create event");
    assert_eq!(frame["event"], "create");
    assert_eq!(frame["data"][0]["title"], "three");
    assert!(frame["data"][0].get("secret").is_none(), "{frame}");

    let (status, _) = http(
        &base,
        "POST",
        "/items/posts_a",
        ADMIN,
        Some(json!({"id":4,"title":"four","views":1,"secret":"s4"})),
    )
    .await;
    assert_eq!(status, 200);
    // No frame for the filtered row: next frame must be the pong
    // answering our ping, proving nothing was queued ahead of it.
    send(&mut reader, json!({"type":"ping","uid":"p1"})).await;
    let frame = recv_json(&mut reader).await.expect("pong");
    assert_eq!(frame["type"], "pong", "filtered create leaked: {frame}");
    assert_eq!(frame["uid"], "p1");

    // Update dispatch + unsubscribe stops events.
    let (status, _) = http(
        &base,
        "PATCH",
        "/items/posts_a/2",
        ADMIN,
        Some(json!({"title":"two-updated"})),
    )
    .await;
    assert_eq!(status, 200);
    let frame = recv_json(&mut reader).await.expect("update event");
    assert_eq!(frame["event"], "update");
    assert_eq!(frame["data"][0]["title"], "two-updated");

    send(&mut reader, json!({"type":"unsubscribe","uid":"s1"})).await;
    let frame = recv_json(&mut reader).await.expect("unsubscribe ack");
    assert_eq!(frame["event"], "unsubscribe");

    let (status, _) = http(&base, "DELETE", "/items/posts_a/3", ADMIN, None).await;
    assert_eq!(status, 204);
    send(&mut reader, json!({"type":"ping","uid":"p2"})).await;
    let frame = recv_json(&mut reader).await.expect("pong after unsub");
    assert_eq!(frame["type"], "pong", "event after unsubscribe: {frame}");
}

#[tokio::test]
async fn rest_auth_failures_and_typed_refusals() {
    let base = serve("posts_b", |_| {}).await;

    // Bad handshake token: AUTH_FAILED frame then close.
    let mut ws = connect(&format!("ws://{base}/websocket")).await;
    send(&mut ws, json!({"type":"auth","access_token":"bogus"})).await;
    let frame = recv_json(&mut ws).await.expect("auth failed frame");
    assert_eq!(frame["status"], "error");
    assert_eq!(frame["error"]["code"], "AUTH_FAILED");
    assert!(
        recv_json(&mut ws).await.is_none(),
        "closed after handshake failure"
    );

    // Non-auth first message: same refusal.
    let mut ws = connect(&format!("ws://{base}/websocket")).await;
    send(&mut ws, json!({"type":"subscribe","collection":"posts_a"})).await;
    let frame = recv_json(&mut ws).await.expect("handshake refusal");
    assert_eq!(frame["error"]["code"], "AUTH_FAILED");

    // Plain user (no read permission): subscribe refuses typed,
    // event-scoped subscribe also refuses (no delete-key leak).
    let mut plain = connect(&format!("ws://{base}/websocket")).await;
    send(&mut plain, json!({"type":"auth","access_token":PLAIN})).await;
    assert_eq!(recv_json(&mut plain).await.expect("auth")["status"], "ok");
    send(
        &mut plain,
        json!({"type":"subscribe","collection":"posts_a","uid":"x1"}),
    )
    .await;
    let frame = recv_json(&mut plain).await.expect("forbidden subscribe");
    assert_eq!(frame["status"], "error", "{frame}");
    send(
        &mut plain,
        json!({"type":"subscribe","collection":"posts_a","event":"delete","uid":"x2"}),
    )
    .await;
    let frame = recv_json(&mut plain)
        .await
        .expect("forbidden event subscribe");
    assert_eq!(frame["status"], "error", "{frame}");

    // Unknown collection (non-admin): INVALID_COLLECTION.
    send(
        &mut plain,
        json!({"type":"subscribe","collection":"nope","uid":"x3"}),
    )
    .await;
    let frame = recv_json(&mut plain).await.expect("invalid collection");
    assert_eq!(frame["error"]["code"], "INVALID_COLLECTION");

    // Malformed JSON + items message: typed refusals, conn stays up.
    plain
        .send(Message::Text("not json".into()))
        .await
        .expect("send raw");
    let frame = recv_json(&mut plain).await.expect("invalid payload");
    assert_eq!(frame["error"]["code"], "INVALID_PAYLOAD");
    send(
        &mut plain,
        json!({"type":"items","collection":"posts_a","action":"read"}),
    )
    .await;
    let frame = recv_json(&mut plain).await.expect("items refusal");
    assert_eq!(frame["error"]["code"], "NOT_IMPLEMENTED");
}

#[tokio::test]
async fn rest_strict_query_token_and_disabled_gate() {
    // Strict: no token on upgrade -> 401 before upgrade.
    let base = serve("posts_c", |config| config.ws_rest_auth = WsAuthMode::Strict).await;
    assert!(
        tokio_tungstenite::connect_async(format!("ws://{base}/websocket"))
            .await
            .is_err(),
        "strict upgrade without token refused"
    );
    let mut ws = connect(&format!("ws://{base}/websocket?access_token={ADMIN}")).await;
    send(&mut ws, json!({"type":"ping","uid":"q1"})).await;
    let frame = recv_json(&mut ws).await.expect("pong strict");
    assert_eq!(frame["type"], "pong");

    // Disabled master switch: upgrade refused (404 unmounted).
    let base = serve("posts_d", |config| config.websockets_enabled = false).await;
    assert!(
        tokio_tungstenite::connect_async(format!("ws://{base}/websocket"))
            .await
            .is_err(),
        "disabled websockets refuse upgrade"
    );
    assert!(
        tokio_tungstenite::connect_async(format!("ws://{base}/graphql"))
            .await
            .is_err(),
        "disabled graphql ws refuse upgrade"
    );
}

#[tokio::test]
async fn graphql_subscription_next_frames_and_refusals() {
    let base = serve("posts_e", |_| {}).await;
    let mut ws = connect(&format!("ws://{base}/graphql")).await;
    send(
        &mut ws,
        json!({"type":"connection_init","payload":{"access_token":READER}}),
    )
    .await;
    let frame = recv_json(&mut ws).await.expect("ack");
    assert_eq!(frame["type"], "connection_ack");

    send(
        &mut ws,
        json!({"id":"1","type":"subscribe","payload":{"query":"subscription { posts_e_mutated { key event data { id title } } }"}}),
    )
    .await;
    // Create visible + filtered rows; only visible yields next.
    let (status, _) = http(
        &base,
        "POST",
        "/items/posts_e",
        ADMIN,
        Some(json!({"id":10,"title":"ten","views":50,"secret":"s10"})),
    )
    .await;
    assert_eq!(status, 200);
    let frame = recv_json(&mut ws).await.expect("next frame");
    assert_eq!(frame["type"], "next");
    assert_eq!(frame["id"], "1");
    assert_eq!(frame["payload"]["data"]["posts_e_mutated"]["key"], "10");
    assert_eq!(
        frame["payload"]["data"]["posts_e_mutated"]["event"],
        "create"
    );
    assert_eq!(
        frame["payload"]["data"]["posts_e_mutated"]["data"]["title"],
        "ten"
    );
    assert!(
        frame["payload"]["data"]["posts_e_mutated"]["data"]
            .get("secret")
            .is_none()
    );

    let (status, _) = http(
        &base,
        "POST",
        "/items/posts_e",
        ADMIN,
        Some(json!({"id":11,"title":"eleven","views":1,"secret":"s11"})),
    )
    .await;
    assert_eq!(status, 200);
    send(&mut ws, json!({"type":"ping","payload":{"n":1}})).await;
    let frame = recv_json(&mut ws).await.expect("pong");
    assert_eq!(frame["type"], "pong", "filtered row leaked: {frame}");
    assert_eq!(frame["payload"]["n"], 1);

    // Unknown root + query operation: typed GraphQL errors.
    send(
        &mut ws,
        json!({"id":"2","type":"subscribe","payload":{"query":"subscription { nope_mutated { key } }"}}),
    )
    .await;
    let frame = recv_json(&mut ws).await.expect("unknown root error");
    assert_eq!(frame["type"], "error");
    assert_eq!(frame["id"], "2");
    send(
        &mut ws,
        json!({"id":"3","type":"subscribe","payload":{"query":"query { posts_e { id } }"}}),
    )
    .await;
    let frame = recv_json(&mut ws).await.expect("query refusal");
    assert_eq!(frame["type"], "error");
    assert_eq!(frame["payload"][0]["extensions"]["code"], "NOT_IMPLEMENTED");

    // Complete stops the operation.
    send(&mut ws, json!({"id":"1","type":"complete"})).await;
    let (status, _) = http(&base, "DELETE", "/items/posts_e/10", ADMIN, None).await;
    assert_eq!(status, 204);
    send(&mut ws, json!({"type":"ping"})).await;
    let frame = recv_json(&mut ws).await.expect("pong after complete");
    assert_eq!(frame["type"], "pong", "next after complete: {frame}");
}

#[tokio::test]
async fn graphql_handshake_without_token_closes_forbidden() {
    let base = serve("posts_f", |_| {}).await;
    let mut ws = connect(&format!("ws://{base}/graphql")).await;
    send(&mut ws, json!({"type":"connection_init","payload":{}})).await;
    // Server closes 4403; no ack frame arrives.
    assert!(recv_json(&mut ws).await.is_none());
}

#[tokio::test]
async fn heartbeat_server_ping_and_deadline_close() {
    let base = serve("posts_g", |config| config.ws_heartbeat_period_secs = 1).await;
    let mut ws = connect(&format!("ws://{base}/websocket?access_token={ADMIN}")).await;
    // Server sends {"type":"ping"} within ~1s; answering with a
    // client ping keeps the connection alive for another cycle.
    let frame = recv_json(&mut ws).await.expect("heartbeat ping");
    assert_eq!(frame["type"], "ping");
    send(&mut ws, json!({"type":"ping","uid":"hb"})).await;
    let frame = recv_json(&mut ws).await.expect("pong");
    assert_eq!(frame["type"], "pong");
    // Now stay silent: next heartbeat ping arrives, then the
    // deadline closes the connection.
    let frame = recv_json(&mut ws).await.expect("second heartbeat ping");
    assert_eq!(frame["type"], "ping");
    assert!(
        recv_json(&mut ws).await.is_none(),
        "silent client closed after heartbeat deadline"
    );
}
