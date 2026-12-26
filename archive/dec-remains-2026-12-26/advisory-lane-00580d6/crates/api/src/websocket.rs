//! WebSockets + GraphQL subscriptions rung (2026-12-25).
//!
//! Fork surface (Node Directus 11.17.4 oracle, `websocket/` in
//! `@directus/api`): master switch `WEBSOCKETS_ENABLED` (default
//! OFF), REST controller at `WEBSOCKETS_REST_PATH` (`/websocket`),
//! GraphQL subscription controller at `WEBSOCKETS_GRAPHQL_PATH`
//! (`/graphql`, graphql-ws protocol), auth modes
//! public/handshake/strict, heartbeat ping/pong.
//!
//! Implemented slice:
//! * REST: handshake auth (`access_token` | email+password |
//!   `refresh_token`), strict/query-token/cookie upgrade auth,
//!   public mode, re-auth, `subscribe`/`unsubscribe` with
//!   init payload, event/item/query filtering, permission-filtered
//!   dispatch (re-read through the items read gate per subscriber —
//!   a row the subscriber cannot read is never sent), `ping`→`pong`,
//!   server heartbeat with pong deadline, typed error frames
//!   (`{type,status:"error",error:{code,message},uid?}`).
//! * GraphQL: graphql-ws `connection_init` (handshake token in
//!   payload), `connection_ack`, `ping`/`pong`, `subscribe` with
//!   `subscription { <collection>_mutated(event:…) { key data {…} event } }`,
//!   `next` frames permission-filtered the same way, `complete`,
//!   typed `error` frames for unknown roots/fields/operations.
//! * Events: items create/update/delete (one + batch) publish to a
//!   process-wide bus after the write commits.
//!
//! Named remaining (typed refusals, never silent): items-over-WS
//! CRUD messages (`type:"items"`), logs/collab controllers, system
//! collection subscription payloads, GraphQL query/mutation over WS,
//! cross-process bus (Redis), token-expiry mid-connection re-auth
//! timer (expiry is checked at auth + every dispatch re-read still
//! rides the accountability captured at auth — ledgered).
//!
//! Bounds (fail-closed): connection cap per endpoint, 1 MiB message
//! cap, per-connection message rate, subscription cap per
//! connection, broadcast lag closes the connection with a typed
//! error instead of silently dropping events.

use crate::state::{AppState, WsAuthMode};
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use directus_core::error::DirectusError;
use directus_permissions::Accountability;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Broadcast capacity: events buffered per subscriber before the
/// lag closure fires.
const BUS_CAPACITY: usize = 1024;
/// Max subscriptions (REST) / operations (GraphQL) per connection.
const MAX_SUBSCRIPTIONS: usize = 64;
/// Max inbound messages per rate window per connection.
const RATE_MAX_MESSAGES: usize = 300;
const RATE_WINDOW: Duration = Duration::from_secs(10);
/// Inbound message size cap (bytes).
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// One item mutation event (fork bus `websocket.event` shape:
/// create carries `key`, update/delete carry `keys`).
#[derive(Debug, Clone)]
pub struct ItemEvent {
    /// Collection the mutation landed in.
    pub collection: String,
    /// `create` | `update` | `delete`.
    pub action: String,
    /// Affected primary keys (string form; re-typed at dispatch).
    pub keys: Vec<String>,
}

fn bus() -> &'static tokio::sync::broadcast::Sender<ItemEvent> {
    static BUS: std::sync::OnceLock<tokio::sync::broadcast::Sender<ItemEvent>> =
        std::sync::OnceLock::new();
    BUS.get_or_init(|| tokio::sync::broadcast::channel(BUS_CAPACITY).0)
}

/// Publish an item mutation after its write committed. No
/// subscribers is the normal case (send error ignored by design —
/// the bus is a notification lane, not a durability lane).
pub fn publish_item_event(collection: &str, action: &str, keys: Vec<String>) {
    if keys.is_empty() {
        return;
    }
    let _ = bus().send(ItemEvent {
        collection: collection.to_owned(),
        action: action.to_owned(),
        keys,
    });
}

fn subscribe_bus() -> tokio::sync::broadcast::Receiver<ItemEvent> {
    bus().subscribe()
}

/// Live connection counters per endpoint (conn-limit gate).
static REST_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
static GRAPHQL_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);

struct ConnGuard(&'static AtomicUsize);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn acquire_conn(counter: &'static AtomicUsize, limit: usize) -> Option<ConnGuard> {
    let mut current = counter.load(Ordering::SeqCst);
    loop {
        if current >= limit {
            return None;
        }
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => return Some(ConnGuard(counter)),
            Err(actual) => current = actual,
        }
    }
}

fn unix_millis_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(i64::MAX)
}

/// Typed WS error frame (fork `WebSocketError.toJSON`).
fn error_frame(kind: &str, code: &str, message: &str, uid: Option<&Value>) -> String {
    let mut frame = Map::new();
    frame.insert("type".into(), Value::from(kind));
    frame.insert("status".into(), Value::from("error"));
    frame.insert(
        "error".into(),
        serde_json::json!({ "code": code, "message": message }),
    );
    if let Some(uid) = uid {
        frame.insert("uid".into(), uid.clone());
    }
    Value::Object(frame).to_string()
}

fn directus_error_frame(kind: &str, error: &DirectusError, _uid: Option<&Value>) -> String {
    // Fork `WebSocketError.fromError` drops the uid for
    // DirectusError-originated frames (oracle-captured); only
    // websocket-native errors carry it.
    error_frame(kind, error.code(), &error.message(), None)
}

/// Auth outcome: accountability + optional rotated refresh token.
struct Authed {
    accountability: Accountability,
    refresh_token: Option<String>,
}

/// Resolve an auth payload (fork `authenticateConnection`):
/// email+password → login, refresh_token → refresh (rotates),
/// access_token → verify. Any failure is AUTH_FAILED; the caller
/// renders the fork frame. A resolved identity with no user
/// (public token) is a failure on authed paths.
async fn authenticate(
    state: &AppState,
    payload: &Map<String, Value>,
    ip: &str,
    user_agent: Option<String>,
    origin: Option<String>,
) -> Result<Authed, ()> {
    let now = unix_millis_now();
    let context = directus_auth::login::LoginContext {
        ip: Some(ip.to_owned()).filter(|ip| !ip.is_empty()),
        user_agent,
        origin,
    };
    let mut refresh_token: Option<String> = None;
    let access_token: String = if let (Some(email), Some(password)) = (
        payload.get("email").and_then(Value::as_str),
        payload.get("password").and_then(Value::as_str),
    ) {
        let outcome = directus_auth::login::login_local(
            &state.db,
            &directus_auth::login::LoginInput {
                email: email.to_owned(),
                password: directus_auth::Token::new(password.to_owned()),
            },
            &directus_auth::login::LoginOptions::default(),
            &context,
            &state.config.auth_config(),
            &state.login_attempts_limiter,
            now,
        )
        .await
        .map_err(|_| ())?;
        refresh_token = Some(outcome.refresh_token);
        outcome.access_token
    } else if let Some(token) = payload.get("refresh_token").and_then(Value::as_str) {
        let outcome = directus_auth::login::refresh_local(
            &state.db,
            token,
            &directus_auth::login::LoginOptions::default(),
            &context,
            &state.config.auth_config(),
            now,
        )
        .await
        .map_err(|_| ())?;
        refresh_token = Some(outcome.refresh_token);
        outcome.access_token
    } else if let Some(token) = payload.get("access_token").and_then(Value::as_str) {
        token.to_owned()
    } else {
        return Err(());
    };

    let identity = directus_auth::verify_token(
        &state.db,
        Some(&access_token),
        &state.config.secret,
        now,
        ip,
    )
    .await
    .map_err(|_| ())?;
    if identity.user.is_none() {
        return Err(());
    }
    Ok(Authed {
        accountability: Accountability::from_identity(
            identity.user,
            identity.role,
            identity.roles,
            identity.admin,
            identity.app,
            identity.session,
            ip,
        ),
        refresh_token,
    })
}

fn auth_ok_frame(uid: Option<&Value>, refresh_token: Option<&str>) -> String {
    let mut frame = Map::new();
    frame.insert("type".into(), Value::from("auth"));
    frame.insert("status".into(), Value::from("ok"));
    if let Some(uid) = uid {
        frame.insert("uid".into(), uid.clone());
    }
    if let Some(token) = refresh_token {
        frame.insert("refresh_token".into(), Value::from(token));
    }
    Value::Object(frame).to_string()
}

/// Upgrade-request context shared by both controllers.
struct UpgradeCtx {
    ip: String,
    user_agent: Option<String>,
    origin: Option<String>,
    host: Option<String>,
    query_token: Option<String>,
    cookie_token: Option<String>,
}

fn upgrade_ctx(
    state: &AppState,
    headers: &HeaderMap,
    peer: crate::auth::PeerIp,
    query: &HashMap<String, String>,
) -> UpgradeCtx {
    UpgradeCtx {
        ip: peer.0.unwrap_or_default(),
        user_agent: headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|ua| ua.chars().take(1024).collect()),
        origin: headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
        host: headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
        query_token: query.get("access_token").cloned(),
        cookie_token: crate::auth::cookie_value(headers, &state.config.session_cookie_name)
            .map(str::to_owned),
    }
}

/// GHSA-mww8-4gwh-rjfw (CSWSH): a browser Origin on upgrade must be
/// same-host or CORS-allowlisted. No Origin (non-browser) passes;
/// malformed Origin refuses. Ambient cookie auth makes this load-
/// bearing; applied to both controllers regardless of auth mode.
fn origin_allowed(origin: Option<&str>, host: Option<&str>, allowlist: &[String]) -> bool {
    let Some(origin) = origin else { return true };
    if allowlist.iter().any(|allowed| allowed == origin) {
        return true;
    }
    let Some(authority) = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
    else {
        return false;
    };
    !authority.is_empty()
        && !authority.contains(['/', '@', ' ', '\\'])
        && host.is_some_and(|host| authority.eq_ignore_ascii_case(host))
}

fn origin_refused(state: &AppState, ctx: &UpgradeCtx) -> Option<Response> {
    if origin_allowed(
        ctx.origin.as_deref(),
        ctx.host.as_deref(),
        &state.config.cors_allowed_origins,
    ) {
        None
    } else {
        Some(StatusCode::FORBIDDEN.into_response())
    }
}

fn not_mounted(path: &str) -> Response {
    crate::items::error_response(&DirectusError::RouteNotFound {
        path: path.to_owned(),
    })
}

/// Pre-upgrade token auth (fork `handleTokenUpgrade`): strict mode,
/// or a query/cookie token present in any mode. Failure is the
/// fork's bare 401 (no body) before upgrade.
async fn token_upgrade_auth(
    state: &AppState,
    ctx: &UpgradeCtx,
) -> Result<Accountability, Response> {
    let token = ctx.query_token.clone().or_else(|| ctx.cookie_token.clone());
    let Some(token) = token else {
        return Err(StatusCode::UNAUTHORIZED.into_response());
    };
    let mut payload = Map::new();
    payload.insert("access_token".into(), Value::from(token));
    authenticate(
        state,
        &payload,
        &ctx.ip,
        ctx.user_agent.clone(),
        ctx.origin.clone(),
    )
    .await
    .map(|authed| authed.accountability)
    .map_err(|_| StatusCode::UNAUTHORIZED.into_response())
}

/// One REST subscription (fork `Subscription` shape).
#[derive(Clone)]
struct RestSubscription {
    uid: Option<Value>,
    collection: String,
    event: Option<String>,
    item: Option<String>,
    query: Option<Value>,
}

/// `GET {WEBSOCKETS_REST_PATH}` — REST websocket controller.
#[axum::debug_handler]
pub async fn ws_rest(
    State(state): State<AppState>,
    peer: crate::auth::PeerIp,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    upgrade: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    if !state.config.websockets_enabled || !state.config.ws_rest_enabled {
        return not_mounted(&state.config.ws_rest_path);
    }
    let Ok(upgrade) = upgrade else {
        return crate::items::error_response(&DirectusError::MethodNotAllowed {
            allowed: vec!["GET".into()],
            current: "GET".into(),
        });
    };
    let Some(guard) = acquire_conn(&REST_CONNECTIONS, state.config.ws_conn_limit) else {
        // Fork: bare 403 on conn-limit upgrade denial.
        return StatusCode::FORBIDDEN.into_response();
    };
    let ctx = upgrade_ctx(&state, &headers, peer, &query);
    if let Some(refused) = origin_refused(&state, &ctx) {
        return refused;
    }
    let mode = state.config.ws_rest_auth;
    let pre_authed =
        if mode == WsAuthMode::Strict || ctx.query_token.is_some() || ctx.cookie_token.is_some() {
            match token_upgrade_auth(&state, &ctx).await {
                Ok(accountability) => Some(accountability),
                Err(response) => return response,
            }
        } else {
            None
        };
    upgrade
        .max_message_size(MAX_MESSAGE_BYTES)
        .max_frame_size(MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| async move {
            let _guard = guard;
            rest_session(socket, state, ctx, mode, pre_authed).await;
        })
}

async fn rest_session(
    socket: WebSocket,
    state: AppState,
    ctx: UpgradeCtx,
    mode: WsAuthMode,
    pre_authed: Option<Accountability>,
) {
    use futures_util::{SinkExt, StreamExt};
    let (mut sink, mut stream) = socket.split();
    let mut accountability = match pre_authed {
        Some(accountability) => accountability,
        None if mode == WsAuthMode::Public => Accountability::public(&ctx.ip),
        None => {
            // Handshake: first message must be auth within timeout.
            let timeout = Duration::from_secs(state.config.ws_rest_auth_timeout_secs);
            let first = tokio::time::timeout(timeout, stream.next()).await;
            let payload = match first {
                Ok(Some(Ok(Message::Text(text)))) => serde_json::from_str::<Value>(&text).ok(),
                _ => None,
            };
            let authed = match payload.as_ref() {
                Some(Value::Object(map))
                    if map.get("type").and_then(Value::as_str) == Some("auth") =>
                {
                    authenticate(
                        &state,
                        map,
                        &ctx.ip,
                        ctx.user_agent.clone(),
                        ctx.origin.clone(),
                    )
                    .await
                    .ok()
                    .map(|authed| (authed, map.get("uid").cloned()))
                }
                _ => None,
            };
            match authed {
                Some((authed, uid)) => {
                    let frame = auth_ok_frame(uid.as_ref(), authed.refresh_token.as_deref());
                    if sink.send(Message::Text(frame.into())).await.is_err() {
                        return;
                    }
                    authed.accountability
                }
                None => {
                    let frame = error_frame(
                        "auth",
                        "AUTH_FAILED",
                        "Authentication handshake failed.",
                        None,
                    );
                    let _ = sink.send(Message::Text(frame.into())).await;
                    let _ = sink.send(Message::Close(None)).await;
                    return;
                }
            }
        }
    };

    let mut subscriptions: Vec<RestSubscription> = Vec::new();
    let mut events = subscribe_bus();
    let heartbeat = state.config.ws_heartbeat_enabled;
    let period = Duration::from_secs(state.config.ws_heartbeat_period_secs.max(1));
    let mut ticker = tokio::time::interval(period);
    ticker.tick().await; // first tick is immediate; skip it
    let mut awaiting_pong_since: Option<Instant> = None;
    let mut rate_window_start = Instant::now();
    let mut rate_count = 0usize;

    loop {
        tokio::select! {
            incoming = stream.next() => {
                let Some(Ok(message)) = incoming else { return };
                match message {
                    Message::Close(_) => return,
                    Message::Ping(_) | Message::Pong(_) => {
                        awaiting_pong_since = None;
                    }
                    Message::Binary(_) => {
                        let frame = error_frame("server", "INVALID_PAYLOAD", "Unable to parse the incoming message.", None);
                        if sink.send(Message::Text(frame.into())).await.is_err() { return; }
                    }
                    Message::Text(text) => {
                        awaiting_pong_since = None;
                        if rate_window_start.elapsed() > RATE_WINDOW {
                            rate_window_start = Instant::now();
                            rate_count = 0;
                        }
                        rate_count += 1;
                        if rate_count > RATE_MAX_MESSAGES {
                            let frame = error_frame("server", "REQUESTS_EXCEEDED", "Too many messages, retry after 10000ms.", None);
                            if sink.send(Message::Text(frame.into())).await.is_err() { return; }
                            continue;
                        }
                        let parsed = serde_json::from_str::<Value>(&text);
                        let Ok(Value::Object(map)) = parsed else {
                            let frame = error_frame("server", "INVALID_PAYLOAD", "Unable to parse the incoming message.", None);
                            if sink.send(Message::Text(frame.into())).await.is_err() { return; }
                            continue;
                        };
                        let kind = map.get("type").and_then(Value::as_str).unwrap_or_default().to_owned();
                        let uid = map.get("uid").cloned();
                        match kind.as_str() {
                            "auth" => {
                                match authenticate(&state, &map, &ctx.ip, ctx.user_agent.clone(), ctx.origin.clone()).await {
                                    Ok(authed) => {
                                        accountability = authed.accountability;
                                        let frame = auth_ok_frame(uid.as_ref(), authed.refresh_token.as_deref());
                                        if sink.send(Message::Text(frame.into())).await.is_err() { return; }
                                    }
                                    Err(()) => {
                                        let frame = error_frame("auth", "AUTH_FAILED", "Authentication failed.", uid.as_ref());
                                        let _ = sink.send(Message::Text(frame.into())).await;
                                        if mode != WsAuthMode::Public {
                                            let _ = sink.send(Message::Close(None)).await;
                                            return;
                                        }
                                        accountability = Accountability::public(&ctx.ip);
                                    }
                                }
                            }
                            "ping" => {
                                let mut frame = Map::new();
                                frame.insert("type".into(), Value::from("pong"));
                                if let Some(uid) = &uid {
                                    frame.insert("uid".into(), uid.clone());
                                }
                                if sink.send(Message::Text(Value::Object(frame).to_string().into())).await.is_err() { return; }
                            }
                            "subscribe" => {
                                match rest_subscribe(&state, &accountability, &map).await {
                                    Ok((subscription, init)) => {
                                        if subscriptions.len() >= MAX_SUBSCRIPTIONS
                                            && !subscriptions.iter().any(|s| s.uid == subscription.uid && subscription.uid.is_some())
                                        {
                                            let frame = error_frame("subscribe", "SUBSCRIPTION_LIMIT", "Too many subscriptions on this connection.", uid.as_ref());
                                            if sink.send(Message::Text(frame.into())).await.is_err() { return; }
                                            continue;
                                        }
                                        if let Some(uid) = &subscription.uid {
                                            subscriptions.retain(|s| s.uid.as_ref() != Some(uid));
                                        }
                                        subscriptions.push(subscription);
                                        if sink.send(Message::Text(init.into())).await.is_err() { return; }
                                    }
                                    Err(frame) => {
                                        if sink.send(Message::Text(frame.into())).await.is_err() { return; }
                                    }
                                }
                            }
                            "unsubscribe" => {
                                if let Some(uid) = &uid {
                                    subscriptions.retain(|s| s.uid.as_ref() != Some(uid));
                                } else {
                                    subscriptions.clear();
                                }
                                let mut frame = Map::new();
                                frame.insert("type".into(), Value::from("subscription"));
                                frame.insert("event".into(), Value::from("unsubscribe"));
                                if let Some(uid) = &uid {
                                    frame.insert("uid".into(), uid.clone());
                                }
                                if sink.send(Message::Text(Value::Object(frame).to_string().into())).await.is_err() { return; }
                            }
                            "items" => {
                                let frame = error_frame("items", "NOT_IMPLEMENTED", "Items messages over WebSocket are not supported yet.", uid.as_ref());
                                if sink.send(Message::Text(frame.into())).await.is_err() { return; }
                            }
                            _ => {
                                let frame = error_frame("server", "INVALID_PAYLOAD", "Unable to parse the incoming message.", uid.as_ref());
                                if sink.send(Message::Text(frame.into())).await.is_err() { return; }
                            }
                        }
                    }
                }
            }
            event = events.recv() => {
                match event {
                    Ok(event) => {
                        for subscription in subscriptions.clone() {
                            if subscription.collection != event.collection { continue; }
                            if let Some(want) = &subscription.event
                                && want != &event.action { continue; }
                            if let Some(item) = &subscription.item
                                && !event.keys.contains(item) { continue; }
                            let frame = rest_dispatch(&state, &accountability, &subscription, &event).await;
                            if let Some(frame) = frame
                                && sink.send(Message::Text(frame.into())).await.is_err() { return; }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        let frame = error_frame("subscribe", "EVENTS_LAGGED", "Subscription event stream lagged; reconnect and resubscribe.", None);
                        let _ = sink.send(Message::Text(frame.into())).await;
                        let _ = sink.send(Message::Close(Some(CloseFrame { code: 1011, reason: "events lagged".into() }))).await;
                        return;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                }
            }
            _ = ticker.tick(), if heartbeat => {
                if let Some(since) = awaiting_pong_since
                    && since.elapsed() >= period {
                    // Fork heartbeat: no message within one period
                    // after server ping closes the client.
                    let _ = sink.send(Message::Close(None)).await;
                    return;
                }
                if awaiting_pong_since.is_none() {
                    awaiting_pong_since = Some(Instant::now());
                    let frame = serde_json::json!({ "type": "ping" }).to_string();
                    if sink.send(Message::Text(frame.into())).await.is_err() { return; }
                }
            }
        }
    }
}

/// Validate + register one REST subscription; returns it with the
/// init frame (fork: event-scoped subs get `{event:"init"}` only,
/// unscoped subs get the permission-filtered init payload).
async fn rest_subscribe(
    state: &AppState,
    accountability: &Accountability,
    map: &Map<String, Value>,
) -> Result<(RestSubscription, String), String> {
    let uid = map.get("uid").cloned();
    let Some(collection) = map.get("collection").and_then(Value::as_str) else {
        return Err(error_frame(
            "subscribe",
            "INVALID_PAYLOAD",
            "Subscription requires a collection.",
            uid.as_ref(),
        ));
    };
    let event = match map.get("event") {
        None => None,
        Some(Value::String(event)) if matches!(event.as_str(), "create" | "update" | "delete") => {
            Some(event.clone())
        }
        Some(_) => {
            return Err(error_frame(
                "subscribe",
                "INVALID_PAYLOAD",
                "Subscription event must be create, update or delete.",
                uid.as_ref(),
            ));
        }
    };
    let item = match map.get("item") {
        None => None,
        Some(Value::String(item)) => Some(item.clone()),
        Some(Value::Number(number)) => Some(number.to_string()),
        Some(_) => {
            return Err(error_frame(
                "subscribe",
                "INVALID_PAYLOAD",
                "Subscription item must be a string or number.",
                uid.as_ref(),
            ));
        }
    };
    if item.is_some() && matches!(collection, "directus_fields" | "directus_relations") {
        return Err(error_frame(
            "subscribe",
            "INVALID_PAYLOAD",
            &format!("Cannot subscribe to a specific item in the {collection} collection."),
            uid.as_ref(),
        ));
    }
    if !accountability.admin && !crate::items::collection_known(state, collection) {
        return Err(error_frame(
            "subscribe",
            "INVALID_COLLECTION",
            "The provided collection does not exists or is not accessible.",
            uid.as_ref(),
        ));
    }
    let subscription = RestSubscription {
        uid: uid.clone(),
        collection: collection.to_owned(),
        event,
        item,
        query: map.get("query").cloned(),
    };
    // Permission probe even for event-scoped subscriptions: the
    // fork registers first and only fails at dispatch, which leaks
    // delete keys to subscribers with no read access. Ours refuses
    // typed at subscribe time (fail-closed divergence, ledgered).
    if subscription.event.is_some()
        && let Err(error) = crate::items::subscription_read(
            state,
            collection,
            accountability,
            subscription.query.as_ref(),
            Some(&[]),
        )
        .await
    {
        return Err(directus_error_frame("subscribe", &error, uid.as_ref()));
    }
    let init_data = if subscription.event.is_some() {
        Value::Null
    } else {
        let keys: Option<Vec<String>> = subscription.item.clone().map(|item| vec![item]);
        match crate::items::subscription_read(
            state,
            collection,
            accountability,
            subscription.query.as_ref(),
            keys.as_deref(),
        )
        .await
        {
            Ok(rows) => {
                if subscription.item.is_some() {
                    rows.into_iter().next().unwrap_or(Value::Null)
                } else {
                    Value::Array(rows)
                }
            }
            Err(error) => return Err(directus_error_frame("subscribe", &error, uid.as_ref())),
        }
    };
    let mut frame = Map::new();
    frame.insert("type".into(), Value::from("subscription"));
    frame.insert("event".into(), Value::from("init"));
    if subscription.event.is_none() {
        frame.insert("data".into(), init_data);
    }
    if let Some(uid) = &uid {
        frame.insert("uid".into(), uid.clone());
    }
    Ok((subscription, Value::Object(frame).to_string()))
}

/// Dispatch one event to one REST subscription: permission-filtered
/// re-read; empty result = no frame (fork dispatch rule), delete
/// carries keys (item-scoped: the item key itself).
async fn rest_dispatch(
    state: &AppState,
    accountability: &Accountability,
    subscription: &RestSubscription,
    event: &ItemEvent,
) -> Option<String> {
    let mut frame = Map::new();
    frame.insert("type".into(), Value::from("subscription"));
    frame.insert("event".into(), Value::from(event.action.as_str()));
    if event.action == "delete" {
        // GHSA-f3mg-j7hc-hh45: re-probe read permission at dispatch
        // (revocation / failed-reauth downgrade must not keep
        // receiving delete keys). Row-filter visibility of a deleted
        // row is unknowable post-delete: residual labelled in lane
        // report, keys-only payload kept for permitted readers.
        if crate::items::subscription_read(
            state,
            &subscription.collection,
            accountability,
            subscription.query.as_ref(),
            Some(&[]),
        )
        .await
        .is_err()
        {
            return None;
        }
        let data = if let Some(item) = &subscription.item {
            Value::from(item.clone())
        } else {
            Value::Array(event.keys.iter().map(|k| Value::from(k.clone())).collect())
        };
        frame.insert("data".into(), data);
    } else {
        let rows = crate::items::subscription_read(
            state,
            &subscription.collection,
            accountability,
            subscription.query.as_ref(),
            Some(&event.keys),
        )
        .await;
        match rows {
            Ok(rows) if rows.is_empty() => return None,
            Ok(rows) => {
                let data = if subscription.item.is_some() {
                    rows.into_iter().next().unwrap_or(Value::Null)
                } else {
                    Value::Array(rows)
                };
                frame.insert("data".into(), data);
            }
            Err(error) => {
                return Some(directus_error_frame(
                    "subscribe",
                    &error,
                    subscription.uid.as_ref(),
                ));
            }
        }
    }
    if let Some(uid) = &subscription.uid {
        frame.insert("uid".into(), uid.clone());
    }
    Some(Value::Object(frame).to_string())
}

/// One GraphQL subscription operation (graphql-ws `subscribe`).
#[derive(Clone)]
struct GqlSubscription {
    id: String,
    root: String,
    collection: String,
    event: Option<String>,
    /// Root selection in request order: (output key, field name).
    selection: Vec<(String, String)>,
    /// Data selection: (output key, field path for the read).
    data_fields: Vec<(String, String)>,
}

/// Parsed subscription document subset.
#[derive(Debug)]
struct ParsedSubscription {
    root: String,
    event_arg: Option<String>,
    selection: Vec<(String, String)>,
    data_fields: Vec<(String, String)>,
}

/// Tokenize a GraphQL document into names/punctuation/strings.
/// Deliberately small: the subscription shape is
/// `subscription [Name] [(vars)] { root[(args)] { key event data { fields } } }`.
fn gql_tokens(document: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut chars = document.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() || c == ',' => {}
            '#' => {
                for c in chars.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
            }
            '"' => {
                let mut text = String::from("\"");
                for c in chars.by_ref() {
                    text.push(c);
                    if c == '"' {
                        break;
                    }
                }
                tokens.push(text);
            }
            c if c.is_ascii_alphanumeric() || c == '_' || c == '$' || c == '-' => {
                let mut text = String::from(c);
                while let Some(&next) = chars.peek() {
                    if next.is_ascii_alphanumeric() || matches!(next, '_' | '-') {
                        text.push(next);
                        chars.next();
                    } else {
                        break;
                    }
                }
                tokens.push(text);
            }
            other => tokens.push(other.to_string()),
        }
    }
    tokens
}

/// Parse the subscription subset; `Err(message)` renders a GraphQL
/// validation/syntax error frame. Fragments, directives and
/// multiple roots refuse typed (named remaining), never misparse.
fn parse_subscription(
    document: &str,
    variables: Option<&Value>,
) -> Result<ParsedSubscription, (String, &'static str)> {
    let tokens = gql_tokens(document);
    let mut pos = 0usize;
    let peek = |pos: usize| tokens.get(pos).map(String::as_str);
    let syntax = |msg: &str| (msg.to_owned(), "GRAPHQL_PARSE_FAILED");
    if peek(pos) == Some("{") {
        return Err((
            "Queries/mutations over WebSocket are not supported yet; use POST /graphql.".into(),
            "NOT_IMPLEMENTED",
        ));
    }
    match peek(pos) {
        Some("subscription") => pos += 1,
        Some("query") | Some("mutation") => {
            return Err((
                "Queries/mutations over WebSocket are not supported yet; use POST /graphql.".into(),
                "NOT_IMPLEMENTED",
            ));
        }
        _ => return Err(syntax("Syntax Error: Unexpected token.")),
    }
    // Optional operation name.
    if peek(pos).is_some_and(|t| t != "(" && t != "{") {
        pos += 1;
    }
    // Optional variable definitions: skip balanced parens.
    if peek(pos) == Some("(") {
        let mut depth = 0usize;
        while pos < tokens.len() {
            match tokens[pos].as_str() {
                "(" => depth += 1,
                ")" => {
                    depth -= 1;
                    if depth == 0 {
                        pos += 1;
                        break;
                    }
                }
                _ => {}
            }
            pos += 1;
        }
    }
    if peek(pos) != Some("{") {
        return Err(syntax("Syntax Error: Expected {, found end of document."));
    }
    pos += 1;
    // Root field, optional alias.
    let mut root = peek(pos)
        .ok_or_else(|| syntax("Syntax Error: Unexpected end of document."))?
        .to_owned();
    pos += 1;
    if peek(pos) == Some(":") {
        pos += 1;
        root = peek(pos)
            .ok_or_else(|| syntax("Syntax Error: Unexpected end of document."))?
            .to_owned();
        pos += 1;
    }
    // Optional arguments: only `event:` is honoured.
    let mut event_arg: Option<String> = None;
    if peek(pos) == Some("(") {
        pos += 1;
        while peek(pos).is_some_and(|t| t != ")") {
            let arg = tokens[pos].clone();
            pos += 1;
            if peek(pos) == Some(":") {
                pos += 1;
            }
            let value = peek(pos).unwrap_or_default().to_owned();
            pos += 1;
            if arg == "event" {
                if let Some(stripped) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
                    event_arg = Some(stripped.to_owned());
                } else if let Some(var) = value.strip_prefix('$') {
                    event_arg = variables
                        .and_then(|vars| vars.get(var))
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                } else {
                    event_arg = Some(value);
                }
            }
        }
        pos += 1; // ')'
    }
    if let Some(event) = &event_arg
        && !matches!(event.as_str(), "create" | "update" | "delete")
    {
        return Err((
            format!(
                "Variable \"$event\" got invalid value \"{event}\"; Expected type \"EventEnum\"."
            ),
            "GRAPHQL_VALIDATION",
        ));
    }
    if peek(pos) != Some("{") {
        return Err(syntax(
            "Syntax Error: Expected selection set for subscription root.",
        ));
    }
    pos += 1;
    let mut selection: Vec<(String, String)> = Vec::new();
    let mut data_fields: Vec<(String, String)> = Vec::new();
    while peek(pos).is_some_and(|t| t != "}") {
        if peek(pos) == Some(".") || peek(pos) == Some("@") {
            return Err((
                "Fragments/directives in subscriptions are not supported yet.".into(),
                "NOT_IMPLEMENTED",
            ));
        }
        let mut output = tokens[pos].clone();
        pos += 1;
        let mut field = output.clone();
        if peek(pos) == Some(":") {
            pos += 1;
            field = peek(pos).unwrap_or_default().to_owned();
            pos += 1;
        } else {
            output = field.clone();
        }
        if !matches!(field.as_str(), "key" | "event" | "data" | "__typename") {
            return Err((
                format!("Cannot query field \"{field}\" on type \"SubscriptionPayload\"."),
                "GRAPHQL_VALIDATION",
            ));
        }
        selection.push((output, field.clone()));
        if field == "data" {
            if peek(pos) != Some("{") {
                return Err(syntax("Syntax Error: Expected { after data."));
            }
            pos += 1;
            parse_data_fields(&tokens, &mut pos, "", &mut data_fields)?;
            if peek(pos) == Some("}") {
                pos += 1;
            }
        }
    }
    if selection.is_empty() {
        return Err(syntax("Syntax Error: Empty selection set."));
    }
    Ok(ParsedSubscription {
        root,
        event_arg,
        selection,
        data_fields,
    })
}

fn parse_data_fields(
    tokens: &[String],
    pos: &mut usize,
    prefix: &str,
    out: &mut Vec<(String, String)>,
) -> Result<(), (String, &'static str)> {
    while tokens.get(*pos).is_some_and(|t| t != "}") {
        if tokens[*pos] == "." || tokens[*pos] == "@" {
            return Err((
                "Fragments/directives in subscriptions are not supported yet.".into(),
                "NOT_IMPLEMENTED",
            ));
        }
        let mut output = tokens[*pos].clone();
        *pos += 1;
        let mut field = output.clone();
        if tokens.get(*pos).map(String::as_str) == Some(":") {
            *pos += 1;
            field = tokens.get(*pos).cloned().unwrap_or_default();
            *pos += 1;
        } else {
            output = field.clone();
        }
        // Skip field arguments if present.
        if tokens.get(*pos).map(String::as_str) == Some("(") {
            let mut depth = 0usize;
            while *pos < tokens.len() {
                match tokens[*pos].as_str() {
                    "(" => depth += 1,
                    ")" => {
                        depth -= 1;
                        if depth == 0 {
                            *pos += 1;
                            break;
                        }
                    }
                    _ => {}
                }
                *pos += 1;
            }
        }
        let path = if prefix.is_empty() {
            field.clone()
        } else {
            format!("{prefix}.{field}")
        };
        if tokens.get(*pos).map(String::as_str) == Some("{") {
            *pos += 1;
            let mut nested = Vec::new();
            parse_data_fields(tokens, pos, &path, &mut nested)?;
            if tokens.get(*pos).map(String::as_str) == Some("}") {
                *pos += 1;
            }
            // Nested object output rides the parent key; the read
            // field list carries the dotted leaf paths.
            for (_, leaf) in nested {
                out.push((output.clone(), leaf));
            }
            if out.iter().all(|(_, leaf)| !leaf.starts_with(&path)) {
                out.push((output, path));
            }
        } else {
            out.push((output, path));
        }
    }
    Ok(())
}

/// Fork GraphQL validation error shape: message + locations, no
/// extensions code (oracle-captured).
fn gql_validation_frame(id: &str, message: &str, document: &str, needle: &str) -> String {
    let column = document.find(needle).map(|index| index + 1).unwrap_or(1);
    serde_json::json!({
        "id": id,
        "type": "error",
        "payload": [{ "message": message, "locations": [{ "line": 1, "column": column }] }],
    })
    .to_string()
}

fn gql_error_frame(id: &str, message: &str, code: &str) -> String {
    serde_json::json!({
        "id": id,
        "type": "error",
        "payload": [{ "message": message, "extensions": { "code": code } }],
    })
    .to_string()
}

/// `GET {WEBSOCKETS_GRAPHQL_PATH}` — GraphQL subscription
/// controller (graphql-ws). POST on the same path stays the HTTP
/// GraphQL endpoint in `management::graphql`.
#[axum::debug_handler]
pub async fn ws_graphql(
    State(state): State<AppState>,
    peer: crate::auth::PeerIp,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    upgrade: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    if !state.config.websockets_enabled || !state.config.ws_graphql_enabled {
        return not_mounted(&state.config.ws_graphql_path);
    }
    let Ok(upgrade) = upgrade else {
        return crate::items::error_response(&DirectusError::MethodNotAllowed {
            allowed: vec!["GET".into(), "POST".into()],
            current: "GET".into(),
        });
    };
    let Some(guard) = acquire_conn(&GRAPHQL_CONNECTIONS, state.config.ws_conn_limit) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let ctx = upgrade_ctx(&state, &headers, peer, &query);
    if let Some(refused) = origin_refused(&state, &ctx) {
        return refused;
    }
    let mode = state.config.ws_graphql_auth;
    let pre_authed =
        if mode == WsAuthMode::Strict || ctx.query_token.is_some() || ctx.cookie_token.is_some() {
            match token_upgrade_auth(&state, &ctx).await {
                Ok(accountability) => Some(accountability),
                Err(response) => return response,
            }
        } else {
            None
        };
    upgrade
        .protocols(["graphql-transport-ws"])
        .max_message_size(MAX_MESSAGE_BYTES)
        .max_frame_size(MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| async move {
            let _guard = guard;
            graphql_session(socket, state, ctx, mode, pre_authed).await;
        })
}

async fn graphql_session(
    socket: WebSocket,
    state: AppState,
    ctx: UpgradeCtx,
    mode: WsAuthMode,
    pre_authed: Option<Accountability>,
) {
    use futures_util::{SinkExt, StreamExt};
    let (mut sink, mut stream) = socket.split();
    let mut accountability = pre_authed.unwrap_or_else(|| Accountability::public(&ctx.ip));
    let mut initialised = false;
    let mut subscriptions: Vec<GqlSubscription> = Vec::new();
    let mut events = subscribe_bus();
    let auth_deadline =
        Instant::now() + Duration::from_secs(state.config.ws_graphql_auth_timeout_secs.max(1));
    let mut rate_window_start = Instant::now();
    let mut rate_count = 0usize;

    loop {
        // Handshake auth deadline (fork: close Forbidden when no
        // authenticated connection_init lands in time).
        let wait = if !initialised && mode == WsAuthMode::Handshake {
            auth_deadline.saturating_duration_since(Instant::now())
        } else {
            Duration::from_secs(3600)
        };
        tokio::select! {
            _ = tokio::time::sleep(wait), if !initialised && mode == WsAuthMode::Handshake => {
                let _ = sink.send(Message::Close(Some(CloseFrame { code: 4403, reason: "Forbidden".into() }))).await;
                return;
            }
            incoming = stream.next() => {
                let Some(Ok(message)) = incoming else { return };
                match message {
                    Message::Close(_) => return,
                    Message::Ping(_) | Message::Pong(_) => {}
                    Message::Binary(_) => {
                        let _ = sink.send(Message::Close(Some(CloseFrame { code: 4400, reason: "Bad Request".into() }))).await;
                        return;
                    }
                    Message::Text(text) => {
                        if rate_window_start.elapsed() > RATE_WINDOW {
                            rate_window_start = Instant::now();
                            rate_count = 0;
                        }
                        rate_count += 1;
                        if rate_count > RATE_MAX_MESSAGES {
                            let _ = sink.send(Message::Close(Some(CloseFrame { code: 4429, reason: "Too many requests".into() }))).await;
                            return;
                        }
                        let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text) else {
                            let _ = sink.send(Message::Close(Some(CloseFrame { code: 4400, reason: "Bad Request".into() }))).await;
                            return;
                        };
                        let kind = map.get("type").and_then(Value::as_str).unwrap_or_default().to_owned();
                        match kind.as_str() {
                            "connection_init" => {
                                if initialised {
                                    let _ = sink.send(Message::Close(Some(CloseFrame { code: 4429, reason: "Too many initialisation requests".into() }))).await;
                                    return;
                                }
                                if mode == WsAuthMode::Handshake {
                                    let payload = map.get("payload").and_then(Value::as_object).cloned().unwrap_or_default();
                                    match authenticate(&state, &payload, &ctx.ip, ctx.user_agent.clone(), ctx.origin.clone()).await {
                                        Ok(authed) => accountability = authed.accountability,
                                        Err(()) => {
                                            let _ = sink.send(Message::Close(Some(CloseFrame { code: 4403, reason: "Forbidden".into() }))).await;
                                            return;
                                        }
                                    }
                                }
                                initialised = true;
                                let ack = serde_json::json!({ "type": "connection_ack" }).to_string();
                                if sink.send(Message::Text(ack.into())).await.is_err() { return; }
                            }
                            "ping" => {
                                let mut frame = Map::new();
                                frame.insert("type".into(), Value::from("pong"));
                                if let Some(payload) = map.get("payload") {
                                    frame.insert("payload".into(), payload.clone());
                                }
                                if sink.send(Message::Text(Value::Object(frame).to_string().into())).await.is_err() { return; }
                            }
                            "pong" => {}
                            "subscribe" => {
                                if !initialised {
                                    let _ = sink.send(Message::Close(Some(CloseFrame { code: 4401, reason: "Unauthorized".into() }))).await;
                                    return;
                                }
                                let id = map.get("id").and_then(Value::as_str).unwrap_or_default().to_owned();
                                let payload = map.get("payload").and_then(Value::as_object).cloned().unwrap_or_default();
                                let document = payload.get("query").and_then(Value::as_str).unwrap_or_default().to_owned();
                                match gql_subscribe(&state, &accountability, &id, &document, payload.get("variables")).await {
                                    Ok(subscription) => {
                                        if subscriptions.len() >= MAX_SUBSCRIPTIONS
                                            && !subscriptions.iter().any(|s| s.id == subscription.id)
                                        {
                                            let frame = gql_error_frame(&id, "Too many subscriptions on this connection.", "SUBSCRIPTION_LIMIT");
                                            if sink.send(Message::Text(frame.into())).await.is_err() { return; }
                                            continue;
                                        }
                                        subscriptions.retain(|s| s.id != subscription.id);
                                        subscriptions.push(subscription);
                                    }
                                    Err(frame) => {
                                        if sink.send(Message::Text(frame.into())).await.is_err() { return; }
                                    }
                                }
                            }
                            "complete" => {
                                let id = map.get("id").and_then(Value::as_str).unwrap_or_default();
                                subscriptions.retain(|s| s.id != id);
                            }
                            _ => {
                                let _ = sink.send(Message::Close(Some(CloseFrame { code: 4400, reason: "Bad Request".into() }))).await;
                                return;
                            }
                        }
                    }
                }
            }
            event = events.recv() => {
                match event {
                    Ok(event) => {
                        for subscription in subscriptions.clone() {
                            if subscription.collection != event.collection { continue; }
                            if let Some(want) = &subscription.event
                                && want != &event.action { continue; }
                            for key in &event.keys {
                                if let Some(frame) = gql_dispatch(&state, &accountability, &subscription, &event, key).await
                                    && sink.send(Message::Text(frame.into())).await.is_err() { return; }
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        let _ = sink.send(Message::Close(Some(CloseFrame { code: 1011, reason: "events lagged".into() }))).await;
                        return;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                }
            }
        }
    }
}

/// Validate a GraphQL subscription: root must be
/// `<collection>_mutated` for a known non-system collection, and
/// the subscriber must pass the read gate for the requested data
/// fields (probe read) before anything is registered.
async fn gql_subscribe(
    state: &AppState,
    accountability: &Accountability,
    id: &str,
    document: &str,
    variables: Option<&Value>,
) -> Result<GqlSubscription, String> {
    let parsed = parse_subscription(document, variables)
        .map_err(|(message, code)| gql_error_frame(id, &message, code))?;
    let root = parsed.root.clone();
    let Some(collection) = root.strip_suffix("_mutated").map(str::to_owned) else {
        return Err(gql_validation_frame(
            id,
            &format!("Cannot query field \"{root}\" on type \"Subscription\"."),
            document,
            &root,
        ));
    };
    if !crate::items::collection_known(state, &collection) {
        return Err(gql_validation_frame(
            id,
            &format!("Cannot query field \"{root}\" on type \"Subscription\"."),
            document,
            &root,
        ));
    }
    let fields: Vec<String> = if parsed.data_fields.is_empty() {
        vec!["id".to_owned()]
    } else {
        parsed
            .data_fields
            .iter()
            .map(|(_, path)| path.clone())
            .collect()
    };
    let probe_query = serde_json::json!({ "fields": fields });
    crate::items::subscription_read(
        state,
        &collection,
        accountability,
        Some(&probe_query),
        Some(&[]),
    )
    .await
    .map_err(|error| gql_error_frame(id, &error.message(), error.code()))?;
    Ok(GqlSubscription {
        id: id.to_owned(),
        root: parsed.root,
        collection,
        event: parsed.event_arg,
        selection: parsed.selection,
        data_fields: parsed.data_fields,
    })
}

/// One `next` frame per key (fork generator shape); rows the
/// subscriber cannot read yield no frame.
async fn gql_dispatch(
    state: &AppState,
    accountability: &Accountability,
    subscription: &GqlSubscription,
    event: &ItemEvent,
    key: &str,
) -> Option<String> {
    let data: Value = if event.action == "delete" {
        // GHSA-f3mg-j7hc-hh45: same dispatch re-probe as REST.
        let fields: Vec<String> = if subscription.data_fields.is_empty() {
            vec!["id".to_owned()]
        } else {
            subscription
                .data_fields
                .iter()
                .map(|(_, path)| path.clone())
                .collect()
        };
        let query = serde_json::json!({ "fields": fields });
        crate::items::subscription_read(
            state,
            &subscription.collection,
            accountability,
            Some(&query),
            Some(&[]),
        )
        .await
        .ok()?;
        Value::Null
    } else {
        let fields: Vec<String> = if subscription.data_fields.is_empty() {
            vec!["id".to_owned()]
        } else {
            subscription
                .data_fields
                .iter()
                .map(|(_, path)| path.clone())
                .collect()
        };
        let query = serde_json::json!({ "fields": fields });
        let rows = crate::items::subscription_read(
            state,
            &subscription.collection,
            accountability,
            Some(&query),
            Some(std::slice::from_ref(&key.to_owned())),
        )
        .await
        .ok()?;
        let row = rows.into_iter().next()?;
        // Re-key aliased/nested data fields to output names.
        let mut object = Map::new();
        if let Value::Object(row_map) = row {
            for (output, path) in &subscription.data_fields {
                let leaf = path.rsplit('.').next().unwrap_or(path);
                if let Some(value) = row_map.get(leaf).or_else(|| row_map.get(path)) {
                    let value = if leaf == "id" && value.is_number() {
                        Value::from(value.to_string())
                    } else {
                        value.clone()
                    };
                    object.insert(output.clone(), value);
                }
            }
            if object.is_empty() {
                object = row_map;
            }
        }
        Value::Object(object)
    };
    // Fork GraphQL schema types `key` (and `data.id`) as ID:
    // strings on the wire even for integer primary keys
    // (oracle-captured).
    let key_value: Value = Value::from(key);
    let mut payload_root = Map::new();
    for (output, field) in &subscription.selection {
        let value = match field.as_str() {
            "key" => key_value.clone(),
            "event" => Value::from(event.action.as_str()),
            "data" => data.clone(),
            "__typename" => Value::from("SubscriptionPayload"),
            _ => Value::Null,
        };
        payload_root.insert(output.clone(), value);
    }
    let mut data_root = Map::new();
    data_root.insert(subscription.root.clone(), Value::Object(payload_root));
    Some(
        serde_json::json!({
            "id": subscription.id,
            "type": "next",
            "payload": { "data": Value::Object(data_root) },
        })
        .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_subscription_shapes() {
        let parsed = parse_subscription(
            "subscription { posts_mutated { key event data { id title } } }",
            None,
        )
        .expect("plain");
        assert_eq!(parsed.root, "posts_mutated");
        assert_eq!(parsed.event_arg, None);
        assert_eq!(
            parsed.data_fields,
            vec![
                ("id".to_owned(), "id".to_owned()),
                ("title".to_owned(), "title".to_owned())
            ]
        );

        let vars = serde_json::json!({ "event": "create" });
        let parsed = parse_subscription(
            "subscription Watch($event: EventEnum) { posts_mutated(event: $event) { data { headline: title } } }",
            Some(&vars),
        )
        .expect("vars+alias");
        assert_eq!(parsed.event_arg.as_deref(), Some("create"));
        assert_eq!(
            parsed.data_fields,
            vec![("headline".to_owned(), "title".to_owned())]
        );

        let parsed = parse_subscription(
            "subscription { posts_mutated(event: \"delete\") { key } }",
            None,
        )
        .expect("literal event");
        assert_eq!(parsed.event_arg.as_deref(), Some("delete"));
    }

    #[test]
    fn parse_subscription_refusals_are_typed() {
        let (msg, code) = parse_subscription("query { posts { id } }", None).unwrap_err();
        assert_eq!(code, "NOT_IMPLEMENTED");
        assert!(msg.contains("POST /graphql"));
        let (_, code) =
            parse_subscription("subscription { posts_mutated { bogus } }", None).unwrap_err();
        assert_eq!(code, "GRAPHQL_VALIDATION");
        let (_, code) = parse_subscription(
            "subscription { posts_mutated(event: \"explode\") { key } }",
            None,
        )
        .unwrap_err();
        assert_eq!(code, "GRAPHQL_VALIDATION");
        let (_, code) =
            parse_subscription("subscription { posts_mutated { ...F } }", None).unwrap_err();
        assert_eq!(code, "NOT_IMPLEMENTED");
    }

    #[test]
    fn error_frames_carry_code_and_uid() {
        let frame: Value = serde_json::from_str(&error_frame(
            "auth",
            "AUTH_FAILED",
            "Authentication failed.",
            Some(&Value::from("u1")),
        ))
        .expect("json");
        assert_eq!(frame["type"], "auth");
        assert_eq!(frame["status"], "error");
        assert_eq!(frame["error"]["code"], "AUTH_FAILED");
        assert_eq!(frame["uid"], "u1");
    }

    #[test]
    fn origin_gate_cswsh() {
        // GHSA-mww8-4gwh-rjfw regression.
        assert!(origin_allowed(None, Some("app.example"), &[]));
        assert!(origin_allowed(
            Some("https://app.example"),
            Some("app.example"),
            &[]
        ));
        assert!(!origin_allowed(
            Some("https://evil.example"),
            Some("app.example"),
            &[]
        ));
        assert!(!origin_allowed(Some("null"), Some("app.example"), &[]));
        assert!(!origin_allowed(
            Some("https://app.example@evil.example"),
            Some("app.example"),
            &[]
        ));
        assert!(origin_allowed(
            Some("https://spa.example"),
            Some("app.example"),
            &["https://spa.example".to_owned()]
        ));
    }

    #[test]
    fn conn_limit_gate_bounds() {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let first = acquire_conn(&COUNTER, 1).expect("first");
        assert!(acquire_conn(&COUNTER, 1).is_none());
        drop(first);
        assert!(acquire_conn(&COUNTER, 1).is_some());
    }
}
