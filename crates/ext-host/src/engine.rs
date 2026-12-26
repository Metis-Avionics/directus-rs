//! The deno_core-embedded engine glue — the `host` feature (DEFAULT OFF;
//! see CONTRACT.toml `\[engine\]` for the compile-weight decision record).
//!
//! What lives here (and only here):
//! * `VendorModuleLoader` (private) — the module loader whose resolve hook rides the
//!   vendor-only import policy ([`crate::policy`]): `directus:api` resolves
//!   to the parity module, relative specifiers join the vendored source map,
//!   npm/bare-node/others reject `TypeError`-class, with the typed policy
//!   error text carried. Dynamic imports ride `ResolutionKind::DynamicImport`
//!   — same policy, no separate lane (fail closed is uniform). W2 adds the
//!   `directus:ops` bridge module: imported ONLY through a granted
//!   `ops:bridge` capability ([`crate::capability::Capability::OpsBridge`],
//!   allow-state); every other `directus:*` namespace stays rejected.
//!   W3 (loader isolation): relative specifiers resolve to manifest KEYS
//!   ([`crate::loader::import_key`] — referrer-relative join, re-validated
//!   fail-closed) and LOADING serves ONLY manifest-pinned sources
//!   ([`crate::loader::LoaderTables::serve`]): the loader loads NOTHING by
//!   default; every byte is hash-verified against
//!   `ext-host.loader.v1` pins; the content-pinned [`crate::loader::ModuleCache`]
//!   re-asserts the pin per identity. A capability grant never loosens a
//!   loading decision (the two planes compose, never override).
//! * The parity ops (`op_sdk_log`, `op_sdk_sleep`, `op_sdk_request`) — the
//!   ONLY JS-reachable surface of `directus:api`. Every op RE-ASSERTS the
//!   sandbox scope Rust-side via [`crate::parity::ParityApi`] (the fail-
//!   closed boundary: the JS module cannot bypass it by skipping the
//!   wrapper — the ops are the authority). W2 adds the capability layer
//!   ABOVE the fork-parity scope: policy denials FIRST ([`CapabilitySet`]),
//!   fork-parity scope SECOND, policy refinement rows THIRD, transport
//!   LAST — the deployment gate never leaks SDK internals and the SDK
//!   scope messages stay byte-exact whenever the deployment permitted the
//!   fetch. `sleep` gates on `time`; `request` gates on `network:fetch`;
//!   `log` carries no capability (the fork's least-privileged surface,
//!   capability-free by parity).
//! * [`BridgeExecutor`] + `op_bridge_call` (W2) — the ops:bridge seam:
//!   the PURE gate ([`crate::bridge::OpsBridge::approve`] — registry
//!   allow-list of exactly the 17 flows ops, grant + per-op rows, typed
//!   payloads) runs in the op, then the approved call hands to the bound
//!   executor. Unbound = typed loud rejection (the engine ships no
//!   executor of its own — like [`RequestTransport`]); W4 binds the
//!   production executor: [`crate::bound_executor::BoundBridgeExecutor`]
//!   over the real flows engine, with the W2 gates re-asserted at the
//!   engine boundary (the both-sides check).
//! * [`HostRuntime`] — one `JsRuntime` carrying its [`SandboxScope`] +
//!   [`ResourceCaps`] + [`CapabilitySet`] + bridge/transport/action slots
//!   in OpState; the module loader enforces the vendor-only policy.
//! * The event-bridge JS dispatch loop (W4): `directus:events`
//!   (`filter`/`action` — the fork's register shapes, TypeError texts
//!   byte-exact) registers handlers as v8 function handles; the loop
//!   ([`crate::event::FilterChannel`] contract over [`HostRuntime`]) invokes them IN
//!   REGISTRATION ORDER with the fork's emitters semantics (payload
//!   crossing the copy boundary as the only argument; `undefined` keeps,
//!   any return replaces; per-handler budget = the fork's
//!   `EXTENSIONS_SANDBOX_TIMEOUT`; the zero-listener fast path). Actions
//!   ride the durable lane (the injected [`ActionDispatcher`]
//!   slot — Q4=A): unbound = typed loud `LaneUnavailable`.
//!
//! PLANAR POSTURE (the W3 composition carries over): the dispatch loop is
//! capability-PLANE INDEPENDENT — a deny/ask/absent grant never changes a
//! dispatch; capabilities govern the HANDLER's own crosses (any
//! `directus:ops` call from inside a handler rides the W2 bridge gates per
//! call — the both-sides capability check). The LOADER plane bounds
//! registration by construction: only a manifest-admitted module ever
//! evaluates, so only an admitted module can ever register.
//!
//! `sleep` rides tokio time (fork parity: node timers-promises); `request`
//! rides the injected [`RequestTransport`] (fork parity: the shared axios
//! instance) — no transport bound = typed loud rejection, the v1 engine
//! does not ship an HTTP client of its own.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use deno_core::error::CoreError;
use deno_core::url::Url;
use deno_core::v8;
use deno_core::{
    JsRuntime, ModuleLoadOptions, ModuleLoadReferrer, ModuleLoadResponse, ModuleLoader,
    ModuleResolveResponse, ModuleSource, ModuleSourceCode, ModuleType, OpState, ResolutionKind,
    RuntimeOptions, op2,
};
use deno_error::JsErrorBox;
use tokio::time::Duration;

use crate::bridge::{BridgeError, BridgeRequest, OPS_MODULE_SPECIFIER, OpsBridge};
use crate::capability::CapabilitySet;
use crate::event::{
    ActionDispatchError, ActionDispatcher, DedupeReceipt, DispatchBudget, FilterDispatchError,
    FilterDispatchErrorKind, HandlerId, HandlerKind, HandlerMap, HandlerReturn,
};
use crate::loader::{LoaderError, LoaderTables, ModuleCache, SourceReader, import_key};
use crate::parity::{ParityApi, ParityError, RequestTransport};
use crate::scope::{ResourceCaps, SandboxScope};

/// The vendored-source base for ext-host module URLs (`vendor://ext-host/`):
/// relative (vendored) specifiers join against this base / their referrer.
pub const VENDOR_BASE: &str = "vendor://ext-host/";

/// The parity module's SOURCE — served for the `directus:api` specifier.
/// Exactly `log`/`sleep`/`request` (the sdk.ts surface); all scope checks
/// live in the ops (Rust-side, fail closed).
const PARITY_MODULE_JS: &str = r#"
// <extensions-sdk> — directus:api parity module (sandbox surface parity).
// The fork: getSdk() exposes log/sleep/request; the ops are the ONLY route.
const ops = Deno.core.ops;

export function log(message) {
  ops.op_sdk_log(message);
}

export function sleep(milliseconds) {
  return ops.op_sdk_sleep(milliseconds);
}

export function request(url, options) {
  return ops.op_sdk_request(url, options);
}
"#;

/// The directus:ops bridge module's SOURCE — served for the
/// `directus:ops` specifier, imported ONLY through a granted ops:bridge
/// capability (the loader resolve gate); the module exposes exactly
/// `call(opId, options, data)`.
const OPS_MODULE_JS: &str = r#"
// <ops-bridge> — directus:ops (the ops:bridge seam, W2). Exactly one
// export; every gate re-asserts Rust-side in the op.
const ops = Deno.core.ops;

export function call(opId, options, data) {
  return ops.op_bridge_call({ op: opId, options, data });
}
"#;

/// The events module specifier — the directus:events registration surface
/// (W4): `filter(event, handler)` + `action(event, handler)`, the fork's
/// `register/filter.ts` + `register/action.ts` shapes. A HOST BUILT-IN
/// (inline source, outside the loader manifest by construction: the
/// specifier carries `:`, which the [`crate::loader::ModulePath`] grammar
/// makes unreachable as a manifest key). Registration carries NO
/// capability plane: the fork's register surface grants every loaded
/// module the listener registration, and the W3 composition rule holds —
/// capabilities govern EFFECTS (the handler's own crosses), never
/// registration or dispatch.
pub const EVENTS_MODULE_SPECIFIER: &str = "directus:events";

/// The directus:events module's SOURCE: exactly two exports; every gate
/// re-asserts Rust-side in the op (the ops are the authority).
const EVENTS_MODULE_JS: &str = r#"
// <events> — directus:events (the event-bridge registration surface, W4).
// The fork register shapes: register/filter.ts + register/action.ts
// (copy boundary: only the payload crosses; the meta/context stay
// Rust-side). The Rust op re-asserts the fork's exact TypeError texts.
const ops = Deno.core.ops;

export function filter(event, handler) {
  return ops.op_event_register("filter", event, handler);
}

export function action(event, handler) {
  return ops.op_event_register("action", event, handler);
}
"#;

/// The transport slot: the injected [`RequestTransport`] (v1 typed seam —
/// the engine ships no HTTP client; a bound transport is a policy decision).
#[derive(Clone)]
struct TransportSlot {
    transport: Option<Arc<dyn RequestTransport>>,
}

/// Read the scope clone out of the op state (fail-closed: a missing scope is
/// a boot bug surfaced loudly, never a permission default).
fn scope_of(state: &OpState) -> Result<SandboxScope, JsErrorBox> {
    state
        .try_borrow::<SandboxScope>()
        .cloned()
        .ok_or_else(|| JsErrorBox::new("Error", "sandbox scope missing from op state (boot bug)"))
}

fn transport_of(state: &OpState) -> Option<Arc<dyn RequestTransport>> {
    state
        .try_borrow::<TransportSlot>()
        .and_then(|slot| slot.transport.as_ref().map(Arc::clone))
}

/// The uniform parity-failure → JS-error mapping: argument faults ride
/// `TypeError` class, permission faults ride `Error`, both with the
/// fork-exact message text (the fork throws TypeError/Error from the
/// generators respectively).
fn parity_js_error(error: &ParityError) -> JsErrorBox {
    match error {
        ParityError::TypeError { message } => JsErrorBox::new("TypeError", message.clone()),
        ParityError::Permission { message } => JsErrorBox::new("Error", message.clone()),
    }
}

/// `sdk.log(message)` — sync; scope + argument gates ride [`ParityApi`].
#[op2]
fn op_sdk_log(
    op_state: Rc<RefCell<OpState>>,
    #[serde] message: serde_json::Value,
) -> Result<(), JsErrorBox> {
    let scope = scope_of(&op_state.borrow())?;
    let api = ParityApi::new(&scope);
    api.log(&message).map_err(|error| parity_js_error(&error))
}

/// `sdk.sleep(ms)` — async; tokio time behind this feature (fork parity:
/// node timers-promises). Negative/zero waits clamp weightless. The
/// capability layer gates FIRST (`time`), then the fork-parity scope.
#[op2]
async fn op_sdk_sleep(
    op_state: Rc<RefCell<OpState>>,
    #[serde] milliseconds: serde_json::Value,
) -> Result<(), JsErrorBox> {
    let instruction = {
        // The deployment policy gate (W2): `time` denied ⇒ the sleep
        // refuses before any fork-parity surface shows (loud, policy-
        // precise — the SDK scope semantics are never faked by policy).
        capabilities_of(&op_state.borrow())?
            .check(crate::capability::Capability::Time)
            .map_err(|refusal| JsErrorBox::new("Error", refusal.to_string()))?;
        let scope = scope_of(&op_state.borrow())?;
        let api = ParityApi::new(&scope);
        api.sleep_instruction(&milliseconds)
            .map_err(|error| parity_js_error(&error))?
    };
    tokio::time::sleep(Duration::from_millis(instruction.milliseconds)).await;
    Ok(())
}

/// `sdk.request(url, options?)` — async; scope + argument gates ride the
/// [`ParityApi`] (raw-URL scope checks), execution rides the injected
/// transport. No transport bound = typed loud rejection (the v1 posture).
/// Three-layer gate (W2 layering, fixed order): (1) the capability state
/// (`network:fetch` — deployment policy), (2) the fork-parity scope
/// (byte-exact), (3) the capability refinement rows (when the policy
/// carried fetch rows) — then the transport.
#[op2]
#[serde]
async fn op_sdk_request(
    op_state: Rc<RefCell<OpState>>,
    #[serde] url: serde_json::Value,
    #[serde] options: serde_json::Value,
) -> Result<serde_json::Value, JsErrorBox> {
    let capabilities = capabilities_of(&op_state.borrow())?;
    // (1) The capability state gate — LOUD policy denial before any SDK
    // surface is consulted (a policy refusal never becomes a fork-scope
    // error; the layers are distinct vocabularies).
    capabilities
        .check(crate::capability::Capability::NetworkFetch)
        .map_err(|refusal| JsErrorBox::new("Error", refusal.to_string()))?;
    let scope = scope_of(&op_state.borrow())?;
    let api = ParityApi::new(&scope);
    // (2) The fork-parity scope layer (W1, byte-exact messages).
    let scoped = api
        .request(&url, Some(&options))
        .map_err(|error| parity_js_error(&error))?;
    // (3) The capability refinement rows (deployment-side narrowing; a
    // grant without rows narrows nothing here — the W1 scope still spoke).
    capabilities
        .check_network_fetch(&scoped.url, scoped.method)
        .map_err(|refusal| JsErrorBox::new("Error", refusal.to_string()))?;
    let transport = transport_of(&op_state.borrow())
        .ok_or_else(|| JsErrorBox::new("Error", "no request transport bound in this host (v1 seam — directus:api.request stays unreachable)"))?;
    let outcome = transport.execute(&scoped).map_err(|error| {
        JsErrorBox::new(
            "Error",
            format!("{} (request to {})", error.reason, scoped.url),
        )
    })?;
    // Redirect re-assertion rides the SAME ParityApi check (transport duty,
    // documented on the trait): scope is re-checked per hop before follow.
    Ok(outcome.to_js())
}

/// The ops:bridge execution seam — the host-gated, ENGINE-side hand-off
/// trait now LIVES in the pure module ([`crate::bridge::BridgeExecutor`],
/// compiles always — the flows adapter is not a V8 build) and is
/// re-exported here for the W2 API path stability.
pub use crate::bridge::BridgeExecutor;

/// Read the capability set out of the op state (fail-closed: a missing set
/// is a boot bug surfaced loudly — policy denial of everything, never a
/// permissive default).
fn capabilities_of(state: &OpState) -> Result<CapabilitySet, JsErrorBox> {
    state
        .try_borrow::<CapabilitySet>()
        .cloned()
        .ok_or_else(|| JsErrorBox::new("Error", "capability set missing from op state (boot bug)"))
}

/// The bridge slot: the injected [`BridgeExecutor`] (v1 typed seam).
#[derive(Clone)]
struct BridgeSlot {
    executor: Option<Arc<dyn BridgeExecutor>>,
}

/// The event-dispatch state (W4): the registered handlers
/// ([`HandlerMap`] — the fork's dense numberGenerator ids) plus the JS
/// function handles the registration op captured (`Global::new` per
/// handler; the ONLY route a sandbox function crosses back into Rust).
/// Single-owner (the v1-thin concurrency shape, `loom_model.rs`): one
/// dispatcher owns the runtime that owns this state.
#[derive(Default)]
struct EventDispatchSlot {
    handlers: HandlerMap,
    functions: std::collections::BTreeMap<u32, v8::Global<v8::Function>>,
}

impl EventDispatchSlot {
    /// Register a handler; the fork's TypeError texts re-assert here
    /// (register/filter.ts + register/action.ts — 'Filter event has to be
    /// of type string' rides the `#[string]` arg marker of the op; the
    /// function check is this op's).
    fn register(&mut self, kind: HandlerKind, event: &str) -> HandlerId {
        self.handlers.register(event, kind)
    }

    /// Bind a JS function handle to a minted id (post-registration).
    fn bind_function(&mut self, id: HandlerId, function: v8::Global<v8::Function>) {
        self.functions.insert(id.index(), function);
    }

    /// The `(id, function)` pairs matching the event, registration order
    /// (exact tier, then wildcards) — the dispatch loop's walk.
    fn resolve_for_dispatch(
        &mut self,
        event: &str,
        kind: &HandlerKind,
    ) -> Vec<(HandlerId, v8::Global<v8::Function>)> {
        self.handlers
            .resolve(event, kind)
            .into_iter()
            .filter_map(|id| {
                self.functions
                    .get(&id.index())
                    .cloned()
                    .map(|function| (id, function))
            })
            .collect()
    }
}

/// The action slot: the injected durable [`ActionDispatcher`] (the
/// `flow.ext-action` sealed-envelope lane, Q4=A). NONE bound = typed loud
/// `LaneUnavailable` (the durable posture never swallows a dispatch).
#[derive(Clone, Default)]
struct ActionSlot {
    dispatcher: Option<Arc<dyn ActionDispatcher>>,
}

/// `directus:ops.call(opId, options, data)` — the ONLY surface of the
/// ops:bridge module; every gate re-asserts Rust-side (capability grant +
/// per-op rows + 17-op registry allow-list + typed payloads) before any
/// executor sees a byte.
#[op2]
#[serde]
async fn op_bridge_call(
    op_state: Rc<RefCell<OpState>>,
    #[serde] request: serde_json::Value,
) -> Result<serde_json::Value, JsErrorBox> {
    // Shape the call (fail closed on non-object/missing fields).
    let fields = request.as_object().ok_or_else(|| {
        JsErrorBox::new(
            "TypeError",
            "bridge call must be a JSON object {op, options, data}",
        )
    })?;
    let op = fields
        .get("op")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| JsErrorBox::new("TypeError", "bridge call \"op\" must be a string"))?;
    let options = fields
        .get("options")
        .cloned()
        .ok_or_else(|| JsErrorBox::new("TypeError", "bridge call \"options\" is required"))?;
    let data = fields
        .get("data")
        .cloned()
        .ok_or_else(|| JsErrorBox::new("TypeError", "bridge call \"data\" is required"))?;

    // The pure gate: registry allow-list (exactly the 17 the flows engine
    // exposes) → capability grant + per-op rows → typed payloads.
    let capabilities = capabilities_of(&op_state.borrow())?;
    let approved = OpsBridge::new(capabilities)
        .approve(BridgeRequest {
            op,
            options: &options,
            data: &data,
        })
        .map_err(|error| bridge_js_error(&error))?;

    // The async hand-off. Unbound stays a typed loud rejection — but the
    // message now names the W4 binding (the flows adapter is production).
    let executor = {
        let state = op_state.borrow();
        state
            .try_borrow::<BridgeSlot>()
            .and_then(|slot| slot.executor.as_ref().map(Arc::clone))
            .ok_or_else(|| {
                JsErrorBox::new(
                    "Error",
                    "no ops:bridge executor bound in this host (the flows-engine adapter is the W4 binding — crate::bound_executor::BoundBridgeExecutor)",
                )
            })?
    };
    let call_outcome = executor.execute_bridge(approved).await;
    call_outcome.map_err(|reason| {
        JsErrorBox::new("Error", format!("ops:bridge execution failed: {reason}"))
    })
}

/// Uniform bridge-failure → JS-error mapping: shape faults ride
/// `TypeError`, authority refusals ride `Error` (loud, message-precise).
fn bridge_js_error(error: &BridgeError) -> JsErrorBox {
    match error {
        BridgeError::UnknownOp { .. } | BridgeError::PayloadInvalid { .. } => {
            JsErrorBox::new("TypeError", error.to_string())
        }
        BridgeError::NotGranted { .. } => JsErrorBox::new("Error", error.to_string()),
    }
}

/// `directus:events.filter(event, handler)` /
/// `directus:events.action(event, handler)` — the ONLY surface of the
/// events module (W4). The fork's register shapes re-assert Rust-side
/// (register/filter.ts + register/action.ts): the event must be a string
/// ('Filter event has to be of type string' / the action noun, byte-exact
/// `TypeError`s) and the handler must be a function ('Filter handler has
/// to be of type function' / the action noun). The minted dense id
/// returns to JS — the fork's numberGenerator() handle protocol. NO
/// capability plane: every loader-admitted module may register listeners
/// (the fork's register surface); capabilities govern the handler's own
/// crosses, never registration (W3's composition carries over).
#[op2(fast)]
fn op_event_register(
    op_state: Rc<RefCell<OpState>>,
    scope: &mut v8::PinScope,
    #[string] kind: &str,
    event: v8::Local<v8::Value>,
    handler: v8::Local<v8::Value>,
) -> Result<u32, JsErrorBox> {
    let (handler_kind, fork_noun, fork_text) = match kind {
        "filter" => (
            HandlerKind::Filter,
            "Filter",
            "Filter handler has to be of type function",
        ),
        "action" => (
            HandlerKind::Action,
            "Action",
            "Action handler has to be of type function",
        ),
        other => {
            return Err(JsErrorBox::new(
                "TypeError",
                format!(
                    "unknown event-handler kind {other:?}: filter/action are the registered kinds"
                ),
            ));
        }
    };
    // The EVENT typecheck: the fork's byte-exact TypeError text.
    if !event.is_string() {
        let _ = fork_noun;
        return Err(JsErrorBox::new(
            "TypeError",
            format!("{fork_noun} event has to be of type string"),
        ));
    }
    let event = event.to_rust_string_lossy(scope);
    // The HANDLER typecheck: the other byte-exact TypeError text.
    if !handler.is_function() {
        return Err(JsErrorBox::new("TypeError", fork_text));
    }
    let handler = handler.cast::<v8::Function>();
    let handler_global = v8::Global::new(scope, handler);
    let mut state = op_state.borrow_mut();
    let slot = state.try_borrow_mut::<EventDispatchSlot>().ok_or_else(|| {
        JsErrorBox::new(
            "Error",
            "event dispatch state missing from op state (boot bug)",
        )
    })?;
    let id = slot.register(handler_kind, &event);
    slot.bind_function(id, handler_global);
    Ok(id.index())
}

/// Map a serialized JS outcome to the fork's payload-replacement return
/// contract: `undefined` keeps the payload, anything else replaces it.
fn handler_return<'s, 'i>(
    scope: &mut v8::PinScope<'s, 'i>,
    returned: &v8::Global<v8::Value>,
) -> Result<HandlerReturn, String> {
    let local = v8::Local::new(scope, returned);
    if local.is_undefined() {
        return Ok(HandlerReturn::KeepPayload);
    }
    serde_v8_to_json(scope, local)
        .map(HandlerReturn::Replace)
        .map_err(|reason| format!("the handler result is not a serializable value: {reason}"))
}

/// The uniform serde_v8 bridge (JS→JSON for the copy boundary).
fn serde_v8_to_json<'s, 'i>(
    scope: &mut v8::PinScope<'s, 'i>,
    value: v8::Local<'s, v8::Value>,
) -> Result<serde_json::Value, String> {
    deno_core::serde_v8::from_v8::<serde_json::Value>(scope, value)
        .map_err(|error| error.to_string())
}

/// The uniform serde_v8 bridge (JSON→JS for the copy boundary; the
/// Global escapes the scope — V8 globals live on the isolate, not the
/// scope borrow).
fn json_to_global<'s, 'i>(
    scope: &mut v8::PinScope<'s, 'i>,
    value: &serde_json::Value,
) -> Result<v8::Global<v8::Value>, String> {
    let local = deno_core::serde_v8::to_v8(scope, value).map_err(|error| error.to_string())?;
    Ok(v8::Global::new(scope, local))
}

deno_core::extension!(
    directus_api_sandbox,
    ops = [
        op_sdk_log,
        op_sdk_sleep,
        op_sdk_request,
        op_bridge_call,
        op_event_register
    ],
    docs = "The directus:api sandbox ops — log/sleep/request ONLY (the fork parity surface); plus op_bridge_call, which is NOT a directus:api export — it rides the directus:ops bridge module (W2) and re-asserts capability/allow-list/payload gates Rust-side; plus op_event_register, which rides the directus:events module (W4) and re-asserts the fork's register TypeError texts."
);

/// The vendor-only module loader — the import trust boundary. Every resolve
/// is a `crate::policy::resolve` classification; every load is exact-source
/// (parity module inline, vendored through the manifest tables). W2:
/// `directus:ops` resolves ONLY on a granted `ops:bridge` capability (allow
/// state; ask is not a deterministic grant for module resolution) — a
/// capability-carrying namespace gate ABOVE the pure vendor-only policy.
/// W3 (loader isolation): vendored resolutions are manifest KEYS
/// ([`crate::loader::import_key`]) that MUST be allow-listed (default-deny:
/// `LoaderError::NotAllowListed` refuses the resolution itself), and loads
/// serve ONLY hash-verified manifest pins through
/// [`LoaderTables::serve`]/[`ModuleCache`] with the injected
/// [`SourceReader`] (bounded reads, typed loud failures).
struct VendorModuleLoader {
    capabilities: Arc<CapabilitySet>,
    tables: Arc<LoaderTables>,
    cache: Arc<Mutex<ModuleCache>>,
    reader: Arc<dyn SourceReader>,
}

impl VendorModuleLoader {
    /// The vendored key an import resolves to — the referrer-relative join
    /// with the allow-list assertion. Fail closed: unlisted keys refuse at
    /// the resolve trust boundary, with the typed not-allow-listed text.
    fn vendor_key(&self, referrer: &str, specifier: &str) -> Result<String, LoaderError> {
        let referrer_key = referrer.strip_prefix(VENDOR_BASE).unwrap_or(referrer);
        let key = import_key(referrer_key, specifier)?;
        if self.tables.lookup(&key).is_none() {
            return Err(LoaderError::NotAllowListed {
                specifier: key.clone(),
                referrer: referrer_key.to_string(),
            });
        }
        Ok(key)
    }

    /// The allow-list assertion for a KNOWN in-namespace key (the default
    /// deny: only manifest rows resolve, entries included).
    fn vendor_key_by_name(&self, key: &str) -> Result<Url, LoaderError> {
        if self.tables.lookup(key).is_none() {
            return Err(LoaderError::NotAllowListed {
                specifier: key.to_string(),
                referrer: key.to_string(),
            });
        }
        Self::key_url(key)
    }

    /// The loading seam: parity + ops modules inline (the host's own
    /// built-ins — outside the manifest by construction: their specifiers
    /// carry `:`, which the [`crate::loader::ModulePath`] grammar makes
    /// unreachable as a manifest key), vendored manifest modules through
    /// the tables/cache pipeline (bounded read, size+hash pins, cache).
    fn source_for(&self, specifier: &Url) -> Result<String, LoaderError> {
        if specifier.as_str() == crate::parity::MODULE_SPECIFIER {
            return Ok(PARITY_MODULE_JS.to_string());
        }
        if specifier.as_str() == OPS_MODULE_SPECIFIER {
            return Ok(OPS_MODULE_JS.to_string());
        }
        if specifier.as_str() == EVENTS_MODULE_SPECIFIER {
            return Ok(EVENTS_MODULE_JS.to_string());
        }
        if specifier.scheme() == "vendor" {
            let key = specifier
                .as_str()
                .strip_prefix(VENDOR_BASE)
                .ok_or_else(|| LoaderError::ProtocolRefused {
                    specifier: specifier.as_str().to_string(),
                    detail: "the vendor URL is outside the host namespace".to_string(),
                })?;
            return self
                .tables
                .serve(&self.cache, key, self.reader.as_ref())
                .map(|verified| verified.source);
        }
        Err(LoaderError::ProtocolRefused {
            specifier: specifier.as_str().to_string(),
            detail: "the loader serves only host built-ins (directus:*) and manifest-pinned \
                     vendor modules (no remote protocol exists)"
                .to_string(),
        })
    }

    /// Map a manifest key to its vendor URL (URL-roundtrip-stable: the
    /// [`crate::loader::ModulePath`] grammar refuses every byte the URL
    /// parser would re-encode, so `parse(as_str())` is byte-identical).
    fn key_url(key: &str) -> Result<Url, LoaderError> {
        Url::parse(&format!("{VENDOR_BASE}{key}")).map_err(|error| LoaderError::PathEscape {
            path: key.to_string(),
            detail: format!("the manifest key does not join a vendor URL: {error}"),
        })
    }

    /// Map the parity resolution to its `url::Url` (the module map's space:
    /// the W3 resolve destructures Relative itself — the parity module is
    /// the only resolution that reaches here).
    fn parity_url() -> Result<Url, JsErrorBox> {
        Url::parse(crate::parity::MODULE_SPECIFIER).map_err(|error| {
            JsErrorBox::new(
                "Error",
                format!("the fixed parity specifier unparseable: {error}"),
            )
        })
    }
}

impl ModuleLoader for VendorModuleLoader {
    /// The resolve hook — THE import trust boundary (`policy.resolve`).
    /// W2: the ops bridge namespace is the one extension to the pure
    /// vendor-only policy, and it is itself capability-gated (an
    /// `ops:bridge` GRANT — ask is refused here: module resolution must be
    /// deterministic, never prompt-inducing).
    /// W3: relative specifiers resolve to manifest keys and the loader
    /// default-deny applies (nothing not allow-listed resolves at all).
    fn resolve(
        &self,
        specifier: &str,
        referrer: &str,
        kind: ResolutionKind,
    ) -> ModuleResolveResponse {
        let _ = kind;
        // Dynamic imports ride the SAME vendor-only decision — there is no
        // permissive lane to fall into. The MAIN-module boot re-resolves a
        // full vendor URL (referrer `.`): identity pass-through (the key is
        // still allow-list-checked — the default-deny applies to entries).
        if let Some(key) = specifier.strip_prefix(VENDOR_BASE) {
            match self.vendor_key_by_name(key) {
                Ok(url) => return Ok(url),
                Err(loader_error) => {
                    return Err(JsErrorBox::new("Error", loader_error.to_string()));
                }
            }
        }
        if specifier == OPS_MODULE_SPECIFIER {
            if self
                .capabilities
                .is_allow(crate::capability::Capability::OpsBridge)
            {
                return Url::parse(OPS_MODULE_SPECIFIER).map_err(|error| {
                    JsErrorBox::new(
                        "Error",
                        format!("the fixed ops-bridge specifier unparseable: {error}"),
                    )
                });
            }
            return Err(JsErrorBox::new(
                "Error",
                format!(
                    "importing '{OPS_MODULE_SPECIFIER}' requires an ops:bridge grant: the capability is not granted (allowed) for this extension"
                ),
            ));
        }
        if specifier == EVENTS_MODULE_SPECIFIER {
            // The events module resolves CAPABILITY-FREE (W4): the fork's
            // register surface grants every loaded module listener
            // registration — capabilities govern the handler's own
            // crosses, never registration/dispatch (the W3 composition
            // rule carries over: one plane never overrides the other).
            // The LOADER plane still bounds the module that imports it:
            // only a manifest-admitted module ever evaluates, so only an
            // admitted module can ever register.
            return Url::parse(EVENTS_MODULE_SPECIFIER).map_err(|error| {
                JsErrorBox::new(
                    "Error",
                    format!("the fixed events specifier unparseable: {error}"),
                )
            });
        }
        match crate::policy::resolve(specifier, referrer) {
            Ok(crate::policy::Resolution::ParityModule) => Self::parity_url(),
            Ok(crate::policy::Resolution::Relative { specifier }) => self
                .vendor_key(referrer, &specifier)
                .and_then(|key| self.vendor_key_by_name(&key))
                .map_err(|loader| JsErrorBox::new("Error", loader.to_string())),
            Err(policy) => Err(JsErrorBox::new(
                "Error",
                format!(
                    "imports other than '{}/relative vendored paths' are prohibited: {policy}",
                    crate::parity::MODULE_SPECIFIER
                ),
            )),
        }
    }

    /// Exact-source loads only: parity + ops modules inline (host-owned
    /// built-ins), vendored manifest modules through the tables/cache (the
    /// loader isolation pipeline: bounded read → size+hash pins → cache).
    fn load(
        &self,
        module_specifier: &deno_core::ModuleSpecifier,
        _maybe_referrer: Option<&ModuleLoadReferrer>,
        _options: ModuleLoadOptions,
    ) -> ModuleLoadResponse {
        let response = self
            .source_for(module_specifier)
            .map_err(|loader| JsErrorBox::new("Error", loader.to_string()))
            .map(|code| {
                ModuleSource::new(
                    ModuleType::JavaScript,
                    ModuleSourceCode::String(code.into()),
                    module_specifier,
                    None,
                )
            });
        ModuleLoadResponse::Sync(response)
    }
}

/// Engine boot/runtime errors — typed surface for the engine loop wave.
#[derive(Debug, thiserror::Error)]
pub enum HostError {
    /// A core-runtime failure surfaced as-is (never swallowed).
    #[error("extension-host core failure: {0}")]
    Core(#[from] CoreError),
    /// The caller-supplied entrypoint name failed vendor URL grammar.
    #[error("extension entrypoint name {name:?} does not parse as a vendor URL: {reason}")]
    InvalidName {
        /// The name the caller supplied.
        name: String,
        /// What failed in the vendor URL grammar.
        reason: String,
    },
    /// A loader-isolation refusal while serving the entry or a pinned.
    /// import (default-deny, protocol, size, hash — the typed W3 classes).
    #[error("extension module load refused: {0}")]
    Loader(#[from] LoaderError),
}

/// One extension-host runtime: a `JsRuntime` whose OpState carries the
/// sandbox scope, resource caps and the transport slot; the module loader
/// enforces the vendor-only policy AND the loader isolation manifest (W3:
/// nothing loads that is not a hash-pinned allow-list row). W4 adds the
/// event-bridge machinery: the event-dispatch state (the JS handler
/// handles + the [`HandlerMap`]) and the durable action slot. NOT Send by
/// construction (deno_core is `!Send`); callers own their tokio context
/// (the engine-loop wave owns that wiring — evaluate() is the boot seam).
pub struct HostRuntime {
    runtime: deno_core::JsRuntime,
    tables: Arc<LoaderTables>,
    cache: Arc<Mutex<ModuleCache>>,
    reader: Arc<dyn SourceReader>,
}

/// The injected cross-plane seams (W4 slot group): what the runtime
/// EXECUTES with, each NONE-bound = its typed loud refusal at call time.
///
/// * `transport` — the [`RequestTransport`] the parity `sdk.request` op
///   runs on (fork parity: the shared axios instance);
/// * `bridge` — the [`BridgeExecutor`] the ops:bridge calls execute on
///   (the W4 production binding: [`crate::bound_executor::BoundBridgeExecutor`]
///   over the real flows engine);
/// * `actions` — the durable [`ActionDispatcher`] the action lane submits
///   through (Q4=A sealed envelopes over `flow.ext-action`).
#[derive(Default)]
pub struct HostBindings {
    /// The `sdk.request` transport (NONE = the loud unbound posture).
    pub transport: Option<Arc<dyn RequestTransport>>,
    /// The ops:bridge executor (NONE = the loud unbound posture).
    pub bridge: Option<Arc<dyn BridgeExecutor>>,
    /// The durable action lane (NONE = typed loud `LaneUnavailable`).
    pub actions: Option<Arc<dyn ActionDispatcher>>,
}

impl HostBindings {
    /// The all-unbound posture (every seam refuses loud at call time).
    pub fn unbound() -> Self {
        Self::default()
    }
}

impl HostRuntime {
    /// Boot a runtime. State injection is a separate borrow AFTER creation;
    /// the ops re-assert scope AND capability at every call (fail-closed
    /// posture). `capabilities` = the deployment's capability set for the
    /// extension (deny-all when no policy rows exist — the W2 default);
    /// `bindings` = the three injected cross-plane seams (typed slot
    /// group): `transport` (the request runner — NONE = the loud unbound
    /// posture), `bridge` (the ops:bridge executor — the W4 production
    /// binding is [`crate::bound_executor::BoundBridgeExecutor`]) and
    /// `actions` (the durable Q4=A lane — NONE = typed loud
    /// `LaneUnavailable`); `tables`/`reader` = the W3 loader isolation
    /// manifest (canonicalized tables + bounded byte source — NOTHING
    /// loads that the manifest does not pin, the entry included).
    ///
    /// # Errors
    /// `deno_core::CoreError` on V8 isolate initialization failure.
    pub fn new(
        scope: SandboxScope,
        caps: ResourceCaps,
        capabilities: CapabilitySet,
        bindings: HostBindings,
        tables: Arc<LoaderTables>,
        reader: Arc<dyn SourceReader>,
    ) -> Result<Self, CoreError> {
        let cache = Arc::new(Mutex::new(ModuleCache::new(tables.cache_budgets())));
        let runtime = JsRuntime::new(RuntimeOptions {
            module_loader: Some(Rc::new(VendorModuleLoader {
                capabilities: Arc::new(capabilities.clone()),
                tables: tables.clone(),
                cache: cache.clone(),
                reader: reader.clone(),
            })),
            extensions: vec![directus_api_sandbox::init()],
            ..Default::default()
        });
        {
            let state = runtime.op_state();
            state.borrow_mut().put(scope);
            state.borrow_mut().put(caps);
            state.borrow_mut().put(capabilities);
            state.borrow_mut().put(TransportSlot {
                transport: bindings.transport,
            });
            state.borrow_mut().put(BridgeSlot {
                executor: bindings.bridge,
            });
            state.borrow_mut().put(ActionSlot {
                dispatcher: bindings.actions,
            });
            state.borrow_mut().put(EventDispatchSlot::default());
        }
        Ok(Self {
            runtime,
            tables,
            cache,
            reader,
        })
    }

    /// The vendor URL for a named entrypoint (typed grammar failures).
    pub fn vendor_url(name: &str) -> Result<Url, HostError> {
        Url::parse(&format!("{VENDOR_BASE}{name}")).map_err(|error| HostError::InvalidName {
            name: name.to_string(),
            reason: error.to_string(),
        })
    }

    /// Load + evaluate a manifest allow-listed entrypoint: the entry
    /// source comes FROM the loader itself (hash/size-verified against its
    /// manifest pin — the W3 posture: nothing loads that is not pinned);
    /// its imports re-resolve through the vendor-only policy + the
    /// manifest allow-list.
    ///
    /// # Errors
    /// [`HostError`] — loader refusals (not-allow-listed/protocol/size/
    /// hash), vendor URL grammar, and core-load/eval failures.
    pub async fn evaluate_entrypoint(&mut self, name: &str) -> Result<(), HostError> {
        let verified = self.tables.serve(&self.cache, name, self.reader.as_ref())?;
        let url = Self::vendor_url(name)?;
        let module_id = self
            .runtime
            .load_main_es_module_from_code(&url, verified.source)
            .await?;
        let evaluation = self.runtime.mod_evaluate(module_id);
        self.runtime.run_event_loop(Default::default()).await?;
        evaluation.await?;
        Ok(())
    }

    /// Read-only scope presence check (the fail-closed tripwire for tests).
    pub fn scope_is_loaded(&self) -> bool {
        self.runtime.op_state().borrow().has::<SandboxScope>()
    }

    /// Read-only capability-set presence check (the W2 tripwire — a boot
    /// without a policy view is a boot bug: deny-all is injected loudly).
    pub fn capabilities_are_loaded(&self) -> bool {
        self.runtime.op_state().borrow().has::<CapabilitySet>()
    }

    /// Read-only loader tripwire: the cache's live (entries, bytes) counts
    /// — the W3 isolation surface is observable (nothing hidden).
    pub fn loader_cache_stats(&self) -> (u64, u64) {
        self.cache
            .lock()
            .map(|cache| cache.stats())
            .unwrap_or((0, 0))
    }

    /// Read-only event tripwire: the registered handler count (the W4
    /// registration surface is observable — loud, nothing hidden).
    pub fn registered_handlers(&self) -> usize {
        self.runtime
            .op_state()
            .borrow()
            .try_borrow::<EventDispatchSlot>()
            .map(|slot| slot.handlers.len())
            .unwrap_or(0)
    }

    /// One registered handler invocation — the fork's `callReference`
    /// shape (call-reference.ts: the per-handler budget wraps the
    /// invocation; only the payload crosses the copy boundary; the result
    /// rides `undefined`-keep / value-replace). A promise return resolves
    /// through the event loop; the WHOLE invocation rides the single
    /// deadline (the fork's `timeout: EXTENSIONS_SANDBOX_TIMEOUT`).
    async fn invoke_handler(
        &mut self,
        _handler: HandlerId,
        function: &v8::Global<v8::Function>,
        payload: serde_json::Value,
        budget: DispatchBudget,
    ) -> Result<HandlerReturn, FilterDispatchErrorKind> {
        let deadline =
            tokio::time::Instant::now() + Duration::from_millis(budget.per_handler_timeout_ms);
        // (a) The payload crosses the copy boundary (serialize → Global).
        let payload_global = {
            deno_core::scope!(scope, self.runtime);
            json_to_global(scope, &payload).map_err(|_| FilterDispatchErrorKind::HostUnavailable)?
        };
        // (b) The invocation under the deadline. The call future is
        // PROMISE-AWARE (deno_core: "the future will resolve only once
        // the event loop resolves the underlying promise") and
        // self-contained — the loop-drive companion wraps it: the fork's
        // `await listener(...)` with the `EXTENSIONS_SANDBOX_TIMEOUT`
        // budget. A never-settling promise rides the loop until the
        // deadline (the loop itself resolves when nothing is pending —
        // that dangling-promise class then surfaces AS the timeout, the
        // fork's sandbox-kill posture).
        let call_fut = self.runtime.call_with_args(function, &[payload_global]);
        let returned = match tokio::time::timeout_at(
            deadline,
            self.runtime
                .with_event_loop_promise(call_fut, Default::default()),
        )
        .await
        {
            Err(_elapsed) => return Err(FilterDispatchErrorKind::HandlerTimeout),
            // The loop resolved while a promise sat pending: the fork's
            // sandboxed call rides to its `timeout:` deadline anyway.
            Ok(Err(core)) if core.to_string().contains("still pending") => {
                tokio::time::sleep_until(deadline).await;
                return Err(FilterDispatchErrorKind::HandlerTimeout);
            }
            Ok(Err(_core)) => return Err(FilterDispatchErrorKind::HandlerErrored),
            Ok(Ok(returned)) => returned,
        };
        // (c) Serialize out — `undefined` keeps, everything else replaces
        // (the fork's emitter.ts:42-45 return contract). The call future
        // settled with the promise's RESOLVED value (promise returns ride
        // to settlement inside the loop-drive), so the global is the
        // plain return value here.
        deno_core::scope!(scope, self.runtime);
        handler_return(scope, &returned).map_err(|_| FilterDispatchErrorKind::HandlerErrored)
    }

    /// Read the dispatch state's matching `(id, function)` pairs out of
    /// the op state (fail-closed: a missing slot is a boot bug surfaced
    /// loudly as `HostUnavailable`).
    fn resolve_dispatch_targets(
        &mut self,
        event: &str,
        kind: &HandlerKind,
    ) -> Result<Vec<(HandlerId, v8::Global<v8::Function>)>, FilterDispatchErrorKind> {
        let state = self.runtime.op_state();
        let mut state = state.borrow_mut();
        let Some(slot) = state.try_borrow_mut::<EventDispatchSlot>() else {
            tracing::error!("event dispatch state missing from op state (boot bug)");
            return Err(FilterDispatchErrorKind::HostUnavailable);
        };
        Ok(slot.resolve_for_dispatch(event, kind))
    }

    /// The engine-hosted dispatch loop (W4): the W1 `FilterChannel`
    /// CONTRACT ([`crate::event::FilterChannel`] — engine-independent pure
    /// logic, W1-tested) executed for real against the JS handlers. The
    /// loop is ASYNC (the handlers are JS promises — the fork's
    /// `await listener(...)` chain); the contract's semantics carry
    /// exactly: every matching handler invokes IN REGISTRATION ORDER
    /// against the CURRENT payload; `undefined` keeps, any other return
    /// replaces the payload for the rest of the chain and is the final
    /// result; the first failing handler aborts the chain with the typed
    /// error; zero matching handlers is the zero-cost skip.
    /// CAPABILITY-PLANE INDEPENDENT by construction (W3 composition
    /// carries over): a deny row never changes a dispatch — capabilities
    /// govern the HANDLER's own crosses (its `directus:ops` calls ride
    /// the W2 bridge gates per call).
    ///
    /// # Errors
    /// [`FilterDispatchError`] — the typed, loud dispatch failure
    /// (timeout / handler error / host unavailable), naming the handler.
    pub async fn dispatch_filter(
        &mut self,
        event: &str,
        payload: serde_json::Value,
        budget: DispatchBudget,
    ) -> Result<serde_json::Value, FilterDispatchError> {
        let targets = self
            .resolve_dispatch_targets(event, &HandlerKind::Filter)
            .map_err(|kind| FilterDispatchError {
                event: event.to_string(),
                handler: None,
                kind,
            })?;
        if targets.is_empty() {
            // The fork's zero-cost fast path (emitter listenerCount == 0).
            return Ok(payload);
        }
        let mut current = payload;
        for (id, function) in targets {
            match self
                .invoke_handler(id, &function, current.clone(), budget)
                .await
            {
                Ok(HandlerReturn::KeepPayload) => {}
                Ok(HandlerReturn::Replace(value)) => current = value,
                Err(kind) => {
                    return Err(FilterDispatchError {
                        event: event.to_string(),
                        handler: Some(id),
                        kind,
                    });
                }
            }
        }
        Ok(current)
    }

    /// Durable action dispatch (W4): the fork's `emitAction` is
    /// fire-and-forget; the doctrine (Q4=A) upgrades it to an
    /// at-least-once sealed-envelope submission over the injected
    /// [`ActionDispatcher`] — unbound = typed loud `LaneUnavailable`,
    /// the durable posture never swallows a dispatch.
    ///
    /// # Errors
    /// [`ActionDispatchError`] — the typed durable-lane failures.
    pub fn dispatch_action(
        &self,
        event: &str,
        payload: &serde_json::Value,
        created_unix_seconds: u64,
    ) -> Result<DedupeReceipt, ActionDispatchError> {
        let state = self.runtime.op_state();
        let state = state.borrow();
        let Some(slot) = state.try_borrow::<ActionSlot>() else {
            // A missing action slot is a boot bug surfaced AS the loud
            // unavailable posture (never swallowed, never a fake receipt).
            return Err(ActionDispatchError::LaneUnavailable {
                event: event.to_string(),
            });
        };
        let Some(dispatcher) = slot.dispatcher.as_ref() else {
            return Err(ActionDispatchError::LaneUnavailable {
                event: event.to_string(),
            });
        };
        dispatcher.dispatch_action(event, payload, created_unix_seconds)
    }
}
