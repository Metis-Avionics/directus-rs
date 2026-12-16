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
//!   executor. Unbound = typed loud rejection (the flows-engine adapter
//!   is the W3 seam; like [`RequestTransport`], the engine ships no
//!   executor of its own).
//! * [`HostRuntime`] — one `JsRuntime` carrying its [`SandboxScope`] +
//!   [`ResourceCaps`] + [`CapabilitySet`] + bridge/transport slots in
//!   OpState; the module loader enforces the vendor-only policy.
//!
//! The event bridge's JS-dispatch loop (filters IN, actions OUT) remains
//! the W3 seam: [`crate::event::FilterChannel`] is engine-independent pure
//! logic (W1-tested); the engine glue here owns no event loop this wave.
//!
//! `sleep` rides tokio time (fork parity: node timers-promises); `request`
//! rides the injected [`RequestTransport`] (fork parity: the shared axios
//! instance) — no transport bound = typed loud rejection, the v1 engine
//! does not ship an HTTP client of its own.

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use deno_core::error::CoreError;
use deno_core::url::Url;
use deno_core::{
    JsRuntime, ModuleLoadOptions, ModuleLoadReferrer, ModuleLoadResponse, ModuleLoader,
    ModuleResolveResponse, ModuleSource, ModuleSourceCode, ModuleType, OpState, ResolutionKind,
    RuntimeOptions, op2,
};
use deno_error::JsErrorBox;
use tokio::time::Duration;

use crate::bridge::{
    ApprovedBridgeCall, BridgeError, BridgeRequest, OPS_MODULE_SPECIFIER, OpsBridge,
};
use crate::capability::CapabilitySet;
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

/// The ops:bridge execution seam — the host-gated, ENGINE-side hand-off.
/// The PURE gate ([`crate::bridge::OpsBridge`]) lives in `bridge.rs`
/// (compiles always); what lives here is the async execution across into
/// the flows engine's registry: the approved call executes against a bound
/// executor; NONE bound = typed loud rejection (the flows adapter is the
/// W3 seam — like [`RequestTransport`], the engine ships no executor of
/// its own). `#[async_trait(?Send)]`: the futures are local (V8 world).
#[async_trait::async_trait(?Send)]
pub trait BridgeExecutor: fmt::Debug {
    /// Execute one approved bridge call.
    ///
    /// # Errors
    /// A loud reason string on engine-side failure (the pure gate has
    /// already run; this is execution only).
    async fn execute_bridge(&self, call: ApprovedBridgeCall) -> Result<serde_json::Value, String>;
}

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

    // The async hand-off.
    let executor = {
        let state = op_state.borrow();
        state
            .try_borrow::<BridgeSlot>()
            .and_then(|slot| slot.executor.as_ref().map(Arc::clone))
            .ok_or_else(|| {
                JsErrorBox::new(
                    "Error",
                    "no ops:bridge executor bound in this host (v1 seam — the flows adapter lands with W3)",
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

deno_core::extension!(
    directus_api_sandbox,
    ops = [op_sdk_log, op_sdk_sleep, op_sdk_request, op_bridge_call],
    docs = "The directus:api sandbox ops — log/sleep/request ONLY (the fork parity surface); plus op_bridge_call, which is NOT a directus:api export — it rides the directus:ops bridge module (W2) and re-asserts capability/allow-list/payload gates Rust-side."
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
/// nothing loads that is not a hash-pinned allow-list row). NOT Send by
/// construction (deno_core is `!Send`); callers own their tokio context
/// (the engine-loop wave owns that wiring — evaluate() is the boot seam).
pub struct HostRuntime {
    runtime: deno_core::JsRuntime,
    tables: Arc<LoaderTables>,
    cache: Arc<Mutex<ModuleCache>>,
    reader: Arc<dyn SourceReader>,
}

impl HostRuntime {
    /// Boot a runtime. State injection is a separate borrow AFTER creation;
    /// the ops re-assert scope AND capability at every call (fail-closed
    /// posture). `capabilities` = the deployment's capability set for the
    /// extension (deny-all when no policy rows exist — the W2 default);
    /// `bridge` = the optional ops:bridge executor (NONE = the loud
    /// unbound posture); `tables`/`reader` = the W3 loader isolation
    /// manifest (canonicalized tables + bounded byte source — NOTHING
    /// loads that the manifest does not pin, the entry included).
    ///
    /// # Errors
    /// `deno_core::CoreError` on V8 isolate initialization failure.
    pub fn new(
        scope: SandboxScope,
        caps: ResourceCaps,
        capabilities: CapabilitySet,
        transport: Option<Arc<dyn RequestTransport>>,
        bridge: Option<Arc<dyn BridgeExecutor>>,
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
            state.borrow_mut().put(TransportSlot { transport });
            state.borrow_mut().put(BridgeSlot { executor: bridge });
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
}
