//! The deno_core-embedded engine glue — the `host` feature (DEFAULT OFF;
//! see CONTRACT.toml `\[engine\]` for the compile-weight decision record).
//!
//! What lives here (and only here):
//! * `VendorModuleLoader` (private) — the module loader whose resolve hook rides the
//!   vendor-only import policy ([`crate::policy`]): `directus:api` resolves
//!   to the parity module, relative specifiers join the vendored source map,
//!   npm/bare-node/others reject `TypeError`-class, with the typed policy
//!   error text carried. Dynamic imports ride `ResolutionKind::DynamicImport`
//!   — same policy, no separate lane (fail closed is uniform).
//! * The parity ops (`op_sdk_log`, `op_sdk_sleep`, `op_sdk_request`) — the
//!   ONLY JS-reachable surface. Every op RE-ASSERTS the sandbox scope
//!   Rust-side via [`crate::parity::ParityApi`] (the fail-closed boundary:
//!   the JS module cannot bypass it by skipping the wrapper — the ops are
//!   the authority).
//! * [`HostRuntime`] — one `JsRuntime` carrying its [`SandboxScope`] +
//!   [`ResourceCaps`] in OpState, plus the transport seam slot.
//!
//! `sleep` rides tokio time (fork parity: node timers-promises); `request`
//! rides the injected [`RequestTransport`] (fork parity: the shared axios
//! instance) — no transport bound = typed loud rejection, the v1 engine
//! does not ship an HTTP client of its own.
//!
//! The event bridge (filters in, actions out) is the NEXT wave behind this
//! feature: [`crate::event::FilterChannel`] is engine-independent and
//! engine-tested as pure logic; the JS-handler dispatch loop lands with the
//! engine wave. This skeleton is compile-green + boot-shaped, and every
//! parity behavior already unit-pinned in tests.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use deno_core::error::CoreError;
use deno_core::url::Url;
use deno_core::{
    JsRuntime, ModuleLoadOptions, ModuleLoadReferrer, ModuleLoadResponse, ModuleLoader,
    ModuleResolveResponse, ModuleSource, ModuleSourceCode, ModuleType, OpState, ResolutionKind,
    RuntimeOptions, op2,
};
use deno_error::JsErrorBox;
use tokio::time::Duration;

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
/// node timers-promises). Negative/zero waits clamp weightless.
#[op2]
async fn op_sdk_sleep(
    op_state: Rc<RefCell<OpState>>,
    #[serde] milliseconds: serde_json::Value,
) -> Result<(), JsErrorBox> {
    let instruction = {
        let scope = scope_of(&op_state.borrow())?;
        let api = ParityApi::new(&scope);
        api.sleep_instruction(&milliseconds)
            .map_err(|error| parity_js_error(&error))?
    };
    tokio::time::sleep(Duration::from_millis(instruction.milliseconds)).await;
    Ok(())
}

/// `sdk.request(url, options?)` — async; scope + argument gates ride
/// [`ParityApi`] (raw-URL scope checks), execution rides the injected
/// transport. No transport bound = typed loud rejection (the v1 posture).
#[op2]
#[serde]
async fn op_sdk_request(
    op_state: Rc<RefCell<OpState>>,
    #[serde] url: serde_json::Value,
    #[serde] options: serde_json::Value,
) -> Result<serde_json::Value, JsErrorBox> {
    let scope = scope_of(&op_state.borrow())?;
    let api = ParityApi::new(&scope);
    let scoped = api
        .request(&url, Some(&options))
        .map_err(|error| parity_js_error(&error))?;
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

deno_core::extension!(
    directus_api_sandbox,
    ops = [op_sdk_log, op_sdk_sleep, op_sdk_request],
    docs = "The directus:api sandbox parity ops — log/sleep/request ONLY; every op re-asserts the sandbox scope Rust-side (CONTRACT invariant sandbox-scope-fail-closed)."
);

/// The vendored-source map: absolute vendor URL string → module source. The
/// extension host supplies one per manifest (the fork's compiled entrypoint
/// sources land here from the load layer).
pub type VendoredSources = std::collections::HashMap<String, String>;

/// The vendor-only module loader — the import trust boundary. Every resolve
/// is a `crate::policy::resolve` classification; every load is exact-source
/// (parity module inline, vendored from the map) — missing vendored sources
/// are typed errors, never silent fallbacks.
struct VendorModuleLoader {
    sources: Arc<VendoredSources>,
}

impl VendorModuleLoader {
    fn source_for(&self, specifier: &Url) -> Result<String, JsErrorBox> {
        if specifier.as_str() == crate::parity::MODULE_SPECIFIER {
            return Ok(PARITY_MODULE_JS.to_string());
        }
        if specifier.scheme() == "vendor" {
            return self
                .sources
                .get(specifier.as_str())
                .cloned()
                .ok_or_else(|| {
                    JsErrorBox::new(
                        "Error",
                        format!("vendored source not loaded: {}", specifier.as_str()),
                    )
                });
        }
        Err(JsErrorBox::new(
            "Error",
            format!("no source route for {}", specifier.as_str()),
        ))
    }

    /// Map a policy resolution to a `url::Url` (the module map's space).
    fn to_url(resolution: &crate::policy::Resolution) -> Result<Url, JsErrorBox> {
        match resolution {
            crate::policy::Resolution::ParityModule => {
                Ok(Url::parse(crate::parity::MODULE_SPECIFIER)
                    .expect("the fixed parity specifier parses"))
            }
            crate::policy::Resolution::Relative { specifier } => Ok(Url::parse(&format!(
                "{VENDOR_BASE}{specifier}"
            ))
            .map_err(|error| {
                JsErrorBox::new(
                    "Error",
                    format!("vendored path {specifier:?} unresolvable: {error}"),
                )
            })?),
        }
    }
}

impl ModuleLoader for VendorModuleLoader {
    /// The resolve hook — THE import trust boundary (`policy.resolve`).
    fn resolve(
        &self,
        specifier: &str,
        referrer: &str,
        kind: ResolutionKind,
    ) -> ModuleResolveResponse {
        // Dynamic imports ride the SAME vendor-only decision — there is no
        // permissive lane to fall into.
        let _ = kind;
        match crate::policy::resolve(specifier, referrer) {
            Ok(resolution) => Self::to_url(&resolution),
            Err(policy) => Err(JsErrorBox::new(
                "Error",
                format!(
                    "imports other than '{}/relative vendored paths' are prohibited: {policy}",
                    crate::parity::MODULE_SPECIFIER
                ),
            )),
        }
    }

    /// Exact-source loads only: parity module inline, vendored from the map.
    fn load(
        &self,
        module_specifier: &deno_core::ModuleSpecifier,
        _maybe_referrer: Option<&ModuleLoadReferrer>,
        _options: ModuleLoadOptions,
    ) -> ModuleLoadResponse {
        let response = self.source_for(module_specifier).map(|code| {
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
}

/// One extension-host runtime: a `JsRuntime` whose OpState carries the
/// sandbox scope, resource caps and the transport slot; the module loader
/// enforces the vendor-only policy. NOT Send by construction (deno_core is
// `!Send`); callers own their tokio context (the engine-loop wave owns
/// that wiring — evaluate() is the boot seam).
pub struct HostRuntime {
    runtime: deno_core::JsRuntime,
}

impl HostRuntime {
    /// Boot a runtime. State injection is a separate borrow AFTER creation;
    /// the ops re-assert scope at every call (fail-closed posture).
    ///
    /// # Errors
    /// `deno_core::CoreError` on V8 isolate initialization failure.
    pub fn new(
        scope: SandboxScope,
        caps: ResourceCaps,
        transport: Option<Arc<dyn RequestTransport>>,
        sources: Arc<VendoredSources>,
    ) -> Result<Self, CoreError> {
        let runtime = JsRuntime::new(RuntimeOptions {
            module_loader: Some(Rc::new(VendorModuleLoader { sources })),
            extensions: vec![directus_api_sandbox::init()],
            ..Default::default()
        });
        {
            let state = runtime.op_state();
            state.borrow_mut().put(scope);
            state.borrow_mut().put(caps);
            state.borrow_mut().put(TransportSlot { transport });
        }
        Ok(Self { runtime })
    }

    /// The vendor URL for a named entrypoint (typed grammar failures).
    pub fn vendor_url(name: &str) -> Result<Url, HostError> {
        Url::parse(&format!("{VENDOR_BASE}{name}")).map_err(|error| HostError::InvalidName {
            name: name.to_string(),
            reason: error.to_string(),
        })
    }

    /// Load + evaluate an extension entrypoint (vendored source injected via
    /// the loader by URL; imports re-resolve through the vendor-only policy).
    ///
    /// # Errors
    /// [`HostError`] — vendor URL grammar and core-load/eval failures.
    pub async fn evaluate_entrypoint(
        &mut self,
        name: &str,
        entry_source: String,
    ) -> Result<(), HostError> {
        let url = Self::vendor_url(name)?;
        let module_id = self
            .runtime
            .load_main_es_module_from_code(&url, entry_source)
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
}
