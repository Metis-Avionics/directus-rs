//! `directus-router` — the Governor and the rung ladder.
//!
//! ## The rung ladder (M3, docs/MIGRATION_PHASES.md)
//!
//! Every route is served by exactly three possible rungs, tried top-down:
//!
//! ```text
//! ┌ Native ─┐ a full Rust implementation (items-read engine, …)
//! ↓
//! ┌ Proxy ──┐ the Rust edge (TLS 1.3 + hybrid ML-KEM, ML-DSA mTLS in M3);
//! ↓          it applies governor policy and forwards to Node.
//! ┌ Node ───┐ the un-migrated truth: pass the request to the Node fork and
//! └─────────┘ stream its status/headers/body back untouched.
//! ```
//!
//! The ladder order is migration progress in disguise: a route moves down the
//! ladder as long as the Node implementation exists, and *up* only as native
//! implementations prove conformance (blackbox suite, shadow-diff — see
//! docs/CONFORMANCE.md). [`Rung::Node`] is the permanent backstop of the
//! strangler fig and is removed only at M5 (Node retirement).
//!
//! ## The [`DirectusError::NotImplemented`] valve
//!
//! A native handler reports "not implemented in Rust yet" with the valve
//! error; [`dispatch`] interprets it as *ladder control flow*, not as a
//! client error:
//!
//! 1. The fallback is logged **loudly** (`tracing::warn!`, one line per
//!    fallback per route — silent degradation is forbidden by convention,
//!    see AGENTS.md).
//! 2. The retry walks to the next rung; the wire response comes from
//!    whichever rung answered.
//! 3. Any *other* error stops the ladder and goes to the error handler.
//!    The valve is never serialized to the wire while the Node rung is
//!    reachable: if all rungs report the valve (a mis-wired route), the
//!    response degrades loudly to `ServiceUnavailable` (503,
//!    `SERVICE_UNAVAILABLE`) rather than exposing 501 internally — the same
//!    posture Node takes for unavailable underlying services.
//!
//! The Governor (M2+) is the policy layer that decides, per route, whether to
//! even attempt the native rung (bake-outs, staged rollouts, kill switches),
//! and pins cache generations for the sealed cache tier (crates/cache).

use directus_core::DirectusResult;
use directus_core::error::DirectusError;
use std::fmt;

/// Which implementation serves a route. Ordered top-down in the ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rung {
    /// Full Rust implementation.
    Native,
    /// Rust edge forwarding to Node (M3: TLS 1.3 + hybrid ML-KEM + ML-DSA mTLS).
    Proxy,
    /// The Node fork itself — the permanent backstop until M5.
    Node,
}

impl Rung {
    /// Next rung downward, or `None` at [`Rung::Node`].
    pub fn next(self) -> Option<Self> {
        match self {
            Self::Native => Some(Self::Proxy),
            Self::Proxy => Some(Self::Node),
            Self::Node => None,
        }
    }
}

/// Ladder order, first (most native) to last.
pub const LADDER: [Rung; 3] = [Rung::Native, Rung::Proxy, Rung::Node];

impl fmt::Display for Rung {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Native => "native",
            Self::Proxy => "proxy",
            Self::Node => "node",
        })
    }
}

/// Outcome of a dispatch: which rung actually answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteDecision {
    /// Which rung answered (native, Node proxy, …) — surfaced for the
    /// divergence matrix, never hidden.
    pub rung: Rung,
    /// Cache generation the governor pinned for this route (M2 sealed-tier
    /// pinning), when one is pinned. The answering rung must seal/read
    /// cache entries under exactly this generation.
    pub cache_generation: Option<u64>,
}

impl RouteDecision {
    /// A decision with no cache-generation pin.
    pub fn new(rung: Rung) -> Self {
        Self {
            rung,
            cache_generation: None,
        }
    }
}

/// Per-rung fallback accounting (M3 metrics; the M5 retirement evidence
/// source — "zero fallback-to-node" is read from `node_answers` +
/// `fallbacks`, never asserted from memory).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FallbackMetrics {
    /// Attempts per rung, indexed by ladder position (native, proxy, node).
    pub attempts: [u64; 3],
    /// Valve fallbacks (a rung reported not-implemented and the ladder walked).
    pub fallbacks: u64,
    /// Requests ultimately answered by the Node rung.
    pub node_answers: u64,
    /// Ladder exhaustions degraded to SERVICE_UNAVAILABLE.
    pub exhaustions: u64,
}

/// Walk the ladder starting at [`Rung::Native`], retrying on the valve.
pub fn dispatch(
    route: &str,
    mut attempt: impl FnMut(Rung) -> DirectusResult<RouteDecision>,
) -> DirectusResult<RouteDecision> {
    dispatch_from(route, Rung::Native, &mut attempt)
}

/// Walk the ladder starting at `start` (the governor's pin), retrying on the
/// valve.
///
/// `attempt` is invoked once per rung with that rung's identity. Returns the
/// first non-valve success or error; a valve failure is logged loudly and the
/// next rung is tried. If every rung reports the valve, the route is
/// mis-wired and degrades loudly to `ServiceUnavailable` — the fallback-to-Node
/// valve must never serialize to clients while Node is reachable.
pub fn dispatch_from(
    route: &str,
    start: Rung,
    mut attempt: impl FnMut(Rung) -> DirectusResult<RouteDecision>,
) -> DirectusResult<RouteDecision> {
    let mut rung = start;
    loop {
        match attempt(rung) {
            Ok(decision) => return Ok(decision),
            Err(error) if error.is_not_implemented() => {
                tracing::warn!(
                    route = %route,
                    rung = %rung,
                    "route not implemented on this rung; falling back to the next rung (loud degradation)"
                );
                rung = match rung.next() {
                    Some(next) => next,
                    None => {
                        tracing::error!(
                            route = %route,
                            "every rung reported the NotImplemented valve; degrading ROUTE to SERVICE_UNAVAILABLE"
                        );
                        return Err(DirectusError::ServiceUnavailable {
                            service: "router".into(),
                            reason: format!(
                                "route \"{route}\" is served by no rung; mis-wired fallback ladder"
                            ),
                        });
                    }
                };
            }
            Err(error) => return Err(error),
        }
    }
}

/// The Governor: route policy for the ladder. M2 slice landed 2026-12-18:
/// rung pins, kill switches (pin to Node), per-route cache-generation pins,
/// and fallback metrics. Closure: the external governor *process* and the
/// theSix policy source are not wired (docs/PLATFORM_INTEGRATION.md) — this
/// in-process governor is the shared pure policy both processes will use.
#[derive(Debug, Default)]
pub struct Governor {
    pinned: std::collections::BTreeMap<String, Rung>,
    cache_generations: std::collections::BTreeMap<String, u64>,
    attempts: [std::sync::atomic::AtomicU64; 3],
    fallbacks: std::sync::atomic::AtomicU64,
    node_answers: std::sync::atomic::AtomicU64,
    exhaustions: std::sync::atomic::AtomicU64,
}

impl Governor {
    /// The router with nothing registered; rungs register themselves.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pin a route pattern to a rung; pinned routes never try earlier rungs.
    pub fn pin(&mut self, route: impl Into<String>, rung: Rung) -> &mut Self {
        self.pinned.insert(route.into(), rung);
        self
    }

    /// Kill switch: pin a route straight to Node (bake-out / incident
    /// posture). Native and proxy are never attempted while killed.
    pub fn kill_switch(&mut self, route: impl Into<String>) -> &mut Self {
        self.pin(route, Rung::Node)
    }

    /// Remove a route pin (route returns to the top of the ladder).
    pub fn unpin(&mut self, route: &str) -> &mut Self {
        self.pinned.remove(route);
        self
    }

    /// Pin the sealed-cache generation a route must read/seal under (M2).
    pub fn pin_cache_generation(&mut self, route: impl Into<String>, generation: u64) -> &mut Self {
        self.cache_generations.insert(route.into(), generation);
        self
    }

    /// The cache generation pinned for a route, if any.
    pub fn cache_generation(&self, route: &str) -> Option<u64> {
        self.cache_generations.get(route).copied()
    }

    /// Starting rung for a route: the pinned one, or the top of the ladder.
    pub fn start_rung(&self, route: &str) -> Rung {
        self.pinned.get(route).copied().unwrap_or(LADDER[0])
    }

    /// Fallback accounting snapshot (M3 metrics / M5 evidence).
    pub fn metrics(&self) -> FallbackMetrics {
        use std::sync::atomic::Ordering::Relaxed;
        FallbackMetrics {
            attempts: [
                self.attempts[0].load(Relaxed),
                self.attempts[1].load(Relaxed),
                self.attempts[2].load(Relaxed),
            ],
            fallbacks: self.fallbacks.load(Relaxed),
            node_answers: self.node_answers.load(Relaxed),
            exhaustions: self.exhaustions.load(Relaxed),
        }
    }

    /// Attempt a route through the ladder, honoring the governor's pin:
    /// pinned routes never try earlier rungs. Attempts, valve fallbacks,
    /// Node answers and exhaustions are counted; the decision is stamped
    /// with the route's pinned cache generation.
    pub fn route(
        &self,
        route: &str,
        mut attempt: impl FnMut(Rung) -> DirectusResult<RouteDecision>,
    ) -> DirectusResult<RouteDecision> {
        use std::sync::atomic::Ordering::Relaxed;
        let result = dispatch_from(route, self.start_rung(route), |rung| {
            self.attempts[rung as usize].fetch_add(1, Relaxed);
            let outcome = attempt(rung);
            if let Err(error) = &outcome
                && error.is_not_implemented()
            {
                self.fallbacks.fetch_add(1, Relaxed);
            }
            outcome
        });
        match result {
            Ok(mut decision) => {
                if decision.rung == Rung::Node {
                    self.node_answers.fetch_add(1, Relaxed);
                }
                decision.cache_generation = self.cache_generation(route);
                Ok(decision)
            }
            Err(error) => {
                if error.code() == "SERVICE_UNAVAILABLE" {
                    self.exhaustions.fetch_add(1, Relaxed);
                }
                Err(error)
            }
        }
    }
}

/// Hop-by-hop headers the proxy rung must never forward (RFC 9110 §7.6.1),
/// plus any header named by the `Connection` header itself.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Filter hop-by-hop headers for proxy forwarding (M3 passthrough
/// fidelity): end-to-end headers pass through in original order and case;
/// hop-by-hop headers and `Connection`-listed headers are stripped.
/// Closure: this is the pure fidelity rule — live proxy forwarding and TLS
/// termination are not wired into the api binary yet.
pub fn filter_hop_by_hop(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut strip: Vec<String> = HOP_BY_HOP.iter().map(|h| h.to_string()).collect();
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("connection") {
            for listed in value.split(',') {
                strip.push(listed.trim().to_ascii_lowercase());
            }
        }
    }
    headers
        .iter()
        .filter(|(name, _)| !strip.contains(&name.to_ascii_lowercase()))
        .cloned()
        .collect()
}

/// A proxied response with passthrough fidelity (M3): status and body
/// bytes are preserved exactly; only hop-by-hop headers are stripped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyResponse {
    /// Upstream status code, unchanged.
    pub status: u16,
    /// End-to-end headers, original order/case.
    pub headers: Vec<(String, String)>,
    /// Body bytes, unchanged.
    pub body: Vec<u8>,
}

impl ProxyResponse {
    /// Build from an upstream response, applying the hop-by-hop filter.
    pub fn passthrough(status: u16, headers: &[(String, String)], body: Vec<u8>) -> Self {
        Self {
            status,
            headers: filter_hop_by_hop(headers),
            body,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Records every attempt for tracing assertions.
    #[derive(Default)]
    struct AttemptLog {
        rungs: Vec<Rung>,
    }

    #[test]
    fn ladder_walks_native_to_node_in_order() {
        assert_eq!(LADDER, [Rung::Native, Rung::Proxy, Rung::Node]);
        assert_eq!(Rung::Native.next(), Some(Rung::Proxy));
        assert_eq!(Rung::Proxy.next(), Some(Rung::Node));
        assert_eq!(Rung::Node.next(), None);
    }

    #[test]
    fn valve_falls_through_with_each_rung_attempted() {
        let log = RefCell::new(AttemptLog::default());
        let decision = dispatch("/items/articles", |rung| {
            log.borrow_mut().rungs.push(rung);
            match rung {
                Rung::Native => Err(DirectusError::NotImplemented),
                Rung::Proxy => Err(DirectusError::NotImplemented),
                Rung::Node => Ok(RouteDecision::new(rung)),
            }
        })
        .unwrap();

        assert_eq!(decision.rung, Rung::Node);
        assert_eq!(
            log.borrow().rungs,
            vec![Rung::Native, Rung::Proxy, Rung::Node]
        );
    }

    #[test]
    fn native_success_short_circuits_the_ladder() {
        let log = RefCell::new(AttemptLog::default());
        let decision = dispatch("/server/ping", |rung| {
            log.borrow_mut().rungs.push(rung);
            Ok(RouteDecision::new(rung))
        })
        .unwrap();

        assert_eq!(decision.rung, Rung::Native);
        assert_eq!(log.borrow().rungs, vec![Rung::Native]);
    }

    /// Real (non-valve) errors are terminal — they are for the error handler,
    /// not for the ladder.
    #[test]
    fn non_valve_errors_stop_the_ladder() {
        let log = RefCell::new(AttemptLog::default());
        let error = dispatch("/items/secret", |rung| {
            log.borrow_mut().rungs.push(rung);
            Err(DirectusError::Forbidden { reason: None })
        })
        .expect_err("forbidden stops the ladder");

        assert_eq!(error.code(), "FORBIDDEN");
        assert_eq!(log.borrow().rungs, vec![Rung::Native]);
    }

    /// A route wired to nothing degrades loudly to SERVICE_UNAVAILABLE and
    /// must NOT surface the internal valve error shape.
    #[test]
    fn all_valve_ladder_degrades_to_service_unavailable() {
        let error = dispatch("/mis/wired", |rung| {
            let _ = rung;
            Err(DirectusError::NotImplemented)
        })
        .expect_err("no rung is implemented");

        assert_eq!(error.code(), "SERVICE_UNAVAILABLE");
        assert_eq!(error.status(), 503);
        assert!(!error.is_not_implemented());
        assert_eq!(
            error.message(),
            "Service \"router\" is unavailable. route \"/mis/wired\" is served by no rung; mis-wired fallback ladder."
        );
    }

    #[test]
    fn governor_pins_skip_early_rungs() {
        let mut governor = Governor::new();
        governor.pin("/items/warm", Rung::Proxy);
        assert_eq!(governor.start_rung("/items/warm"), Rung::Proxy);
        assert_eq!(governor.start_rung("/anything/else"), Rung::Native);

        let log = RefCell::new(AttemptLog::default());
        let decision = governor
            .route("/items/warm", |rung| {
                log.borrow_mut().rungs.push(rung);
                Ok(RouteDecision::new(rung))
            })
            .unwrap();

        // Pinned to proxy: Native must never be attempted.
        assert_eq!(decision.rung, Rung::Proxy);
        assert_eq!(log.borrow().rungs, vec![Rung::Proxy]);
    }

    #[test]
    fn governor_kill_switch_and_cache_pin_and_metrics() {
        let mut governor = Governor::new();
        governor.kill_switch("/items/killed");
        governor.pin_cache_generation("/items/killed", 7);
        let log = RefCell::new(Vec::new());
        let decision = governor
            .route("/items/killed", |rung| {
                log.borrow_mut().push(rung);
                Ok(RouteDecision::new(rung))
            })
            .unwrap();
        assert_eq!(
            log.borrow().as_slice(),
            [Rung::Node],
            "killed route tries Node only"
        );
        assert_eq!(decision.cache_generation, Some(7));
        let metrics = governor.metrics();
        assert_eq!(metrics.attempts, [0, 0, 1]);
        assert_eq!(metrics.node_answers, 1);
        assert_eq!(metrics.fallbacks, 0);

        governor.unpin("/items/killed");
        assert_eq!(governor.start_rung("/items/killed"), Rung::Native);
    }

    #[test]
    fn governor_counts_fallbacks_and_exhaustions() {
        let governor = Governor::new();
        let decision = governor
            .route("/items/x", |rung| match rung {
                Rung::Node => Ok(RouteDecision::new(rung)),
                _ => Err(DirectusError::NotImplemented),
            })
            .unwrap();
        assert_eq!(decision.rung, Rung::Node);
        let error = governor
            .route("/items/y", |_| Err(DirectusError::NotImplemented))
            .expect_err("exhaustion");
        assert_eq!(error.code(), "SERVICE_UNAVAILABLE");
        let metrics = governor.metrics();
        assert_eq!(metrics.attempts, [2, 2, 2]);
        assert_eq!(metrics.fallbacks, 5);
        assert_eq!(metrics.node_answers, 1);
        assert_eq!(metrics.exhaustions, 1);
    }

    #[test]
    fn proxy_passthrough_preserves_bytes_and_strips_hop_by_hop() {
        let headers = vec![
            ("Content-Type".into(), "application/json".into()),
            ("Connection".into(), "keep-alive, X-Hop".into()),
            ("X-Hop".into(), "secret-hop".into()),
            ("Transfer-Encoding".into(), "chunked".into()),
            ("X-End-To-End".into(), "kept".into()),
        ];
        let response = ProxyResponse::passthrough(418, &headers, vec![0, 159, 146, 150]);
        assert_eq!(response.status, 418);
        assert_eq!(response.body, vec![0, 159, 146, 150], "body bytes exact");
        assert_eq!(
            response.headers,
            vec![
                ("Content-Type".to_string(), "application/json".to_string()),
                ("X-End-To-End".to_string(), "kept".to_string()),
            ]
        );
    }
}
