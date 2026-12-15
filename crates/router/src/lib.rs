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

/// The Governor: route policy for the ladder. M0 keeps the data needed for
/// the M2 policy split (external router process, sealed cache generation pin).
#[derive(Debug, Default)]
pub struct Governor {
    /// Routes the governor pins to a specific rung (bake-outs, kill switches).
    pinned: std::collections::BTreeMap<String, Rung>,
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

    /// Starting rung for a route: the pinned one, or the top of the ladder.
    pub fn start_rung(&self, route: &str) -> Rung {
        self.pinned.get(route).copied().unwrap_or(LADDER[0])
    }

    /// Attempt a route through the ladder, honoring the governor's pin:
    /// pinned routes never try earlier rungs.
    pub fn route(
        &self,
        route: &str,
        attempt: impl FnMut(Rung) -> DirectusResult<RouteDecision>,
    ) -> DirectusResult<RouteDecision> {
        dispatch_from(route, self.start_rung(route), attempt)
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
                Rung::Node => Ok(RouteDecision { rung }),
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
            Ok(RouteDecision { rung })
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
                Ok(RouteDecision { rung })
            })
            .unwrap();

        // Pinned to proxy: Native must never be attempted.
        assert_eq!(decision.rung, Rung::Proxy);
        assert_eq!(log.borrow().rungs, vec![Rung::Proxy]);
    }
}
