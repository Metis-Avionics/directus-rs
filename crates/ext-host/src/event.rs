//! The event bridge — Rust-side filter/action dispatch crossing into the JS
//! host, with fork-emitter parity (fork: `api/src/emitter.ts`).
//!
//! Semantics carried verbatim from the fork:
//! * **Filter** (`emitFilter`, emitter.ts:34-60): listeners run
//!   **sequentially in registration order**; a listener's non-`undefined`
//!   return **replaces the payload** for every later listener and is the
//!   final payload. Zero listeners = zero-cost skip (the fork exposes
//!   `countFilterListeners` for exactly this fast path, emitter.ts:103-105).
//!   Sandbox filters cross the copy boundary (`register/filter.ts`:
//!   payload copied in, response copied out, timeout per call).
//! * **Action** (`emitAction`, emitter.ts:62-72): the fork is
//!   fire-and-forget (`emitAsync(...).catch(warn)`, never awaited) and loses
//!   in-flight actions on crash. Doctrine Q4=A: **durable by default** —
//!   here an action dispatch submits a sealed job envelope to the worker
//!   substrate ([`ActionDispatcher`]); the fork's loss-on-crash is a
//!   quirk-ledgered improvement.
//! * Failure rungs: the per-collection admin matrix (doctrine Q2=C) is
//!   **typed here** ([`FailureRung`], [`CollectionFailureMatrix`]) but its
//!   APPLICATION is GRC surface at M4-port time — the matrix is consulted,
//!   never guessed, when the GRC port lands.
//!
//! Return contract: filter dispatch is `Result<Value, FilterDispatchError>`
//! (the final payload or a typed failure); action dispatch is
//! `Result<DedupeReceipt, ActionDispatchError>` (the durable receipt or a
//! typed failure). Handlers themselves return `HandlerReturn::Replace`
//! (a replacement payload) or `HandlerReturn::KeepPayload`.

use serde_json::Value;

/// Handler identity — the fork's sandbox entrypoint hands each registered
/// handler a stable index (the `numberGenerator()` sequence feeding
/// `generate-host-function-reference`); this crate mints the same dense ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HandlerId(u32);

impl HandlerId {
    /// The zero-based dense id for the registration cursor position.
    pub const fn from_index(index: u32) -> Self {
        Self(index)
    }

    /// The dense cursor index.
    pub const fn index(&self) -> u32 {
        self.0
    }
}

/// What a registered handler SERVES (the fork's sandbox register shapes:
/// `register/filter.ts`, `register/action.ts`, `register/operation.ts`,
/// `register/route.ts`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HandlerKind {
    /// Hook filter handler — sequential, payload-replacing.
    Filter,
    /// Hook action handler — durable-by-default lane (Q4=A).
    Action,
    /// Flow operation handler (`registerOperation(id, handler)` options→result).
    Operation,
    /// Endpoint handler (raw string contract
    /// `{url,headers,body} → {status,body}`, `register/route.ts`).
    Endpoint,
}

/// One registered handler: the event pattern it declared plus its kind.
#[derive(Debug, Clone, PartialEq)]
pub struct HandlerEntry {
    /// The handler id (dense, order-stable).
    pub id: HandlerId,
    /// The declared event pattern (`items.create`, `items.*`, `**` …).
    pub event: String,
    /// The registration kind.
    pub kind: HandlerKind,
}

/// The registered-handler map — INSERTION ORDERED: per-event listener order
/// is registration order (the brief's ordering parity constraint §1.7; the
/// fork resolves listeners in emitter registration order). Guarded by ONE
/// mutex in host impls — the dispatch hot path is v1-thin (see
/// `loom_model.rs`, the `loom-tests` compile gate).
#[derive(Debug, Default)]
pub struct HandlerMap {
    entries: Vec<HandlerEntry>,
    next_id: u32,
}

impl HandlerMap {
    /// Register a handler for an event; returns the dense id (the JS-side
    /// registration protocol's handle). Order across kinds is preserved —
    /// the fork registers filter/action handlers through one cursor per
    /// extension isolate.
    pub fn register(&mut self, event: impl Into<String>, kind: HandlerKind) -> HandlerId {
        let id = HandlerId::from_index(self.next_id);
        self.next_id += 1;
        self.entries.push(HandlerEntry {
            id,
            event: event.into(),
            kind,
        });
        id
    }

    /// All handler ids matching `event` for `kind`, in REGISTRATION order —
    /// exact-name listeners first, wildcard-resolved listeners after
    /// (eventemitter2 resolves wildcard listeners after exact listeners).
    pub fn resolve(&self, event: &str, kind: &HandlerKind) -> Vec<HandlerId> {
        self.tiered_resolve(event, kind)
    }

    /// Exact tier then wildcard tier, registration order inside each.
    fn tiered_resolve(&self, event: &str, kind: &HandlerKind) -> Vec<HandlerId> {
        let mut out = Vec::with_capacity(self.entries.len().min(16));
        let mut pattern_cache: Vec<(usize, EventPattern)> = Vec::new();
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.kind == *kind && entry.event == event {
                out.push(entry.id);
            }
            if EventPattern::parse(&entry.event).is_wildcard() {
                pattern_cache.push((index, EventPattern::parse(&entry.event)));
            }
        }
        for (index, pattern) in pattern_cache {
            let entry = &self.entries[index];
            if entry.kind == *kind && pattern.matches(event) {
                out.push(entry.id);
            }
        }
        out
    }

    /// Registration count (the loud-registration tripwire for tests).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing is registered.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// eventemitter2-shaped wildcard pattern over the `.`-delimited event
/// namespace (`wildcard:true, delimiter:'.'`): a `*` segment matches exactly
/// one segment, `**` matches across segments; anything else is a literal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventPattern(Vec<String>);

impl EventPattern {
    /// Parse a declared event pattern into segments.
    pub fn parse(event: &str) -> Self {
        Self(event.split('.').map(str::to_string).collect())
    }

    /// Whether the pattern contains any wildcard segment.
    pub fn is_wildcard(&self) -> bool {
        self.0
            .iter()
            .any(|segment| segment == "*" || segment == "**")
    }

    /// eventemitter2 wildcard match: per-segment `*` (one segment) and `**`
    /// (greedy across the rest), literals otherwise. Full-match.
    pub fn matches(&self, event: &str) -> bool {
        let segments: Vec<&str> = event.split('.').collect();
        pattern_match(&self.0, &segments)
    }
}

/// Recursive wildcard matcher over segments.
fn pattern_match(pattern: &[String], event: &[&str]) -> bool {
    match pattern.first() {
        None => event.is_empty(),
        Some(first) if first == "**" => {
            pattern[1..].is_empty()
                || (0..=event.len()).any(|skip| pattern_match(&pattern[1..], &event[skip..]))
        }
        Some(first) if first == "*" => {
            !event.is_empty() && pattern_match(&pattern[1..], &event[1..])
        }
        Some(first) => {
            !event.is_empty() && event[0] == first && pattern_match(&pattern[1..], &event[1..])
        }
    }
}

/// Per-handler execution budget — the fork's `EXTENSIONS_SANDBOX_TIMEOUT`
/// (default 1000 ms) wraps every `callReference` (`register/call-reference.ts`);
/// default = the fork default ([`crate::scope::ResourceCaps::default`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispatchBudget {
    /// Timeout applied per handler invocation (ms).
    pub per_handler_timeout_ms: u64,
}

impl Default for DispatchBudget {
    /// The fork default (1000 ms — `packages/env/src/constants/defaults.ts:112`).
    fn default() -> Self {
        Self {
            per_handler_timeout_ms: crate::scope::ResourceCaps::default().timeout_ms,
        }
    }
}

/// What one filter handler decided: keep the incoming payload (the fork's
/// `undefined` return) or replace it (any other return value).
#[derive(Debug, Clone, PartialEq)]
pub enum HandlerReturn {
    /// `undefined` — payload unchanged for the next listener.
    KeepPayload,
    /// A replacement payload (the fork's non-`undefined` return).
    Replace(Value),
}

/// Typed dispatch failure kinds — the loud-degradation vocabulary for the
/// bridge (AGENTS §5; breakers matrix at GRC-port time, Q2=C).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FilterDispatchErrorKind {
    /// The handler hit the per-handler timeout ([`DispatchBudget`]).
    #[error("handler timed out")]
    HandlerTimeout,
    /// The handler threw / returned a rejection.
    #[error("handler errored")]
    HandlerErrored,
    /// The JS host is unreachable for this dispatch (filter-phase failure ≈
    /// fail-closed by default; the per-collection matrix at GRC-port time).
    #[error("host unavailable")]
    HostUnavailable,
}

/// A failed filter dispatch: kind + where.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("filter dispatch of {event:?} failed: {kind}")]
pub struct FilterDispatchError {
    /// The event being dispatched.
    pub event: String,
    /// The failing handler id, when the failure is handler-scoped.
    pub handler: Option<HandlerId>,
    /// The failure kind.
    pub kind: FilterDispatchErrorKind,
}

/// The executor seam: one handler invocation across the copy boundary. The
/// JS-host bridge (engine feature) implements this; tests implement it with
/// pure closures — the sequential/replacement semantics are engine-indep-
/// endent and pinned here, not in the V8 glue.
pub trait FilterHandlerExecutor {
    /// Execute one registered filter handler against the CURRENT payload.
    /// The exclusive-`&mut` receiver is the v1-thin concurrency shape: one
    /// dispatcher owns the map and the executor (see `loom_model.rs`).
    ///
    /// # Errors
    /// [`FilterDispatchErrorKind`] — the per-invocation failure classes.
    fn on_filter(
        &mut self,
        handler: HandlerId,
        payload: &Value,
        budget: DispatchBudget,
    ) -> Result<HandlerReturn, FilterDispatchErrorKind>;
}

/// A JS-host channel: the filter half of the event bridge. Registered
/// handlers resolve in order; each executes under the budget with
/// payload-replacement semantics; the FINAL payload is the dispatch's
/// result. SYNC by design (filter hooks are on the request critical path —
/// the bridge call is the fork's `await listener(...)` chain, not a queue).
pub trait FilterChannel {
    /// Dispatch a filter event through every matching handler sequentially
    /// (`Result<Value>` return contract). Zero matching handlers = zero-cost
    /// skip returning the payload unchanged — never an error.
    ///
    /// # Errors
    /// [`FilterDispatchError`] — typed failure (fail-closed posture).
    fn dispatch_filter(
        &mut self,
        event: &str,
        payload: Value,
        budget: DispatchBudget,
    ) -> Result<Value, FilterDispatchError>;
}

/// A durable receipt: the `(producer, job_id)` identity the action lane
/// minted ([`crate::platform::workers`] — the substrate's dedupe key shape).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedupeReceipt {
    /// The producer identity (the ext-host lane's producer name).
    pub producer: String,
    /// The producer-unique job id.
    pub job_id: String,
}

impl std::fmt::Display for DedupeReceipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.producer, self.job_id)
    }
}

/// Action-dispatch failure kinds (the durable lane replaces the fork's
/// fire-and-forget; failures are TYPED, never swallowed — the fork's
/// `.catch(warn)` posture is quirk-ledgered away by Q4=A).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ActionDispatchError {
    /// The action lane is unavailable (substrate down — dead-letter ladder
    /// governs after bounded retries at the substrate, Q4=A).
    #[error("action lane unavailable for {event:?}")]
    LaneUnavailable {
        /// The event's subject the action lane names.
        event: String,
    },
    /// The lane rejected the envelope (identity grammar, sealed cap).
    #[error("action envelope rejected for {event:?}: {reason}")]
    EnvelopeRejected {
        /// The event's subject the action lane names.
        event: String,
        /// Why the sealed envelope was rejected.
        reason: String,
    },
}

/// The action half of the event bridge — DURABLE BY DEFAULT (Q4=A): a
/// dispatch is an at-least-once sealed-envelope submission riding the
/// worker substrate's `flow.ext-action` lane; dead-letter + breakers are
/// substrate-owned. Implementors: [`crate::platform::workers`].
pub trait ActionDispatcher {
    /// Submit an action event durably; returns the dedupe receipt. The
    /// clock is POLICY-INJECTED (`created_unix_seconds` — never ambient).
    ///
    /// # Errors
    /// [`ActionDispatchError`] — typed; a failed submission is loud.
    fn dispatch_action(
        &self,
        event: &str,
        payload: &Value,
        created_unix_seconds: u64,
    ) -> Result<DedupeReceipt, ActionDispatchError>;
}

/// Filter-phase failure rungs — the per-collection admin matrix (doctrine
/// Q2=C). TYPES declared here so the bridge is typed from day one; matrix
/// application (consultation on filter failure, 5xx-envelope vs skip+header)
/// lands with the GRC port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailureRung {
    /// Fail-closed loud: the request fails with the standard 5xx envelope
    /// + breaker telemetry (the default posture).
    FailClosed5xx,
    /// Fail-open skip: hooks skipped, loud event + response warning header
    /// (per-collection opt-in for availability-critical tenants; never on
    /// write routes by default).
    FailOpenSkipHooksAndHeader,
}

/// The per-collection failure matrix — declared TYPES (application lands
/// with the GRC port, which owns the admin-surface consultation).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CollectionFailureMatrix {
    /// Explicit per-collection rungs.
    pub by_collection: std::collections::BTreeMap<String, FailureRung>,
    /// The rung for collections without an explicit row.
    pub default_rung: Option<FailureRung>,
}

impl CollectionFailureMatrix {
    /// The resolved rung for a collection (default fail-closed when unset —
    /// the loud default; fail-open must be an explicit admin row).
    pub fn rung_for(&self, collection: &str) -> FailureRung {
        self.by_collection
            .get(collection)
            .copied()
            .or(self.default_rung)
            .unwrap_or(FailureRung::FailClosed5xx)
    }
}

/// The v1 dispatcher: sequential filter dispatch over a [`HandlerMap`] with
/// an injected [`FilterHandlerExecutor`] — the engine-independent half of the
/// bridge contract.
#[derive(Debug)]
pub struct LocalFilterChannel<E: FilterHandlerExecutor> {
    handlers: HandlerMap,
    executor: E,
}

impl<E: FilterHandlerExecutor> FilterChannel for LocalFilterChannel<E> {
    fn dispatch_filter(
        &mut self,
        event: &str,
        payload: Value,
        budget: DispatchBudget,
    ) -> Result<Value, FilterDispatchError> {
        let ids = self.handlers.resolve(event, &HandlerKind::Filter);
        let mut current = payload;
        for id in ids {
            match self.executor.on_filter(id, &current, budget) {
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
}

impl<E: FilterHandlerExecutor> LocalFilterChannel<E> {
    /// Build over a pre-populated handler map + executor.
    pub fn new(handlers: HandlerMap, executor: E) -> Self {
        Self { handlers, executor }
    }

    /// Expose the registration half (the JS-side registration protocol
    /// mutates the same map that dispatch walks).
    pub fn handlers(&mut self) -> &mut HandlerMap {
        &mut self.handlers
    }

    /// Expose the executor half (integration tests record visit order).
    pub fn executor(&mut self) -> &mut E {
        &mut self.executor
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Always-replaces executor recording visit order.
    struct Visits {
        order: Vec<HandlerId>,
        replacement: Value,
    }

    impl FilterHandlerExecutor for Visits {
        fn on_filter(
            &mut self,
            handler: HandlerId,
            _payload: &Value,
            _budget: DispatchBudget,
        ) -> Result<HandlerReturn, FilterDispatchErrorKind> {
            self.order.push(handler);
            Ok(HandlerReturn::Replace(self.replacement.clone()))
        }
    }

    /// Always-keeps executor (the `undefined` return shape).
    struct KeepAll;

    impl FilterHandlerExecutor for KeepAll {
        fn on_filter(
            &mut self,
            _handler: HandlerId,
            _payload: &Value,
            _budget: DispatchBudget,
        ) -> Result<HandlerReturn, FilterDispatchErrorKind> {
            Ok(HandlerReturn::KeepPayload)
        }
    }

    /// Throwing executor.
    struct Boom;

    impl FilterHandlerExecutor for Boom {
        fn on_filter(
            &mut self,
            _handler: HandlerId,
            _payload: &Value,
            _budget: DispatchBudget,
        ) -> Result<HandlerReturn, FilterDispatchErrorKind> {
            Err(FilterDispatchErrorKind::HandlerErrored)
        }
    }

    #[test]
    fn dispatch_is_sequential_and_replaces_payloads() {
        // The chain order must be registration order (fork: emitter.ts:34-60).
        let mut map = HandlerMap::default();
        let a = map.register("items.create", HandlerKind::Filter);
        let b = map.register("items.create", HandlerKind::Filter);
        let mut channel = LocalFilterChannel::new(
            map,
            Visits {
                order: Vec::new(),
                replacement: json!({"seen": true}),
            },
        );
        let outcome = channel
            .dispatch_filter(
                "items.create",
                json!({"seen": false}),
                DispatchBudget::default(),
            )
            .expect("dispatch");
        assert_eq!(outcome, json!({"seen": true}), "replacement is final");
        assert_eq!(channel.executor.order, vec![a, b], "registration order");
    }

    #[test]
    fn zero_listeners_is_a_zero_cost_skip() {
        let mut channel = LocalFilterChannel::new(
            HandlerMap::default(),
            Visits {
                order: Vec::new(),
                replacement: json!(null),
            },
        );
        let payload = json!({"untouched": 1});
        let outcome = channel
            .dispatch_filter("no.such.event", payload.clone(), DispatchBudget::default())
            .expect("skip is not an error");
        assert_eq!(outcome, payload);
        assert!(channel.executor.order.is_empty());
    }

    #[test]
    fn handler_failure_is_typed_and_names_the_handler() {
        let mut map = HandlerMap::default();
        let a = map.register("x", HandlerKind::Filter);
        let mut channel = LocalFilterChannel::new(map, Boom);
        let err = channel
            .dispatch_filter("x", json!(1), DispatchBudget::default())
            .expect_err("typed failure");
        assert_eq!(err.handler, Some(a));
        assert_eq!(err.kind, FilterDispatchErrorKind::HandlerErrored);
        assert!(err.to_string().contains('x'), "loud: names the event");
    }

    #[test]
    fn wildcard_patterns_match_eventemitter2_shaped() {
        let star = EventPattern::parse("items.*");
        assert!(star.matches("items.create"));
        assert!(!star.matches("items.create.deep"), "* is one segment");
        let double = EventPattern::parse("items.**");
        assert!(double.matches("items.a.b"));
        let literal = EventPattern::parse("items.create");
        assert!(!literal.matches("items"), "full-match only");
        assert!(
            !EventPattern::parse("a.*").matches("ab.x"),
            "segment boundary"
        );
    }

    #[test]
    fn failure_matrix_defaults_fail_closed() {
        let mut matrix = CollectionFailureMatrix::default();
        assert_eq!(matrix.rung_for("articles"), FailureRung::FailClosed5xx);
        matrix.default_rung = Some(FailureRung::FailOpenSkipHooksAndHeader);
        assert_eq!(
            matrix.rung_for("other"),
            FailureRung::FailOpenSkipHooksAndHeader
        );
        matrix
            .by_collection
            .insert("secure".into(), FailureRung::FailClosed5xx);
        assert_eq!(matrix.rung_for("secure"), FailureRung::FailClosed5xx);
    }

    #[test]
    fn registration_ids_are_dense_and_ordered() {
        let mut map = HandlerMap::default();
        let a = map.register("e", HandlerKind::Filter);
        let b = map.register("e", HandlerKind::Action);
        let c = map.register("e", HandlerKind::Operation);
        assert_eq!((a.index(), b.index(), c.index()), (0, 1, 2));
        let mut channel = LocalFilterChannel::new(map, KeepAll);
        assert_eq!(channel.handlers().len(), 3);
    }
}
