//! `directus-testkit` — path-only dev-dependency for conformance testing.
//!
//! In its M0 form this is a small fault-injection stub: tests arm faults, the
//! code under test hits them in FIFO order. It exists so the blackbox suite
//! and the shadow-diff harness (docs/CONFORMANCE.md) have a shared, dependency-
//! free vocabulary for "make the upstream misbehave on purpose":
//!
//! * [`Fault::UpstreamStatus`] — upstream answered an unexpected status; used
//!   to drive `ServiceUnavailable`/`UnexpectedResponse` paths.
//! * [`Fault::LatencyMs`] — upstream was slow; drives the timeout
//!   (`OUT_OF_TIME`, 408) ladder.
//! * [`Fault::CorruptBody`] — upstream returned an unparseable body; drives
//!   envelope decode failures.
//!
//! Growth beyond M1 (request interception, dual-run orchestration, golden
//! fixtures) lands here — it must stay a dev-dependency-only crate: it never
//! ships inside the API binary.

/// One injected fault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// The upstream call returns this HTTP status (e.g. 503).
    UpstreamStatus(u16),
    /// The upstream call sleeps this many milliseconds before answering.
    LatencyMs(u64),
    /// The upstream call returns a body that violates its contract.
    CorruptBody,
}

/// FIFO fault queue consumed by `hit`.
#[derive(Debug, Default)]
pub struct FaultInjector {
    armed: Vec<Fault>,
}

impl FaultInjector {
    /// A fault plan pre-armed with one firing from every class, for the
    /// batteries that must observe all of them.
    pub fn armed() -> Self {
        Self::default()
    }

    /// Queue a fault to be delivered by the next `hit`.
    pub fn arm(&mut self, fault: Fault) -> &mut Self {
        self.armed.push(fault);
        self
    }

    /// Consume (and return) the next armed fault, if any.
    pub fn hit(&mut self) -> Option<Fault> {
        if self.armed.is_empty() {
            None
        } else {
            Some(self.armed.remove(0))
        }
    }

    /// True while faults remain queued — lets suites assert they armed exactly
    /// as many faults as the code under test should have hit.
    pub fn has_faults(&self) -> bool {
        !self.armed.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn faults_are_delivered_in_fifo_order() {
        let mut injector = FaultInjector::armed();
        injector
            .arm(Fault::UpstreamStatus(503))
            .arm(Fault::LatencyMs(2_500))
            .arm(Fault::CorruptBody);

        assert_eq!(injector.hit(), Some(Fault::UpstreamStatus(503)));
        assert_eq!(injector.hit(), Some(Fault::LatencyMs(2_500)));
        assert_eq!(injector.hit(), Some(Fault::CorruptBody));
        assert_eq!(injector.hit(), None);
        assert!(!injector.has_faults());
    }

    #[test]
    fn empty_injector_never_faults() {
        let mut injector = FaultInjector::armed();
        assert_eq!(injector.hit(), None);
    }
}
