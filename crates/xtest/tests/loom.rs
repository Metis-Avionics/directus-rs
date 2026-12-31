//! Loom — the uniform cfg-gated adversarial scheduling discipline
//! (testing-discipline mandate), honestly scoped.
//!
//! Scope, stated precisely: `directus-xtest` has NO lock-free hot path. Every
//! shared structure is a `std::sync::Mutex`/channel, which loom cannot model
//! (its primitives are its own `loom::sync::*`). A test claiming an exhaustive
//! scheduling proof over std primitives would be claiming coverage it cannot
//! deliver — the model below is scoped to the merge register. Since
//! 2026-12-19 the ci gate EXECUTES it (xtask slot 6 `loom`); before that it
//! was compile-only in `cargo xtask ci` and ran only behind `--loom`/CI.
//!
//! What CAN be modeled is the shadow report's one genuine concurrency claim
//! (docs/CONFORMANCE.md §3): per-route results are produced by independent
//! workers, and the merged report order must be completion-order independent.
//! tests/loom.rs models the merge register under loom's exhaustive
//! interleavings: two "workers" push (fixture_id, verdict) entries under a
//! loom::sync::Mutex; the merged report must ALWAYS be sorted by fixture id,
//! for EVERY interleaving and completion order.

#![cfg(feature = "loom-tests")]

use loom::sync::{Arc, Mutex};

/// The claim under model: entries recorded under a shared register produce a
/// report sorted by fixture id regardless of when each worker finishes.
fn merge_register(register: &Mutex<Vec<(u64, &'static str)>>) -> Vec<(u64, &'static str)> {
    let mut entries = register.lock().expect("loom mutex").clone();
    entries.sort_by_key(|(id, _)| *id);
    entries
}

#[test]
fn shadow_report_order_is_completion_order_independent() {
    loom::model(|| {
        let register = Arc::new(Mutex::new(Vec::<(u64, &'static str)>::new()));

        let register_a = register.clone();
        let handle_a = loom::thread::spawn(move || {
            // Worker "node" records one route's fixtures (dispatch order).
            register_a.lock().expect("loom mutex").extend([
                (2, "aggregate_sum_field_form"),
                (1, "aggregate_count_string_form"),
            ]);
        });
        let register_b = register.clone();
        let handle_b = loom::thread::spawn(move || {
            // Worker "candidate" records another route.
            register_b
                .lock()
                .expect("loom mutex")
                .push((10, "ping_anonymous"));
        });

        // Main thread joins both, then merges — like shadow::run.
        handle_a.join().expect("worker a joins");
        handle_b.join().expect("worker b joins");
        let merged = merge_register(&register);

        let ids: Vec<u64> = merged.iter().map(|(id, _)| *id).collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        assert_eq!(ids, sorted, "report order diverges from fixture order");
        assert_eq!(
            ids,
            vec![1, 2, 10],
            "every interleaving yields exactly the three entries in id order"
        );
    });
}

#[test]
fn concurrent_register_access_never_yields_lost_entries() {
    loom::model(|| {
        let register = Arc::new(Mutex::new(Vec::<u64>::new()));
        let handles: Vec<_> = (0..2)
            .map(|worker| {
                let register = register.clone();
                loom::thread::spawn(move || {
                    for id in [worker * 10, worker * 10 + 1] {
                        register.lock().expect("loom mutex").push(id);
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("worker joins");
        }
        let entries: Vec<u64> = {
            let mut collected = register.lock().expect("loom mutex").clone();
            collected.sort_unstable();
            collected
        };
        assert_eq!(
            entries.len(),
            4,
            "no entry may be lost under any interleaving"
        );
    });
}
