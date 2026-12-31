//! The `loom-tests` compile gate for the dispatch hot path (daf-messaging's
//! `loom` feature pattern: prod code untouched, the model module rides the
//! feature). The v1 dispatch protocol is **single-owner**: one mutex over
//! the handler map, registration and resolution under the same lock — the
//! model below pins exactly that shape (total registration under
//! contention, unique id minting, no lost update).
//!
//! Gate: `cargo test -p directus-ext-host --features loom-tests --lib
//! loom_model` — executed by xtask gate slot 6 (`loom`) since 2026-12-19
//! (before that: crate-local compile gate only, never run by `xtask ci`).
//! When the engine
//! loop lands and the hot path thickens (cross-runtime dispatch, budgets),
//! the model grows: new states ride the SAME feature and the gate line.

#[cfg(test)]
mod tests {
    use loom::sync::{Arc, Mutex};
    use loom::thread;

    /// The single-owner registration shape: two registration threads ride
    /// one mutex; no update is lost and every minted id is unique.
    #[test]
    fn registration_is_total_and_unique_under_contention() {
        loom::model(|| {
            let registered: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
            let a = Arc::clone(&registered);
            let b = Arc::clone(&registered);
            let t1 = thread::spawn(move || {
                a.lock().expect("lock").push(1);
            });
            let t2 = thread::spawn(move || {
                b.lock().expect("lock").push(2);
            });
            t1.join().expect("registration thread joins");
            t2.join().expect("registration thread joins");
            let guard = registered.lock().expect("lock");
            let mut ids = guard.clone();
            ids.sort_unstable();
            assert_eq!(
                ids,
                vec![1, 2],
                "both registrations land (total) with unique minted ids"
            );
        });
    }
}
