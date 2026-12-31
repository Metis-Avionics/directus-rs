//! `directus-cache` — the cache tier stack of the migration.
//!
//! ## Intended seam (built out at M2, docs/MIGRATION_PHASES.md)
//!
//! The cache is a **six-tier** stack backed by the `daf-six` platform
//! dependency (see docs/PLATFORM_INTEGRATION.md for the contract and pin):
//! each tier is a physically separate store the governor can promote traffic
//! through, but the *sealed tier* is what makes it safe: a tier entry is only
//! considered fresh when its generation matches the schema/permissions
//! generation the response was computed under.
//!
//! ## Generation rebind
//!
//! Schema writes and permission changes bump the global [`Generation`]. On
//! rebind, readers of a stale tier treat their in-flight generation as a miss
//! (never a silent serve of stale data, never a poisoned promotion) and the
//! tier is re-sealed against the next generation:
//!
//! ```text
//! read(key, my_gen) -> if tier.gen == my_gen { Hit(value) } else { Miss(regen)
//! }   // Miss(regen) is loud: count it, log it, re-seal, do not serve.
//! ```
//!
//! This mirrors how the fork invalidates its `systemCache` on schema/permission
//! changes (`api/src/cache.ts`, `schemaCache` bump) but swaps *delete* for
//! *generation rebind*: stale entries become invisible without a full tier
//! flush on hot paths.
//!
//! Landed M2 slice (2026-12-18): [`SealedTier`] is a real bounded in-process
//! tier honouring the sealed-generation protocol (stale ⇒ miss + evict +
//! count, never serve), and [`CacheKey::normalized`] builds principal-scoped
//! canonical keys. Closure: the six `daf-six`-backed physical tiers are NOT
//! wired (dependency not taken; docs/PLATFORM_INTEGRATION.md) — `SealedTier`
//! is the protocol-conforming local tier those adapters must match, not a
//! claim that daf-six is integrated. Adopt-vs-build: no new dependency was
//! added for a bounded map; adopting daf-six remains the M2 remainder.

/// Monotonic generation counter guarding cache freshness.
///
/// `bump()` is what schema/permission mutations trigger; every tier seals
/// against the value it was filled under.
#[derive(Debug)]
pub struct Generation {
    current: std::sync::atomic::AtomicU64,
}

impl Generation {
    /// Generations start at 1 so `0` means "never sealed".
    pub fn initial() -> Self {
        Self {
            current: std::sync::atomic::AtomicU64::new(1),
        }
    }

    /// Current value without advancing.
    pub fn current(&self) -> u64 {
        self.current.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Advance and return the new generation (the one that just became fresh).
    pub fn bump(&self) -> u64 {
        self.current
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
            + 1
    }
}

/// Normalized cache key: the fork builds keys from the request URL+query+user
/// (`api/src/utils/get-cache-key.ts`); that normalization arrives with M1 and
/// replaces the constructor body without changing the type.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CacheKey(String);

impl CacheKey {
    /// Escape-hatch constructor used until key normalization is in place.
    /// Prefixed deliberately so it is greppable for removal at M1.
    pub fn raw(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    /// The underlying key string, for the tier adapters that key on bytes.
    pub fn as_raw(&self) -> &str {
        &self.0
    }

    /// Canonical principal-scoped key (M2). The principal segment is
    /// mandatory — an empty principal is the explicit `anonymous` segment,
    /// never a wildcard — so a response computed for one principal can
    /// never be served to another (cache-poisoning / privilege boundary).
    /// Segments are length-prefixed, so separator bytes inside a segment
    /// cannot forge a collision with a different segmentation. Query pairs
    /// are sorted, so parameter order does not fragment the cache.
    pub fn normalized(
        principal: &str,
        method: &str,
        path: &str,
        query: &[(impl AsRef<str>, impl AsRef<str>)],
    ) -> Self {
        fn segment(out: &mut String, value: &str) {
            out.push_str(&value.len().to_string());
            out.push(':');
            out.push_str(value);
            out.push(';');
        }
        let mut pairs: Vec<(&str, &str)> = query
            .iter()
            .map(|(k, v)| (k.as_ref(), v.as_ref()))
            .collect();
        pairs.sort_unstable();
        // DOS-B-09 (threat hunt 2026-12-25): principal kind is its
        // own segment — substituting the literal "anonymous" for an
        // empty principal made `normalized("", ..)` collide with
        // `normalized("anonymous", ..)`, a cross-principal key
        // collision waiting for a principal actually named that.
        let mut key = String::from("v2;");
        segment(
            &mut key,
            if principal.is_empty() {
                "anon"
            } else {
                "principal"
            },
        );
        segment(&mut key, principal);
        segment(&mut key, &method.to_ascii_uppercase());
        segment(&mut key, path);
        for (name, value) in pairs {
            segment(&mut key, name);
            segment(&mut key, value);
        }
        Self(key)
    }
}

/// Bookkeeping a tier keeps about itself; feeds the governor's tier promotion
/// signals at M2 and the loud-degradation logging contract (see AGENTS.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TierHealth {
    /// Generation this tier was last sealed under.
    pub sealed_at_generation: u64,
    /// Number of stale-generation hits observed since last seal
    /// (stale entries are treated as misses and re-sealed, never served).
    pub stale_generation_hits: u64,
    /// Whether reads from this tier may serve hits for the current generation.
    pub sealed: bool,
}

impl TierHealth {
    /// A freshly sealed tier health for `generation`.
    pub fn sealed_at(generation: u64) -> Self {
        Self {
            sealed_at_generation: generation,
            stale_generation_hits: 0,
            sealed: true,
        }
    }

    /// A read from another generation: the entry must be treated as a miss
    /// and recorded loudly (returning the stale value is the silent-stale bug
    /// this type exists to prevent).
    pub fn record_stale_hit(&mut self) {
        self.sealed = false;
        self.stale_generation_hits += 1;
    }
}

/// Counters a sealed tier reports to the governor (M2 promotion/demotion
/// signals and loud-degradation evidence). Monotonic for the tier's life.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// Fresh-generation hits served.
    pub hits: u64,
    /// Absent-key misses.
    pub misses: u64,
    /// Stale-generation entries refused (evicted, never served).
    pub stale_refused: u64,
    /// Entries evicted to honour the capacity bound.
    pub evictions: u64,
    /// Entries stored.
    pub puts: u64,
}

struct Entry<V> {
    generation: u64,
    value: V,
    seq: u64,
}

struct TierInner<V> {
    entries: std::collections::HashMap<CacheKey, Entry<V>>,
    stats: CacheStats,
    next_seq: u64,
}

/// A bounded sealed cache tier (M2 local tier).
///
/// Every entry is sealed under the generation it was computed in. A read
/// under any other generation is a miss: the stale entry is evicted and
/// counted (`stale_refused`), never served — schema/permission changes bump
/// [`Generation`] and thereby make every prior entry invisible without a
/// flush. Capacity is a hard bound (oldest-inserted evicted first);
/// capacity `0` disables storage entirely (fail-closed: always miss).
/// A poisoned lock degrades to miss / refused put, never to serving.
pub struct SealedTier<V> {
    capacity: usize,
    inner: std::sync::Mutex<TierInner<V>>,
}

impl<V: Clone> SealedTier<V> {
    /// A tier holding at most `capacity` entries.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            inner: std::sync::Mutex::new(TierInner {
                entries: std::collections::HashMap::new(),
                stats: CacheStats::default(),
                next_seq: 0,
            }),
        }
    }

    /// Read `key` as of `generation`; stale entries are refused + evicted.
    pub fn get(&self, key: &CacheKey, generation: u64) -> Option<V> {
        let mut inner = self.inner.lock().ok()?;
        let fresh = match inner.entries.get(key) {
            Some(entry) if entry.generation == generation => Some(entry.value.clone()),
            _ => None,
        };
        match fresh {
            Some(value) => {
                inner.stats.hits += 1;
                Some(value)
            }
            None if inner.entries.contains_key(key) => {
                inner.entries.remove(key);
                inner.stats.stale_refused += 1;
                None
            }
            None => {
                inner.stats.misses += 1;
                None
            }
        }
    }

    /// Store `value` sealed under `generation`. Returns `false` when the
    /// tier is disabled (capacity 0) or its lock is poisoned.
    pub fn put(&self, key: CacheKey, generation: u64, value: V) -> bool {
        if self.capacity == 0 {
            return false;
        }
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        if !inner.entries.contains_key(&key) && inner.entries.len() >= self.capacity {
            // DOS-B-09: batch eviction (oldest eighth, one pass) —
            // the per-put O(capacity) oldest-scan was a CPU amplifier
            // once the tier filled, the class already fixed in the
            // mcp rate limiter.
            let evict = (self.capacity / 8).max(1);
            let mut seqs: Vec<u64> = inner.entries.values().map(|entry| entry.seq).collect();
            seqs.sort_unstable();
            let cutoff = seqs.get(evict - 1).copied().unwrap_or(u64::MAX);
            let before = inner.entries.len();
            inner.entries.retain(|_, entry| entry.seq > cutoff);
            inner.stats.evictions += (before - inner.entries.len()) as u64;
        }
        let seq = inner.next_seq;
        inner.next_seq += 1;
        inner.entries.insert(
            key,
            Entry {
                generation,
                value,
                seq,
            },
        );
        inner.stats.puts += 1;
        true
    }

    /// Drop every entry (explicit invalidation; generation rebind is the
    /// normal path and needs no flush).
    pub fn clear(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.entries.clear();
        }
    }

    /// Live entry count (including not-yet-refused stale entries).
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .map(|inner| inner.entries.len())
            .unwrap_or(0)
    }

    /// Whether the tier holds no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Counter snapshot for the governor.
    pub fn stats(&self) -> CacheStats {
        self.inner
            .lock()
            .map(|inner| inner.stats)
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generations_are_monotonic_and_start_fresh() {
        let generation = Generation::initial();
        assert_eq!(generation.current(), 1);
        assert_eq!(generation.bump(), 2);
        assert_eq!(generation.bump(), 3);
        assert_eq!(generation.current(), 3);
    }

    #[test]
    fn stale_hits_unseal_a_tier_and_are_counted() {
        let mut health = TierHealth::sealed_at(2);
        assert!(health.sealed);

        health.record_stale_hit();
        assert!(!health.sealed);
        assert_eq!(health.stale_generation_hits, 1);

        // Re-sealing at the new generation resets the staleness bookkeeping.
        let resealed = TierHealth::sealed_at(3);
        assert!(resealed.sealed);
        assert_eq!(resealed.stale_generation_hits, 0);
    }

    #[test]
    fn cache_keys_are_transparent_identifiers() {
        let key = CacheKey::raw("/items/articles?fields=id&user=abc");
        assert_eq!(key.as_raw(), "/items/articles?fields=id&user=abc");
    }

    #[test]
    fn sealed_tier_never_serves_a_stale_generation() {
        let generation = Generation::initial();
        let tier = SealedTier::new(4);
        let key = CacheKey::normalized("user-a", "GET", "/items/x", &[] as &[(&str, &str)]);
        assert!(tier.put(key.clone(), generation.current(), "v1"));
        assert_eq!(tier.get(&key, generation.current()), Some("v1"));
        // Schema/permission change bumps the generation: the sealed entry
        // becomes invisible, is evicted, and the refusal is counted.
        let fresh = generation.bump();
        assert_eq!(tier.get(&key, fresh), None);
        assert_eq!(tier.stats().stale_refused, 1);
        assert!(tier.is_empty(), "stale entry evicted, not left to re-serve");
        assert_eq!(tier.get(&key, fresh), None);
        assert_eq!(tier.stats().misses, 1);
    }

    #[test]
    fn normalized_keys_isolate_principals_and_canonicalise_query_order() {
        let a = CacheKey::normalized("user-a", "get", "/items/x", &[("b", "2"), ("a", "1")]);
        let a_reordered =
            CacheKey::normalized("user-a", "GET", "/items/x", &[("a", "1"), ("b", "2")]);
        let b = CacheKey::normalized("user-b", "GET", "/items/x", &[("a", "1"), ("b", "2")]);
        let anon = CacheKey::normalized("", "GET", "/items/x", &[("a", "1"), ("b", "2")]);
        assert_eq!(a, a_reordered);
        assert_ne!(a, b, "principal is part of the key (privilege boundary)");
        assert_ne!(a, anon);
        assert_ne!(b, anon);
        // Length-prefixing: separator bytes cannot forge a segmentation.
        let forged =
            CacheKey::normalized("user-a;3:GET", "GET", "/items/x", &[] as &[(&str, &str)]);
        let plain = CacheKey::normalized("user-a", "GET", "/items/x", &[] as &[(&str, &str)]);
        assert_ne!(forged, plain);
    }

    #[test]
    fn sealed_tier_capacity_is_a_hard_bound_and_zero_disables() {
        let tier = SealedTier::new(2);
        for name in ["one", "two", "three"] {
            assert!(tier.put(CacheKey::raw(name), 1, name));
        }
        assert_eq!(tier.len(), 2);
        assert_eq!(tier.stats().evictions, 1);
        assert_eq!(tier.get(&CacheKey::raw("one"), 1), None, "oldest evicted");
        assert_eq!(tier.get(&CacheKey::raw("three"), 1), Some("three"));

        // DOS-B-09: empty principal never collides with a principal
        // literally named "anonymous".
        assert_ne!(
            CacheKey::normalized("", "GET", "/items/x", &[] as &[(&str, &str)]),
            CacheKey::normalized("anonymous", "GET", "/items/x", &[] as &[(&str, &str)])
        );

        let disabled = SealedTier::<&str>::new(0);
        assert!(!disabled.put(CacheKey::raw("x"), 1, "x"));
        assert_eq!(disabled.get(&CacheKey::raw("x"), 1), None);
    }
}
