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
//! What exists today: [`Generation`] (monotonic token), [`CacheKey`] (the
//! normalized request key), and [`TierHealth`] for tier bookkeeping. The tier
//! trait itself lands with M2 when `daf-six` is wired behind it.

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
}
