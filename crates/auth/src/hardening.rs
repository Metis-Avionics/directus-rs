//! Defensive auth hardening (2026-12-25 rung, Leo-authorised, local).
//!
//! Fail-closed primitives the login/verify/management paths share:
//! weak-`SECRET` boot refusal, static tokens hashed at rest (with a
//! labelled legacy-plaintext migration-compat read), TOTP verification
//! for `tfa_secret` users (RFC 4226/6238, SHA-1 HMAC, base32 secret —
//! the fork's otplib shape), an in-process JWT revocation registry for
//! password/email changes (stateless access tokens carry no session
//! row to delete), and a bounded Argon2 concurrency permit so login
//! floods cannot turn password verification into memory exhaustion
//! (each fork-param verify allocates ~64 MiB).
//!
//! Limits, stated plainly: the revocation registry and the TOTP
//! replay registry are in-process only — a restart or a second
//! instance does not see them. Durable revocation needs a schema
//! column (token version / password-changed-at) the fork schema does
//! not carry; session-row deletion + static-token nulling are the
//! durable halves and are done in the DB by the callers.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use directus_core::error::DirectusError;

// ── weak SECRET refusal ──────────────────────────────────────────────────────

/// Minimum accepted `SECRET` length at boot. HS256 keys below 256
/// bits are brute-forceable offline from any captured token.
pub const MIN_SECRET_LEN: usize = 32;

const WEAK_SECRETS: &[&str] = &[
    "secret",
    "directus",
    "changeme",
    "change-me",
    "password",
    "test-secret",
    "per-boot-test-secret",
    "super-secret",
    "your-secret",
    "default",
    "development",
    "example",
    "letmein",
];

/// Boot-time `SECRET` validation (fail closed): refuse empty, short,
/// denylisted, or low-diversity secrets. The fork refuses to boot
/// without `SECRET`; this extends that posture to weak values, which
/// are publicly guessable HMAC keys. Fixture constructors that bypass
/// boot (`fork_login_defaults`) are NOT validated here — that bypass
/// is test-only and labelled at the call site.
pub fn validate_secret(secret: &str) -> Result<(), String> {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return Err("SECRET is required (refusing to boot without a signing secret)".into());
    }
    if trimmed.len() < MIN_SECRET_LEN {
        return Err(format!(
            "SECRET is too weak: {} chars, need at least {MIN_SECRET_LEN} (use a random 32+ char value)",
            trimmed.len()
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if WEAK_SECRETS
        .iter()
        .any(|weak| lower == *weak || lower.starts_with(weak))
    {
        return Err("SECRET is a known weak/default value; refusing to boot".into());
    }
    let mut seen = [false; 256];
    let mut distinct = 0usize;
    for byte in trimmed.bytes() {
        if !seen[byte as usize] {
            seen[byte as usize] = true;
            distinct += 1;
        }
    }
    if distinct < 8 {
        return Err("SECRET has too little diversity; refusing to boot".into());
    }
    Ok(())
}

// ── static tokens hashed at rest ─────────────────────────────────────────────

/// Stored-form prefix for hashed static tokens (`directus_users.token`).
/// The value after the prefix is lowercase hex SHA-256 of the token.
/// Static tokens are high-entropy bearer secrets, so a fast hash is
/// the right at-rest form (same reasoning as session-token storage in
/// most frameworks); Argon2 would add a per-request 64 MiB cost to
/// every static-token request for no gain against offline attack on
/// a 128+-bit token.
pub const STATIC_TOKEN_HASH_PREFIX: &str = "sha256:";

/// Hash a static token for storage.
pub fn hash_static_token(token: &str) -> String {
    let digest = crate::jwt::sha256(token.as_bytes());
    let mut out = String::with_capacity(STATIC_TOKEN_HASH_PREFIX.len() + 64);
    out.push_str(STATIC_TOKEN_HASH_PREFIX);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Whether a stored/presented value is already in hashed stored form.
/// A PRESENTED token in this form must never authenticate by direct
/// equality with the stored hash (pass-the-hash): callers hash the
/// presented value and compare, and refuse the legacy-plaintext arm
/// for prefixed presentations.
pub fn is_hashed_static_token(value: &str) -> bool {
    value
        .strip_prefix(STATIC_TOKEN_HASH_PREFIX)
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

// ── Argon2 concurrency permit ────────────────────────────────────────────────

/// Max concurrent Argon2 verifications/hashes through the guarded
/// entry points (login, current-password proof). Fork params
/// (m=65536 KiB) mean each in-flight verify holds ~64 MiB; 8 caps
/// the guarded surface at ~512 MiB instead of unbounded.
pub const ARGON2_MAX_CONCURRENT: usize = 8;

static ARGON2_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// RAII permit; dropping releases the slot.
#[derive(Debug)]
pub struct Argon2Permit(());

impl Drop for Argon2Permit {
    fn drop(&mut self) {
        ARGON2_IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Try to take an Argon2 slot without queueing. Refusal is a loud
/// 503 (never a silent skip of verification): under a credential
/// flood the server sheds load instead of exhausting memory.
pub fn argon2_permit() -> Result<Argon2Permit, DirectusError> {
    loop {
        let current = ARGON2_IN_FLIGHT.load(Ordering::SeqCst);
        if current >= ARGON2_MAX_CONCURRENT {
            return Err(DirectusError::ServiceUnavailable {
                service: "auth".into(),
                reason: "Too many concurrent authentication attempts.".into(),
            });
        }
        if ARGON2_IN_FLIGHT
            .compare_exchange(current, current + 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return Ok(Argon2Permit(()));
        }
    }
}

// ── JWT revocation registry (password/email change) ─────────────────────────

fn revocations() -> &'static Mutex<HashMap<String, i64>> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Hard bound: a flood of distinct revoked users must not grow the
/// map for process lifetime. Entries older than any access-token TTL
/// the fork mints (session cookie 1d is the longest) are swept on
/// insert; when still full, the oldest entry is evicted — its tokens
/// are the closest to natural expiry anyway.
pub const REVOCATION_MAX_ENTRIES: usize = 4096;
const REVOCATION_RETENTION_MS: i64 = 48 * 3_600 * 1_000;

/// Record that every access JWT for `user_id` issued at or before
/// `now_unix_ms` is revoked (password/email change, suspension,
/// deletion). In-process only (module docs).
pub fn revoke_user_tokens(user_id: &str, now_unix_ms: i64) {
    if let Ok(mut map) = revocations().lock() {
        map.retain(|_, revoked_at| now_unix_ms - *revoked_at < REVOCATION_RETENTION_MS);
        if map.len() >= REVOCATION_MAX_ENTRIES
            && !map.contains_key(user_id)
            && let Some(oldest) = map
                .iter()
                .min_by_key(|(_, revoked_at)| **revoked_at)
                .map(|(user, _)| user.clone())
        {
            map.remove(&oldest);
        }
        let entry = map.entry(user_id.to_owned()).or_insert(now_unix_ms);
        *entry = (*entry).max(now_unix_ms);
    }
}

/// Whether a JWT for `user_id` issued at `iat_unix_s` predates a
/// recorded revocation. Second-granularity `iat` vs millisecond
/// revocation: a token minted in the same second BEFORE the change
/// has `iat*1000 <= revoked_at` and is refused; a token minted in
/// the same second AFTER the change is also refused (fail closed —
/// the user re-logins a second later; the alternative admits the
/// pre-change token).
pub fn token_revoked(user_id: &str, iat_unix_s: Option<i64>) -> bool {
    let Some(iat) = iat_unix_s else {
        // No iat: cannot prove the token postdates a revocation.
        // Only refuse when a revocation exists for this user.
        return revocations()
            .lock()
            .map(|map| map.contains_key(user_id))
            .unwrap_or(true);
    };
    match revocations().lock() {
        Ok(map) => map
            .get(user_id)
            .is_some_and(|revoked_at| iat.saturating_mul(1_000) <= *revoked_at),
        // Poisoned lock: fail closed only for users we cannot clear.
        Err(_) => true,
    }
}

// ── TOTP (RFC 4226/6238) ─────────────────────────────────────────────────────

fn sha1(input: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let bit_len = (input.len() as u64) * 8;
    let mut message = input.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());

    for block in message.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut digest = [0u8; 20];
    for (chunk, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(h.iter()) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    digest
}

fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    const BLOCK: usize = 64;
    let mut block_key = [0u8; BLOCK];
    if key.len() > BLOCK {
        block_key[..20].copy_from_slice(&sha1(key));
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(BLOCK + message.len());
    for byte in &block_key {
        inner.push(byte ^ 0x36);
    }
    inner.extend_from_slice(message);
    let mut outer = Vec::with_capacity(BLOCK + 20);
    for byte in &block_key {
        outer.push(byte ^ 0x5c);
    }
    outer.extend_from_slice(&sha1(&inner));
    sha1(&outer)
}

/// Base32 decode (RFC 4648, the fork's otplib secret shape):
/// case-insensitive, spaces/hyphens ignored, padding optional.
/// Anything else refuses (`None` → the OTP gate fails closed).
fn base32_decode(raw: &str) -> Option<Vec<u8>> {
    let mut bits: u32 = 0;
    let mut bit_count: u32 = 0;
    let mut out = Vec::new();
    for ch in raw.chars() {
        let value = match ch {
            'A'..='Z' => ch as u32 - 'A' as u32,
            'a'..='z' => ch as u32 - 'a' as u32,
            '2'..='7' => ch as u32 - '2' as u32 + 26,
            ' ' | '-' | '=' => continue,
            _ => return None,
        };
        bits = (bits << 5) | value;
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            out.push((bits >> bit_count) as u8);
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

fn hotp(secret: &[u8], counter: u64) -> u32 {
    let digest = hmac_sha1(secret, &counter.to_be_bytes());
    let offset = (digest[19] & 0x0f) as usize;
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    binary % 1_000_000
}

fn replay_registry() -> &'static Mutex<HashMap<(String, u64), i64>> {
    static REGISTRY: OnceLock<Mutex<HashMap<(String, u64), i64>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Verify a 6-digit TOTP `otp` against the stored base32
/// `tfa_secret` at `now_unix_ms`, ±1 step (30 s) of clock skew.
/// A code that already verified for this user/counter is refused on
/// replay (in-process registry, module docs). Malformed secret or
/// code fails closed (`false`).
pub fn verify_totp(user_id: &str, tfa_secret: &str, otp: &str, now_unix_ms: i64) -> bool {
    let otp = otp.trim();
    if otp.len() != 6 || !otp.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Some(secret) = base32_decode(tfa_secret) else {
        return false;
    };
    let counter = (now_unix_ms.div_euclid(1_000)).div_euclid(30);
    for delta in [-1i64, 0, 1] {
        let candidate_counter = counter + delta;
        if candidate_counter < 0 {
            continue;
        }
        let expected = format!("{:06}", hotp(&secret, candidate_counter as u64));
        // Constant-time over the fixed 6-digit shape.
        let mut diff = 0u8;
        for (a, b) in expected.bytes().zip(otp.bytes()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            // Replay refusal: one acceptance per (user, counter).
            return match replay_registry().lock() {
                Ok(mut map) => {
                    map.retain(|_, accepted_at| now_unix_ms - *accepted_at < 180_000);
                    if map.len() >= REVOCATION_MAX_ENTRIES {
                        return false;
                    }
                    map.insert((user_id.to_owned(), candidate_counter as u64), now_unix_ms)
                        .is_none()
                }
                Err(_) => false,
            };
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_secret_refused_strong_accepted() {
        for weak in [
            "",
            "   ",
            "secret",
            "test-secret",
            "per-boot-test-secret",
            "short-but-diverse-123",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "abababababababababababababababab",
            "changeme-changeme-changeme-changeme",
        ] {
            assert!(validate_secret(weak).is_err(), "weak accepted: {weak:?}");
        }
        // 64-char hex (the scan-target per-boot shape) passes.
        assert!(validate_secret(&"0123456789abcdef".repeat(4)).is_ok());
        assert!(validate_secret("kX9$mQ2!vR7#nL4@pW8&zT5^yH3*jF6s").is_ok());
    }

    #[test]
    fn static_token_hash_roundtrip_and_prefix_guard() {
        let hashed = hash_static_token("static-token-value");
        assert!(is_hashed_static_token(&hashed));
        assert!(!hashed.contains("static-token-value"));
        assert_eq!(hashed, hash_static_token("static-token-value"));
        assert_ne!(hashed, hash_static_token("other-token"));
        assert!(!is_hashed_static_token("static-token-value"));
        assert!(!is_hashed_static_token("sha256:not-hex"));
        assert!(!is_hashed_static_token("sha256:abcd"));
    }

    #[test]
    fn argon2_permit_bounds_concurrency() {
        let mut permits = Vec::new();
        for _ in 0..ARGON2_MAX_CONCURRENT {
            permits.push(argon2_permit().expect("permit within cap"));
        }
        assert!(argon2_permit().is_err(), "over-cap permit granted");
        permits.pop();
        assert!(argon2_permit().is_ok(), "released slot not reusable");
    }

    #[test]
    fn revocation_refuses_pre_change_iat_only() {
        let user = "revoke-test-user";
        assert!(!token_revoked(user, Some(1_700_000_000)));
        revoke_user_tokens(user, 1_700_000_500_000);
        assert!(token_revoked(user, Some(1_700_000_499)));
        assert!(token_revoked(user, Some(1_700_000_500)));
        assert!(!token_revoked(user, Some(1_700_000_501)));
        assert!(token_revoked(user, None));
        assert!(!token_revoked("other-user", None));
    }

    #[test]
    fn sha1_and_hotp_match_rfc_vectors() {
        // FIPS 180-1 example.
        let digest = sha1(b"abc");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "a9993e364706816aba3e25717850c26c9cd0d89d");
        // RFC 4226 Appendix D: secret "12345678901234567890".
        let secret = b"12345678901234567890";
        assert_eq!(hotp(secret, 0), 755224);
        assert_eq!(hotp(secret, 1), 287082);
        assert_eq!(hotp(secret, 9), 520489);
    }

    #[test]
    fn totp_verifies_window_and_refuses_replay() {
        // Base32 of "12345678901234567890" (RFC 4226 secret).
        let secret_b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(
            base32_decode(secret_b32).as_deref(),
            Some(&b"12345678901234567890"[..])
        );
        // Counter 1 → 287082; now inside step 1.
        let now_ms = 45_000;
        assert!(verify_totp("totp-user", secret_b32, "287082", now_ms));
        // Replay of the same code refuses.
        assert!(!verify_totp("totp-user", secret_b32, "287082", now_ms));
        // A different user may use their own counter-1 code.
        assert!(verify_totp("totp-user-2", secret_b32, "287082", now_ms));
        // Wrong / malformed codes and secrets fail closed.
        assert!(!verify_totp("totp-user", secret_b32, "000000", now_ms));
        assert!(!verify_totp("totp-user", secret_b32, "28708", now_ms));
        assert!(!verify_totp("totp-user", secret_b32, "28708x", now_ms));
        assert!(!verify_totp("totp-user", "!!!", "287082", now_ms));
        assert!(!verify_totp("totp-user", "", "287082", now_ms));
        // Far outside the ±1 window refuses (counter 100 code at step 1).
        let far = format!("{:06}", hotp(b"12345678901234567890", 100));
        assert!(!verify_totp("totp-user-3", secret_b32, &far, now_ms));
    }
}
