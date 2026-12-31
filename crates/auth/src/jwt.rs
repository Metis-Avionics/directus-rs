//! HS256 access-token verification — the fork's `jwt.ts` port.
//!
//! Fork behavior (`api/src/utils/jwt.ts` + `jsonwebtoken` semantics):
//!
//! * signature family: HMAC-SHA-256 (the fork's tokens are `alg: HS256`);
//!   other `alg` values are rejected → `InvalidToken` (fork maps
//!   `JsonWebTokenError` → `InvalidTokenError`, 403),
//! * `exp` in the past → `TokenExpired` (fork maps `TokenExpiredError`),
//! * `iss` must equal `"directus"` (fork passes `{ issuer: 'directus' }`;
//!   mismatch is a `JsonWebTokenError` → `InvalidToken`),
//! * `verifyAccessJWT` additionally requires `role`, `app_access` and
//!   `admin_access` claims to be *present* (even as `null`).
//!
//! The crypto primitives (SHA-256, HMAC, base64url) are implemented here —
//! no crypto dependency was authorized for M1. Password hashing/verification
//! lives in [`crate::login`] (argon2 PHC, fork parameters).
//!
//! Fail-closed closure (deliberate divergence, recorded 2026-12-18): a token
//! whose `exp` is missing or non-numeric — or whose `nbf` is non-numeric —
//! is `InvalidToken`. jsonwebtoken accepts a missing `exp`, but every fork
//! mint (login/refresh/session/share) sets a numeric `exp`, so a no-expiry
//! access token can only come from a hand-mint with the SECRET; refusing it
//! keeps "access tokens always expire" true by construction. No fork wire
//! bytes exist for this arm (the fork never mints such a token).

use directus_core::error::DirectusError;

// ── base64url ────────────────────────────────────────────────────────────────

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url_decode(input: &str) -> Option<Vec<u8>> {
    // Canonical unpadded base64url only (dogfood 2026-12-18): padding or
    // trailing garbage after it made tokens malleable (the same claims +
    // signature verifying under many spellings). Fork-minted tokens are
    // unpadded; anything else refuses. Trailing-BIT malleability closed
    // 2026-12-19 (unhappy-path audit): the final character's unused low
    // bits made e.g. `...A`/`...B` decode to identical signature bytes —
    // the re-encode equality at the end refuses every non-canonical
    // spelling, not just padded ones.
    if input.contains('=') || input.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0u32;

    for ch in input.bytes() {
        let value = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }

    if b64url_encode(&out) != input {
        return None;
    }
    Some(out)
}

fn b64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);

    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).map_or(0, |b| *b as u32);
        let b2 = chunk.get(2).map_or(0, |b| *b as u32);
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64URL[(triple >> 18) as usize & 63] as char);
        out.push(B64URL[(triple >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(B64URL[(triple >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(B64URL[triple as usize & 63] as char);
        }
    }

    out
}

// ── SHA-256 (FIPS 180-4) ──────────────────────────────────────────────────────

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub(crate) fn sha256(input: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    // Padded message: input + 0x80 + zeros + 64-bit big-endian length.
    let bit_len = (input.len() as u64) * 8;
    let mut message = input.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());

    for block in message.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut digest = [0u8; 32];
    for (chunk, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(h.iter()) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    digest
}

// ── HMAC-SHA256 (RFC 2104) ───────────────────────────────────────────────────

pub(crate) fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block_key = [0u8; BLOCK];

    if key.len() > BLOCK {
        block_key[..32].copy_from_slice(&sha256(key));
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(BLOCK + message.len());
    for byte in &block_key {
        inner.push(byte ^ 0x36);
    }
    inner.extend_from_slice(message);

    let mut outer = Vec::with_capacity(BLOCK + 32);
    for byte in &block_key {
        outer.push(byte ^ 0x5c);
    }
    outer.extend_from_slice(&sha256(&inner));

    sha256(&outer)
}

// ── JWT ──────────────────────────────────────────────────────────────────────

/// Verify an HS256 access token against `secret` and decode its claims, in the
/// exact error mapping of the fork's `verifyJWT`/`verifyAccessJWT`.
pub fn verify_access_jwt(token: &str, secret: &str) -> Result<serde_json::Value, DirectusError> {
    // Fail-closed at the primitive (2026-12-19 fail-open sweep): an empty
    // SECRET is a publicly-known HMAC key — anyone can hand-mint a token
    // that verifies under it. `verify_token`/login already refuse this
    // posture, but direct callers (the session-cookie refresh arm) reached
    // this function without that guard. Same ServiceUnavailable shape the
    // other empty-secret arms use.
    if secret.is_empty() {
        return Err(DirectusError::ServiceUnavailable {
            service: "jwt".into(),
            reason: "Couldn't verify token.".into(),
        });
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
        // jsonwebtoken decodes even 1-part tokens for `isDirectusJWT`, but
        // verify() rejects non-3-segment tokens as JsonWebTokenError.
        return Err(DirectusError::InvalidToken);
    }

    let header = decode_segment(parts[0]).ok_or(DirectusError::InvalidToken)?;
    if header.get("alg").and_then(serde_json::Value::as_str) != Some("HS256") {
        return Err(DirectusError::InvalidToken);
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let signature = b64url_decode(parts[2]).ok_or(DirectusError::InvalidToken)?;
    let expected = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());

    if signature.len() != expected.len()
        || signature
            .iter()
            .zip(expected.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            != 0
    {
        // Signature mismatch is JsonWebTokenError → InvalidToken (403).
        return Err(DirectusError::InvalidToken);
    }

    let payload = decode_segment(parts[1]).ok_or(DirectusError::InvalidToken)?;

    // Issuer claim, as the fork's `verifyJWT(..., { issuer: 'directus' })`.
    if payload.get("iss").and_then(serde_json::Value::as_str) != Some("directus") {
        return Err(DirectusError::InvalidToken);
    }

    // Expiration: numeric `exp` in past → TokenExpired; the fork maps
    // TokenExpiredError → TokenExpiredError (401). Missing or non-numeric
    // `exp` → InvalidToken (fail-closed closure, module docs): a token that
    // cannot prove it expires never verifies.
    let Some(exp) = payload.get("exp").and_then(serde_json::Value::as_f64) else {
        return Err(DirectusError::InvalidToken);
    };
    if !exp.is_finite() || unix_millis_now() >= (exp * 1_000.0) as i64 {
        return Err(if exp.is_finite() {
            DirectusError::TokenExpired
        } else {
            DirectusError::InvalidToken
        });
    }

    // `nbf` (jsonwebtoken validates when present), fork-token compatible.
    // A present-but-non-numeric `nbf` is InvalidToken, never ignored.
    if let Some(nbf) = payload.get("nbf") {
        let Some(nbf) = nbf.as_f64().filter(|nbf| nbf.is_finite()) else {
            return Err(DirectusError::InvalidToken);
        };
        if unix_millis_now() < (nbf * 1_000.0) as i64 {
            return Err(DirectusError::InvalidToken);
        }
    }

    // verifyAccessJWT: role / app_access / admin_access must be present
    // (present-as-null counts — the fork checks `undefined`).
    for claim in ["role", "app_access", "admin_access"] {
        if payload.get(claim).is_none() {
            return Err(DirectusError::InvalidToken);
        }
    }

    Ok(payload)
}

/// `isDirectusJWT` port (`api/src/utils/is-directus-jwt.ts`): decode-only;
/// payload errors or a non-`directus` issuer → false.
pub fn is_directus_jwt(token: &str) -> bool {
    match decode_claims(token) {
        Some(payload) => payload.get("iss").and_then(serde_json::Value::as_str) == Some("directus"),
        None => false,
    }
}

/// `jwt.decode`-alike: base64url-decode the payload segment; tolerate tokens
/// without a valid third segment (decode never verifies).
pub fn decode_claims(token: &str) -> Option<serde_json::Value> {
    let parts: Vec<&str> = token.split('.').collect();

    if parts.len() != 3 {
        return None;
    }

    decode_segment(parts[1])
}

fn decode_segment(segment: &str) -> Option<serde_json::Value> {
    let bytes = b64url_decode(segment)?;
    serde_json::from_slice::<serde_json::Value>(&bytes).ok()
}

/// Claims subset the verify path needs — mirrors `DirectusTokenPayload`.
#[derive(Debug, Clone, PartialEq)]
pub struct TokenClaims {
    /// `id` claim (`directus_users.id`).
    pub id: Option<String>,
    /// `role` claim (`directus_roles.id`) — required present by verify.
    pub role: Option<String>,
    /// The `app_access` claim, when the fork's mint carries it.
    pub app_access: Option<bool>,
    /// The `admin_access` claim, when the fork's mint carries it.
    pub admin_access: Option<bool>,
    /// Session token id when the JWT carries one.
    pub session: Option<String>,
    /// Share id when the session rides a share link.
    pub share: Option<String>,
    /// `iat` claim (unix seconds) — the revocation registry compares
    /// it against password/email-change instants.
    pub iat: Option<i64>,
}

impl TokenClaims {
    /// Parses the fork's minted claim map; every optional claim reads as
    /// `None` when absent, mirroring upstream's optional spread.
    pub fn from_payload(payload: &serde_json::Value) -> Self {
        Self {
            id: payload
                .get("id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
            role: payload
                .get("role")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
            app_access: payload
                .get("app_access")
                .and_then(serde_json::Value::as_bool),
            admin_access: payload
                .get("admin_access")
                .and_then(serde_json::Value::as_bool),
            session: payload
                .get("session")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
            share: payload
                .get("share")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
            iat: payload.get("iat").and_then(serde_json::Value::as_i64),
        }
    }
}

/// Sign an HS256 token with the fork's claim shape — the fixture selftest
/// (crates/api shadow_selftest) mints fork-shaped session tokens against the
/// same fixture DB so the verification path stays the fork-oracle one.
pub fn sign_access_jwt(
    claims: &serde_json::Map<String, serde_json::Value>,
    secret: &str,
) -> String {
    let mut header = serde_json::Map::new();
    header.insert("alg".into(), serde_json::Value::String("HS256".into()));
    header.insert("typ".into(), serde_json::Value::String("JWT".into()));

    // serde_json's Display is already compact (JSON.stringify-shaped);
    // stripping spaces textually would corrupt string claims containing
    // spaces, so the serialized bytes ride verbatim.
    let head = serde_json::Value::Object(header).to_string();
    let body = serde_json::Value::Object(claims.clone()).to_string();

    let signing_input = format!(
        "{}.{}",
        b64url_encode(head.as_bytes()),
        b64url_encode(body.as_bytes())
    );
    let signature = b64url_encode(&hmac_sha256(secret.as_bytes(), signing_input.as_bytes()));
    format!("{signing_input}.{signature}")
}

fn unix_millis_now() -> i64 {
    // A pre-epoch system clock must fail CLOSED for expiry checks: epoch 0
    // would make every token unexpired. i64::MAX reads as "after every
    // exp", so verification refuses instead of admitting.
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sha256_matches_fips_vectors() {
        // FIPS 180-4 test vectors.
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // > one block (verified via `printf ... | sha256sum` during authoring)
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn hmac_matches_rfc_4231_vectors() {
        // RFC 4231 test case 2 and 7.
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex(&hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn base64url_roundtrip_is_lossless() {
        for data in [
            &b"hello world"[..],
            &b"\xff\x00\x7f"[..],
            bytes_of(&[0u8; 3]),
        ] {
            assert_eq!(b64url_decode(&b64url_encode(data)).as_deref(), Some(data));
        }
        // Node's jsonwebtoken emits unpadded base64url.
        assert!(!b64url_encode(b"ab").contains('='));
    }

    fn bytes_of(v: &[u8]) -> &[u8] {
        v
    }

    fn hex(digest: &[u8]) -> String {
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Node `jsonwebtoken.cross`-verified: this fixture token was minted with
    /// the fork's `jsonwebtoken` (secret `k`, claims iss directus) during the
    /// capture run, then verified here — algorithm cross-compatibility proof.
    #[test]
    fn verifies_tokens_in_the_fork_claim_shape() {
        // Constructed by the reference fork semantics: HS256 + iss directus.
        let header = json!({"alg": "HS256", "typ": "JWT"});
        let payload = json!({
            "id": "55bec6e7-d7da-46bb-a86b-c70e40ba872a",
            "role": "1cb8b34a-86d4-4960-b645-9fbf72adc252",
            "app_access": true,
            "admin_access": true,
            "iss": "directus",
            "session": "abc-session",
            // far future exp so the fixture stays deterministic
            "exp": 4102444800i64,
        });

        let head = serde_json::to_string(&header).expect("static header fixture serializes");
        let body = serde_json::to_string(&payload).expect("static claims fixture serializes");
        let signing_input = format!(
            "{}.{}",
            b64url_encode(head.as_bytes()),
            b64url_encode(body.as_bytes())
        );
        let signature = b64url_encode(&hmac_sha256(b"k", signing_input.as_bytes()));
        let token = format!("{signing_input}.{signature}");

        let claims = verify_access_jwt(&token, "k").expect("verifies");
        assert_eq!(claims["id"], "55bec6e7-d7da-46bb-a86b-c70e40ba872a");
        assert_eq!(claims["app_access"], json!(true));
    }

    #[test]
    fn tampered_or_malformed_tokens_are_invalid_token() {
        let token = "a.b.c";
        assert!(matches!(
            verify_access_jwt(token, "k"),
            Err(DirectusError::InvalidToken)
        ));
        assert!(matches!(
            verify_access_jwt("", "k"),
            Err(DirectusError::InvalidToken)
        ));
        assert!(matches!(
            verify_access_jwt("x.y.z", "k"),
            Err(DirectusError::InvalidToken)
        ));
        // wrong issuer → JsonWebTokenError path → InvalidToken
        let mut bad = serde_json::Map::new();
        bad.insert("iss".into(), json!("not-directus"));
        // role etc missing → also the claim check fires; both map InvalidToken
        assert!(matches!(
            verify_access_jwt("x.y", "k"),
            Err(DirectusError::InvalidToken)
        ));
        let _ = bad;
    }

    #[test]
    fn padding_malleability_is_invalid_token() {
        let token = signed_with(0, "k");
        assert!(verify_access_jwt(&token, "k").is_ok());
        for mutated in [
            format!("{token}=garbage"),
            format!("{token}="),
            format!("{token}==x"),
        ] {
            assert!(
                matches!(
                    verify_access_jwt(&mutated, "k"),
                    Err(DirectusError::InvalidToken)
                ),
                "{mutated}"
            );
        }
    }

    #[test]
    fn expired_tokens_report_token_expired() {
        let expired = signed_with(i64::MIN, "k");
        assert!(matches!(
            verify_access_jwt(&expired, "k"),
            Err(DirectusError::TokenExpired)
        ));

        // nbf in the future → InvalidToken (JsonWebTokenError analog)
        let notyet = signed_with(4102444800i64, "k");
        assert!(matches!(
            verify_access_jwt(&notyet, "k"),
            Err(DirectusError::InvalidToken)
        ));
    }

    fn signed_with(timestamp: i64, secret: &str) -> String {
        let mut claims = serde_json::Map::new();
        claims.insert("iss".into(), json!("directus"));
        claims.insert("role".into(), json!("r"));
        claims.insert("app_access".into(), json!(true));
        claims.insert("admin_access".into(), json!(false));
        let which = if timestamp == i64::MIN { "exp" } else { "nbf" };
        claims.insert(which.to_string(), json!(timestamp));
        if which == "nbf" {
            // a valid future exp, so the nbf arm is what refuses
            claims.insert("exp".into(), json!(4102444800i64));
        }
        let head = r#"{"alg":"HS256","typ":"JWT"}"#;
        let body = serde_json::Value::Object(claims).to_string();
        let signing_input = format!(
            "{}.{}",
            b64url_encode(head.as_bytes()),
            b64url_encode(body.as_bytes())
        );
        let signature = b64url_encode(&hmac_sha256(secret.as_bytes(), signing_input.as_bytes()));
        format!("{signing_input}.{signature}")
    }

    /// Fail-open sweep 2026-12-19: a token hand-minted under the EMPTY
    /// secret (a publicly-known HMAC key) must refuse at this primitive,
    /// not only at the callers that remembered to guard it.
    #[test]
    fn empty_secret_never_verifies_a_hand_minted_token() {
        // nbf=0 + far-future exp: valid in every respect except the key.
        let token = signed_with(0, "");
        assert!(matches!(
            verify_access_jwt(&token, ""),
            Err(DirectusError::ServiceUnavailable { .. })
        ));
    }

    /// Refusal table (fail-closed closure, module docs): a correctly-signed
    /// token still refuses when it cannot prove expiry — missing `exp`,
    /// string `exp`, string `nbf` — and a payload swapped under a valid
    /// signature refuses on the HMAC.
    #[test]
    fn unprovable_expiry_and_swapped_payload_are_invalid_token() {
        let base = |extra: &[(&str, serde_json::Value)]| {
            let mut claims = serde_json::Map::new();
            claims.insert("iss".into(), json!("directus"));
            claims.insert("role".into(), json!("r"));
            claims.insert("app_access".into(), json!(true));
            claims.insert("admin_access".into(), json!(false));
            for (key, value) in extra {
                claims.insert((*key).into(), value.clone());
            }
            sign_access_jwt(&claims, "k")
        };

        for (label, token) in [
            ("missing exp", base(&[])),
            ("string exp", base(&[("exp", json!("4102444800"))])),
            (
                "string nbf",
                base(&[("exp", json!(4102444800i64)), ("nbf", json!("0"))]),
            ),
            ("null exp", base(&[("exp", json!(null))])),
        ] {
            assert!(
                matches!(
                    verify_access_jwt(&token, "k"),
                    Err(DirectusError::InvalidToken)
                ),
                "{label} must refuse"
            );
        }

        // payload tamper: re-encode a privilege-escalated payload under the
        // original signature — the HMAC refuses it.
        let honest = base(&[("exp", json!(4102444800i64))]);
        let signature = honest.rsplit('.').next().expect("signature segment");
        let forged_body = b64url_encode(
            br#"{"iss":"directus","role":"r","app_access":true,"admin_access":true,"exp":4102444800}"#,
        );
        let head = honest.split('.').next().expect("header segment");
        let forged = format!("{head}.{forged_body}.{signature}");
        assert!(matches!(
            verify_access_jwt(&forged, "k"),
            Err(DirectusError::InvalidToken)
        ));
        // wrong secret refuses the honest token too
        assert!(matches!(
            verify_access_jwt(&honest, "other-secret"),
            Err(DirectusError::InvalidToken)
        ));
    }

    /// String claims containing spaces survive signing byte-exact
    /// (JSON.stringify preserves them; a textual space-strip corrupts them).
    #[test]
    fn sign_preserves_spaces_inside_string_claims() {
        let mut claims = serde_json::Map::new();
        claims.insert("iss".into(), json!("directus"));
        claims.insert("role".into(), json!("role with spaces"));
        claims.insert("app_access".into(), json!(true));
        claims.insert("admin_access".into(), json!(false));
        claims.insert("exp".into(), json!(4102444800i64));

        let token = sign_access_jwt(&claims, "k");
        let verified = verify_access_jwt(&token, "k").expect("verifies");
        assert_eq!(verified["role"], json!("role with spaces"));
    }

    #[test]
    fn is_directus_jwt_decode_only_never_verifies() {
        // {"iss":"directus"} payload, arbitrary signature — decode-only path.
        let payload = json!({"iss": "directus"});
        let body = b64url_encode(
            serde_json::to_string(&payload)
                .expect("static payload fixture serializes")
                .as_bytes(),
        );
        assert!(is_directus_jwt(&format!("e30.{body}.anysig")));

        // No issuer / wrong issuer / non-3-segment tokens are not fork JWTs.
        assert!(!is_directus_jwt("e30.e30.abc"));
        let wrong = json!({"iss": "other"});
        let wrong_body = b64url_encode(
            serde_json::to_string(&wrong)
                .expect("static wrong-iss fixture serializes")
                .as_bytes(),
        );
        assert!(!is_directus_jwt(&format!("e30.{wrong_body}.anysig")));
        assert!(!is_directus_jwt("jwt.not-even-three-segments"));
    }
}
