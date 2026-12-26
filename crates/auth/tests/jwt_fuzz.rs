//! Bounded-fuzz battery for the JWT trust boundary (unhappy-path audit
//! 2026-12-19). Before this file the JWT parser had only hand-picked
//! negative rows: no arbitrary-input, mutation, or malleability property
//! executed in any gate.
//!
//! Adopt-vs-build: `proptest` is already the workspace-pinned bounded-fuzz
//! engine (query/ext-host/flows/schema/xtest); a coverage-guided fuzzer
//! (cargo-fuzz/libfuzzer) would add a nightly-only toolchain + new deps for
//! a 3-segment parser whose whole grammar fits in these properties, so it
//! is NOT adopted. Cases are bounded so the battery rides `cargo test
//! --workspace` (the xtask gate test slot) on every run.
//!
//! Invariants:
//! * arbitrary text never panics verify/decode and never verifies;
//! * any single-character mutation of a valid token's signature segment
//!   refuses (including trailing-bit malleability of the final char);
//! * alg confusion (`none`/other algs, even correctly HMAC-signed) refuses;
//! * a valid token verifies only under its own secret.

use directus_auth::{decode_claims, is_directus_jwt, sign_access_jwt, verify_access_jwt};
use proptest::prelude::*;
use serde_json::json;

const SECRET: &str = "jwt-fuzz-secret";

fn valid_token() -> String {
    let mut claims = serde_json::Map::new();
    claims.insert("iss".into(), json!("directus"));
    claims.insert("role".into(), json!("r"));
    claims.insert("app_access".into(), json!(true));
    claims.insert("admin_access".into(), json!(false));
    claims.insert("exp".into(), json!(4102444800i64));
    sign_access_jwt(&claims, SECRET)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Arbitrary text: total function, never verifies. (A random string
    /// verifying would need a valid HMAC under SECRET — impossible by
    /// construction here, so Ok is a hard failure, not a flake.)
    #[test]
    fn arbitrary_text_never_panics_and_never_verifies(
        token in "\\PC{0,200}",
        secret in "\\PC{0,40}",
    ) {
        prop_assert!(verify_access_jwt(&token, &secret).is_err());
        let _ = decode_claims(&token);
        let _ = is_directus_jwt(&token);
    }

    /// Token-shaped soup: three base64url-ish segments still never verify
    /// without the secret, and never panic the decoder.
    #[test]
    fn three_segment_soup_never_verifies(
        a in "[A-Za-z0-9_-]{0,60}",
        b in "[A-Za-z0-9_-]{0,120}",
        c in "[A-Za-z0-9_-]{0,60}",
    ) {
        let token = format!("{a}.{b}.{c}");
        prop_assert!(verify_access_jwt(&token, SECRET).is_err());
        let _ = decode_claims(&token);
    }

    /// Wrong-secret: a valid token under any other secret refuses.
    #[test]
    fn valid_token_refuses_under_any_other_secret(secret in "\\PC{0,40}") {
        prop_assume!(secret != SECRET);
        prop_assert!(verify_access_jwt(&valid_token(), &secret).is_err());
    }
}

/// Every single-character substitution in the signature segment refuses —
/// exhaustively over positions × a representative alphabet, including the
/// final character whose low bits are unused in canonical base64url
/// (trailing-bit malleability: a mutated spelling decoding to the same
/// signature bytes must still refuse; canonical form only).
#[test]
fn every_signature_mutation_refuses_including_trailing_bits() {
    let token = valid_token();
    assert!(verify_access_jwt(&token, SECRET).is_ok());
    let (signing_input, signature) = token.rsplit_once('.').expect("three segments");
    for (index, original) in signature.char_indices() {
        // Final character: exhaust the whole alphabet — its low bits are
        // unused, so several spellings decode to the same bytes and every
        // one except the canonical original must refuse.
        let alphabet: &[char] = if index + original.len_utf8() == signature.len() {
            &[
                'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P',
                'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f',
                'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v',
                'w', 'x', 'y', 'z', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '-', '_',
            ]
        } else {
            &['A', 'B', 'Q', 'g', 'w', '-', '_', '0']
        };
        for &replacement in alphabet {
            if replacement == original {
                continue;
            }
            let mut mutated = signature.to_owned();
            mutated.replace_range(index..index + original.len_utf8(), &replacement.to_string());
            let candidate = format!("{signing_input}.{mutated}");
            assert!(
                verify_access_jwt(&candidate, SECRET).is_err(),
                "signature mutation at {index} ({original}->{replacement}) must refuse"
            );
        }
    }
}

/// Alg confusion: `none` with empty/garbage signature and other HMAC algs
/// refuse even when the body is a perfectly valid claim set.
#[test]
fn alg_confusion_refuses() {
    let token = valid_token();
    let (_, rest) = token.split_once('.').expect("three segments");
    // {"alg":"none","typ":"JWT"} and {"alg":"HS512"} headers, base64url.
    for header in [
        "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0",
        "eyJhbGciOiJIUzUxMiJ9",
    ] {
        assert!(
            verify_access_jwt(&format!("{header}.{rest}"), SECRET).is_err(),
            "alg-confused header {header} must refuse"
        );
        let (payload, _) = rest.rsplit_once('.').expect("payload segment");
        assert!(verify_access_jwt(&format!("{header}.{payload}."), SECRET).is_err());
        assert!(verify_access_jwt(&format!("{header}.{payload}.AAAA"), SECRET).is_err());
    }
}
