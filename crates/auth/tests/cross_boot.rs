//! Cross-boot token proof: a token issued by the live Node reference must
//! verify in the Rust port. Requires a running fork (runbook port 8061) and
//! env `RS_NODE_TOKEN` + `RS_NODE_SECRET`; skipped (non-failing) when unset so
//! the default battery stays hermetic.
//!
//! Procedure used during the M1 capture (see docs/SESSION_NOTES.md): login to
//! the reference (`POST /auth/login`), then run
//! `RS_NODE_TOKEN=<access_token> RS_NODE_SECRET=<SECRET> cargo test -p
//! directus-auth --test cross_boot`.

#![cfg(feature = "loom-tests")]

use directus_auth::jwt::verify_access_jwt;

#[tokio::test]
async fn node_issued_access_token_verifies() {
    let Ok(token) = std::env::var("RS_NODE_TOKEN") else {
        eprintln!("cross-boot proof skipped: RS_NODE_TOKEN unset");
        return;
    };
    let secret = std::env::var("RS_NODE_SECRET").unwrap_or_default();

    let payload = verify_access_jwt(&token, &secret)
        .expect("Node-issued access token must verify in the Rust port (HS256 + iss directus)");

    assert_eq!(
        payload.get("iss").and_then(serde_json::Value::as_str),
        Some("directus")
    );
    assert!(
        payload.get("session").is_some() || payload.get("id").is_some(),
        "fork access tokens carry a session or id claim"
    );
}
