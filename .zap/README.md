# .zap/ — OWASP ZAP configuration for directus-rs security scanning

`security.yml` (.github/workflows) runs ZAP against the throwaway scan target
(`cargo xtask scan-target` → `http://127.0.0.1:8057`, a fixture-seeded sqlite
that is created and destroyed per job — never a shared instance).

| file | role |
|------|------|
| `baseline-rules.conf` | the committed rule configuration — BOTH ZAP jobs use it ("same target/config"); posture decisions documented line-by-line |
| `baseline-full.json` | the committed baseline for the weekly STRICT gate: fingerprints of accepted alerts; a NEW high-risk alert fails the job (`scripts/security/baseline_diff.py`); extend by PR only |

## The auth decision (recorded, honest path)

**The fixturated scan target ships a KNOWN TOKEN — there is no login route to
drive.** The Rust api's auth surface is the extracted-token middleware only:
`/auth/login` does not exist yet (crates/api/src/state.rs documents the M4
seam), so dynamic login-then-scan is not possible today; the alternative would
have been to fake dynamic auth over the static token, which is dishonest
tooling.

What `cargo xtask scan-target` does instead, deterministically at every boot:

1. seeds the throwaway sqlite with the engine-fixture shape (same statements
   the conformance selftest uses — never via network mutation);
2. inserts a `directus_sessions` row for a scan-only session;
3. mints the fork-shaped HS256 JWT (`directus_auth::jwt::sign_access_jwt`)
   with the committed fixture SECRET — a test constant in
   `crates/api/tests/shadow_selftest.rs`, not a credential;
4. publishes the token in `target/scan-target.state.json`; the workflow reads
   it with `jq` and hands it to ZAP via the action's supported

   ```yaml
   env:
     ZAP_AUTH_HEADER: Authorization
     ZAP_AUTH_HEADER_VALUE: Bearer <token from state>
   ```

   (zaproxy actions forward `ZAP_AUTH_HEADER` / `ZAP_AUTH_HEADER_VALUE` into
   the container; every request the scanners make is authenticated as the
   seeded admin).

The token is deterministic under the committed fixture seed (same claims, same
SECRET ⇒ same JWT bytes on every boot). It authorizes ONLY the throwaway
booted instance that minted it. No secret material lives in this repo, no
GitHub variable or cache holds a token, and findings never echo the token (the
normalizers redact nothing today ONLY because the target is throwaway — see
docs/SECURITY_SCANNING.md §threat-vectors for the M3/M4 note on secrets).
