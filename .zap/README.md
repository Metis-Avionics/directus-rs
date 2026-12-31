# .zap/ — OWASP ZAP configuration for directus-rs security scanning

`security.yml` (.github/workflows) runs ZAP against the throwaway scan target
(`cargo xtask scan-target` → `http://127.0.0.1:8057`, a fixture-seeded sqlite
that is created and destroyed per job — never a shared instance).

| file | role |
|------|------|
| `baseline-rules.conf` | the committed rule configuration — BOTH ZAP jobs use it ("same target/config"); posture decisions documented line-by-line |
| `baseline-full.json` | the committed baseline for the weekly STRICT gate: fingerprints of accepted alerts; a NEW high-risk alert fails the job (`scripts/security/baseline_diff.py`); extend by PR only |

## The auth decision (recorded; fixture token retired 2026-12-18)

**The scan target authenticates by REAL LOGIN.** The M4 `/auth/login` route
landed, so the old known-fixture-token path (seeded session row + JWT minted
over the committed fixture SECRET) was replaced — it survives only in git
history and the dated living.toml session log.

What `cargo xtask scan-target` does at every boot:

1. seeds the throwaway sqlite with the engine-fixture shape (same statements
   the conformance selftest uses — never via network mutation) plus the
   login-path extension (auth columns/tables, auth_login battery shape);
2. generates the admin scan persona's password per boot (argon2 hash seeded
   via `directus_auth::hash_password`; plaintext never published) and boots
   the api with a per-boot random `SECRET`;
3. `POST /auth/login`s over loopback and asserts an authenticated probe
   before publishing — login/probe failure fails the boot closed;
4. publishes the login-issued token in `target/scan-target.state.json`
   (`auth_mode: "login"`; `token: null` while login-pending — poll); the
   workflow reads it with `jq` and hands it to ZAP via the action's supported

   ```yaml
   env:
     ZAP_AUTH_HEADER: Authorization
     ZAP_AUTH_HEADER_VALUE: Bearer <token from state>
   ```

   (zaproxy actions forward `ZAP_AUTH_HEADER` / `ZAP_AUTH_HEADER_VALUE` into
   the container; every request the scanners make is authenticated as the
   seeded admin).

The token is per-boot (real login, per-boot credentials, scan-boot
`ACCESS_TOKEN_TTL = hold + 900s` — static-header tools cannot rotate
mid-stage; refresh token published alongside for between-stage rotation,
logout at teardown). It authorizes ONLY the throwaway booted instance that
issued it. No secret material lives in this repo, no GitHub variable or
cache holds a token, and findings never echo the token.
