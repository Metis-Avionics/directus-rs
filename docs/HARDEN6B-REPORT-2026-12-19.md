# Hardening round 6 lane B — report (2026-12-19)

Branch `harden6/auth-surfaces-2026-12-19` from `18560c8`, own worktree
`directus-harden6b`. Pre-registration committed first (`77ffd84`).
Local only: nothing pushed, merged, published, or bundled.

## Plain English

The refresh token could be spent more than once. If the same refresh
token was presented by several requests at the same moment — or raced
against logout — every presenter got a fresh access token, and the
losers got a refresh token that exists nowhere in the database. That
is fixed: rotation is now a compare-and-swap proved inside one
transaction, so exactly one presenter wins. A suspended, deleted, or
demoted user's access token also kept working until it expired; it is
now rechecked against the user row on every request. Permission
revocation landing mid-request was honoured from a stale list; it is
re-proved at fetch time. The MCP rate limiter ran *after*
authentication despite the docs saying before, so unauthenticated
floods reached token verification; layer order is fixed. Ambiguous
credentials (duplicate tokens, duplicate cookies, duplicate
`tool_mode`) resolved to the more permissive reading; they now
refuse. Bridge mail/notification recipients accepted parser-ambiguous
forms a downstream mailer could deliver elsewhere; they now refuse.
Cookies gained the Secure env knobs and the API gained baseline
security headers; CORS remains deny-by-absence.

## Findings, fixes, provenance

Dependency-fix provenance (Leo ruling 2026-12-19 11:07): every finding
below traces to **local directus-rs** code. No theDAF/theSix root was
found in this lane: the MCP limiter's daf-resilience `TokenBucket` is
wrapped in a local mutex (atomicity held), and theSix/directus-cache
is not wired into the permission path (only schema-registry
generation), so there is no upstream patch and no inheritance claim.
Gap stated plainly: when policy caching lands on daf-six, S2 must be
re-run against that cache.

| # | Sev | Finding | Fix (owning layer) | Named test |
|---|-----|---------|--------------------|------------|
| 1 | High | Stateless refresh UPDATE effect unchecked: concurrent reuse + logout race mint access tokens and phantom refresh tokens | CAS proof inside one tx (`crates/auth/src/login.rs`) | `harden6b_concurrent_stateless_refresh_mints_exactly_one_successor`, `harden6b_logout_racing_refresh_never_mints_phantom_token` |
| 2 | High | Stateful refresh: continuation-row bump and new-row insert unproved — logout in the window resurrects/points at dead row | existence/pointing proof inside tx (same file) | `harden6b_concurrent_stateful_refresh_converges_on_one_token` (held pin) |
| 3 | High | Stateless JWT trusted claims until exp: suspended/deleted user verifies; demoted role keeps admin tree | per-request user recheck: existence + active + current role (`crates/auth/src/verify.rs`); share JWTs unchanged | `harden6b_jwt_for_suspended_user_is_refused`, `harden6b_jwt_for_deleted_user_is_refused`, `harden6b_jwt_role_claim_does_not_outlive_revocation` |
| 4 | Medium | Permission revocation / ip_access tightening between `fetch_policies` and `fetch_permissions` honoured from stale list | revalidate linkage + ip at permission fetch (`crates/permissions/src/policy.rs`) | `harden6b_access_revoked_between_policy_and_permission_fetch_denies`, `harden6b_ip_access_tightened_between_fetches_denies` |
| 5 | Medium | MCP axum layer order inverted vs documented fork order: auth before rate-limit | layers reordered, limiter outermost (`crates/mcp/src/router.rs`) | `harden6b_rate_limit_precedes_authentication` |
| 6 | Medium | Ambiguity widened: duplicate `tool_mode` → registry; duplicate `access_token` last-wins; duplicate Authorization first-wins; duplicate session cookie first-wins | refuse / least-permissive (`crates/mcp`, `crates/api/src/auth/mod.rs`) | `harden6b_duplicate_tool_mode_never_widens_to_registry`, `harden6b_duplicate_access_token_params_refuse`, `harden6b_duplicate_cookie_names_refuse_when_values_differ` |
| 7 | Medium | Bridge mail/notification recipient parser differentials (multi angle-addr, header injection, list smuggling past glob) | strict address grammar, single-recipient check (`crates/ext-host/src/capability.rs`) | `harden6b_ambiguous_mail_addresses_refuse`, `harden6b_notification_recipient_list_refuses` |
| 8 | Low | IPv4-mapped IPv6 peer never matched IPv4 ip_access rows (dual-stack lockout); `+8` CIDR prefix accepted | mapped normalization both sides, digits-only prefix (`crates/core/src/ip.rs`) | `harden6b_mapped_ipv6_and_spoof_spellings` (red pre-fix, run recorded) |
| 9 | Low | Cookie Secure absent with no knob; no security headers | `REFRESH_TOKEN_COOKIE_SECURE`/`SESSION_COOKIE_SECURE` env (default off = fork parity), nosniff/DENY/no-referrer on api responses, CORS deny-by-absence pinned | `harden6b_secure_cookie_appends_secure_flag`, `harden6b_security_headers_and_no_cors_allow` |

Held pins (surface already failed closed, now regression-locked):
login limiter admits exactly `allowed` under 32-thread contention;
mail rate budget exact under 32-thread contention across clones;
stateful refresh converges on one carried token.

## Framework mapping

Verified in mitred pinned data (`mitred-failopen/data`,
enterprise-attack.json + d3fend-counters.json): ATT&CK T1550 Use
Alternate Authentication Material, T1078 Valid Accounts, T1110 Brute
Force; D3FEND D3-CR Credential Revocation, D3-ANCI Authentication
Cache Invalidation, D3-CRO Credential Rotation, D3-UAP User Account
Permissions (all present as counters in the pinned file). CWE/CAPEC:
**unverified** — no CWE/CAPEC dataset exists in the pinned data dir,
so no ids are claimed.

## Closures / Leo decisions

1. **Cookie Secure default**: implemented as env knobs, default OFF
   for fork byte parity on plain-HTTP dev. Leo call: default ON when
   `PUBLIC_URL` is https, or keep explicit-env only? TLS deployments
   must set both knobs today.
2. **HSTS/CORS allowlist**: HSTS deliberately absent (no TLS posture
   in this rung); CORS is deny-by-absence with no allowlist surface.
   Both land with the TLS/CORS product call, not silently.
3. **JWT recheck cost/posture**: one extra user-row query per
   user-claim JWT request; fork diverges (fork trusts claims). Leo
   call if parity must win over revocation latency. Access-JWT
   denylist still does not exist — logout of a json/cookie access
   JWT remains bounded by `ACCESS_TOKEN_TTL` (documented earlier).
4. **Refresh linearization**: a refresh that fully rotates before
   logout's delete is a completed refresh; logout of the old token
   then silent-succeeds (fork shape). No phantom/resurrection remains.
5. **Mail display names with commas** (`Last, First <a@b>`) now
   refuse (fail-closed grammar) — operator-visible if extensions use
   them.
6. Mapped-CIDR rows like `::ffff:10.0.0.0/104` deny (prefix >32 after
   normalization) — write IPv4 CIDR rows instead.

## Mitred capability improvement (this round)

Reusable probe patterns for mitred, each with a named regression test
as the oracle: (a) barrier-synchronised credential-reuse race
(refresh-token double-spend + logout race, phantom-token assertion);
(b) revocation-interleaving probe (revoke between the two fetches a
gate performs); (c) parameter-pollution ambiguity battery (duplicate
token/mode/cookie params must resolve least-permissive); (d)
middleware-order probe (limiter-before-auth via exhausted-window
429-on-garbage-token); (e) recipient parser-differential battery for
bridge/mail scopes. These are auth-surface unhappy-concurrency
harnesses mitred can run against any target with the same shapes.

## Verification (scoped)

All numbers carry their scope; no workspace-green claim, full
`cargo xtask ci` not run (shared-CPU contention + a VM restart
mid-lane; compile of the default-feature api/console surface was
abandoned for the API-only feature set below).

- Red pre-fix: `harden6b_mapped_ipv6_and_spoof_spellings` FAILED on
  base code (directus-core lib scope, run recorded). Other named
  tests were written before their fixes; their pre-fix failure is by
  construction/inspection, not each individually executed red —
  stated honestly rather than claimed.
- `harden6b` filter, lib+tests of core/auth/permissions/mcp/ext-host:
  17 passed / 0 failed (auth 7, core 1, ext-host 3, mcp 3,
  permissions 3).
- Regression, lib+tests of core/auth/permissions/mcp: 143 passed /
  0 failed / 0 ignored.
- Regression, ext-host lib + bridge_subscopes + bridge_allowlist:
  88 passed / 1 failed — the failure was a stale assertion left red
  by the failopen sweep's refusal-wording change (18560c8), fixed in
  this lane; rerun of bridge_allowlist + directus_api lib
  (`--no-default-features --features mcp`): 117 passed / 0 failed.
- Clippy clean (exit 0), scope: lib+tests of
  core/auth/permissions/mcp/ext-host. Api clippy not run.
