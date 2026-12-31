# Hardening round 6 lane B — pre-registration (2026-12-19)

Directed by Leo 2026-12-19 11:05 GMT: keep rounds till completely
hardened. Lane B: directus-rs auth/permission/MCP/ext-host unhappy
concurrency. Base `18560c8` (`failopen/directus-2026-12-19`), own
worktree `directus-harden6b`, branch `harden6/auth-surfaces-2026-12-19`.
Local only: nothing pushed, merged, published, or bundled.

This document is committed BEFORE any lane-B test is written or run.
Criteria below are fixed in advance; results are reported against
them, including refutations (a surface that already fails closed is a
finding of "held", not a failure of the hunt).

## Authorisation and method

Authorised own-code only: unit tests and loopback/in-process fixtures
against this worktree. Proof, not harm: minimal evidence, no external
targets, no credential theft, no persistence/lateral-movement claims
beyond what a named local test demonstrates. Named tests first: where
a bug exists the test must fail pre-fix; fixes are fail-closed at the
smallest layer that owns the invariant. Verification numbers always
carry their scope (crate / test target); no workspace-green claim
unless a workspace run actually completes.

## Surfaces and criteria

### S1. Concurrent login / refresh / logout races
- Same refresh token presented concurrently: at most one success;
  reuse after rotation must not mint a second valid session.
- Logout racing refresh: after logout settles, the old refresh token
  must not yield a new access token (no resurrection).
- Concurrent logins for one user must not corrupt session state or
  exceed any stated session cap silently; failures are typed, not 500s
  leaking internals, and never fail open into an authenticated state.
- Criterion: deterministic in-process tests (barrier-synchronised
  tasks), not timing luck. If the surface is stateless-by-design,
  record that as posture with a test pinning current behaviour.

### S2. Permission revocation mid-request
- A permission/policy revoked (or narrowed) after authentication but
  before/during item access must not be honoured from a stale cache
  beyond a documented bound; ideally the request re-checks or the
  cache invalidation is synchronous with the write.
- Concurrent permission writes + reads: readers see old or new policy
  atomically, never a torn mix that widens access (e.g. fields from
  new + filter from old, or empty filter treated as match-all).
- Criterion: named test driving revoke-then-read and write/read
  interleavings at the smallest owning layer; any staleness window is
  measured/stated, not assumed away.

### S3. MCP execute / token ambiguity under concurrency
- Unknown/ambiguous MCP actions, tool names, or token types fail
  closed (extending the failopen sweep's unknown-action fix to
  concurrent and duplicate/conflicting presentations).
- A token valid for one scope/action must not be replayable
  concurrently into another; duplicate execute calls must not
  double-apply a non-idempotent effect silently.
- Rate-limit / IP-map state under concurrency stays bounded and
  cannot be reset by racing entries.
- Criterion: named tests; ambiguity resolves to refusal, never to
  the more permissive interpretation.

### S4. ext-host ops:bridge sub-scope enforcement under load
- A bridge grant for a sub-scope (e.g. read on one collection/op)
  must not widen under concurrent calls: no cross-scope leakage via
  shared caches, permit pools, or scope-key collisions.
- Unknown fields / unknown ops stay refused under load (failopen fix
  regression check); permit/gate exhaustion sheds with typed refusal,
  never by bypassing scope checks.
- Criterion: named tests incl. concurrent mixed-scope calls;
  every allowed call is provably inside its grant.

### S5. ip_access spoofing variants
- Forwarded-header variants (X-Forwarded-For chains, X-Real-IP,
  forwarded-for with ports/whitespace/casing, IPv4-mapped IPv6,
  leading zeros, 0.0.0.0/::, CIDR boundary ±1) must not turn a denied
  peer into an allowed one unless a trusted-proxy posture explicitly
  says so.
- Type confusion (string vs array vs null vs number) in stored
  ip_access stays fail-closed (failopen regression check).
- Criterion: table-driven named tests over the owning parser/checker;
  unparsable input = deny, never allow.

### S6. Cookie Secure / CORS / security headers (closure from failopen)
- If straightforward: secure defaults with tests (Secure when TLS/
  production posture, HttpOnly + SameSite on session cookies; CORS
  deny-by-default / explicit allowlist, no wildcard-with-credentials;
  baseline security headers).
- If not straightforward without a product call (e.g. breaks local
  HTTP dev parity with Node Directus), record a typed closure naming
  the exact decision Leo must make, with the risk stated plainly.
- Criterion: either tests pin the headers/flags on real responses,
  or the closure is explicit — no silent absence.

### S7. Stateless JWT recheck posture (closure from failopen)
- Document current posture: what is rechecked per request (expiry,
  user existence/status, role/policy version, revocation) and what
  is trusted from claims until expiry.
- Pin current behaviour with tests; fix only a clear fail-open
  (e.g. deleted/suspended user or revoked role still fully honoured
  where a recheck already exists elsewhere). A posture change
  (denylist, short TTL, per-request DB recheck) is Leo's call if it
  trades latency/availability.
- Criterion: posture written down + behaviour pinned; no silent
  claim of revocation support that does not exist.

## Severity and reporting

Findings rated Critical/High/Medium/Low with the evidence (named
test, pre-fix failure) attached. Framework mapping (ATT&CK / CAPEC /
CWE / D3FEND) only where the id is verified in mitred's pinned data
(`mitred-failopen/data`); otherwise stated unverified — no invented
ids. Closures and Leo decisions listed separately from fixes.
