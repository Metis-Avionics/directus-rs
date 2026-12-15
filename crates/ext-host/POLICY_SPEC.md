# ext-host capability policy — format spec (`ext-host.policy.v1`)

The committed grammar of the extension-host capability policy file. The
parser (`src/policy_file.rs`) is the machine authority for this document —
this spec and the parser are kept in sync by the fuzz-lite battery
(`tests/policy_parse.rs`, which `include_str!`s this file and pins the
canonical example below, the schema literal, the five capability names,
and the 17-op registry allow-list).

Design posture (binding): **deterministic, fail-closed**. Every parse
branch either accepts a well-formed row or returns the first typed
`PolicyParseError` in walk order — no unknown-key tolerance, no default
grants, no silent half-apply. Identical input always yields an identical
outcome. An extension absent from the policy (or the policy absent
entirely) holds **no grants**: the [`CapabilitySet`] default-DENY is the
only default — absence is not permission.

## 1. The vocabulary

Exactly five capability names (doctrine spellings, quoted in TOML):

| Name            | Gate (the deployment-level capability)                          |
|-----------------|-----------------------------------------------------------------|
| `network:fetch` | outbound HTTP through the `directus:api` `request` SDK op       |
| `fs:scoped`     | file access relative to the host data root (read + opt-in write)|
| `env:read`      | reading allow-listed environment variable keys                  |
| `time`          | clock/timer (the `sleep` SDK op; budgets ride on top later)     |
| `ops:bridge`    | bridging to the flows engine's operation registry (`directus:ops`)|

Grant states (the deno posture, verbatim): `allow`, `deny`, `ask`.
* `deny` and "capability not mentioned" refuse identically but are
  reported distinctly (`denied by policy row` vs `not requested
  (default-DENY)`).
* `ask` is fail-closed in headless hosts: with no prompter bound it
  resolves to a loud refusal (`AskUnserved`) — never a silent allow. `ask`
  is also NOT an unambiguous grant for import-resolution gating
  (`is_allow` counts only `allow`).

## 2. The grammar

The document is TOML with top-level keys **exactly**
`schema`, `defaults`, `extension` (any other top-level key is a loud
`UnknownKey` error).

```toml
schema = "ext-host.policy.v1"

[defaults.capabilities]
# the defaults profile: applied UNDER every extension row

[extension.<name>.capabilities]
# per-extension rows: applied OVER the defaults (extension wins per capability)
```

* `schema` — required string literal, exactly `ext-host.policy.v1`.
  Missing, mistyped, or a different literal is a loud
  `SchemaMismatch`/`ExpectedString` error (version skew refuses to parse;
  it never silently half-applies). An empty or whitespace-only file is its
  own loud `NotATable` — no grants ride an empty file; any other
  non-document input (a bare value) is a loud `Syntax` error.
* `[defaults.capabilities]` — OPTIONAL; the same row grammar as an
  extension's `capabilities` table.
* `[extension.<name>.capabilities]` — OPTIONAL table keyed by extension
  name; its row grammar:
  * the row's only key is `capabilities` (unknown keys fail loud);
  * `capabilities` is a table keyed by the five doctrine capability
    names — any other name is a loud `UnknownCapability` error (a parse
    error, NOT a quiet drop: a typo'd capability name must fail the
    policy, never grant nothing silently).

A capability row is either a bare grant literal or a table:

```toml
"time" = "allow"
"time" = { grant = "deny" }
```

Grant literals are exactly `allow` / `deny` / `ask` — case-sensitive, no
whitespace tolerance (`Allow`, `DENY`, `allow ` are loud `BadGrant`
errors). The table form REQUIRES its `grant` field
(`MissingGrant` otherwise).

Refinement keys are per-capability and exhaustive — unknown refinement
keys are loud `UnknownKey` errors:

| Capability      | Refinement keys (optional)                                        |
|-----------------|-------------------------------------------------------------------|
| `network:fetch` | `fetch-urls` (array of non-empty url-scope patterns), `fetch-methods` (array of `GET\|POST\|PATCH\|PUT\|DELETE`, case-insensitive) |
| `fs:scoped`     | `paths` (array of relative glob patterns), `write` (bool, default `false`) |
| `env:read`      | `keys` (array of name-shaped env keys)                            |
| `time`          | — (state-only; ANY refinement key is an `UnknownKey` error)       |
| `ops:bridge`    | `ops` (array of registry op ids — subset of the 17, §3)           |

Refinement validation (all loud, at parse time):

* `fetch-urls` rows are non-empty strings; the pattern language is the
  W1 url-scope glob (`*`/`**`, `?`).
* `fs:scoped` `paths` rows re-validate through the capability model
  (`FsCapPattern`): empty patterns, absolute paths (leading `/`),
  backslashes, and `..` traversal segments are refused — never rewritten.
* `env:read` `keys` rows are name-shaped: non-empty, no whitespace,
  no `=` (the fork's `FLOWS_ENV_ALLOW_LIST` posture).
* `ops:bridge` `ops` rows must be in the 17-op registry (§3) — an id
  outside the registry is a loud `BadOp` error.

An `allow` row that carries NO refinement fields means "allow the
namespace". For the scoped capabilities the *check-time* posture stays
fail-closed regardless: rows that end up empty (e.g. `fs:scoped` granted
with no `paths` — possible only via a bare grant or a defaults/overlay
interaction) scope NOTHING, so every path/key/op/url is refused with
`ScopeViolation` (`no scope rows (fail closed)` / `no bridge op rows
(fail closed)`). An empty scope row is an explicit deny, never a
wildcard escape.

## 3. The `ops:bridge` registry allow-list

The bridge is allow-listed to EXACTLY the 17 operations the flows engine
registers (ONE authority: `directus_flows::ops::FORK_OPERATION_TYPES`,
mirrored 1:1 from the fork's `api/src/operations/*`):

```text
ai-image, ai-text, condition, exec, item-create, item-delete, item-read,
item-update, json-web-token, log, mail, notification, request, sleep,
throw-error, transform, trigger
```

This is the same table `crate::bridge` enforces at call time; the policy
parser refusing non-registry ids at load time keeps a bad policy from
ever constructing a set that would need runtime rejection.

## 4. Overlay semantics

`[defaults.capabilities]` is the fallback profile; a capability a given
extension row does not name falls through to it. A named capability row
in the extension WINS (per capability — not per document). An extension
not named in the file (or `capability_set(None)`) receives the defaults
view; with no defaults row that is the deny-all set: NEVER a default
grant. An empty/absent policy denies everything.

## 5. The canonical example (machine-pinned: parsed byte-for-byte by
`tests/policy_parse.rs` and kept in sync with `src/policy_file.rs`'s
inline test)

<!-- canonical-example-begin -->
```toml
schema = "ext-host.policy.v1"

[defaults.capabilities]
"time" = "ask"

[extension.acme-hook.capabilities]
"network:fetch" = { grant = "allow", fetch-urls = ["https://acme.example/**"], fetch-methods = ["GET", "POST"] }
"fs:scoped" = { grant = "allow", paths = ["acme/data/**"], write = true }
"env:read" = { grant = "allow", keys = ["LOG_LEVEL", "TRACE_ID"] }
"time" = "allow"
"ops:bridge" = { grant = "allow", ops = ["log", "transform"] }
```
<!-- canonical-example-end -->

Under it: `acme-hook` may fetch exactly `https://acme.example/**` via
GET/POST, read/write files only under `acme/data/**` (write granted
explicitly), read exactly the keys `LOG_LEVEL` and `TRACE_ID`, bridge
exactly the `log` and `transform` ops, and use timers; every other
extension sees only the defaults profile (time in `ask` — refused in a
headless host) and nothing else.
