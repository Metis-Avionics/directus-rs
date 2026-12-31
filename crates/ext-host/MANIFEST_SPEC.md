# ext-host module-loader manifest — format spec (`ext-host.loader.v1`)

The committed grammar of the extension-host loader manifest. The parser
(`src/loader.rs`) is the machine authority for this document — this spec and
the parser are kept in sync by the batteries (`tests/loader_tables.rs`,
`tests/loader_capability.rs`, which `include_str!` this file and pin the
canonical example below, the schema literal, and the refusal classes).

Design posture (binding): **deterministic, fail-closed**; the loader
**loads NOTHING by default**. It is the sandbox's only module-material
source: every
byte it serves must be an explicit, hash-pinned allow-list row. An absent,
empty, or malformed manifest is not an "allow-list with defaults" — it is
ZERO grant surface: every entry request and every import refuses with the
typed `NotAllowListed` error. The pure tables compile ALWAYS (no `host`
feature needed); the V8 engine glue only rides the feature.

## 1. The vocabulary

| Concept          | Meaning                                                                     |
|------------------|-----------------------------------------------------------------------------|
| `root`           | a load root: one declared directory, relative to the manifest's own directory |
| module row       | one hash-pinned allow-list entry: key + root + path + sha256 + size          |
| module key       | the vendor-relative import key (`vendor://ext-host/<key>` at the engine seam) |
| pin (`sha256`)   | the exact SHA-256 over the SERVED bytes (case-insensitive input, stored lowercase) |
| pin (`size`)     | the exact byte count (verified per load, alongside the hash)                 |
| `limits`         | REQUIRED budget rows: per-module cap, manifest totals (bytes + rows)         |
| `cache`          | REQUIRED budget rows for the content-pinned module cache                     |

Paths are the [`ModulePath`] namespace: plain POSIX-relative, component-
normalized, and refused for EVERY smuggling class — `..` traversal, absolute
paths, backslashes, `:` (schemes/drive-letters/streams), `%` (percent-
decoded traversal), NUL (kernel truncation), `//`-empties, dot-segments,
and the byte set the URL parser would percent-encode (space, `"`, `<`, `>`,
`` ` ``, `?`, `#`, `{`, `}`, `|`) — vendor keys must round-trip
`Url::parse` byte-exactly. Nothing is ever rewritten or "fixed up": a
refusing shape is a loud typed error, never a normalized spelling.

## 2. The grammar

TOML, top-level keys **exactly** `schema`, `limits`, `cache`, `root`,
`module`. Any other top-level key is a loud `UnknownKey`; `limits`/`cache`
are REQUIRED (`MissingKey` — this grammar has no defaults anywhere).

* `schema` — required, exactly `ext-host.loader.v1` (version skew refuses
  to parse; an empty/whitespace-only file is `NotATable`, a bare value is
  `Syntax`).
* `[limits]` — required; exactly `max-module-bytes`, `max-total-bytes`,
  `max-modules` (positive integers; the per-module cap and row budget must
  be ≥ 1).
* `[cache]` — required; exactly `max-entries`, `max-total-bytes`. The cache
  budgets must SUBSUME the manifest's scale (`max-entries ≥ max-modules`,
  `cache max-total-bytes ≥ limits max-total-bytes`, plus the pinned sums):
  the cache can then hold every manifest identity — serving provably never
  hits a budget wall (the exhausted variants remain typed defenses).
* `[root.<id>]` — required for every row's `root`; `id` is a plain
  identifier (no separators/whitespace/quotes) and `dir` is a
  [`ModulePath`] relative to the manifest's directory (canonicalized at
  boot; a root that canonicalizes OUTSIDE the manifest directory tree is a
  loud `PathEscape`).
* `[[module]]` — the allow-list rows; exactly `name`, `root`, `path`,
  `sha256`, `size`:
  * `name` — the module key (unique; [`ModulePath`]-valid; `:`-free, so no
    key can forge a host namespace like `directus:*`);
  * `root` — a declared `[root]` id (`UnknownRoot` otherwise);
  * `path` — the file path under the root's directory ([`ModulePath`]);
  * `sha256` — 64 hex digits (`BadHash` otherwise);
  * `size` — non-negative integer ≤ `max-module-bytes` (`BadSize` /
    `BudgetOvershoot` otherwise).

The pinned SIZES are summed and checked against `max-total-bytes` at parse
time (`BudgetOvershoot`), and against the cache budgets. A module row whose
canonicalized file resolves OUTSIDE its declared root (symlink smuggle)
refuses at serve time (`PathEscape`) — the loader re-asserts the prefix on
the CANONICAL path per load.

## 3. Fail-closed rules (each machine-checked)

1. **Loads NOTHING by default**: an unlisted module is `None` on the tables
   lookup, and the resolution refuses with `NotAllowListed` — at the resolve
   trust boundary (engine import) AND at the entry serve.
2. **Bounded reads**: the reader reads at most `max-module-bytes + 1`
   bytes; one more and it returns `Oversized` without materializing further
   disk I/O. The verify pass re-asserts the ceiling.
3. **Size pin**: served bytes must match the pinned `size` exactly
   (`SizeMismatch` names the declared and actual counts).
4. **Hash pin**: served bytes must hash to the pinned `sha256` exactly
   (`HashMismatch` names both digests).
5. **Protocol restriction**: no remote protocol is servable — import
   specifiers with schemes (`https:`, `file:` (any authority), `data:`,
   `node:`, `npm:`, …) refuse via the W1 vendor-only policy FIRST and the
   loader re-asserts ("no scheme shape exists in this namespace" —
   `ProtocolRefused`); `file://` is NOT a loader protocol at all: manifest
   roots are directories inside the manifest's own tree, and nothing remote
   is ever fetched (no capability loosens this — see the W2×W3
   composition battery).
6. **Traversal restriction**: `..` never survives — not in keys, not in
   paths, not in import hops (`import_key` pops directory segments and
   refuses the hop that would leave the namespace root).
7. **Identity cache**: the cache is keyed by (key, pin) — a manifest
   regeneration that changes a pin changes the identity, so a stale byte
   stream for the same key can NEVER be served; budgets are loud refusals,
   never silent evictions (and structurally unreachable for manifest-served
   loads, per the subsume rule).
8. **Determinism**: identical manifest text + identical tree ⇒ identical
   tables, identity digest, and decisions; the manifest's SHA-256 rides the
   tables as the generation identity.

## 4. The two-plane composition (W2 × W3)

Loading (WHERE bytes come from — this manifest) and capability (WHAT bytes
may do — the `ext-host.policy.v1` policy file) are independent enforcement
planes. Neither consults the other in either direction: a capability grant
never loosens a loading decision (traversal, protocol, size are refused
regardless of any grant, allow/deny/ask), and an allow-list row grants NO
capability (a `network:fetch`-able-by-policy module is not thereby network
reachable — the W2 op gates still run first). `tests/loader_capability.rs`
pins the full matrix.

## 5. The canonical example (machine-pinned: parsed byte-for-byte by
`tests/loader_tables.rs` and kept in sync with `src/loader.rs`'s inline
tests; the pinned sources are exactly `export const acme = 42;\n` (24
bytes) and `export function tag(event, payload) {\n  return payload;\n}\n`
(58 bytes))

<!-- canonical-example-begin -->
```toml
schema = "ext-host.loader.v1"

[limits]
max-module-bytes = 65536
max-total-bytes = 131072
max-modules = 16

[cache]
max-entries = 32
max-total-bytes = 262144

[root.vendor]
dir = "vendor"

[[module]]
name = "acme/hook.js"
root = "vendor"
path = "acme/hook.js"
sha256 = "76507734a13739637dd11f322531f47bbf2c61a47cc6f698873191bbaf5c97a0"
size = 24

[[module]]
name = "acme/tag.js"
root = "vendor"
path = "acme/tag.js"
sha256 = "d8ba4ef15ec993148bc98ae86d0165a19f799fa68b54ea15df2f85128ea8cd48"
size = 58
```
<!-- canonical-example-end -->

Under it: exactly the two module rows — `acme/hook.js` and `acme/tag.js`
under the `vendor` root — are loadable, ONLY when their bytes hash to the
pinned digests and match the pinned sizes; every other module (including
anything outside `vendor/`, anything traversing, any remote specifier) is a
typed loud refusal.

— DENO-W3 loader-isolation agent, 2026-12-15
