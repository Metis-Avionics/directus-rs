# Security scanning — the continuous DAST wave (`docs/SECURITY_SCANNING.md`)

Contract file for the security-scanning wave. What runs, when, where findings
go, how to run it locally, and which parts are pinned data. The policy of
record is living.toml `[scanning]` (append-only, same as everything else in
that file); this document explains it in prose. Companion configs:
`.github/workflows/security.yml`, `.zap/`, `scripts/security/`.

## 1. Mission and target contract

SQLMap + Nuclei templates + OWASP ZAP (passive AND active) run in CI against
directus-rs continuously, checking all reachable threat vectors, with every
finding normalized into `mitred.findings/v1` (`.scanning/findings-schema.json`)
destined for the MITRED knowledge ontology (ATT&CK/CAPEC/CWE mapping).

**The target is always the throwaway scan target.** `cargo xtask scan-target`
boots `directus_api` on `127.0.0.1:8057` against a fixture-seeded sqlite that
is created via the SAME fixture APIs the conformance selftest uses
(`directus_db::{Db, Sql}` raw statements from the
`crates/api/tests/shadow_selftest.rs` shape — never via network mutation) and
removed on every exit path. The :8055 program instance, the :8060 capture
reference and any shared persistence belong to other rungs and are NEVER in
scope of any scan — including sqlmap's write probes, by construction.

**Runner locality:** GitHub Actions jobs do not share a loopback. The `setup`
job (build → boot → curl ping → state assertions) is the canonical boot proof;
each scan job boots its OWN throwaway target on its own runner through the same
xtask entrypoint and seed. The seeded surface and endpoint manifest are
deterministic; the token is not (real login over per-boot credentials, §3) —
same posture, replicated, not same bytes.

## 2. What runs when

| job | trigger | posture | strict? |
|-----|---------|---------|---------|
| `setup` | push/PR/weekly/dispatch | builds api, boots scan-target, waits for `/server/ping` (curl retry), asserts `target/scan-target.state.json` + endpoint manifest | boot proof: silent target = failure |
| `zap-baseline` | PR | ZAP baseline (passive), `-T 6`, rules `.zap/baseline-rules.conf`, `fail_action: false` | warn only; artifacts always |
| `zap-full` | weekly cron + dispatch | ZAP full scan (active), spider `-m 15`, `-T 6` | **STRICT**: fails on NEW high-risk alerts vs `.zap/baseline-full.json` (`baseline_diff.py`); blanket `fail_action` stays off so the baseline diff is the single failure source |
| `nuclei` | PR + weekly + dispatch | pinned binary + pinned template bundle; PR: `-exclude-tags intrusive,dos,fuzz`; weekly: drops ONLY the `intrusive` exclusion, `-rl 50` + `-timeout 10` + `-retries 1` | PR = warn; weekly = `--fail-on high` (strict) |
| `sqlmap` | weekly cron + dispatch ONLY (never on PR) | `--batch --level=2 --risk=2 --timeout=15 --threads=4` over the fixture-registry endpoint list, one hard 10-minute budget (`timeout` wrapper) | confirmed injections normalize at high (`-fail-on high`) |
| `findings` | **always** | pipeline selftest (validator + normalizers + baseline diff on committed fixtures), per-file schema validation of every artifact, aggregation into `findings-all.json`, job summary table | artifact-free run fails loudly; invalid findings fail loudly |

Pinned corpus grammar for Nuclei (both postures):
`-tags cve,cve2024,cve2025,cve2026,exposure,misconfig`. `dos` stays excluded in
BOTH postures (destructive classes are out of scope for CI); `fuzz` stays
excluded weekly because fuzzing of the query grammar is sqlmap's dedicated
weekly job — one tool per class of probe, findings still merge.

## 3. Auth — real login (fixture token retired 2026-12-18)

The M4 login route landed, so the known-fixture-token crutch is gone. At
every boot, `scan-target` (xtask/src/tasks/scan_target.rs):

1. seeds the fixture surface plus the login-path extension (user
   email/password/provider columns, `directus_settings`,
   `directus_activity`, `directus_shares` — the auth_login battery shape);
2. generates the scan persona's password per boot, stores only its argon2
   hash (`directus_auth::hash_password`), and boots the api child with a
   per-boot random `SECRET` — the committed fixture constant signs nothing;
3. after `/server/ping`, `POST /auth/login`s over loopback as the seeded
   **admin** persona (the scan surface is the admin surface — stated, not
   implied) and asserts an authenticated probe (`GET /items/authors` 200)
   before publishing anything. Login/probe failure fails the boot closed:
   no scan window on a silently-unauthenticated target;
4. publishes `token` (access), `refresh_token`, `token_expires_ms` and
   `auth_mode: "login"` in `target/scan-target.state.json` (pre-login the
   file reads `token: null` / `auth_mode: "login-pending"` — consumers
   poll for a non-null token), and `POST /auth/logout`s at teardown.

TTL trade-off (recorded): static-header tools (ZAP/nuclei/sqlmap) cannot
rotate mid-stage, so the child boots with scan-only
`ACCESS_TOKEN_TTL = hold + 900s` instead of the fork-default 15m; the
refresh token in the state file allows rotation between stages. No
credential lives in any workflow, cache, or variable store; the persona
password and `SECRET` are never published at all. Decision record:
`.zap/README.md`.

## 4. Findings schema v1 (the ontology contract)

`.scanning/findings-schema.json` defines `mitred.findings/v1` — the shape every
tool's output is normalized into:

```
{ schema, generated_at, tool, scan_kind: passive|active, target_ref, scan_meta, observations: [
  { id, title, tool_id, severity, confidence,
    cwe_id?, capec_id?, attack_ids?, template_id?, request_excerpt?, remediation_ref? } ] }
```

Key mapping rules (full rules live in the schema's `x-mitred-mapping` block;
normalizers implement them — `scripts/security/normalize_findings.py`):

* **nuclei** — the template metadata IS the ontology join:
  `info.classification.cwe-id` → `cwe_id` (`CWE-<n>`), `capec-id` → `capec_id`,
  ATT&CK references (` attack.mitre.org/techniques/T…`) → `attack_ids`,
  `template-id` → `tool_id` + `template_id`. CI keeps the raw JSONL artifact so
  every normalized observation keeps its tool-side provenance.
* **zap** — `pluginid` → `tool_id`, `riskcode` → severity, `confidence` →
  confidence, `cweid` → `cwe_id`. ZAP carries no CAPEC/ATT&CK (its corpus is
  CWE/WASC); the fields stay absent rather than inferred.
* **sqlmap** — confirmed injection blocks → observations floored at
  `severity: high` (a CONFIRMED injection against the exposed surface is at
  least high; sqlmap emits no severity of its own). `cwe_id: CWE-89` for
  recognized injection classes; CAPEC/ATT&CK left to the ontology cross-walk.

Ontology loadability (`x-mitred-ontology` in the schema): a finding with a
`template_id` asserts the pinned corpus CONTAINED a template for that weakness
and it ran against this build (TESTED_BY edges derive from `scan_meta` +
`tool_id`/`template_id`); active-scan findings with `severity ≥ high` AND
`confidence = high` carry `request_excerpt` evidence and may anchor EXPLOITS
edges. Passive findings anchor surface observations only. Consumers must reject
any other schema version — v1 is pinned in living.toml `[scanning].schema`.

The ontology consumer side (mitred-scanners / mitred-ingest) is deliberately
NOT defined here: this file is the contract, not the consumer.

## 5. Machine checks (what CI actually proves)

* `scripts/security/validate_findings.py --schema .scanning/findings-schema.json <file>`
  — exit 1 on violation; runs on EVERY emitted findings file, in the emitting
  job and again in `findings`.
* `scripts/security/selftest.sh` — runs the pipeline WITHOUT any scanner:
  valid synthetic fixtures conform, an intentionally-invalid fixture is
  rejected, all three normalizers turn committed RAW output fixtures into
  conformant findings, the aggregator merges deterministically, and
  `baseline_diff.py` fails on NEW high and passes at `critical` on a controlled
  fixture pair (`.scanning/fixtures/`).
* The xtask tests pin the target bootstrap itself: seed statements mirror the
  selftest fixture (`seed_statements_mirror_the_selftest_fixture`), child
  env/argv are deterministic, the endpoint manifest covers the fixture registry
  exactly.

## 6. Pins (exact) and update cadence

| artifact | pin |
|----------|-----|
| nuclei engine | v3.11.1 (`nuclei_3.11.1_linux_amd64.zip` sha256 `ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6`) |
| nuclei-templates | commit `c57c4bb23c52adb11b48acdd986c830d02aca771` |
| ZAP image | `ghcr.io/zaproxy/zaproxy` digest `sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c` (the `stable` stream at pin time) |
| ZAP GH actions | `zaproxy/action-baseline@v0.15.0`, `zaproxy/action-full-scan@v0.13.0` |
| sqlmap | pip `sqlmap==1.10.12` |
| toolchain | 1.99.0 (rust-toolchain.toml is authoritative) |

Escalation duties (each bump is a reviewed conventional commit):

1. **nuclei-templates commit pin** — the CVE corpus moves monthly at minimum.
   A pinned commit means new CVE templates do NOT reach CI until the pin moves;
   that is the designed trade (determinism over freshness). Suggested cadence:
   review the pin monthly WITH the findings from the weekly run; if the weekly
   run has not pulled new templates in a quarter, the corpus is stale and the
   scan's TESTED_BY evidence narrows accordingly.
2. **nuclei engine pin** — bump with the template pin when the corpus format
   changes; recompute the sha256 pin and update BOTH `security.yml` and
   living.toml `[scanning]`.
3. **ZAP image digest** — `stable` floats; the digest froze it at pin time.
   Bump on ZAP releases with rules-file re-audit (`baseline-rules.conf` line
   comments state the audited rule set).
4. **sqlmap / actions** — bump opportunistically; record the new pin in
   living.toml in the same commit.

## 7. Local equivalence (no docker required)

```
cargo run -p directus_api                    # (built by scan-target itself)
bash scripts/security/run-scans.sh --pr            # ZAP baseline (podman) + nuclei
bash scripts/security/run-scans.sh --weekly        # ZAP full + nuclei + sqlmap
bash scripts/security/run-scans.sh --weekly nuclei # a single tool
bash scripts/security/selftest.sh                  # pipeline checks without any scan
```

* ZAP runs through **podman** against the same pinned image digest as CI;
  no docker/podman? The script loud-skips with the reason — no fake success.
* nuclei/sqlmap use locally installed binaries when present (same versions as
  CI pins); absent → loud skip with the install pointer.
* Everything lands in `scan-local/` (gitignored scope: findings + raw logs),
  each findings file validated by the same validator.

Load awareness (user directive): never point any of this at the LIVE podman
stack targets or the program instance — local verification of the pipeline is
(1) the scan-target bootstrap, (2) `nuclei -tl` against the pinned template
directory, (3) `selftest.sh` on synthetic fixtures. Real scans run against the
throwaway 8057 target only, locally as well as in CI.

## 8. Threat-vector coverage vs the seeded surface

The target's reachable surface (fixture registry `crates/xtest/fixtures/` →
`target/scan-target.endpoints.json`):

* `/server/ping`, `/server/info` (anonymous GET), `/server/health`
  (gated 403 anonymous — REBORN quirk) — header/hygiene + auth-negative
  vectors;
* `/items/{collection}` GET with the full query grammar (filters `_eq/_in/
  _contains/_between/_nnull`, fields deep/wildcard, sort, aggregate, group,
  alias, page/offset/limit, meta, search) — the injection-class surface
  (sqlmap primary; ZAP active scan secondary);
* `/items/{collection}` POST create + the removed
  `POST /items/:collection/query` (documented 404 parity target) — write
  vectors on the throwaway DB only;
* token surfaces: anonymous, bad-token, admin (the real-login token, §3) —
  auth-boundary negatives are exercised by the harness (`negative.rs`), while
  the scanners verify the perimeter ZAP-style (unauth reachability, header
  handling, error-envelope information exposure).

Reachable but not yet in the fixture registry (hence not scanned):
/auth/login·refresh·logout themselves (exercised by the boot login/probe/
logout, not yet scanner fixtures), GraphQL (M-phase), cookie sessions,
file/storage endpoints, the admin UI (M5 decision). The scan wave widens
with the surface; the endpoint manifest is derived from the fixture
registry, so surface growth flows into sqlmap and ZAP automatically.
