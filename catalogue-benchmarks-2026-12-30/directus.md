# directus-rs — request latency stages, req/s

Scope: CITED from the scalability pack lane B
(`scalability-all-repos-2026-12-30/lane-b-mitred-directus`) — the
clone available there (0ae9b29, union a4db087 / fix 654fbf1 NOT in
it) is the same clone available here, so re-measuring in this
harness would repeat lane B's criterion runs on the same tree.
Cited at lane B's scopes, not refreshed.

## Measured (lane B, criterion --quick, fixture matrix, that clone)

| Stage | Cost |
|---|---|
| **Non-admin permission gate `gate/process_ast`** | **45.8 ms** |
| Admin permission gate | 65.8 µs |
| Every other measured query stage | ≤ ~1 ms |

The non-admin permission gate is ~700× the admin path and dominates
every other stage — it is the estate's single largest measured
per-request cost. Re-measure in a refreshed harness is **OWED**
against the union tip once it lands in a clone:
`cargo bench -p directus-api --bench <gate-bench>` in the union-tip
clone (bench target names per lane B's harness).

## Committed artifacts (lane B, quoted as such — 8-core workstation, NOT this sandbox)

| Posture | req/s | Notes |
|---|---|---|
| Plain | 4,316–4,565 | p95 1.9 ms @ concurrency 8 |
| Release, external driver | 26,185 | RSS 13.6 MB |
| Modelled active users/instance | ~21k | Little's law, 5 s think time — MODEL |

## OWED

- k6 end-to-end ramp on an uncontended machine (scripts delivered
  in lane B): `BASE_URL=http://127.0.0.1:8057 TOKEN=<fixture-token> k6 run k6/directus-items.js` — k6 is not installed in this sandbox.
- Write-path breaking point (SQLite single-writer under
  `synchronous=FULL`) — predicted, unmeasured; the k6 ramp above is
  the measuring instrument.
