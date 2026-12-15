# deploy-port surface — the fork's deployment driver stack inventoried

Scope of this document: the Node fork's deployment subsystem (Metis-Avionics fork at
`/home/mint/directus`, the parity oracle per `AGENTS.md` §4), inventoried function-by-function
and mapped onto the Rust targets this port produces (`crates/deploy`). The fork citation for
every row is in the table; deviations and refusals-to-guess live in §5 and are mirrored in
`crates/deploy/CONTRACT.toml`.

## 1. Fork inventory (what exists, line-for-line)

All paths are fork paths unless prefixed `crates/` (ours).

| Fork file | LOC | Role | Rust target |
| --- | ---: | --- | --- |
| `packages/types/src/deployment.ts` | 161 | Shared driver-surface types (ProviderType, Project, Deployment, Log, TriggerResult, webhook event types) | `crates/deploy/src/types.rs` (full mirror) |
| `api/src/deployment.ts` | 95 | Driver registry: `registerDeploymentDrivers`, `getDeploymentDriver`, `isValidProviderType`, `getSupportedProviderTypes`, startup `ensureDeploymentWebhooks` | `crates/deploy/src/registry.rs` (first four); `ensureDeploymentWebhooks` is service-layer (§4) |
| `api/src/deployment/deployment.ts` | 180 | Abstract `DeploymentDriver` (13 abstract methods) + `axiosRequest` helper (`new URL`, searchParams) | `crates/deploy/src/driver.rs` (trait) + `crates/deploy/src/transport.rs` (`HttpTransport` seam) |
| `api/src/deployment/drivers/netlify.ts` | 503 | `NetlifyDriver` (REST via `@netlify/api@14.0.14` SDK + `socketeer` WebSocket log stream + URL-token webhooks) | `crates/deploy/src/netlify/` (`client.rs`, `driver.rs`, `logs.rs`) |
| `api/src/deployment/drivers/vercel.ts` | 450 | `VercelDriver` (raw REST to `https://api.vercel.com`, Bearer auth, pLimit(5), 429-retry max 3, HMAC-SHA1 webhooks) | `crates/deploy/src/vercel.rs` |
| `api/src/deployment/drivers/netlify.test.ts` | 789 | Vitest parity battery (mocked SDK/WS) | `crates/deploy/tests/netlify_parity.rs` + `/tests/golden/` |
| `api/src/deployment/drivers/vercel.test.ts` | 575 | Vitest parity battery (mocked axios) | `crates/deploy/tests/vercel_parity.rs` + `/tests/golden/` |
| `api/src/deployment.test.ts` | 50 | Registry parity battery | `crates/deploy/tests/vercel_parity.rs` (`registry_*` fns + `tests/golden/registry.json`) |

Driver-stack source under port: **1,448 LOC** (1,489 with the `@netlify/api`-derived wire
shapes documented in §3). Full subsystem incl. API-layer glue: 4,137 LOC (tests included).
The metis-program inventory figure (~2,700) corresponds to source + build output
(`api/dist/deployment*`), not a fourth hidden module — verified below.

### Out-of-crate, inventoried as integration seams (§4)

| Fork file | LOC | Role | Why out of crate scope |
| --- | ---: | --- | --- |
| `api/src/services/deployment.ts` | 589 | `DeploymentService` (ItemsService on `directus_deployments`): create/update w/ decrypt+testConnection, `syncWebhook` (the mutating loop), cache TTL 5s, dashboard | DB + persistence + `PUBLIC_URL` env; api-crate concern. Consumes this crate. |
| `api/src/services/deployment-projects.ts` | 197 | `directus_deployment_projects` (tracked external projects) | same |
| `api/src/services/deployment-runs.ts` | 131 | `directus_deployment_runs` (stored runs) | same |
| `api/src/controllers/deployment.ts` | 551 | 14 routes under `useCollection('directus_deployments')` + provider endpoints | axum/api layer |
| `api/src/controllers/deployment-webhooks.ts` | 122 | `POST /deployments/webhooks/:provider` — rawBody capture, secret lookup, `verifyAndParseWebhook` | axum/api layer; consumes `verify_and_parse_webhook` |

## 2. What the subsystem actually deploys (loud finding)

**Nothing material is pushed.** The subsystem is a provider Git-integration remote control:

* It enumerates provider projects (sites/projects), triggers **new builds** on already-configured
  Git sources (Netlify `createSiteBuild`; Vercel `POST /v13/deployments` with the project's own
  `gitSource` — type/productionBranch/repoId echoed from the project), reads status + logs,
  cancels in-flight deployments, and registers/unregisters **status webhooks**.
* It does NOT upload site files, functions, or bundles. It does NOT manage provider-side env
  vars, redirect rules, or CDN/cache settings. Vercel's `clearCache` rides `forceNew=1` on the
  trigger (skips build cache once); Netlify's rides `clear_cache` as a build query param. There
  is no env/redirect/CDN API call anywhere in the driver stack (verified: no `env_vars`,
  `redirects`, `dns`, headers endpoints in either driver or its SDK subset).
* Netlify webhook secret: `randomBytes(32).toString('hex')` generated client-side, injected as
  `?token=` into the hook URL (`registerWebhook`); verification is a timing-safe compare of the
  `x-webhook-token` header. Vercel: provider issues `{id, secret}` for `POST /v1/webhooks`;
  verification is HMAC-SHA1 hex over the raw body (`x-vercel-signature`), timing-safe compared.

Both drivers map provider states to the normalized `Status` (`building | ready | error | canceled`).

## 3. Surface table — fork function → Rust target

Legend: `parity` = fork behavior pinned by a golden/parity test; `seam` = documented seam with
a named milestone; `glue` = stays in the api-layer integration.

### 3.1 Types (`packages/types/src/deployment.ts` → `types.rs`) — `parity`

| Fork type | Rust type | Notes |
| --- | --- | --- |
| `ProviderType` (`'vercel' \| 'netlify'`) | `enum ProviderType { Vercel, Netlify }` | `FromStr` reproduces the registry error text verbatim (§3.4) |
| `Credentials`, `Options` | `DriverCredentials { Netlify(NetlifyCredentials), Vercel(VercelCredentials) }` | fork `Record<string, any>`; ours are typed, JSON-column parseable (`from_json(provider, credentials, options)`) |
| `Status` | `enum Status` | snake wire keys, serde as `"building"…` |
| `Project`, `LatestDeployment`, `Deployment`, `Details`, `Log`, `TriggerResult`, `DeploymentWebhookEvent`, `WebhookRegistrationResult`, `DeploymentConfig`, `StoredProject`, `StoredRun` | `Project`, `LatestDeployment`, `Deployment`, `DeploymentDetails`, `Log`, `TriggerResult`, `WebhookEvent`, `WebhookRegistration`, — | snake_case field names exactly as the fork's interface fields (`created_at`, `error_message`, `project_id`…). `DeploymentConfig`/`StoredProject`/`StoredRun` are DB-row shapes → api-layer glue. |
| `Date` fields | `Ms` newtype (millis since epoch) | serde ISO-8601 (`2024-01-01T00:00:00.000Z`, Node `Date.toJSON` shape); Vercel bodies parse ms ints, Netlify bodies parse RFC 3339 |

### 3.2 Abstract driver (`api/src/deployment/deployment.ts` → `driver.rs` + `transport.rs`) — `parity` / `seam`

| Fork member | Rust trait member | Parity notes |
| --- | --- | --- |
| `constructor(credentials, options)` | `get_deployment_driver(provider, credentials, options, rt)` (registry §3.4) | credentials validated at construction (deviation §5.D1) |
| `axiosRequest(apiUrl, endpoint, {method, headers, body, params})` | `HttpTransport::send(HttpRequest) -> HttpResponse` | URL building: same base + path + query; `encode_uri_component` mirrors `encodeURIComponent`'s exact safe set (`A-Za-z0-9-_.!~*'()`, MDN) where the fork percent-encodes |
| `testConnection()` | `test_connection` | Netlify: `listSites({per_page:1})` → `GET /api/v1/sites?per_page=1`; Vercel: `GET /v9/projects?limit=1(&teamId=…)` |
| `listProjects()` | `list_projects` | pagination loops pinned; new `MAX_PAGES` bound (§5.D2) |
| `getProject(id)` | `get_project` | Netlify url precedence `custom_domain > ssl_url > url`; Vercel `targets.production.alias[0]` |
| `listDeployments(id, limit=20)` | `list_deployments(id, limit: u32)` | default 20 preserved; `MAX_LIST_LIMIT=100` bound (§5.D2) |
| `getDeployment(id)` | `get_deployment` | Vercel `status \|\| state` fallback; Netlify deploy-url precedence `ssl_url > deploy_ssl_url > deploy_url > url` |
| `triggerDeployment(id, {preview, clearCache})` | `trigger_deployment(id, TriggerOptions)` | exact wire bodies pinned (Vercel body `{name, project, target?, gitSource?}`, `forceNew=1`; Netlify `POST /api/v1/sites/{id}/builds?clear_cache=true|false` — always present since the fork passes `\|\| false`) |
| `cancelDeployment(id)` | `cancel_deployment` | fork fallback: cancel failure → `getDeployment`; non-building status wins; still-building → ServiceUnavailable |
| `getDeploymentLogs(id, {since})` | `get_deployment_logs(id, since_ms)` | Netlify live socket = seam (§5.D3); state machine + Vercel events endpoint fully parity-pinned |
| `registerWebhook(url, projectIds)` | `register_webhook` | Netlify: 4 events × N sites, `?token=`, stale-hook cleanup (§3.5); Vercel: single `POST /v1/webhooks` |
| `unregisterWebhook(ids)` | `unregister_webhook` | both: per-record no-throw (`Promise.allSettled` / sequential) parity |
| `verifyAndParseWebhook(rawBody, headers, secret)` | `verify_and_parse_webhook` | sync fn; duplicate header values → reject (fork's `x-webhook-token`/`x-vercel-signature` typed non-string on arrays) §5.D4 |

### 3.3 Mission seams layered on the parity surface (`plan.rs`, `receipt.rs`) — ours

| Rust item | Semantics | Fork anchor |
| --- | --- | --- |
| `DeployDriver::plan(&DeploySpec) -> DeployPlan` | Pure (zero transport calls) decomposition of a webhook-sync / trigger / cancel request into `PlanAction`s | fork `DeploymentService::syncWebhook` steps (unregister-existing → register; Netlify stale cleanup inside register) — cited `services/deployment.ts:240-305` |
| `ExecuteMode` | `DryRun` (default via `Default`, zero provider calls, receipts say `would_apply`) / `Apply` | mission (dry-run by default); fork has no dry-run |
| `execute(plan, mode)` | Applies in plan order; loud idempotency receipts (skipped-with-reason on no-op inputs) | idempotency anchor: fork's unregister-before-register + stale-hook cleanup loops |
| `rollback(receipt)` | Reverts exactly what this receipt applied (webhook registrations); trigger actions refuse loudly (`not reversible` — the fork's only reversion for a build is `cancelDeployment`) | fork surface facts |

### 3.4 Registry (`api/src/deployment.ts` → `registry.rs`) — `parity`

| Fork fn | Rust fn | Parity note |
| --- | --- | --- |
| `registerDeploymentDrivers()` | constructor wiring in `get_deployment_driver` | map order `vercel` then `netlify` (`getSupportedProviderTypes` order) |
| `getDeploymentDriver(provider, credentials, options)` | `get_deployment_driver(provider: ProviderType, credentials: &Value, options: &Value, rt: &DeployRuntime) -> Result<Box<dyn DeployDriver>>` | unsupported provider error text verbatim: `Deployment driver "unsupported" is not supported` (`deployment.ts:42`) |
| `isValidProviderType(x)` | `ProviderType::from_str` | — |
| `getSupportedProviderTypes()` | `supported_provider_types()` | `[Vercel, Netlify]` |
| `ensureDeploymentWebhooks()` | glue (§4) — startup loop over `syncWebhook` | service-layer DB loop |

### 3.5 Vercel driver (`vercel.ts` → `vercel.rs`) — `parity`

| Fork behavior | Rust | Wire pinned by test |
| --- | --- | --- |
| Bearer auth + `Content-Type: application/json` | same headers on every request | `POST body + headers` golden |
| `team_id` option → `teamId` query on every request | same | `testConnection` URL golden |
| pLimit(5) concurrency | `tokio::sync::Semaphore::new(5)` | compile-time parity; runtime behavior same |
| 429 → retry ≤3, wait `max(x-ratelimit-reset*1000 − now, 1000)`; exceeded → `HitRateLimitError{limit, reset}` | same via `Sleeper`/`Clock` seams | retry-count + wait-ms goldens (`reset=1 → 1000ms`) |
| `>=400` → `body.error.message \|\| 'Vercel API error: {status}'`; `401/403 → InvalidCredentialsError`; else `ServiceUnavailableError{service:'vercel'}` | identical mapping | error mapping battery |
| `mapStatus`: `building/error/canceled/ready` verbatim (lowercased); `queued/initializing/analyzing/deploying/else` → `building` | same | 9-case mapping table |
| `listProjects`: `GET /v9/projects?limit=100`, cursor `pagination.next` → `until` | same | pagination golden |
| `getProject`: `deployable = Boolean(link?.type)`, url = `https://{production.alias[0]}`, latest from `readyState/createdAt/readyAt` | same | project golden (fixture `getProject`) |
| `listDeployments`: `GET /v6/deployments?projectId=…&limit=…` (encodeURIComponent), id `uid`, url `https://{url}`, finished `ready` | same | deployments golden |
| `getDeployment`: `GET /v13/deployments/{id}` | same | details golden |
| `triggerDeployment`: fetch project → `POST /v13/deployments` `{name, project, target? (production unless preview), gitSource? {type, ref, repoId}}`, `forceNew=1` on clearCache; url `https://{url}` | same | trigger body golden |
| `cancelDeployment`: `PATCH /v12/deployments/{id}/cancel`; fallback via getDeployment | same | cancel battery (3 cases) |
| `getDeploymentLogs`: `GET /v3/deployments/{id}/events` (`?since={ms}`); keep `stdout/stderr/command`; `command → info`; text `event.text \|\| event.payload?.text \|\| ''` | same | logs golden (incl. `delimiter` filtered) |
| `registerWebhook`: `POST /v1/webhooks` `{url, events:[deployment.created,succeeded,error,canceled], projectIds}` → `{id, secret}` | same | webhook golden |
| `unregisterWebhook`: sequential `DELETE /v1/webhooks/{id}` (encodeURIComponent) | same | unregister golden |
| `verifyAndParseWebhook`: `x-vercel-signature` = `HMAC-SHA1(secret, body)` hex; length+timing-safe compare; body type must be in the 4 events; status map created→building, succeeded→ready, error→error, canceled→canceled; url `https://{deployment.url}`; ts `createdAt` ms | same | HMAC golden fixture (payload+secret+expected hex, cross-checked both directions) |

### 3.6 Netlify driver (`netlify.ts` → `netlify/`) — `parity` (REST) / `seam` (live socket)

Fork calls go through `@netlify/api@14.0.14` (`Bearer {access_token}`, base
`https://api.netlify.com/api/v1`, `basePath: /api/v1`); the SDK's implicit 429-retry
(`MAX_RETRY=5`, wait `max(X-RateLimit-Reset*1000 − now, 1000)`) is carried explicitly
(SDK source cited, not guessed).

| Fork behavior | Rust | Wire pinned by test |
| --- | --- | --- |
| `new NetlifyAPI(access_token)` | `NetlifyClient { token }` — Bearer header | header golden |
| `handleApiError`: SDK error `status` 401/403 → `InvalidCredentialsError`; ≥400 → `ServiceUnavailableError{service:'netlify', 'Netlify API error: ' + message}`; non-HTTP rethrown raw | identical (non-HTTP → explicit transport variant, mapped 503) | error battery |
| `mapStatus`: `ready/error/canceled` verbatim (lowercased); `building/enqueued/processing/preparing/new/uploaded/else` → `building` | same | 10-case table |
| `testConnection` = `listSites({per_page:1})` → `GET /api/v1/sites?per_page=1` | same | URL golden |
| `listProjects`: per_page=100, `page` counter, `account_slug` → `GET /api/v1/{slug}/sites`, else `GET /api/v1/sites` | same | pagination goldens (2 pages; exact-multiple stop) |
| `mapSiteBase`: `deployable = Boolean(build_settings.provider && build_settings.repo_url)`; url precedence `custom_domain > ssl_url > url` | same | site goldens |
| `getProject`: `GET /api/v1/sites/{id}`; `published_deploy` → latest; `created_at/updated_at` | same | project golden |
| `listDeployments`: `GET /api/v1/sites/{id}/deploys?per_page={limit}`; url precedence `ssl_url > deploy_ssl_url > deploy_url > url`; error_message | same | deployments golden |
| `getDeployment`: `GET /api/v1/deploys/{id}` | same | details golden |
| `triggerDeployment`: `createSiteBuild({site_id, clear_cache})` → `POST /api/v1/sites/{site_id}/builds?clear_cache={bool}`; follow-up `getDeploy(deploy_id)` → TriggerResult | same | trigger golden (Build `{deploy_id, deploy_state}` shape) |
| `cancelDeployment`: `POST /api/v1/deploys/{id}/cancel`; fallback via getDeploy (3 cases); WS teardown on cancel | same | cancel battery |
| `getDeploymentLogs`: `getDeploy` then socketeer `wss://socketeer.services.netlify.com/build/logs`; payload `{deploy_id, access_token}`; frames `{ts, type: 'stdout'\|'report', message}`; strip `\r` + ANSI `/\x1b\[[0-9;]*m/g`; `report` → complete, type `stderr` iff message contains `Failing build`, else `info`; idle 60s / connection 10s timeouts; module-global `WS_CONNECTIONS`; `since` filter `ts >= since` (inclusive) | pure state machine `netlify/logs.rs` (`LogStreamState`, byte-exact transformations) + `LogStore` (the `WS_CONNECTIONS` analog, timeout policy constants); live WSS dial = seam §5.D3 | 5 fork WS scenarios replayed as frames (all logs / in-progress / since-inclusive filter / error / timeout policy) |
| `registerWebhook`: cleanup stale first (`listHooksBySiteId` `GET /api/v1/hooks?site_id=…`, delete hooks whose `data.url` startsWith webhookUrl, no-throw delete), then `createHookBySiteId` `POST /api/v1/hooks?site_id=…` body `{type:'url', event, data:{url: '{webhookUrl}?token={secret}'}}` for `deploy_created, deploy_building, deploy_failed, deploy_succeeded`; secret = 32 random bytes hex (64 chars) | same; `Secret32` seam for determinism | registration goldens (8 hooks × 2 sites; cleanup-before-create; URL token shape; secret length) |
| `unregisterWebhook`: `deleteHook` per id, individual failures swallowed | same | unregister goldens |
| `verifyAndParseWebhook`: `x-webhook-token` timing-safe vs secret; body state → `STATE_TO_EVENT` (`building→deployment.created/building`, `ready→deployment.succeeded/ready`, `error→deployment.error/error`; `canceled` → **null — mapped status not in table**); url `ssl_url \|\| deploy_ssl_url \|\| url`; target `context`; ts `published_at \|\| updated_at \|\| created_at` | same | webhook battery (the `canceled→null` case included — fork test `netlify.test.ts:765`) |

## 4. Integration seams consumed by the api layer (glue, not ported here)

* **Driver construction**: decrypt `directus_deployments.credentials`/`options` JSON columns
  (`DeploymentService::readConfig`, `parseValue`) → `get_deployment_driver`. This crate also
  ships `env.rs`, the **env contract** loader: `DEPLOY_{NETLIFY|VERCEL}_ACCESS_TOKEN`,
  `DEPLOY_{NETLIFY}_ACCOUNT_SLUG`, `DEPLOY_{VERCEL}_TEAM_ID` — the no-secrets-in-code posture
  (names only; absence is a loud named error). DB-decrypt remains the production loader; env is
  the bootstrap/dev loader.
* **Webhook endpoint**: `POST /deployments/webhooks/{provider}` (`controllers/deployment-webhooks.ts`)
  consumes `verify_and_parse_webhook` verbatim; rawBody capture + secret lookup are api concerns.
* **Startup webhook sync**: `ensureDeploymentWebhooks` (fork `deployment.ts:66-95`) loops
  `syncWebhook(provider)` over all provider configs → api wiring over `execute`/`rollback`.
* **Live TLS transport**: `HttpTransport`/`Clock`/`Sleeper`/`Secret32` are the only network seams;
  the hyper-based TLS client lands with the api integration rung this crate is staged for
  (`DeployRuntime::live()` currently returns the loud `MissingTransport` transport — §5.D5).

## 5. Deviations ledger (each: fork citation, what differs, why refusing to guess)

* **D1 — credentials validated at construction.** Fork builds the driver with whatever
  credentials JSON is in the row and fails at call time (`new NetlifyAPI(undefined)` etc.).
  Ours fail at `get_deployment_driver` with a named error. Same observable outcome (no request
  is ever sent without credentials), earlier surface. Deviation recorded, not silent.
* **D2 — bounds the fork lacks.** `MAX_PAGES=200` on both pagination loops, `MAX_LIST_LIMIT=100`,
  `MAX_WEBHOOK_TARGETS=64`, `MAX_HOOK_IDS=64`, 1 MiB log-frame cap. Fork loops forever if the
  provider keeps returning full pages (`listProjects` has no page cap) and imposes no array
  limits. Violations are named errors, never truncation.
* **D3 — Netlify live log socket is a seam, deliberately not a stub.** The fork's
  `WS_CONNECTIONS` global + `wss://socketeer.services.netlify.com/build/logs` dial requires a
  TLS WebSocket runtime; the byte-level protocol (auth payload, `\r`/ANSI cleaning, `report`
  completion, `Failing build` → stderr, idle 60s / connection 10s) is fully pinned by the
  pure state machine and its battery. The live dial is refused loudly in v1
  (`get_deployment_logs` → `LogsRequireLiveSocket`), never silently faked.
* **D4 — duplicate webhook headers reject.** Fork's header record types
  (`string | string[] | undefined`) make arrays pass through `typeof token !== 'string'` → null;
  ours reject when more than one value names the auth header, preserving "never accept" parity.
* **D5 — `DeployRuntime::live()` without a transport wires `MissingTransport`.** Every call
  through it errors with the operation name — loud (AGENTS.md §5), no silent fallback node.
* **D6 — Non-ISO/partial provider timestamps refuse.** Fork's `new Date(undefined)` yields
  `Invalid Date` and propagates; ours error (`MalformedResponse`) rather than shipping NaN
  semantics through the type system.
* **D7 — log-frame JSON parse failure is a named error** (fork: unhandled exception inside the
  WS listener; ours: collected, surfaces on the `get_deployment_logs` call).

## 6. Parity evidence checklist (to be ticked as commits land)

* [x] Vercel: auth headers + teamId, error map, 429 retry math, status table, list/get project
      + deployments + details, trigger body (target/preview/gitSource/forceNew), cancel battery,
      logs filter/mapping/since, webhook register/unregister, HMAC-SHA1 webhook verify battery.
* [x] Netlify: auth header, error map (incl. non-HTTP), status table, list sites pagination +
      exact-multiple stop + account_slug path, deployability rules, URL precedence family,
      trigger (+ always-present `clear_cache`), cancel battery, webhook registration
      (4 events × N sites, token URL, stale cleanup, secret length), unregister no-throw,
      URL-token webhook verify (incl. `canceled → null`), log state machine (5 scenarios).
* [x] Registry: supported list + order + verbatim unsupported-provider message.
* [x] Golden JSON fixtures transcribed from the fork's vitest mock/expectation pairs under
      `crates/deploy/tests/golden/`.
