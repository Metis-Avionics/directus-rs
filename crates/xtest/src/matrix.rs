//! The canonical fixture matrix — one request per query-engine surface.
//!
//! Source of truth for what conformance covers. Derived from:
//! * the fork's request grammar: `api/src/controllers/items.ts` (route forms,
//!   `search` verb, meta placement) and `api/src/utils/sanitize-query.ts`
//!   (fields/sort/filter/aggregate/deep/alias/page/offset/limit/meta grammar);
//! * the REBORN fork quirk ledger: `/home/mint/directus/docs/PARITY_HARNESS.md` §3.
//!
//! The matrix is declared HERE, and persisted as `fixtures/<id>.json`
//! (`persist`). `tests/contract.rs` proves the files on disk serial-byte-equal
//! this declaration — a fixture cannot drift without a loud gate failure.
//!
//! Every fixture that exercises a quirk names it in its doc comment below.
//! Fixtures with an `Expectation` are the negative matrix (also cross-checked:
//! `expect.status` must equal the committed golden's status, `expect.code` the
//! golden's `errors[0].extensions.code`).

use crate::HarnessResult;
use crate::fixture::{Expectation, Fixture};
use std::path::Path;

/// Surface vocabulary. Mirrored in living.toml `[contract.xtest.surfaces]` —
/// the contract test fails on divergence. One line per surface, with the
/// fork reference that defines its grammar.
pub const SURFACES: [&str; 15] = [
    "aggregate", // sanitize-query.ts sanitizeAggregate + quirk: GET aggregate[op][field] crashes
    "alias",     // sanitize-query.ts sanitizeAlias (values may not contain a `.`)
    "auth",      // api/src/middleware/authenticate.ts (bad token → 401 envelope)
    "deep",      // sanitize-query.ts sanitizeDeep (nested sub-query params on relations)
    "envelope",  // respond middleware: {"data": ...} without meta unless requested
    "fields",    // items read handler + packages/utils apply-query field grammar
    "filter_ops", // packages/utils apply-query operator ladder over seeded data
    "group",     // sanitize-query.ts group (groupBy) parameter
    "meta",      // quirk ledger: meta restricted to [total_count, filter_count]
    "page_offset_limit", // sanitize-query.ts limit/offset/page (limit=-1 = unbounded)
    "permissions", // REBORN policy gate quirks (items-on-system-tables, through-filters)
    "rest_form", // route forms from items.ts incl. the REMOVED POST /items/:collection/query
    "search",    // items.ts `router.search` verb + search param
    "server",    // /server/ping (anonymous pong), /server/health (gated 403 — REBORN quirk)
    "sort",      // sanitize-query.ts sanitizeSort incl. `-field` and relational paths
];

/// The declared matrix, sorted by id. One canonical request per surface —
/// see each fixture's doc comment for the covered grammar/ledger row.
pub fn canonical() -> Vec<Fixture> {
    let mut fixtures = vec![
        fixture(
            "aggregate_count_string_form",
            "aggregate",
            "GET",
            "/items/blog_posts",
            "aggregate%5Bcount%5D=id",
            None,
            AUTH,
            Some(expect(200, None)),
            "`aggregate[count]=id` — the string/list `aggregate[op]=fields` form is VALID on \
             the fork (sanitize-query.ts splits string values), and answers 200 with the \
             count object. Complements the crashing map-form below.",
        ),
        fixture(
            "aggregate_json_string_form",
            "aggregate",
            "GET",
            "/items/blog_posts",
            "aggregate=%7B%22count%22%3A%5B%22id%22%5D%7D", // {"count":["id"]}
            None,
            AUTH,
            Some(expect(200, None)),
            "`aggregate` as a JSON string (sanitize-query.ts parseJSON path). Same valid \
             shape as the bracket list form; pins the JSON-string decode side.",
        ),
        fixture(
            "aggregate_sum_field_form",
            "aggregate",
            "GET",
            "/items/blog_posts",
            "aggregate%5Bsum%5D%5Bviews%5D=views",
            None,
            AUTH,
            Some(expect(500, Some("INTERNAL_SERVER_ERROR"))),
            "QUIRK (ledger row 'GET aggregate queries crash'): `aggregate[sum][views]=views` — \
             the map form survives sanitize as {\"sum\":{\"views\":\"views\"}} and crashes in \
             `api/src/permissions/modules/process-ast/utils/extract-paths-from-query.ts:61` \
             (\"fields is not iterable\") → 500. RESOLVED (program directive): both behaviors \
             are supported, mode-flagged — the engine implements correct aggregate behavior as \
             its primary path AND reproduces these exact crash bytes behind \
             `parity.crash_replication` (DEFAULT ON, so this golden is the parity target); \
             with the flag OFF the correct path serves instead and ONLY this fixture \
             legitimately diverges. Both modes are named proof tests in the engine; \
             living.toml [contract.xtest.aggregate_parity] records the rule.",
        ),
        fixture(
            "alias_to_top_level_field",
            "alias",
            "GET",
            "/items/blog_posts",
            "fields=fn&limit=1&alias%5Bfn%5D=title",
            None,
            AUTH,
            None,
            "`fields=fn&alias[fn]=title` — sanitize-alias grammar (alias values may NOT \
             contain a `.`; relational alias 400s, see validate-query.ts validateAlias). \
             Fork response shape for aliased fields pinned by golden (quirk: `{\"data\":[1]}` — \
             capture decides, never guess).",
        ),
        fixture(
            "deep_author_fields",
            "deep",
            "GET",
            "/items/blog_posts",
            "limit=2&fields=title%2Cauthor.name&deep%5Bauthor%5D%5B_fields%5D=name",
            None,
            AUTH,
            None,
            "`deep[author][_fields]=name` on the m2o relation — sanitizeDeep sub-query \
             parameter grammar (leading-underscore keys), merged with `fields` deep reads \
             (ledger row 'deep m2o reads').",
        ),
        fixture(
            "deep_author_limit",
            "deep",
            "GET",
            "/items/blog_posts",
            "limit=2&fields=title%2Cauthor.name&deep%5Bauthor%5D%5B_limit%5D=1",
            None,
            AUTH,
            None,
            "`deep[author][_limit]=1` — sub-query `_limit` on a nested relation.",
        ),
        fixture(
            "envelope_no_meta",
            "envelope",
            "GET",
            "/items/blog_posts",
            "limit=1",
            None,
            AUTH,
            None,
            "Success envelope: `{\"data\": [...]}` with NO meta key unless requested \
             (ledger row 'envelope').",
        ),
        fixture(
            "fields_deep_relational",
            "fields",
            "GET",
            "/items/blog_posts",
            "fields=title%2Cauthor.name&limit=2",
            None,
            AUTH,
            None,
            "Deep m2o field read `title,author.name` (ledger row 'deep m2o reads' — \
             positive path for the query crate).",
        ),
        fixture(
            "fields_nested_wildcard",
            "fields",
            "GET",
            "/items/blog_posts",
            "fields=id%2Ctitle%2Cauthor.*&limit=2",
            None,
            AUTH,
            None,
            "Nested wildcard `author.*` (fields grammar: wildcard at relational depth).",
        ),
        fixture(
            "fields_star",
            "fields",
            "GET",
            "/items/blog_posts",
            "fields=*&limit=2",
            None,
            AUTH,
            None,
            "Root wildcard `fields=*` with the seeded column order preserved byte-exact \
             (JSON key order is parity surface).",
        ),
        fixture(
            "filter_between",
            "filter_ops",
            "GET",
            "/items/blog_posts",
            "filter%5Bviews%5D%5B_between%5D=20%2C40",
            None,
            AUTH,
            None,
            "`_between` with CSV value.",
        ),
        fixture(
            "filter_contains",
            "filter_ops",
            "GET",
            "/items/blog_posts",
            "filter%5Btitle%5D%5B_contains%5D=beta",
            None,
            AUTH,
            None,
            "`_contains` string operator.",
        ),
        fixture(
            "filter_eq",
            "filter_ops",
            "GET",
            "/items/blog_posts",
            "filter%5Btitle%5D%5B_eq%5D=parity%20alpha",
            None,
            AUTH,
            None,
            "`_eq` with a percent-encoded space (canonical JSON-filter bracket notation).",
        ),
        fixture(
            "filter_in",
            "filter_ops",
            "GET",
            "/items/blog_posts",
            "filter%5Bviews%5D%5B_in%5D=10%2C20",
            None,
            AUTH,
            None,
            "`_in` with CSV list.",
        ),
        fixture(
            "filter_nnull",
            "filter_ops",
            "GET",
            "/items/blog_posts",
            "filter%5Bauthor%5D%5B_nnull%5D=true",
            None,
            AUTH,
            None,
            "`_nnull` on a nullable m2o FK (posts with author).",
        ),
        fixture(
            "filter_or_group",
            "filter_ops",
            "GET",
            "/items/blog_posts",
            "filter%5B_or%5D%5B0%5D%5Bviews%5D%5B_gte%5D=40&filter%5B_or%5D%5B1%5D%5Bpublished%5D%5B_eq%5D=false",
            None,
            AUTH,
            None,
            "`filter[_or][0][...][_gte]` + `filter[_or][1][...][_eq]` — logical group \
             through bracket-array notation (packages/utils parseFilter).",
        ),
        fixture(
            "group_by_author",
            "group",
            "GET",
            "/items/blog_posts",
            "groupBy=author&fields=author",
            None,
            AUTH,
            None,
            "`groupBy` on the seeded m2o FK (sanitize-query.ts group param).",
        ),
        fixture(
            "health_forbidden_anonymously",
            "server",
            "GET",
            "/server/health",
            "",
            None,
            ANON,
            Some(expect(403, Some("FORBIDDEN"))),
            "QUIRK (ledger row '/server/health FORBIDDEN anonymously'): upstream serves health \
             publicly; REBORN gates it. Error envelope shape `FORBIDDEN` is the parity \
             contract for crates/core error parity.",
        ),
        fixture(
            "item_by_pk",
            "rest_form",
            "GET",
            "/items/blog_posts/1",
            "",
            None,
            AUTH,
            None,
            "`GET /items/:collection/:pk` — singular read route (items.ts:103).",
        ),
        fixture(
            "items_anonymous_forbidden",
            "permissions",
            "GET",
            "/items/blog_posts",
            "limit=1",
            None,
            ANON,
            Some(expect(403, Some("FORBIDDEN"))),
            "Anonymous request on a user-created collection — no public policy → fork \
             403 'You don't have permission to access collection ...' (permission gate).",
        ),
        fixture(
            "items_system_collection_admin",
            "permissions",
            "GET",
            "/items/directus_users",
            "",
            None,
            AUTH,
            Some(expect(403, Some("FORBIDDEN"))),
            "QUIRK (ledger row 'directus_users via items route FORBIDDEN for admin token'): \
             REBORN policies deny items-route access on system tables even for admins; \
             forbidden default message byte-pinned.",
        ),
        fixture(
            "limit_minus_one",
            "page_offset_limit",
            "GET",
            "/items/blog_posts",
            "limit=-1",
            None,
            AUTH,
            None,
            "`limit=-1` = unbounded (sanitize-query.ts).",
        ),
        fixture(
            "meta_both",
            "meta",
            "GET",
            "/items/blog_posts",
            "limit=1&meta=total_count%2Cfilter_count",
            None,
            AUTH,
            None,
            "Both fork-valid meta values in one request.",
        ),
        fixture(
            "meta_filter_count",
            "meta",
            "GET",
            "/items/blog_posts",
            "limit=1&meta=filter_count",
            None,
            AUTH,
            None,
            "Meta placement/shape: `meta` object precedes `data` (items.ts readHandler).",
        ),
        fixture(
            "meta_star",
            "meta",
            "GET",
            "/items/blog_posts",
            "limit=1&meta=*",
            None,
            AUTH,
            None,
            "`meta=*` expansion — fork expands to its restricted meta set only.",
        ),
        fixture(
            "meta_restricted_count",
            "meta",
            "GET",
            "/items/blog_posts",
            "limit=1&meta=count",
            None,
            AUTH,
            Some(expect(400, Some("INVALID_QUERY"))),
            "QUIRK (ledger row 'meta values restricted'): `?meta=count` → 400 \
             INVALID_QUERY \"meta[0] must be one of [total_count, filter_count]\" (fork \
             query-flag validation set differs from upstream).",
        ),
        fixture(
            "m2m_through_filter_forbidden",
            "permissions",
            "GET",
            "/items/blog_posts",
            "filter%5Btags.tag%5D%5B_in%5D=%5Brust%5D",
            None,
            AUTH,
            Some(expect(403, Some("FORBIDDEN"))),
            "QUIRK (ledger row 'm2m through-filter 403 for admin'): relational filter path \
             `tags.tag` → 403 field-permission error from the REBORN process-ast gate \
             (create-fields-forbidden-error), byte-pinned for AuthZ parity.",
        ),
        fixture(
            "offset_limit",
            "page_offset_limit",
            "GET",
            "/items/blog_posts",
            "offset=1&limit=2",
            None,
            AUTH,
            None,
            "offset+limit window.",
        ),
        fixture(
            "page_limit",
            "page_offset_limit",
            "GET",
            "/items/blog_posts",
            "page=2&limit=2",
            None,
            AUTH,
            None,
            "page+limit window (page/offset interplay is query-crate surface).",
        ),
        fixture(
            "ping_anonymous",
            "server",
            "GET",
            "/server/ping",
            "",
            None,
            ANON,
            Some(expect(200, None)),
            "First byte-exact parity target: anonymous `pong` (ledger row '/server/ping \
             anonymous'). Body `pong`, content-type `text/html; charset=utf-8`.",
        ),
        fixture(
            "post_query_route_removed",
            "rest_form",
            "POST",
            "/items/blog_posts/query",
            "",
            Some(r#"{"filter":{"title":{"_eq":"parity alpha"}}}"#),
            AUTH,
            Some(expect(404, Some("ROUTE_NOT_FOUND"))),
            "QUIRK (ledger row 'POST /items/:collection/query removed'): upstream route \
             exists; REBORN removed it → 404 `\"Route /items/blog_posts/query doesn't exist.\"` \
             with `extensions.path` — the Rust router must NOT implement the route and must \
             match this exact 404 envelope shape. Authenticated: anonymous gets 401 at the \
             auth middleware first.",
        ),
        fixture(
            "search_parity",
            "search",
            "GET",
            "/items/blog_posts",
            "search=parity",
            None,
            AUTH,
            None,
            "`search=` (items.ts `router.search` verb — GET with search param).",
        ),
        fixture(
            "sort_desc",
            "sort",
            "GET",
            "/items/blog_posts",
            "sort=-views",
            None,
            AUTH,
            None,
            "Descending `-field` spelling (CONFORMANCE capture checklist: sort suffixes).",
        ),
        fixture(
            "sort_multi",
            "sort",
            "GET",
            "/items/blog_posts",
            "sort=published%2C-views",
            None,
            AUTH,
            None,
            "Multi-key sort with mixed directions.",
        ),
        fixture(
            "sort_relational",
            "sort",
            "GET",
            "/items/blog_posts",
            "sort=author.name&fields=title%2Cauthor.name",
            None,
            AUTH,
            None,
            "Relational sort `author.name` (m2o path) with null placement visible \
             (parity epsilon has author null).",
        ),
        fixture(
            "bad_token",
            "auth",
            "GET",
            "/items/blog_posts",
            "limit=1",
            None,
            "bad-token",
            Some(expect(401, Some("INVALID_CREDENTIALS"))),
            "Invalid bearer token → 401 'Invalid user credentials.' envelope \
             (authenticate.ts getAccountabilityForToken).",
        ),
    ];
    for fixture in &mut fixtures {
        fixture
            .validate()
            .expect("declared matrix fixtures must be structurally valid");
    }
    fixtures.sort_by(|a, b| a.id.cmp(&b.id));
    fixtures
}

// ── declaration helper ──────────────────────────────────────────

use crate::fixture::{AUTH_ADMIN, AUTH_ANONYMOUS};

const AUTH: &str = AUTH_ADMIN;
const ANON: &str = AUTH_ANONYMOUS;

#[allow(clippy::too_many_arguments)]
fn fixture(
    id: &'static str,
    surface: &str,
    method: &str,
    path: &str,
    query: &str,
    body: Option<&str>,
    auth: &str,
    expect: Option<Expectation>,
    doc: &'static str,
) -> Fixture {
    Fixture {
        id: id.to_owned(),
        surface: surface.to_owned(),
        doc: doc.to_owned(),
        method: method.to_owned(),
        path: path.to_owned(),
        query: query.to_owned(),
        body: body.map(str::to_owned),
        auth: auth.to_owned(),
        expect,
    }
}

/// Expectation shorthand: `expect(500, Some("INTERNAL_SERVER_ERROR"))`.
fn expect(status: u16, code: Option<&str>) -> Expectation {
    Expectation {
        status,
        code: code.map(str::to_owned),
    }
}

impl Fixture {
    /// Persist one pretty JSON file per fixture under `dir` (id = file stem).
    fn write(&self, dir: &Path) -> HarnessResult<std::path::PathBuf> {
        let path = dir.join(format!("{}.json", self.id));
        let body =
            serde_json::to_string_pretty(self).map_err(|error| crate::HarnessError::Fixture {
                fixture: self.id.clone(),
                message: format!("cannot serialize fixture: {error}"),
            })?;
        std::fs::write(&path, format!("{body}\n")).map_err(|source| {
            crate::HarnessError::Layout {
                message: format!("cannot write {}: {source}", path.display()),
            }
        })?;
        Ok(path)
    }
}

/// Persist the whole matrix (idempotent overwrite) into `dir`.
pub fn persist(dir: &Path) -> HarnessResult<usize> {
    std::fs::create_dir_all(dir).map_err(|source| crate::HarnessError::Layout {
        message: format!("cannot create {}: {source}", dir.display()),
    })?;
    let fixtures = canonical();
    let mut written = 0;
    for fixture in &fixtures {
        fixture.write(dir)?;
        written += 1;
    }
    Ok(written)
}
