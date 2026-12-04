---
name: shadow-api
description: API sprawl hunting - versioned routes, deprecated endpoints, docs drift, JS-extracted routes; the delta between deployed surface and current hardening
class: shadow_api
tier: conditional
display_name: Shadow & Zombie APIs (Undocumented Endpoints, Version Drift)
cwe:
- 213
keywords:
- shadow api
- undocumented endpoint
- zombie api
- deprecated api
triggers:
- swagger
- openapi
- api docs
- debug route
- actuator
- graphql introspection
- api version
- v1
- v2
- v3
- postman
closure: declared spec vs deployed surface diffed (old versions retired, debug endpoints closed) or the undocumented route is proven impactful
---
# Shadow & Zombie APIs

Old API versions and internal routes stay reachable after being forgotten — and they stop receiving the security fixes the current version gets, because nobody tracks that they still exist. The bug is in the **delta**: what the old/deployed surface enforces versus what the current version enforces on the same operation. This is where mature programs bleed, because thousands of researchers test `/v2/` while `/v1/`, `/internal/`, and the route only the old iOS build calls keep running unpatched.

Skip this on a single-version API with no versioning surface and no client bundles — there is nothing to diff.

## When this applies

- Versioned paths: `/v1/`–`/v4/`, `/api/2023-01-01/` (date-versioned), `beta`, `alpha`, `next`, `internal`, `legacy`, `old`, `test`.
- Header/query versioning: `X-API-Version`, vendor `Accept` types (`application/vnd.company.v1+json`), `?version=1`.
- Multiple OpenAPI/Swagger specs, docs pages that mention retired operations, changelog entries for "removed" endpoints.
- A mobile app or old desktop client hardcoding a different backend version than the web app calls.
- Gateway fingerprints: Kong (`kong-admin` shapes, `X-Kong-*`), Apigee, AWS API Gateway (`x-amzn-*`), Azure APIM, Tyk, Envoy (`x-envoy-*`) — a gateway implies a routing table worth walking.
- JS bundles or source maps containing route strings the UI never triggers; 404 bodies that distinguish gateway-vs-app routing.

## Mature-program reality

Fixed: the current version's auth/BOLA/validation (thousands of researchers report it), obvious `/api-docs` pages left open, deprecation banners with the operation actually disabled.

Still bleeding 2024-2026:

- **Forward-only hardening**: security fixes land in `/v2/` but are never backported to `/v1/` which old mobile builds keep alive. Auth edge cases, mass-assignment filtering, and IDOR checks are the usual victims.
- **Docs drift**: the docs say removed; the gateway route stays. Nobody deletes a route in a microservice fleet — they add a new one.
- **Gateway routing tables outlive deployments**: `api-v1.` and `legacy-api.` subdomains still resolve; staging/preview hosts (`staging-api.`, `api.dev.`) still proxy to live backends with weaker policies.
- **Client-bundle drift**: old SPA chunks and cached assets reference routes the current UI dropped; source maps expose the original unminified API client.
- **Spec leakage**: multiple specs published (per-version), internal spec fields (`x-internal: true`), Postman collections and SDK repos pinning old operations.
- **Debug/ops surfaces**: actuator, `/debug/`, `/health`-adjacent management ports proxied through the same gateway with different auth.
- **Token scope drift**: old-version tokens or legacy API keys scoped to permissions the current version no longer grants.

## Fingerprint first

One request pair decides whether the whole branch is worth budget:

1. **Routing-table oracle**: send the identical authenticated request to `/api/users/me` and to `/v1/users/me` (plus one clearly-undocumented guess like `/api/internal/users/me`). Compare with `view_request`: a **gateway 404** (vendor JSON body, consistent shape, no app stack trace) means the route is not in the table — stop guessing that pattern. An **app-level 401/403/405/200** means the route exists and only auth differs — carry it forward. Any status other than 404/connection-refused on an old version means it is live.
2. **Behavior oracle**: if both versions respond, replay the *same* request that the current version rejects (e.g., expired token, missing scope, extra field) against the old one. Identical enforcement → versions share an implementation (alias), diff work is dead. Divergent enforcement → you have found the gap; everything downstream is just sizing it.

## Test ladder

Ordered cheapest-first. Rungs 1-3 cost almost nothing; rung 4 is the core discipline.

### Rung 1 — enumerate the version surface

**Probe**: path versions (v0–v4, dated, `beta`/`alpha`/`internal`/`legacy`/`old`), version-prefixed subdomains (`api-v1.`, `legacy-api.`, `staging-api.`, `api.dev.`), header versioning (`X-API-Version: 1`, vendor Accept `application/vnd.company.v1+json`), and query versioning. **Oracle**: any non-404 response — 401/403 count, it proves the route resolves. **Proves**: live versioned surface. Record each live route with `record_primitive(primitive_type="shadow_api_endpoint", value=<path>, source_surface=<path>, description=...)`.

### Rung 2 — harvest every reachable spec

**Probe**: spec locations per version root: `openapi.json`, `swagger.json`, `v1/swagger.json`, `api-docs.json`, `.well-known/openapi.json`, `/swagger`, `/docs`, plus the Wayback Machine CDX API for specs removed from the live site; also `robots.txt`, `sitemap.xml`, Postman collections, public SDK/API-client repos, and GraphQL introspection on every GraphQL endpoint (old schemas survive). **Oracle**: any spec whose path list contains operations absent from the current docs; `x-internal`/`deprecated` flags. **Proves**: declared surface you can diff against deployed.

### Rung 3 — JS/mobile route extraction (the richest source on mature programs)

**Probe**: `harvest_source_maps(script_url=<bundle_url>)` on every bundle — it recovers original unminified source and auto-records discovered admin/internal routes as `shadow_api_endpoint` primitives. Without maps, `extract_endpoints_from_js(js_content=<bundle_code>)` on all fetched JS. Then diff against the UI's actual traffic in `list_requests`: routes present in code but never requested by the UI are the candidates. Old APK/IPA builds (previous major versions) are a separate extraction pass — the mobile client pins API versions the web app no longer calls. **Oracle**: a route string that responds non-404. **Proves**: deployed-but-undocumented surface.

### Rung 4 — behavioral diff (the core; compare security behavior, never response shape)

For each paired operation (same business operation, old vs current version), diff on the security axes in this order:

- **Auth strength**: expired tokens, tokens of lower privilege, unauthenticated requests, legacy API keys. `replay_across_principals` between a low-priv principal and a high-priv one on both versions.
- **Object-level authorization (BOLA)**: same IDOR probe on both versions — old versions routinely predate the object-ownership check. Use two `register_principal` accounts and swap object IDs.
- **Field exposure / mass assignment**: identical requests; old responses may leak internal IDs, other tenants' fields, or secrets the current version redacts; old *request* handling may accept fields the current one filters (`role`, `tenant_id`, `is_admin`).
- **Rate limiting**: burst both versions (`send_race_burst` on the legacy route, `concurrency=20`); a missing 429 means limits were added later and never backported — record the regression, then prove the abuse (enumeration/brute-force) it enables.
- **Input validation**: identical injection/encoding payloads to both; the old version accepting what the new rejects is forward-only hardening.

**Oracle**: any axis where old is weaker. **Proves**: a security regression with a concrete exploit path on a forgotten surface.

### Rung 5 — debug and management surfaces

**Probe**: actuator paths (`/actuator/env`, `/actuator/heapdump`, `/actuator/gateway/routes`), `/debug/`, `/metrics`, `/swagger-resources`, gateway admin routes (`/kong`, `/admin/apis`) through the same host, plus every route Rung 3 flagged as internal. **Oracle**: config/env data, live route tables, or state-changing debug operations. **Proves**: management surface exposed on the production gateway.

**Stop rules**: all versions enforce identically and every spec-only operation 404s → the delta is empty; stop. A "deprecated" page or banner that answers but does not execute the operation → not a finding; one probe to confirm execution, then drop.

## Verification discipline

- Every regression claim is a **paired differential**: current-version request (rejected) vs old-version request (executed), same bytes, same principal. Encode with `verify_boolean_differential(baseline_request_id=<current>, true_request_id=<legacy>, false_request_id=<unauth>)` — it normalizes volatile trace IDs, CSRF tokens, and timestamps automatically.
- Prove the old route is **not an alias**: send a request whose behavior must differ if old logic is real (a field only the old schema returns, a method the current version blocks). Alias routes diff to nothing.
- Prove the operation **executes**: state actually changed / data actually returned. A 200 with a static deprecation page is a dead end.
- BOLA claims need the principal pair and swapped-ID requests on both versions — the old version accepting the swap while the current rejects it is the finding; the old version accepting it while the current also accepts it belongs to the IDOR class, not this one.
- Rate-limit regressions are findings only when chained into a working enumeration/brute-force with demonstrated success rate; record the regression, then prove the abuse.
- Version behavior can be gateway-cache dependent: re-run the decisive pair twice before filing.

## Evidence to file

- Route inventory table: path/version → status → spec-documented (yes/no) → enforcement result per axis.
- The paired differential request IDs (current vs legacy vs unauth control) — the validator re-runs these.
- Principal pair setup (`register_principal` IDs) and the swapped-ID request IDs for BOLA claims.
- For spec drift: the harvested spec (URL or wayback snapshot) and the documented-vs-deployed diff.
- For JS-extracted routes: the bundle/source-map URL, the extracted route string, and the live response.
- Explicit statement of where the route was found (docs, JS, mobile build, guess) — provenance drives the triage conversation.

## Dead ends

- Response-shape/formatting differences alone — informational, will be closed.
- Versions behaving identically on security-relevant inputs — that is an alias, not a shadow API.
- A deprecation banner where the operation is actually disabled; one execution probe settles it.
- Guessing route names blind at scale (wordlist spam against a gateway 404) — the routing-table oracle (Rung 1) tells you when guessing is dead; switch to JS/mobile/spec sources instead.
- Exposed Swagger UI with nothing sensitive in the spec — note it, don't file it.
- Old versions behind a gateway that rewrites to the current implementation — the diff proves it; do not report "v1 exists" as the finding.
- Debug endpoints that return only innocuous liveness data (`/health`, version banners) — triage bait.

## Chain opportunities

- `shadow_api_endpoint` + weaker auth on legacy version → full operation access under a low-priv principal — `synthesize_attack_chains()` pairs it with BOLA for cross-tenant reads.
- Legacy BOLA + JS-extracted object-id patterns → tenant enumeration and PII harvesting across principals (`replay_across_principals`).
- Missing rate limit on legacy auth endpoints → credential stuffing / OTP brute-force with proven throughput (`send_race_burst` evidence).
- Mass-assignment fields accepted on old versions → privilege flip; chain into the current version's session model if tokens are shared.
- Debug/actuator exposure → env/heapdump secrets → credential reuse into other surfaces; route-table dumps feed Rung 1 for a second pass.
- Legacy spec disclosure → operations for other specialist skills (`csrf` on old GET state changes, `semantic_confusion` on old parsers) — a zombie endpoint often also misses *parsing* fixes.
