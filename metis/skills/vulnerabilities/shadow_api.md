---
name: shadow-api
description: Shadow and zombie API hunting — old API versions and undocumented routes that miss security fixes, found by behavioral diffing between versions
class: shadow_api
recipe: shadow_api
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
# Shadow / Zombie APIs

Old API versions and internal routes stay reachable after being forgotten — and they stop receiving the security fixes the current version gets, because nobody tracks that they still exist. The bug is in the **delta**: what the old version enforces versus what the current version enforces on the same operation.

Skip this on a single-version API with no versioning surface — there is nothing to diff.

## When to Trigger

- Versioned paths: `/v1/`, `/v2/`, `/api/2023-01-01/`, plus `beta`, `alpha`, `internal`, `legacy`
- Header versioning: `X-API-Version`, vendor `Accept` types (`application/vnd.company.v1+json`)
- Deprecation notices in changelogs, docs, or error messages
- Multiple OpenAPI/Swagger specs discovered
- A mobile app or old client hardcoding an older backend version than the web app calls

## Stage 1 — Enumerate the Version Surface

- Probe path versions (v1–v4, beta, legacy, dated) and version-prefixed subdomains (`api-v1.`, `legacy-api.`, `staging-api.`)
- Probe header versioning with `curl -H "X-API-Version: 1"`
- Any status other than 404/connection-refused — including 401/403 — means the old version is still live and worth carrying forward

## Stage 2 — Pull Every Reachable Spec

- Probe spec locations: `openapi.json`, `swagger.json`, `v1/swagger.json`, `api-docs.json`, `.well-known/openapi.json`
- Check the Wayback Machine CDX API — a deprecated version's spec often stays indexed after the live link is removed
- Diff endpoint inventories: paths present only in the old spec that still respond non-404 are zombie-endpoint candidates

## Stage 3 — Behavioral Diff (the core)

Compare security behavior, never response shape:

- **Auth strength** — does the old version accept expired or lower-privilege tokens the current one rejects?
- **Rate limiting** — burst both versions; a missing `429` on the old one means limits were added later and never backported
- **Input validation** — send identical injection payloads to both; the old version accepting what the new rejects is forward-only hardening
- **Field exposure** — old responses may leak internal IDs, other users' data, or notes the current version redacts

## Stage 4 — Undocumented Routes

- Grep JS bundles for `/internal/`, `/admin/`, `/debug/`, `/staging/` calls the UI never triggers
- Check `robots.txt` and `sitemap.xml` — a self-inflicted disclosure
- Endpoints sourced from APK/IPA builds are version-diff candidates too

## Autonomous Metis Tool Orchestration for Shadow / Zombie APIs

In enterprise microservice architectures, older API versions remain active behind gateway routing tables. Autonomous agents must systematically harvest hidden routes and audit behavioral differentials.

### 1. Source Map Harvesting & Client Code Recovery
Never rely solely on spidering visible links or guessing endpoints:
- Call `harvest_source_maps(script_url=bundle_url)` or `harvest_source_maps(request_id=...)`:
  - Recovers original unminified TypeScript/JavaScript source files from production `.js.map` files.
  - Automatically scans for and identifies hidden administrative routes (`/admin/`, `/internal/`, `/debug/`, `/v1/legacy`).
  - Automatically records discovered administrative endpoints as `shadow_api_endpoint` exploit primitives on the blackboard!
  - Uncovers hardcoded API tokens, private staging URLs, and GraphQL schemas embedded in client builds.
- Fallback: Use `extract_endpoints_from_js(js_content=bundle_code)` if no source map exists.

### 2. Differential Response Evaluation & Dynamic Normalization
When comparing a legacy route against the current production route:
- Call `verify_boolean_differential(baseline_request_id=current_route_id, true_request_id=legacy_route_id, false_request_id=unauth_id)` (which automatically normalizes volatile trace IDs, CSRF tokens, and timestamps) to verify security regressions such as missing authentication or unredacted fields on legacy API versions.
- Record discovered unauthenticated or weaker-policy shadow routes via `record_primitive(primitive_type="shadow_api_endpoint", value=legacy_path, source_surface=legacy_path, description="Legacy API version bypasses v2+ policy enforcement")`.

### 3. Rate-Limit & Concurrency Auditing via `send_race_burst`
If the current API enforces strict rate limits (HTTP 429), test the legacy or shadow route:
- Dispatch an HTTP/2 synchronized burst using `send_race_burst(request_id=legacy_req_id, concurrency=20, protocol="h2")`.
- If the legacy endpoint processes all requests without throttling, document the rate limit regression.

### 4. Blackboard Primitive Recording & Chaining
- Confirmed shadow routes are auto-recorded as `shadow_api_endpoint` primitives. Call `synthesize_attack_chain()` to generate attack chains linking shadow endpoints with BOLA/IDOR, broken authentication, or mass assignment privilege escalation.

## Minimum Proof

- A **security-relevant regression** demonstrated: a payload, token, or request the current version blocks and the old version executes — not a cosmetic difference
- Confirmation the old route is not merely an alias to the current implementation: send a request that would behave differently under old vs. new logic
- For "deprecated" endpoints: the underlying operation still executes — a static "this version is deprecated" page is not a finding

## False Positives

- Response-shape or formatting differences alone are informational
- Old and current versions behaving identically on security-relevant inputs
- A deprecation banner with the operation actually disabled
- Rate-limit regressions are findings only when chained into a working brute-force or enumeration attack — record the regression, then prove the abuse

## Impact

- Critical: old version bypasses authentication entirely
- High: old version accepts unvalidated input the current rejects (chain into the class skills)
- Medium–High: missing rate limits or extra field/PII exposure on the old surface
- Informational: behaviorally identical versions
