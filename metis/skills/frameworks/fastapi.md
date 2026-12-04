---
name: fastapi
description: "FastAPI/Starlette security testing: dependency-injection auth gaps, mounted sub-app isolation, Pydantic serialization leaks, proxy header trust, and parser differentials"
---

# FastAPI

Test FastAPI/Starlette applications. FastAPI ships no authentication, CSRF, or permission system — every auth boundary is hand-built with dependencies, so findings concentrate on routes that skipped a dependency, dependencies that parse but don't verify, and mounted sub-apps that inherit nothing. Each default below is paired with the check that catches it.

## Version Triage

Resolve FastAPI, Starlette, Pydantic, and the ASGI server versions independently — Starlette parses requests, not FastAPI. Check upstream advisories and vendor backports for the installed build before treating parser issues as applicable:

- **Host/URL parsing**: malformed Host values can alter reconstructed `request.url` without changing routing — compare middleware authorization against the actually routed path ([advisory](https://github.com/Kludex/starlette/security/advisories/GHSA-86qp-5c8j-p5mr)).
- **Form parsing limits**: test URL-encoded and multipart limits separately; a limit enforced on one parser may not constrain the other. Upload memory-to-disk spool thresholds can block the event loop ([form limits](https://github.com/Kludex/starlette/security/advisories/GHSA-82w8-qh3p-5jfq), [spooling](https://github.com/Kludex/starlette/security/advisories/GHSA-2c2j-9gv5-cj73)).
- Pydantic v1 vs v2 changes validation/serialization behavior materially — fingerprint before writing coercion payloads.

Mark version-unresolved checks unverified rather than skipped.

## Reconnaissance

Purpose: build the route inventory that feeds `discover_api_surface` and later `query_surface`. Artifacts and what each proves:

- `GET /openapi.json`, `/docs`, `/redoc`, and prefixed variants (`/api/openapi.json`, `/internal/openapi.json`) → full path list, `securitySchemes`, per-operation `security` declarations, servers. Docs left on in production is itself a finding.
- 404-fuzzing around discovered prefixes → recovers routes hidden with `include_in_schema=False` (docs list design intent; fuzzing lists reality).
- Mounted-app probes (`/admin`, `/static`, `/metrics`, `/graphql`, `/mcp`) → whether parent dependencies apply (they usually don't — see below).

Recon is done when: schema presence/absence is recorded, hidden-route fuzzing over each prefix has a baseline, and mounted sub-apps are enumerated.

## Defaults → Checks

### Dependency-injection auth gaps

- **Routes missing security dependencies**: FastAPI enforces auth only where a `Security`/`Depends` dependency is declared per route or router. One router without the dependency = open routes. Check: diff every schema operation's `security` field against actual auth — then request each unauthenticated (`replay_across_principals`).
- **`Depends` vs `Security`**: `Depends(auth_dep)` runs the authenticator but drops OAuth2 `scopes` enforcement. Check: call a scoped route with a valid token lacking the scope; 200 = scope enforcement skipped.
- **Token presence ≠ authentication**: `OAuth2PasswordBearer` returns the raw token string; routes that decode without verifying signature accept forged tokens. Check: `alg:none`, attacker-signed, and cross-service tokens.
- **`use_cache=True` scope drift**: FastAPI caches dependency results per request by default. A shared dependency evaluated early (no scopes) and reused by a downstream `Security(..., scopes=["admin"])` referencing the same callable can short-circuit scope checks with the cached value. Check: request a scoped route and confirm a scope-less token's cached identity doesn't satisfy it; inspect the dependency tree in white-box scope.
- **JWT hygiene**: verify `algorithms` pinning (no HS/RS confusion), issuer/audience validation, and expiry (`kid` injection only matters with custom key lookup).

### Mounted sub-app isolation

`app.mount("/sub", sub_app)` creates an independent Starlette routing table that does **not** inherit parent `APIRouter` dependencies or app-level `dependencies=[Depends(...)]`. Sub-apps at `/admin`, `/graphql`, `/metrics`, `/mcp` frequently run unprotected. Check: request every mount unauthenticated and compare against equivalent parent routes; `StaticFiles` mounts also bypass middleware unless re-declared.

### Pydantic v2 serialization defaults

- **Missing `response_model`** or `SerializeAsAny` → FastAPI serializes the full ORM object, leaking internal columns, hashes, tenant IDs. Check: diff response fields against the declared/expected model; fields present but undocumented = leak.
- **`ConfigDict(extra="allow")`** → attacker injects control fields (`role`, `ownerId`, `scope`) that ride into `model_dump()` or downstream logic. Check: add privileged fields to request bodies; observe persistence or serialization echo.
- **`populate_by_name=True`** accepts both alias and attribute name — test conflicting duplicate keys and which wins.
- **Coercion**: string→int, `"true"`→bool, empty-string→None; craft shapes hitting unintended validation branches.

### Proxy & host trust

- **ProxyHeadersMiddleware without a network boundary** → spoof `X-Forwarded-For/Proto` to influence IP allowlists, rate limits, redirect scheme.
- **Absent TrustedHostMiddleware** → Host header poisoning in password-reset links and absolute URL generation.
- **Cache key confusion**: missing `Vary: Authorization/Cookie` on authenticated responses; verify via CDN/proxy cache probes.
- **No CSRF layer exists**: cookie-based auth without origin validation is a finding. Check: cross-origin POST with cookies.

### CORS defaults

- `allow_origin_regex` over-broad (`.*`, `https://.*\.example\.com` with a subdomain you can register), origin reflection without validation, `allow_credentials=True` with permissive origins. Check: preflight + actual request from an attacker origin; verify the delta between preflight-allowed and actually-reflected origins.

### Channel & runtime parity

- WebSocket endpoints: auth at handshake only vs per-message; channel/topic IDOR; no origin validation.
- `BackgroundTasks` acting on IDs without re-validating ownership at execution time.
- SSE/StreamingResponse leaking cross-principal data via shared generators.
- Same route under different runtime/proxy paths — verify enforcement survives both.

### Server-side sinks

- **Jinja2 SSTI**: `{{7*7}}` confirm; `{{cycler.__init__.__globals__['os'].popen('id').read()}}` for RCE; check `autoescape` and custom filters.
- **SSRF**: user URLs in imports/previews/webhooks — loopback, RFC1918, IPv6, redirects, DNS rebinding; note httpx/requests redirect policy differences; custom clients may allow `file://`.
- **File upload**: `UploadFile.filename` traversal with control chars; storage-root enforcement; spool-size DoS (version-gated above).

## Bypass Techniques

- Content-type switching (`application/json` ↔ form ↔ multipart) to traverse alternate validators/parsers.
- Duplicate parameters exploiting DI precedence; case variants in headers/cookies.
- `X-HTTP-Method-Override` if a proxy honors it upstream of the app.
- Race windows on dependency-validated state transitions — `send_race_burst`.

## Testing Methodology

1. **Enumerate** — OpenAPI + 404-fuzz hidden routes → `record_coverage`.
2. **Matrix** — unauth/user/admin × HTTP/WebSocket × JSON/form/multipart.
3. **Dependency audit** — map which dependencies enforce auth vs parse input; flag cache-shared ones.
4. **Mount audit** — enumerate and probe every `app.mount` target.
5. **Cross-environment** — dev/stage/prod middleware and docs differences.
6. **Channel consistency** — HTTP vs WebSocket for equivalent operations.

## Validation Requirements

- Side-by-side requests showing unauthorized access (owner vs non-owner, cross-tenant).
- Cross-channel proof (HTTP and WebSocket for the same rule).
- Header/proxy manipulation showing altered outcomes (Host/XFF/CORS).
- Minimal payloads for SSTI/SSRF/token misuse with OAST oracles (`check_callback_hits`).
- Document the exact dependency path (router-level vs route-level) that missed enforcement.

## False Positives

- Global `dependencies=[Depends(auth)]` on the app that genuinely covers all mounts and routers (verify mounts!).
- `response_model` present on every route with strict fields.
- TrustedHostMiddleware deployed and proxy header trust bounded to the real LB range.
- CORS restricted to explicit origins without credentials.
- Scope checks implemented inside the authenticator rather than via `Security` — still enforced.

## Tooling

- **semgrep**: `semgrep scan --config p/fastapi --config p/python --metrics=off --json --output semgrep_fastapi.json --quiet /workspace`
- **ast-grep**: find route decorators missing `Depends`/`Security` or `response_model` — structural greps on `@app.$METHOD`/`@router.$METHOD` patterns.

## Pro Tips

1. The #1 FastAPI finding class: an endpoint group where one route skipped the auth dependency — schema `security` diffs surface it fast.
2. Mounted sub-apps are the second-highest yield: parent dependencies do not propagate through `app.mount`.
3. Docs endpoints in production give you `securitySchemes` and servers — mine them before fuzzing.
4. FastAPI has no CSRF protection anywhere: any cookie-based auth scheme is CSRF-testable by default.
5. Compare dev vs prod OpenAPI output — dev schemas often expose internal routes absent from prod docs but still deployed.
