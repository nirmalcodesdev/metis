---
name: nextjs
description: "Next.js security testing: middleware/proxy bypass, Server Actions as public RPC, RSC flight-data leakage, cache-boundary failures, and runtime divergence"
---

# Next.js

Test Next.js applications. Authorization often lives in middleware/proxy (a network-boundary layer), data flows to the client through RSC payloads even when unrendered, and Server Actions are public POST endpoints. Each default below is paired with the check that catches it.

## Version Triage

Establish the deployed build from package metadata, lockfiles, or runtime evidence. Verify release/support status and applicable fixes through current official docs and advisories — linked advisories are starting points, not a complete list. Recheck when the target build changes; mark status unverified if evidence is unavailable.

- **Next.js 16** (Oct 2025): `middleware.ts` renamed to `proxy.ts` (export `proxy`); `cacheComponents` opt-in/off by default; `images.domains` removed in favor of `remotePatterns`; `revalidateTag` signature changed. Test both filenames — a `middleware.ts` ignored by v16 means its authorization silently never runs.
- **Middleware bypass (CVE-2025-29927)**: `x-middleware-subrequest` header can skip middleware-only authorization on affected builds. Resolve the installed branch and hosting protections from the advisory; check whether external headers reach the origin and whether the destination enforces authorization independently ([advisory](https://github.com/vercel/next.js/security/advisories/GHSA-f82v-jwr5-mffw)).
- **React2Shell (CVE-2025-55182)**: App Router apps can expose the vulnerable RSC decoder without explicit Server Actions — identify the bundled `react-server-dom-*` implementation and client-only/Pages-only exposure differences; check patched branches including source-disclosure and DoS fixes ([RCE advisory](https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components), [RSC advisories](https://react.dev/blog/2025/12/11/denial-of-service-and-source-code-exposure-in-react-server-components)).
- **Image paths**: `/_next/image` optimizer and Node `next/og` `ImageResponse` are separate input paths — trace attacker-controlled image bytes into native decoders and SVG content into image construction; URL allowlisting does not make image contents trusted ([optimizer](https://nextjs.org/blog/august-2026-security-release), [ImageResponse](https://github.com/vercel/next.js/security/advisories/GHSA-vcvr-r3jv-pc5j)).

## Reconnaissance

Purpose: build the route inventory that feeds `discover_api_surface`, `extract_endpoints_from_js`, and later `query_surface`. Artifacts and what each proves:

- **`__BUILD_MANIFEST` / build manifests** (`/_next/static/<buildId>/_buildManifest.js`, `_ssgManifest.js`) → deployed route list. Chunk filenames map to routes (`admin.js` → `/admin`). Browser console: `__BUILD_MANIFEST.sortedPages`.
- **Source maps** — `harvest_source_maps(script_url=...)` on client bundles recovers original TypeScript: internal Server Action names/IDs, parameter interfaces, hidden routes. Deployed `.map` files under `/_next/static/` are themselves an exposure finding.
- **`__NEXT_DATA__` / RSC flight payloads** → server-fetched props including data never rendered in the DOM.
- **Server Action IDs** — Network tab POSTs with `Next-Action` header; grep client chunks for `$$ACTION_ID_` and `Next-Action`.
- **`NEXT_PUBLIC_*` env vars** → client-side secrets and internal URL/flag leakage.
- **`/sitemap.xml`, `/robots.txt`, `/sitemap-*.xml`** → admin/internal/preview paths hidden from the UI.
- **`x-middleware-rewrite`/`x-nextjs-redirect` response headers + 307s** → middleware-protected route topology.

Recon is done when: route inventory covers both routers (App + Pages), Server Action IDs are harvested, source maps fetched, and discovered routes verified as deployed (200/403) — a build-artifact hit with a 404 is not a route.

## Defaults → Checks

### Server Actions = public RPC

Every `'use server'` function compiles to an independent public POST endpoint keyed by an opaque `Next-Action` ID. They are not private functions, and UI-level conditionals are not authorization.

- **Missing authorization / BOLA**: invoke every harvested action with attacker credentials (`user_b`) supplying victim IDs (`user_a`); omit arguments the UI would always send. Compare mutations with no client-side entry point — harvest guarantees coverage.
- **CSRF/origin handling**: Next.js validates `Origin` against `Host` for Actions. Test omitted `Origin`, `Origin: null` (sandboxed iframe/data URL), and reverse-proxy `Host`/`X-Forwarded-Host` rewriting.
- **ID sources**: client chunks and source maps (above).

### RSC flight data leakage

App Router streams use the RSC flight protocol (`Content-Type: text/x-component`) with line-delimited chunks (`0:{"name":"AdminPanel"}`). Inspect streams for unrendered server state, serialized DB models, session tokens, and hidden feature flags transmitted over the wire regardless of DOM rendering. Check: diff flight payloads across principals — User A's stream must not contain User B's data (`replay_across_principals`).

### Cache-boundary defaults

- User-bound data cached without identity keys — personalized content from shared cache/CDN. Missing `no-store` on sensitive fetches matters only when they enter a shared cache; determine `fetch`/GET Route Handler defaults for the deployed version from docs and observed responses.
- **`cacheComponents` (Next 16)**: inspect `use cache` arguments and closed-over values, `cacheTag`/`cacheLife`, and invalidation for user/tenant separation ([caching docs](https://nextjs.org/docs/app/getting-started/cache-components)).
- **ISR**: stale-while-revalidate serving user-specific data; weak secrets in on-demand revalidation URLs; Referer-disclosed tokens or unvalidated hosts triggering `revalidatePath`/`revalidateTag`.
- Check: strip cookies / alter identity headers and compare ETags and bodies (`verify_boolean_differential`); redirect responses don't count as proof.

### Middleware/proxy bypass

- `x-middleware-subrequest` (version-gated above) and `x-nextjs-data` probing.
- **Path normalization differentials**: `/api/users` vs `/api/users/`, `//api/users`, `/api/./users`, encoded segments — middleware and route handlers may normalize differently. Check: differential 403-vs-200 responses; redirects don't count.
- **Parameter pollution**: middleware checks first value, handler uses last/array (`?id=1&id=2`, `?filter[]=a&filter[]=b`).
- Root cause rule: middleware-only authorization is a finding class on its own — confirm the destination (Route Handler, Server Action) enforces auth independently.

### Auth defaults (NextAuth/Auth.js)

- Missing/relaxed `state`/`nonce`/PKCE per provider → login CSRF, token mix-up (route to `oauth` skill for the flow matrix).
- Open redirect via `callbackUrl` and mis-scoped allowed hosts.
- Session token audience/issuer not enforced across routes; cross-service token reuse; forced-callback session hijacking.

### Data exposure defaults

- **`__NEXT_DATA__` over-fetching**: full user objects, internal IDs, tokens, admin-only fields passed to client but unrendered; ORM select-all patterns; forwarded API responses with debug metadata. Check: cross-user prop comparison; confirm exposed fields absent from DOM but present in payload.
- **Environment divergence**: staging/dev serializing more fields than prod.

### Image optimizer SSRF

- Broad `images.domains`/`remotePatterns`; internal hosts, IPv4/IPv6 variants, DNS rebinding; redirect-chain protocol smuggling; cache poisoning via URL normalization differences across users.

### Runtime divergence (Edge vs Node)

- Defenses relying on Node-only modules skipped on Edge; `x-forwarded-*` trust differing per runtime; same route behaving differently across runtimes. Check: hit each route under both runtimes where the app deploys both.

### Client-side

- `dangerouslySetInnerHTML`, markdown renderers, user-controlled `href`/`src`; validate CSP/Trusted Types coverage for SSR/CSR/hydration; hydration mismatches enabling gadget-based XSS.
- **Draft/preview mode**: secret URLs/cookies enabling preview; preview secrets in client bundles; preview cookie setting via subdomains or open redirects.

## Bypass Techniques

- Content-type switching: `application/json` ↔ `multipart/form-data` ↔ `x-www-form-urlencoded`.
- Method override: `_method`, `X-HTTP-Method-Override`, GET on write endpoints.
- Case/param aliasing and query duplication differing between middleware and handler parsing.
- Cache-key confusion at CDN/proxy (no `Vary` on auth cookies/headers).

## Testing Methodology

1. **Enumerate** — build manifests, source maps, sitemap/robots, Server Action IDs → `record_coverage`.
2. **Runtime matrix** — each route under Edge and Node where applicable.
3. **Role matrix** — unauth/user/admin × SSR, API routes, Route Handlers, Server Actions.
4. **Cache probing** — identity stripping, Vary/ETag checks.
5. **Middleware validation** — path variants and header manipulation.
6. **Cross-router** — App Router vs Pages Router authorization consistency.

## Validation Requirements

- Side-by-side requests showing cross-user/tenant access.
- Cache-boundary proof (response diffs, ETag collisions).
- Server Action invocation outside the UI with insufficient auth.
- Middleware bypass with explicit headers showing protected content.
- Runtime parity checks (Edge vs Node inconsistent enforcement).
- Discovered routes verified deployed (200/403), not just in build artifacts.
- `__NEXT_DATA__` exposure: cross-user proof, fields present in payload but not DOM.
- Path-normalization bypasses: differential responses; redirects don't count.
- Leaked credentials: minimal read-only calls; filter placeholders.

## False Positives

- Destination authorization enforced independently of middleware (middleware bypass then has no impact).
- Cache components configured with identity-aware keys and tags.
- Server Actions all performing server-side auth before mutation.
- `__NEXT_DATA__` containing only public content identical to DOM.
- Preview mode secrets rotated and bound to specific paths.

## Pro Tips

1. Server Actions are the modern top target: harvest IDs from source maps, invoke with minimal args as a low-privilege principal.
2. RSC streams leak more than the DOM renders — always read raw flight payloads, never judge by the page.
3. `middleware.ts` on a Next 16 deployment may be dead code — check whether the file was renamed and whether its rules still fire.
4. Chunk filenames reveal route structure before any fuzzing; pair with sitemap entries for hidden admin paths.
5. Judge cache findings on body/ETag differentials between principals — 304s and redirects are not evidence.
