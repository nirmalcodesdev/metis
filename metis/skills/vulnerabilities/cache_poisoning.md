---
name: cache-poisoning
description: Web cache poisoning and cache deception — unkeyed input stored for other users, and path confusion that caches private responses
class: cache_poisoning
recipe: cache_poisoning
tier: conditional
display_name: Web Cache Poisoning & Deception (Unkeyed Input, Path Confusion)
cwe:
- 444
keywords:
- cache poisoning
- web cache poisoning
- cache deception
- unkeyed header
- cache key
triggers:
- x-cache
- cf-cache-status
- age header
- cache-control
- vary
- cdn
- cloudflare
- fastly
- akamai
- varnish
- squid
- proxy cache
- edge cache
- caching
closure: cache key behavior enumerated (unkeyed inputs, Vary handling) with no attacker-controlled value stored for other users, or the poisoned response is proven
aliases:
- cache
- webcache
---
# Web Cache Poisoning & Deception

Two related classes: **poisoning** stores attacker-controlled content under a cache key other users hit; **deception** tricks the cache into storing a private response that should never have been cached. Both need the cache's key (and what it ignores) understood before claiming anything.

## Attack Surface

- CDNs and reverse proxies: Cloudflare, Fastly, Akamai, Varnish, Nginx `proxy_cache`
- Anything reflecting request input into a cached response: host-like headers, paths, query parameters the cache does not key on
- Sites serving authenticated content behind an aggressive cache for "static" paths
- `Vary`, `Cache-Control`, `Age`, `X-Cache` headers — read them first; they define the key

## Techniques

**1. Unkeyed header reflection.** Find a host-like or forwarded header
reflected into the response but excluded from the cache key
(`X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Original-URL`). Inject your
payload, then fetch the same URL *without* the header — if the payload
returns, the cache is poisoned for everyone sharing that key.

**2. Unkeyed query and DOM.** Parameters stripped by the cache or ignored by
the app but consumed by client-side code; reflected values inside scripts the
cache stores. Diff the cached response against a clean fetch.

**3. Fat GET.** Append a body (or override headers) to a GET request so the
origin serves your version while the cache keys only on the URL.

**4. Cache key normalization gaps.** Vary-by-header present but the cache
normalizes casing or whitespace differently; duplicate parameters where cache
and origin disagree on which wins (`?a=1&a=2`).

**5. Wildcard Web Cache Deception (WCD) & Delimiter Confusion.**
Modern CDNs (Cloudflare, Akamai, Fastly, AWS CloudFront) use static file extension rules (e.g. `.css`, `.js`, `.ico`, `.svg`, `.png`, `.woff2`) to determine cacheability, while backend frameworks (Spring Boot, Flask, Express, Django) use varied delimiter parsing:
- **Delimiter Confusion**: Append delimiters followed by static extensions to authenticated endpoints:
  - `/api/user/profile;foo.css` (Matrix parameter delimiter `;` in Spring/Tomcat)
  - `/api/user/profile%00.js` (Null byte truncation in older runtimes or reverse proxies)
  - `/api/user/profile/..%2fstyle.css` (Path normalization desync between CDN and origin)
  - `/api/user/profile%23.ico` (Fragment delimiter `#` encoded)
  - `/api/user/profile!test.js` or `/api/user/profile?fake.css`
  If the origin ignores everything after the delimiter and returns the authenticated user's private JSON/HTML, but the CDN treats the entire URL as a static asset due to the trailing extension, the victim's private profile is cached globally.
- **Dual-Principal WCD Verification**:
  1. Authenticated victim (`user_a`) requests `/api/user/profile;style.css`.
  2. Unauthenticated attacker or `user_b` requests the exact same URL `/api/user/profile;style.css`.
  3. If `user_b` receives `user_a`'s sensitive data with `CF-Cache-Status: HIT` or `X-Cache: HIT`, critical WCD is confirmed.

**6. Unkeyed Query Parameters & Dynamic Header Desync.**
- Parameters stripped by the CDN cache key but evaluated by the application (e.g., `utm_source`, `callback`, `_`, `fbclid`, `ref`).
- Inject payloads or host redirections into unkeyed parameters; verify if clean requests without the parameter receive the cached poisoned payload.

## Autonomous Metis Tool Orchestration for Cache Poisoning & Deception

Enterprise CDNs (Cloudflare, Akamai, Fastly, AWS CloudFront) use complex cache-keying rules. Autonomous testing requires strict dual-request verification:

### 1. Two-Step Poisoning Verification Protocol
Never report cache poisoning based on your own poisoned response alone:
- **Step 1 (Poison Probe)**: Inject unkeyed headers (`X-Forwarded-Host: attacker.example`, `X-Original-URL: /poisoned`) via Caido `repeat_request`. Confirm response reflects the injected value and response headers show cache storage (`CF-Cache-Status: MISS` $\rightarrow$ `HIT`, `Age > 0`).
- **Step 2 (Clean Verification Probe)**: Send a second request to the exact same URL omitting the unkeyed header entirely.
- Compare the clean verification response against the pre-poison baseline using `verify_boolean_differential` (which automatically normalizes dynamic nonces and timestamps). If the clean request returns the reflected unkeyed value from cache with `X-Cache: HIT` / `CF-Cache-Status: HIT`, cache poisoning is confirmed.

### 2. Cache Deception via Dual-Principal Verification
- Request private user endpoints with appended static extensions (e.g. `/api/me.css`, `/api/profile/..%2fstyle.css`) authenticated as `user_a`.
- Immediately fetch the exact same URL without authentication or authenticated as `user_b`.
- If the unauthenticated response returns `user_a`'s sensitive profile data with a cache `HIT`, record the vulnerability with high severity.

### 3. Blackboard Primitive Recording
- Record confirmed cache poisoning via `record_primitive(primitive_type="cache_poisoning", value="X-Forwarded-Host", source_surface=route, description="Unkeyed header reflected in cached response")`.

## Minimum Proof

- Poisoning: a fetch that **omits** the injected input — fresh session, ideally
  a second IP — still returns your payload. Reflected-into-your-own-response is
  not poisoning
- Deception: the private response actually served from cache to a different,
  unauthenticated session — show the cache headers (`X-Cache: HIT`, `Age`) on
  the anonymous fetch
- Identify the key: state which inputs are keyed (from `Vary` and behavior) and
  which are not, so the report explains *why* other users receive the payload

## False Positives

- Reflected ≠ cached; cached-for-you ≠ cached-for-others — always verify from
  a second context (incognito, second IP) before claiming victim impact
- Headers listed in `Vary` are keyed — reflection through them is inert
- Perpetual `X-Cache: MISS` with `Age: 0` means no shared cache is in play
- A `Cache-Control: private` / `no-store` response that never actually gets
  stored — the misconfiguration exists but there is no exposure without a HIT
- Self-only impact: your own session receiving your own payload is worth
  nothing; name the other-user harm or downgrade

## Impact

- Mass delivery of attacker-controlled script/content to other users (high–critical)
- Private data exposure to anonymous or cross-account requesters via deception (high)
- Stored defacement or redirect of shared pages
