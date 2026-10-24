---
name: cache-poisoning
description: Web cache poisoning and cache deception — unkeyed input stored for other users, and path confusion that caches private responses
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

**5. Cache deception.** Path confusion that makes the origin serve an
authenticated page while the cache treats it as a static asset:
`/api/me` → `/api/me.css`, `/api/me/..;/style.css`, trailing `.svg`/`.js`/nonexistent
extensions. If the private response is then served from cache to an anonymous
requester (or cached on shared infrastructure), that is cross-user data
exposure. Probe with your own test account.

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
