---
name: cache-poisoning
description: Cache poisoning and deception via URL-parser differentials — origin delimiters, static-extension rules, key normalization, unkeyed input.
class: cache_poisoning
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

## When this applies

- `X-Cache`, `CF-Cache-Status`, `Age`, `Akamai-Cache-Status`, `X-Served-By`, `X-Cache-Hits`, or `Via` appears in responses.
- Static extensions (`.css`, `.js`, `.ico`, `.svg`, `.png`, `.woff2`) or static directories (`/static`, `/assets`, `/wp-content`, `/media`, `/public`) are served from the edge.
- `Vary` is absent, narrow, or contradicts observed behavior.
- The origin is a framework with its own URL delimiters: Spring/Tomcat `;`, Rails `.`, nginx `%0a` under a rewrite, OpenLiteSpeed `%00`.
- Authenticated pages sit behind a cache that also serves anonymous traffic.
- The CDN vendor is identifiable and its normalization order is known (table below).

## Mature-program reality

Simple unkeyed-header poisoning — reflect `X-Forwarded-Host` into a cached page — is mostly fixed on mature CDNs: the header is either keyed, stripped, or the app builds links from config. The class did not die; it moved to **URL parsing discrepancies** between the cache and the origin.

The 2024 "Gotta cache 'em all" work established the durable model: the cache and origin disagree about where the path ends, what a delimiter is, and whether dot-segments are resolved. Two consequences:

- **Deception:** the cache stores a victim's dynamic response under a static-looking URL (`/account.css`), and an anonymous request retrieves it.
- **Poisoning:** the cache stores an attacker response under a key legitimate users request (`/home`), via a path that the origin maps elsewhere.

Normalization order is the decisive variable:

| CDN / proxy | Normalizes path before cache rules? | Notes |
|---|---|---|
| CloudFront | Yes | dot-segments resolved before rules |
| Azure | Yes | also treats `#` as a delimiter (front-end delimiter poisoning) |
| Imperva | Yes | — |
| Cloudflare | No | caches static extensions + `robots.txt`/`favicon.ico` by default |
| Google Cloud | No | — |
| Fastly | No | — |
| nginx `proxy_cache` | Config-dependent | `proxy_cache_key` often `$scheme$host$request_uri` — no normalization |
| Varnish | No | key is usually `req.url` + host |

Origin delimiters observed in the wild: Spring `;` (matrix variables), Rails `.` (format), OpenLiteSpeed `%00`, nginx `%0a` when a `rewrite` maps a prefix (`rewrite /user/(.*) /account/$1 break;`). No tested CDN converts encoded backslashes to slashes, so IIS is exploitable behind any of them.

## Fingerprint first

1. Request the same URL twice and read `Age`/`X-Cache`. `Age > 0` or `HIT` on the second means a shared cache; `MISS` with `Age: 0` means none.
2. Request `/` and `/?x7=<random>`. If both return the same `X-Cache` key behavior, the query is not keyed — useful later.
3. Request `/x7.css` and `/x7.js`. If they cache but `/x7` does not, the static-extension rule is active and deception is on the table.
4. Read `Vary`. `Vary: *` disables caching; `Vary: Accept-Encoding` is normal; `Vary: User-Agent` means header keying.
5. Identify the CDN from `Server`, `CF-Ray`, `X-Amz-Cf-Id`, `X-Akamai-*`, `X-Served-By`, `X-Cache`. The table above tells you which poisoning shape to try first.

## Test ladder

### Rung 1 — Origin delimiter discovery

Find a **non-cacheable** request (POST, or a response with `Cache-Control: no-store/private`) and use it as baseline R0. Append a random suffix: `/home` → `/homex7`. If the response equals R0, the origin ignores the suffix. Then insert a candidate delimiter before the suffix: `/home;x7`, `/home.x7`, `/home%00x7`, `/home%0ax7`, `/home$x7`. If the response still equals R0, that character is an origin delimiter. Test encoded and unencoded forms; a delimiter the cache does not recognize is the deception primitive.

### Rung 2 — Cache delimiter discovery

Use a **cacheable** endpoint as baseline. Request `/static<DELIM><random>`. If the response matches the baseline and is a `HIT`, the cache recognizes the delimiter. Caches typically only treat `?` as a delimiter, but `#` and `;` vary by vendor. This tells you which side of the parser split you can control.

### Rung 3 — Cache deception: static extension

The cheapest shape: `/<dynamic><delimiter><static-extension>` where the origin ignores the suffix and the cache caches by extension.

```
/account;x7.css        # Spring/Tomcat matrix delimiter
/account.x7.js         # Rails format
/account%00.js         # OpenLiteSpeed
/account%23.js         # encoded '#', browser won't send raw
/account$.js           # '$' delimiter at origin, not cache
```

Oracle: authenticated request as `user_a` returns private data with `CF-Cache-Status: HIT`; an anonymous request to the exact URL returns the same data. That is critical WCD. If the origin 404s, try a different delimiter.

### Rung 4 — Cache deception: static directory and file

When the CDN normalizes (CloudFront/Azure/Imperva), put the encoded dot-segment before the static directory:

```
/<dynamic><delimiter><encoded ../><static-dir>     # e.g. /account;%2e%2e/static
```

When the origin normalizes (Cloudflare/GCP/Fastly + IIS/nginx), put the static directory first:

```
/<static-dir><encoded ../><dynamic>                # e.g. /static/%2e%2e/account
```

IIS backslash variant: `/<static-dir><encoded \..\><dynamic>` — the cache does not convert `%5c`, IIS does.

Static-file variant (`robots.txt`, `favicon.ico`, `index.html`) works the same way with a cache buster:

```
/<dynamic><delimiter><encoded ../>robots.txt
```

The dot-segment must be **encoded**; otherwise the victim's browser resolves it before sending.

### Rung 5 — Key normalization poisoning

Requires a cache that normalizes its key before lookup (default on Azure/Imperva, configurable elsewhere) and an origin that does not, or maps differently.

- **Mapping discrepancy:** `GET /anything/../home` — the cache keys `/home`, the origin serves `/anything/../home` (or a 404 you control). If the origin reflects input there, you poison `/home`.
- **Back-end delimiter:** `GET /home;<payload>` — the delimiter stops the origin from resolving the traversal; the cache still normalizes.
- **Front-end delimiter (`#`) on Azure:** `GET /<poisoned>#<../><backend>` — Azure treats `#` as a delimiter, normalizes the path, and forwards the suffix; the origin sees the backend path.

Oracle: a clean `GET /home` (no payload) returns your injected content with `HIT`/`Age > 0`. A `MISS` on the clean request means the key did not normalize as expected.

### Rung 6 — Unkeyed header reflection

Still live on Varnish, nginx `proxy_cache`, and misconfigured CDNs. Try `X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Forwarded-Proto`, `X-Original-URL`, `X-Rewrite-URL`, `X-Host`, `X-Forwarded-Server`, `X-Forwarded-Prefix`. Inject a canary and a callback; then fetch the same URL without the header. Oracle: the canary returns with `HIT`, and a second client sees it.

If the header only changes a redirect (`X-Forwarded-Host` → `Location`), the redirect response itself can be cached under a static key — the "cache-what-where" chain: request `/main.js` with `X-Forwarded-Host: evil`, cache the 302, and every page load pulls attacker JS. No static extension needed if `Cache-Control: public` is present.

### Rung 7 — Fat GET, parameter cloaking, unkeyed query

- **Fat GET:** send a body on a `GET`; the cache keys the URL only, the origin uses the body. `GET /?x=1` with body `x=<payload>`.
- **Parameter cloaking:** `?a=1&a=2` where the cache and origin disagree on first/last; or `?a=1;b=2` where one parser treats `;` as a separator.
- **Unkeyed query:** `utm_source`, `fbclid`, `ref`, `_`, `callback` — stripped from the key but evaluated by the app. Inject a payload or host and verify on a clean request.

### Rung 8 — Dual-principal verification

For deception: `register_principal` as `user_a` and `user_b` (or anonymous). `user_a` requests the poisoned URL; `user_b` requests the exact same URL. Oracle: `user_b` receives `user_a`'s data with a `HIT`. Use `replay_across_principals` to keep the requests identical apart from the session.

## Verification discipline

- **Baseline:** the clean URL before poisoning. **Control:** the same payload on a non-cacheable path. The probe must change the response for a request that omits the payload.
- Reflected ≠ cached. Your own response reflecting a header is worth nothing. The second fetch must omit the header and come from a different session/IP.
- `Vary` is decisive: a header listed there is keyed; reflection through it is inert.
- `X-Cache: HIT` with `Age > 0` on the clean fetch is the minimum. A `MISS` with `Age: 0` means no shared cache, or the key did not match.
- For deception, the private response must be served to a different principal, not just stored. Show `user_b`'s body containing `user_a`'s email/token.
- For poisoning, name the key and the unkeyed input. A report that cannot explain *why* other users receive the payload is a hunch.
- Use `verify_boolean_differential` on the clean fetch vs baseline; `replay_across_principals` for the cross-user claim.

## Evidence to file

- The cache fingerprint: `X-Cache`, `Age`, `CF-Cache-Status`, `Vary`, CDN vendor.
- The poison probe and the clean fetch, with exchange IDs and timestamps.
- The second principal's request/response showing the payload or the victim's data.
- For deception: `user_a`'s authenticated request, `user_b`'s anonymous request to the same URL, and the `HIT` header.
- For poisoning: the exact key, the unkeyed input, and the clean request that omits it.
- For the redirect chain: the cached 302 and the script/resource import that follows it.
- `record_primitive(kind="cache_poisoning"|"cache_deception", value=<input>, source_surface=...)`.

## Dead ends

- `X-Forwarded-Host` on Cloudflare with `Vary: X-Forwarded-Host` — keyed, inert.
- `Age` spoofing — the cache sets `Age`; you cannot control it from the request.
- `Cache-Control: private`/`no-store` responses that never get stored — the misconfiguration exists, but there is no HIT to prove exposure.
- Perpetual `MISS` with `Age: 0` — no shared cache in play; stop.
- Your own session receiving your own payload — self-impact, worth nothing.
- A static extension the CDN does not actually cache (check with a canary first).
- `Vary: *` — caching disabled; no poisoning.
- Path confusion where the origin 404s on every delimiter — try another framework delimiter or stop.

## Chain opportunities

- `record_primitive(kind="cache_poisoning", ...)` → stored XSS site-wide, defacement, phishing, malware delivery.
- `record_primitive(kind="cache_deception", ...)` → private data exposure (PII, tokens, messages) to anonymous users.
- A cached redirect from `X-Forwarded-Host` plus a static key is the strongest chain: one request, every visitor loads attacker JS.
- Cache poisoning plus request smuggling: smuggle a prefix that hits a cacheable path; load `http_request_smuggling`.
- Cache deception plus an authenticated API: exfiltrate another tenant's data; load `open_redirect` only if a redirector is the pivot.
- `synthesize_attack_chains` after the second-principal proof; a reflected header is not a primitive.
