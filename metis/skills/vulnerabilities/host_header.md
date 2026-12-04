---
name: host-header
description: Host and forwarded-host attacks that survive CDN vhost checks — absolute-form targets, multi-value parsing, reset poisoning, routing SSRF.
class: host_header
tier: conditional
display_name: Host Header Attacks (Reset Poisoning, Cache/Routing Confusion)
cwe:
- 444
- 640
keywords:
- host header injection
- host header poisoning
- password reset poisoning
- host override
triggers:
- host header
- password reset link
- absolute url
- generated link
- webhost
- http host
closure: server-generated URLs derive the host from trusted configuration (or validate it) on every flow that emits links, or poisoning is proven
---
# Host Header Injection

## When this applies

- Any flow that emits an absolute URL: password reset, invite, email verification, magic link, OAuth callback, webhook registration, canonical `<link>`, sitemap, RSS, email templates.
- Multi-tenant routing keyed on `Host` or a host-like header.
- A CDN or API gateway in front with a host allowlist — the allowlist is where the bypass lives.
- `/.well-known/openid-configuration`, OAuth `issuer`, or SAML metadata generated per request.
- Endpoints returning `421 Misdirected Request` or a default vhost for a canary Host — strict edge, but the origin may still trust `X-Forwarded-Host`.
- Any response whose `Location` or absolute links change when a host-like header changes.

## Mature-program reality

Plain `Host: attacker.tld` is blocked at most CDNs: Cloudflare returns 403/421, AWS ALB returns 400 for a host not in the listener rules, and frameworks increasingly build URLs from `APP_URL`/`base_url` rather than `request.host`. The 2019 "Host header injection" report is routinely closed as informational on mature programs.

The remaining gaps, ordered by how often they still work:

1. **Absolute-form request target.** RFC 9112 §3.2.2 says that when the request target is absolute, the origin must use its authority and ignore `Host`. Send `GET https://attacker.tld/reset HTTP/1.1` with `Host: target.tld`. Many CDNs validate only the `Host` header, forward the absolute target unchanged, and the origin builds links from the absolute URI. This is the single best modern bypass and the first thing to try after a 421.
2. **`X-Forwarded-Host` multi-value parsing.** `X-Forwarded-Host: target.tld, attacker.tld` — the edge takes the first value, the framework takes the last (or vice versa). Duplicate headers and comma/semicolon variants expose the same split. This survives even when `Host` is strictly validated, because the edge often treats XFH as trusted metadata.
3. **`Forwarded: host=attacker.tld`** (RFC 7239). Frameworks parse `for=`, `proto=`, and `host=` inconsistently; a parser that only reads `for=` ignores the host, while a proxy that rewrites from `host=` propagates it.
4. **Host with port, trailing dot, or case.** `Host: target.tld.` changes cookie-domain and redirect matching; `Host: target.tld:443` vs SNI `target.tld` can select a different vhost; `Host: ATTACKER.tld` defeats case-sensitive allowlists.
5. **Host-based routing SSRF.** `Host: 169.254.169.254`, `Host: metadata.google.internal`, `Host: internal-service:8080` — the edge routes to the upstream named by Host, not by path. This is a different layer from path override and does not compose with it.
6. **OAuth/OIDC issuer poisoning.** `/.well-known/openid-configuration` reflects Host into `issuer` and `authorization_endpoint`; a client that trusts the discovery document can be steered to an attacker-controlled authorization server.
7. **Cache poisoning.** `X-Forwarded-Host` reflected into a cached page's canonical or absolute links; poison once, serve to every user hitting that key.
8. **Password reset link.** Still the cleanest impact: the mailer must actually use the poisoned host. A reflected string in the HTTP response proves nothing; the received email does.

Dead on modern stacks: a bare `Host: evil.tld` on Cloudflare/Fastly/CloudFront, `X-Forwarded-Host` on apps that use a configured base URL, and reflection-only findings.

## Fingerprint first

- `Host: x7canary.tld` on a normal path. `421`/`403`/default vhost → strict host validation. `200`/`302` with the canary in the body or `Location` → the origin accepts it.
- `X-Forwarded-Host: x7canary.tld` with `Host: target.tld`. If the canary appears where `Host` did not, XFH is the trusted path.
- Absolute-form: `GET https://x7canary.tld/ HTTP/1.1` with `Host: target.tld`. A `200` with the canary in the body, or a `Location` to the canary, means the origin honours the absolute target. This one request decides whether the class is worth an hour.
- Read `Server`, `Via`, `X-Cache`, `CF-Ray`, and `Vary`. `Vary: Host` means the cache keys on it; `X-Cache: HIT` after a header change means it does not.

## Test ladder

### Rung 1 — Reflection map (cheap)

Send a canary in `Host`, `X-Forwarded-Host`, `X-Forwarded-Server`, `X-Host`, `X-HTTP-Host-Override`, `X-Forwarded-For`, and `Forwarded`, one at a time. Diff the body, `Location`, and every absolute URL. Oracle: the canary appears in a generated link, `Location`, or canonical tag. Record which header and which sink.

### Rung 2 — Absolute-form target (best modern bypass)

```
GET https://x7canary.tld/reset HTTP/1.1
Host: target.tld
```

Oracle: the response's generated links, `Location`, or email use `x7canary.tld`; a direct `Host: x7canary.tld` request was rejected. Proves the edge validates `Host` but the origin trusts the absolute URI. Repeat with `https://target.tld@x7canary.tld/` and `https://x7canary.tld:443/` if the parser is naive.

### Rung 3 — Multi-value and duplicate parsing

- `X-Forwarded-Host: target.tld, x7canary.tld`
- `X-Forwarded-Host: x7canary.tld, target.tld`
- Two `X-Forwarded-Host` headers with opposite order
- `Forwarded: for=1.2.3.4;host=x7canary.tld`
- `Forwarded: host=x7canary.tld;for=1.2.3.4`

Oracle: one variant puts the canary in the generated URL while the other does not. Proves a first/last-value disagreement between edge and framework. This is the highest-yield header trick after absolute-form.

### Rung 4 — Host syntax variants

`Host: target.tld.` (trailing dot), `Host: target.tld:443`, `Host: target.tld:80`, `Host: x7canary.tld:443`, `Host: target.tld@x7canary.tld`, and mixed case. Oracle: a variant passes the edge allowlist but reaches the origin with the attacker host, or changes cookie scope. Trailing dot is especially useful against allowlists that compare exact strings.

### Rung 5 — Reset/invite poisoning (impact)

Use a test account you control. Request a reset with the working header from rungs 2–4. Oracle: the email link points at your host, or `check_mailbox` shows the token in a URL to `x7canary.tld`. `configure_callback_endpoint` provides the host and `check_callback_hits` confirms a click-through. If the mailer rewrites to a fixed `SITE_URL`, this is dead — say so and move on.

### Rung 6 — Cache poisoning

Requires reflection plus an unkeyed cache. Poison with `X-Forwarded-Host: x7canary.tld` on a cacheable page, then fetch the same URL cleanly from a second client. Oracle: the canary link returns with `X-Cache: HIT`/`Age > 0` and no header. Proves mass impact, not just your own response.

### Rung 7 — Routing SSRF

`Host: 169.254.169.254`, `Host: metadata.google.internal`, `Host: 127.0.0.1:8080`, `Host: internal-service`. Oracle: internal content in the body, a distinct error page from the internal service, or a callback from the server's IP. A 200 that merely echoes the Host is not SSRF.

### Rung 8 — Path override (separate layer)

`X-Original-URL: /admin`, `X-Rewrite-URL: /admin`, `X-Override-URL: /admin` with `Host: target.tld` and a public path. Oracle: the response is the admin resource while the edge's ACL saw the public path. This acts on the path, not the host; do not conflate it with rung 7.

### Rung 9 — OAuth/OIDC issuer

Fetch `/.well-known/openid-configuration` with a poisoned host. Oracle: `issuer`, `authorization_endpoint`, or `jwks_uri` points at your host. Only a captured code or token is ATO; a reflected issuer alone is a misconfiguration.

## Verification discipline

- **Baseline:** the same request with the real host. **Control:** the same header on a path that generates no links. The probe must change the generated URL, not just the response body.
- For reset poisoning, the proof is the received email, not the HTTP response. `check_mailbox` on the victim test account, with the full URL and token.
- For cache poisoning, the second fetch must omit the header and come from a different session/IP; require `HIT` and `Age > 0`.
- For routing SSRF, require internal content or a server-side callback. A `200` echoing `Host` is a false positive.
- For path override, diff against the directly blocked request: status alone is insufficient; the body must contain the restricted resource.
- Use `verify_boolean_differential` to compare the generated-link variants and `replay_across_principals` for cross-user cache claims.

## Evidence to file

- The exact request line and header set, including whether the target was absolute-form.
- Baseline and probe exchanges, with IDs.
- The generated artifact: email with full headers and link, cached response with `HIT`, internal file body, or OAuth discovery diff.
- For reset: the victim principal, the email, and the token arriving at your endpoint.
- For cache: poisoned vs clean fetch, `Age`, `X-Cache`, second IP.
- The edge/origin pair and which header the origin actually consumed.
- `record_primitive(kind="host_header", value=<header>, source_surface=...)`.

## Dead ends

- `Host: attacker.tld` on Cloudflare/Fastly/CloudFront with strict vhosts — 403/421, no reflection.
- `X-Forwarded-Host` on an app that builds links from `APP_URL` — reflected in logs only.
- Mailers that rewrite every link to a fixed `SITE_URL` — the HTTP response can still reflect, but the email will not.
- A `200` that echoes the Host string — no link generation, no SSRF, no finding.
- `Vary: Host` present — the cache keys on it, so poisoning does not cross users.
- `Age: 0` with perpetual `MISS` — no shared cache in play.
- Confusing `X-Original-URL` (path) with `Host` (routing); they do not compose.

## Chain opportunities

- `record_primitive(kind="host_header", ...)` → ATO via reset/invite token capture, cache poisoning (stored XSS/defacement), routing SSRF to metadata, ACL bypass via path override.
- Absolute-form plus a cache is a mass-poisoning primitive: one request can change every user's canonical link or script src.
- Host routing plus an internal service is a pivot; load `403_waf_bypass` for the path layer and `cache_poisoning` for the cache layer.
- `synthesize_attack_chains` after the email or cache proof; a reflected header is not a primitive.
