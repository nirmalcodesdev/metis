---
name: 403-waf-bypass
description: 403/ACL and WAF bypass — identify the denying layer, then path parser desyncs, path-override headers, verb tampering, origin-IP pivot.
class: 403_waf_bypass
class_registry: false
tier: methodology
display_name: WAF & Access-Control Bypass (403 Bypass, Origin Discovery, Parser Desync)
cwe:
- 942
- 284
keywords:
- 403 bypass
- waf bypass
- origin ip
- path desync
- x-original-url
- verb tampering
- edge block
triggers:
- waf
- cloudflare
- akamai
- aws waf
- access denied
- forbidden
- '403'
- ip block
- rate limited
- rate limit
- edge security
closure: 4-Quadrant mutation suite (path desyncs, proxy headers, verb tampering, client context) exhausted on the 403 surface with the denying control named
aliases:
- bypass
---
# 403 Forbidden, WAF & Access-Control Bypass

## When this applies

- An endpoint returns `403`, `401`, `400`, or a vendor block page: `/admin`, `/api/v2/internal/*`, `/manage/env`, `/actuator/*`, `/.git/*`, `/server-status`.
- A CDN/WAF sits in front (`Server: cloudflare`, `CF-Ray`, `X-Akamai-*`, `X-Amzn-RequestId`, `AWS WAF` block page).
- The 403 body differs from the app's normal error page — the edge is denying, not the app.
- The ACL is path-prefix, IP, method, or header based.
- `discover_origin_ip` finds a reachable origin that bypasses the edge entirely.
- A `400`/`422` returns a schema error naming fields — the app is reachable and the input is repairable.

## Mature-program reality

The textbook bypasses are mostly fixed. `X-Forwarded-For: 127.0.0.1` is ignored by Cloudflare and modern frameworks unless the app explicitly trusts it; `X-Original-URL` only works where IIS/ASP.NET or a misconfigured proxy honours it; `%00` and overlong UTF-8 die in Go and current Node. A mature program has seen all of them.

What still pays:

1. **Path parser desyncs.** The edge normalizes `/admin`, the origin routes `/admin;foo`, `/admin/..;/`, or `/admin%2e`. The differential is the finding, not the payload list.
2. **Nginx `alias` traversal.** `location /static { alias /var/www/static/; }` plus `/static../secret` reads outside the root. A misconfiguration, but common on legacy vhosts.
3. **Path-override headers.** `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Prefix` where the proxy rewrites after the ACL check. Still live on IIS/ASP.NET and some API gateways.
4. **Host switching.** `Host: localhost`, `Host: internal`, `Host: 127.0.0.1` selects an internal vhost that has no ACL. Different layer from path override.
5. **Verb and method override.** ACL bound to `GET` only; `POST`, `HEAD`, `OPTIONS`, `PUT`, `PATCH`, `TRACE`, or `X-HTTP-Method-Override: GET` reaches the handler.
6. **Origin-IP pivot.** The CDN ACL is not on the origin. Direct IP plus `Host: target` bypasses it; TLS SNI and certificate must match, or the origin accepts plain HTTP.
7. **WAF parser evasion.** Multipart, chunked, JSON nesting, Unicode escapes, double encoding, HTTP/2 lowercase headers, `_` vs `-` in header names.
8. **Schema repair.** A `400` naming `workspace_id` is an oracle: fill the field, re-send, reach the business logic behind it.

## Fingerprint first

Decide **which layer denies** before spending on payloads.

- Request `/admin` and `/x7nonexistent`. Same body/status → the edge denies everything; a different 403 body → the app denies. The edge block page is usually branded, fast, and lacks app headers.
- `OPTIONS /admin` → `Allow:` reveals the methods the origin accepts; `TRACE` → `405` vs `200` tells you the server.
- `Server`, `X-Powered-By`, `Via`, `CF-Ray`, `X-Cache`, `X-Amzn-RequestId` identify the stack.
- `GET /admin` with `Host: localhost` and `Host: internal` — a different status means host-based routing.
- `discover_origin_ip(target)` → request the IP directly with `Host: target` and compare the response. A direct `200` where the edge returns `403` is the whole finding.
- Timing: edge blocks return in milliseconds; app-level 403s take longer (auth/DB).

## Test ladder

### Rung 1 — Path variants (cheapest)

One request each against `/admin`; stop at the first that returns restricted content, not just a different status.

```
/admin/            /admin/.           /admin/./          //admin
/./admin           /admin//           /admin/..;/        /admin/..;/
/admin;            /admin;foo=bar     /admin%3b          /admin%2e
/%2e/admin         /admin.json        /admin.html        /admin.action
/admin%20          /admin%09          /admin%00          /ADMIN
/admin.            /admin%2f          /admin%5c          /admin%ef%bc%8f
```

`;` is a matrix-parameter delimiter in Spring/Tomcat; `..;/` is the Tomcat traversal shape; `%2e` is a dot the edge may not normalize; `%ef%bc%8f` is a full-width slash some parsers fold. Oracle: `200` with the admin body, or a redirect into the admin area, while the direct request is `403`.

### Rung 2 — Nginx alias traversal

If a static prefix exists (`/static`, `/img`, `/assets`), try `/static../admin`, `/static%2e%2e/admin`, `/static/..%2fadmin`, and `/static..%2f..%2fetc/passwd`. Oracle: a file outside the alias root, or an internal page, returned by the static handler. This is a server misconfiguration; the response body is the proof, not the status.

### Rung 3 — Path-override headers

Send to a public path with the restricted path in a header:

```
GET / HTTP/1.1
Host: target
X-Original-URL: /admin
X-Rewrite-URL: /admin
X-Override-URL: /admin
X-Forwarded-Prefix: /admin
```

Oracle: the body is the admin resource while `/` normally returns the public page. Test one header at a time; combining them muddies the result. `X-Original-URL` is IIS/ASP.NET; `X-Rewrite-URL` is a common nginx/Envoy misconfig; `X-Forwarded-Prefix` affects path construction in some gateways.

### Rung 4 — Host switching

`Host: localhost`, `Host: 127.0.0.1`, `Host: internal`, `Host: admin.internal`, `Host: target.local`. Oracle: an internal vhost with no ACL, a debug page, or a different app. This is routing, not path rewriting; it does not compose with rung 3.

### Rung 5 — Verb and method override

Swap `GET` for `POST`, `HEAD`, `OPTIONS`, `PUT`, `PATCH`, `TRACE`. Then try `POST` with `X-HTTP-Method-Override: GET`, `X-Method-Override: GET`, and `_method=GET` in the query/body. Oracle: `200` with the restricted body on a verb the ACL forgot. `HEAD` is useful because it often skips body-level authorization while still revealing `Content-Length`/headers.

### Rung 6 — Origin-IP pivot

`discover_origin_ip(target)` → request `http://<origin-ip>/admin` with `Host: target`, and `https://<origin-ip>/admin` with SNI `target` if the origin has a cert. Oracle: the same app without the edge ACL. Confirm the origin is real (certificate, `Server`, app headers), not another CDN. This bypasses WAF rules entirely and is often the fastest win.

### Rung 7 — WAF payload obfuscation

Only after rungs 1–6 fail and you have confirmed a WAF (not an app ACL).

- **Multipart:** move the payload into a `multipart/form-data` part; many WAFs only inspect URL-encoded/JSON bodies.
- **Chunked:** split the body across chunks; some WAFs reassemble incorrectly.
- **JSON nesting:** `{"a":{"b":{"c":"payload"}}}`, duplicate keys, `\u003c` escapes, Unicode normalization.
- **Double encoding:** `%2527`, `%253c`, `%252e`; overlong UTF-8; mixed case.
- **HTTP/2:** lowercase header names; `:path` with `%2f`; `:authority` vs `Host` mismatch; `content-length` vs DATA mismatch.
- **Header names:** `X_Forwarded_For` (underscore) where the origin normalizes `_` to `-`; duplicate headers with different casing.
- **Comment slicing:** `UNION/**/SELECT`, `/*!50000SELECT*/` for SQLi payloads behind the WAF.

Oracle: the request reaches the app (app error page, different status, or the payload executes) instead of the WAF block page. A `200` WAF challenge page is not a bypass.

### Rung 8 — 400/422 schema oracle

A `400` that names fields is not a dead end; it is a map. Read `loc`/`msg`/`type`, fill the missing field with a semantically valid value, fix the `Content-Type`, and re-send. Loop with `repeat_request` and `think` until the status leaves `400` and reaches `200`/`403` (403 here means the business logic is reached and authorization is the next gate). Do not invent fields the error does not name; the schema is the oracle.

### Rung 9 — Exploit behind the gate

Once a bypass works, replay the actual attack (BOLA/IDOR, mass assignment, internal API read) through the same mutation. A bypass that returns an empty admin shell is not impact; the data or action is.

## Verification discipline

- **Baseline:** the direct request that returns `403`. **Control:** the same mutation on a path that should still be denied. The bypass must return restricted content, not a generic `200`.
- Status alone is insufficient. A `200` with an empty body, a login page, or a generic error is not a bypass. Compare the body to a legitimate admin response.
- A `302` to `/login` is the auth layer, not a bypass.
- For origin-IP, prove the origin identity (certificate/`Server`/app headers) and that the edge denies the same path.
- For WAF evasion, prove the app processed the request (app-specific error, data, or execution), not just that the block page changed.
- Use `verify_boolean_differential` for the bypass vs baseline and `evaluate_differential_access` to confirm the response actually differs in access, not just status.

## Evidence to file

- The direct `403` exchange and the bypass exchange, both with IDs.
- The restricted content proving access (admin HTML, user records, internal JSON), not just `200`.
- The exact mutation: path, header, verb, or encoding.
- The denying layer: edge vs app, with the header/body that identifies it.
- For origin-IP: the IP, `Host` header, certificate/`Server` proof, and the edge comparison.
- For schema repair: the `400` body, the filled request, and the resulting `200`.
- `record_primitive(kind="acl_path_bypass"|"waf_bypass", value=<mutation>, source_surface=...)`.

## Dead ends

- `X-Forwarded-For: 127.0.0.1` on Cloudflare/ALB with a modern framework — ignored unless the app trusts it explicitly.
- `X-Original-URL` on nginx without the module — no effect; the header is passed to the app and ignored.
- `%00`, overlong UTF-8, `%c0%af` on Go/current Node — rejected or normalized.
- Path traversal through a CDN that normalizes before routing — the payload never reaches the origin.
- `403` with an identical body for every path — the edge is blanket-denying; path tricks will not help, pivot to origin IP or another vhost.
- A `200` WAF challenge/JS page — not a bypass.
- `TRACE` on a modern server — `405`; not a finding.
- Schema repair without a semantic value — the app returns `400` again; read the error.

## Chain opportunities

- `record_primitive(kind="acl_path_bypass", ...)` → BOLA/IDOR, mass assignment, internal API access, admin takeover.
- A path bypass plus a cached admin page is a data leak; load `cache_poisoning`.
- A host-routing bypass plus an internal service is SSRF; load `host_header`.
- A WAF bypass plus an injection payload is the real finding; the bypass alone is a note.
- `synthesize_attack_chains` after the restricted content is proven; a status change is not a primitive.
