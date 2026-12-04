---
name: http-request-smuggling
description: HTTP desync on mature stacks — 0.CL/CL.0, Expect, H2 downgrade, TE.TE chunk extensions, client-side desync; classic CL.TE is dead.
class: http_request_smuggling
tier: conditional
display_name: HTTP Request Smuggling (CL.TE / TE.CL / TE.TE Desync)
cwe:
- 444
keywords:
- request smuggling
- http smuggling
- desync
- cl te
- te cl
- transfer encoding
triggers:
- content-length
- transfer-encoding
- te cl
- cl te
- proxy chain
- load balancer
- reverse proxy
- front end
- backend pool
closure: front-end and back-end framing agreement verified with differential probes and no smuggled prefix accepted, or the smuggled request is proven
---
# HTTP Request Smuggling (Desync)

## When this applies

- The edge speaks HTTP/2 or HTTP/3 to clients while the origin speaks HTTP/1.1 — every downgrade is a parser boundary.
- `Via`, `X-Cache`, `CF-Ray`, `X-Amz-Cf-Id`, `Akamai-*`, or `Server: nginx` appears beside app-server headers (Tomcat, Express, Kestrel, Gunicorn): at least two framing parsers.
- Endpoints that answer before reading a body: static files, 301/302, 401/403, 404, `/con` on IIS, health checks, `/robots.txt`.
- GET/HEAD/OPTIONS accepted with a body, or `Expect: 100-continue` reaches the origin.
- A WAF returns its own 400/403 for malformed framing — the WAF is a third parser.
- Requests from different users share an upstream pool (CDN, ALB, service mesh) — required for cross-user impact.

## Mature-program reality

Classic CL.TE and TE.CL with obfuscated `Transfer-Encoding` are dead on mature edges. Cloudflare, Fastly, CloudFront and Akamai normalise or reject conflicting CL/TE; WAFs fingerprint the 10–30 s stall; HTTP Request Smuggler's legacy timing probes mostly return 400. Spending the first hour on `Transfer-Encoding: xchunked` is a budget leak.

What still pays, in rough order of 2024–2026 yield:

| Class | Trigger | Why it survives |
|---|---|---|
| 0.CL | FE cannot see `Content-Length`; BE can | H-V/V-H header-name discrepancies are not normalised by most edges |
| CL.0 | BE ignores `Content-Length` | Early-response endpoints are common; WAFs rarely block it |
| Expect desync | `Expect: 100-continue`, vanilla or obfuscated | "complexity bomb" across proxies; CVE-2025-32094 (Akamai) |
| H2.0 / H2.CL / H2.TE | h2 edge rewrites to h1 upstream | adds a fourth length interpretation |
| TE.TE chunk extensions | `2;\n`, quoted extensions | parser-specific; CVE-2025-55315 (Kestrel) |
| Client-side desync | single-server CL.0 | no proxy needed; the victim's browser poisons itself |

Concrete evidence this is live: Kettle's 2025 "HTTP/1.1 Must Die" work turned 0.CL and Expect into roughly $250k of bounties across Akamai, Netlify, GitLab and T-Mobile; CVE-2025-55315 was rated 9.9 by Microsoft; CVE-2024-21733 was Tomcat client-side desync. The differential has moved from *header values* to *header names*, *interim responses*, and *h2→h1 translation*. Test those three, not the 2019 payload list.

## Fingerprint first

Two harmless requests choose the branch.

1. `POST /<static-or-redirect-path> HTTP/1.1` with `Content-Length: 30` and **no body**.
   - Immediate `200/301/404` and the connection stays open → CL.0 candidate. Go to rung 1.
   - Hang until timeout → this hop waits for the body; CL.0 is not here, try another path.
   - `400` and close → strict parser; move to header-name and Expect probes.

2. The same request over HTTP/2 with `content-length: 30` and an empty DATA frame.
   - `200` → the h2 layer ignores CL; H2.0 candidate.
   - `400`/`RST_STREAM` → strict h2; the h2→h1 path may still be vulnerable on the h1 side.
   - Hang → h2 downgraded to h1 and the origin is waiting; prime H2.CL territory.

Then read `Server`, `Via`, `Alt-Svc`, `X-Cache` and the error page. `Server: nginx` at the edge with `X-Powered-By: Express` at the origin is a two-parser chain; `Server: cloudflare` plus `cf-cache-status` means a third cache parser. If `Alt-Svc: h3` is present, h3→h1 is another translation to test later.

## Test ladder

Ordered by cost and decisiveness. Each rung has a probe, an oracle, and the claim it proves.

### Rung 1 — CL.0 confirmation (cheapest, highest hit rate)

**Probe.** Two POSTs on one TCP connection to an early-response path. Request A: `Content-Length: 60`, body `GET /x9canary HTTP/1.1\r\nHost: target\r\n\r\n` (shorter than 60). Request B: `GET /` immediately after.

**Oracle.** B's response is the 404 for `/x9canary`, or A's body appears in B's response.

**Proves.** The back end responded without consuming A's body and the connection was reused. That is CL.0. If the server closes after A, it is not exploitable — stop.

Do not use a timing probe here. The decisive signal is the second response, not a stall.

### Rung 2 — H-V header-name discrepancy (0.CL without TE)

This is the modern replacement for TE obfuscation and the technique most likely to survive a mature edge.

**Probe.** Send the same request with `Content-Length` written so one parser does not recognise it:

```
Content-Length : 6          # space before colon
Content-Length\x0b: 6       # vertical tab in the name
Content-Length: 6
content-length: 6           # duplicate, different case
Content-Length: 6, 6        # comma-joined
```

Also try `Content-Length` after `Transfer-Encoding`, and a duplicate with a trailing space in the name. Front ends with a strict tokenizer drop the malformed one; origins with a lenient one accept it.

**Oracle.** A follow-up request on the same socket is shifted by the declared length; the origin consumes bytes the edge considers a new request.

**Proves.** The two parsers disagree on whether a `Content-Length` exists at all — the 0.CL precondition. Pair with an early-response gadget from rung 1 to avoid the deadlock.

### Rung 3 — Expect desync

**Probe.** `Expect: 100-continue` on a path that answers early (static, redirect, 401). Then the obfuscated form `Expect: y 100-continue`, and `Expect: 100-continue` on `HEAD`.

**Oracle.** The server sends `100 Continue`, then a final response, and the declared body is left on the socket; the next request on that connection is affected. On some edges the response contains two header blocks, which also defeats header-stripping.

**Proves.** Expect handling differs between hops. This class produced 0.CL and CL.0 on Akamai, Netlify, GitLab and T-Mobile; the obfuscated variant bypasses normalisation that only matches the exact token.

### Rung 4 — TE.TE chunk extensions and lone LF

**Probe.** Keep `Transfer-Encoding: chunked` but mutate the chunk line:

```
2;\nXX            # lone LF after the size (CVE-2025-55315 shape)
2;foo="bar"\r\nXX
2 ;\r\nXX
0\r\n\r\n
```

Also `Transfer-Encoding: chunked, identity`, two TE headers where only one says `chunked`, and `Transfer-Encoding: chunked` with a `Content-Length` matching the *decoded* length.

**Oracle.** One hop accepts the chunk line and the other rejects or terminates early; a second request on the socket sees the remainder.

**Proves.** Chunk parser differential. Still live in Kestrel before the October 2025 patch, some Node/Go versions, and any proxy that re-chunks. If the edge returns a fixed 400 for every variant, this rung is dead there.

### Rung 5 — H2 downgrade (H2.0 / H2.CL / H2.TE)

**Probe.** Over h2, send a POST with:
- a `content-length` regular header shorter than the DATA frame, or
- `transfer-encoding: chunked` as a regular header (spec-forbidden, often forwarded), or
- a `:path` containing `%0d%0a` if the edge forwards to h1 without re-encoding.

**Oracle.** The origin processes the trailing bytes as a new request; a direct request to the same path is blocked or behaves differently.

**Proves.** The h2→h1 translator forwards framing metadata the h1 origin trusts. H2.0 is where the translator ignores `content-length` entirely; H2.CL is where it forwards the h2 value; H2.TE is where it forwards the forbidden TE header.

### Rung 6 — Client-side desync

Use only when there is no shared proxy, or to escalate a CL.0 endpoint against a single server.

**Probe.** From a page on another origin:

```js
fetch('https://target/early-response', {
  method: 'POST',
  body: 'GET /x9canary HTTP/1.1\r\nFoo: x',
  mode: 'no-cors',
  credentials: 'include'
}).then(() => { location = 'https://target/' })
```

**Oracle.** The navigation receives the 404 for `/x9canary`; the Network tab shows the same Connection ID for both requests.

**Proves.** The victim's browser, not a proxy, is desynced. This bypasses the "no shared connection pool" objection and works on single-server sites. Requires HTTP/1.1 to the origin; h2-only sites are immune unless reached through an h1 forward proxy.

### Rung 7 — Convert the desync into impact

- **Front-end bypass.** Prefix `GET /admin HTTP/1.1\r\nHost: target\r\n\r\n`; compare the smuggled response to a direct 403. Only a finding if the edge denies and the origin serves.
- **Credential capture.** Prefix `POST /search` with `Content-Length` 50–100 bytes larger than the body so the origin absorbs the next victim's headers; the search reflection returns them.
- **Response queue poisoning.** Poison with a prefix that produces a complete response; the next user receives it. This is the path to mass account takeover.
- **Cache poisoning.** Prefix a request for a cacheable path with an injected `Host`/`X-Forwarded-Host`; combine with `cache_poisoning`.

Stop rule: if the edge rejects malformed framing with a stable 400 and closes the connection, and h2 is end-to-end to the origin, the class is closed on that host. Record coverage and move on.

## Verification discipline

- **Baseline:** the same request on a fresh connection, same path, no prefix. **Control:** the same prefix to a path that cannot exist. The probe must differ from both.
- Timing alone is not proof. A 10–30 s stall can be a WAF, a slow origin, or a rate limiter. Require a second request whose response is provably shifted.
- Use `verify_boolean_differential` on the follow-up response (status/body/canary) against baseline and control. Use `verify_timing_differential` only to corroborate a stall, with at least three baselines and a control, and discard it if the distributions overlap.
- Prove connection reuse. If every request gets a new socket, the model is wrong. Check connection identity with `list_requests`/`view_request`, or drive a raw socket in the sandbox.
- For capture, register a second principal (`register_principal`), replay the victim request (`replay_across_principals`), and show *their* cookie or Authorization in your response. A canary you control is not victim data.
- For cache impact, omit the injected header and fetch from a second client; require `HIT`/`Age > 0`. A `MISS` with `Age: 0` is not poisoning.

## Evidence to file

- Exact raw bytes of the probe: CRLF, chunk sizes, duplicate header order, h2 frame layout.
- Exchange IDs for baseline, probe, and follow-up; the follow-up must show the shifted response.
- For bypass: the direct 403 exchange plus a smuggled 200 with privileged content.
- For capture: the victim principal, their request, and their secret in your response.
- For RQP: two principals' responses swapped, with timestamps.
- For cache: poisoned and clean fetches, cache headers, second IP or session.
- The hop pair: edge product/version from `Server`/`Via`, origin `Server`, and proof of upstream connection reuse.
- A `record_primitive` entry with the desync class and the exact prefix.

## Dead ends

- `Transfer-Encoding: xchunked`, tab or space before the value, duplicate TE on Cloudflare/Fastly/CloudFront/Akamai — normalised or rejected. Do not retry with more encodings.
- Timeout-only detection. It is fingerprinted, blocked, and says nothing about exploitability.
- H2.CL when the edge strips `content-length` or recomputes it from DATA length. Fingerprint first; do not assume.
- Smuggling `GET /admin` when `/admin` is also denied at the origin. No differential, no finding.
- End-to-end HTTP/2 to the origin: no h1 framing to disagree on. Still test h2 header injection, but not CL.TE.
- Assuming a new connection per request. Most HTTP clients do this silently; you must prove reuse or the model collapses.
- `Expect: 100-continue` on a hop that strips it and answers immediately — no desync, just a normal response.

## Chain opportunities

- `record_primitive(kind="desync", value="CL.0|0.CL|H2.CL|Expect", source_surface=...)` → cache poisoning (stored XSS site-wide), auth bypass, credential capture, response-queue XSS.
- A desync plus a cache is the highest-impact chain: poison one cacheable path and every user gets attacker JavaScript. Load `cache_poisoning` for key analysis.
- A desync plus a host-header reflection is a cache-poisoning amplifier; load `host_header`.
- Use `synthesize_attack_chains` only after the follow-up request proves the shift; a raw stall is not a primitive.
- If the only primitive is self-DoS, `reject_finding_candidate` and record coverage rather than filing.
