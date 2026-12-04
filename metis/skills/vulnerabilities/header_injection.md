---
name: header-injection
description: Header injection into responses, cookies, mail and caches; browsers block splitting, so target non-browser consumers and downstream parsers.
class: header_injection
tier: conditional
display_name: HTTP Header Injection (CRLF, Response Splitting, Forwarded-Header Abuse)
cwe:
- 113
- 444
keywords:
- header injection
- crlf
- response splitting
- header smuggling
- crlf injection
triggers:
- set-cookie reflection
- location header
- referer echo
- x-forwarded
- crlf
- host header
- forwarded header
- user-agent echo
- custom header
- header value
closure: user-controlled values cannot reach response headers unnormalized on any reachable path, or the split or fixation impact is proven
aliases:
- crlf
- response_splitting
---
# HTTP Header Injection

## When this applies

- A parameter, path segment, or cookie value appears in a response header: `Location`, `Set-Cookie`, `Content-Disposition`, `Content-Type`, `Link`, `Refresh`, `ETag`, or a custom `X-*`.
- A request header is echoed back: `Referer` on an error page, `User-Agent` in a correlation ID, `X-Forwarded-*` in a debug or health endpoint, `Origin` in CORS.
- Mail flows where a display name, subject, reply-to, or return-path comes from user input.
- Download endpoints that build a filename from user input.
- A cache or CDN sits in front and `Vary`/`Age`/`X-Cache` are present.
- An h2 edge talks to an h1 origin, or an internal proxy re-emits headers — the translator is where CRLF can reappear.

## Mature-program reality

Browser-level response splitting is dead. Chrome and Firefox reject CR/LF in header values; Node, Go, nginx and Werkzeug reject or strip them; Cloudflare normalises. A `%0d%0a` in `Location` that yields a second HTTP response is not a 2026 finding, and a report built on it will be closed.

What is still live, and where the class actually breaks:

1. **SMTP header injection.** Display name, subject, reply-to and return-path are commonly concatenated into `From:`, `Subject:`, `Reply-To:` without CRLF stripping. Inject `\r\nBcc: attacker@evil` to receive the reset token sent to your victim test account; inject `\r\nContent-Type: text/html` to turn a plain notification into HTML; inject a second `From:` to spoof the sender. Many frameworks sanitise the body and forget the headers. This is the highest-yield branch on modern targets.
2. **`Set-Cookie` attribute injection.** Custom session code that does `Set-Cookie: session=<value>` lets a value containing `; Domain=.target.com; Path=/` widen scope to every subdomain, `; SameSite=None; Secure` permit cross-site inclusion, or `; Max-Age=0` destroy the session. A same-name cookie with a broader `Domain` shadows the real one (cookie tossing) even when the value itself is opaque.
3. **`Content-Disposition` filename injection.** Modern browsers strip CRLF, but `filename*=UTF-8''...` (RFC 5987) parser differentials, unquoted semicolons, and quoted-string escapes still produce wrong filenames or content-type confusion in download managers, Electron shells and legacy clients.
4. **`Location` consumed by a machine, not a browser.** Link previewers, webhook validators, PDF renderers, "import from URL", and SSRF-protected fetchers follow `Location`. Injecting an internal host or `file://`/`gopher://` (where the client supports it) turns header control into SSRF. The browser refusing to navigate is irrelevant.
5. **`X-Accel-Redirect` (nginx) and `X-Sendfile` (Apache).** These are server directives, not client responses. If user input reaches them, internal-only files become readable; combine with path traversal in the value.
6. **`Refresh: 0; url=...`.** Legacy clients, Electron, mobile webviews and some crawlers honour it where `Location` filters do not. `javascript:` is blocked by modern browsers; an off-domain `https://` target is not.
7. **Cache header injection.** `Cache-Control: public, max-age=31536000` on a per-user response, or `Vary` manipulation, changes who can receive the response. `Age` is set by the cache — spoofing it is pointless.
8. **Log injection.** CRLF in a value written to an access log forges lines, hides requests from SIEM rules, and can inject into downstream log processors. Low severity alone; useful to suppress detection during a chain.
9. **Outbound request header injection.** A server that builds a webhook or internal API call from user input can be made to emit `\r\n` inside an outbound header, splitting the outbound request and smuggling to an internal service. This is the header-injection-to-desync bridge.

Header *name* injection and obs-fold are mostly dead at the edge but still parsed by some IIS and custom parsers. Over h2, CRLF in a value is a protocol error at a compliant edge; the h2→h1 translator is the place to retest.

## Fingerprint first

Send `x7canary` in every candidate input and diff **all** response headers, not the body. `list_requests` and `view_request` give the raw exchange; `verify_boolean_differential` normalises timestamps and nonces so a real header appears.

Then send `%0d%0aX-Canary: 1` and classify the outcome:

| Result | Meaning | Next |
|---|---|---|
| `X-Canary: 1` is a real response header | injection at this layer | rung 3/6/7 |
| canary appears only in the body | reflection, not injection | look for another sink |
| `400`/`500` with no canary | strict parser at this hop | try raw bytes, then other inputs |
| connection closed | parser aborted | this hop is hardened |

Repeat with a raw `\r\n` (not percent-encoded) via `repeat_request`. If raw works but encoded does not, a decode layer exists before the sink; if encoded works but raw does not, the client library is sanitising and you need a raw socket. Read `Server`, `X-Powered-By`, `Via`, `CF-Ray` and the error page style: Java/Tomcat usually strips, Node's `setHeader` throws, PHP's `header()` warns, Go's `net/http` rejects, Python/Werkzeug rejects.

## Test ladder

### Rung 1 — Reflection map

Flip each query/body/cookie value to a unique canary and record every header whose value changes. Include `Referer`, `User-Agent`, `X-Forwarded-For`, `Origin`, and any custom correlation header. The map is the attack surface; do this before any payload.

### Rung 2 — Header oracle

Probe `%0d%0aX-Canary: 1` in each mapped input. Oracle: a new header line, not a body string. This is the cheapest true/false in the class.

### Rung 3 — Body split

Probe `%0d%0a%0d%0aHTTP/1.1 200 OK%0d%0aContent-Type: text/html%0d%0a%0d%0a<p>x7canary</p>`. Oracle: a downstream cache or proxy serves the second response to another request. Without that consumer, a split in your own socket is not impact.

### Rung 4 — Encoding ladder

Try, in order: `%0a`, `%0d`, `%0d%0a`, `%250d%250a`, `%c0%8d%c0%8a` (overlong UTF-8), `%e2%80%a8`/`%e2%80%a9` (U+2028/2029), `%00`, `%09`. Mixing `%0d%0A` and `%0D%0a` defeats naive case-sensitive filters. `%00` truncates in some C parsers; a tab is legal inside a field value and slips `\s+` filters.

### Rung 5 — Obs-fold and header-name games

Probe `X-Foo: a\r\n b` (continuation line), `X-Foo\r\n : b` (space before colon), `X-Foo\x00: b`, and duplicate `X-Foo` with different casing. Oracle: the folded or malformed name is unfolded into a single value by one parser and treated as a new header by another. Mostly useful against legacy origins and custom proxies, not Cloudflare.

### Rung 6 — Cookie attribute injection

If a cookie value is concatenated, inject `; Domain=.target.com`, `; Path=/`, `; SameSite=None; Secure`, `; Max-Age=31536000`, and a second cookie with the same name. Oracle: the browser's cookie jar shows the widened scope or the shadowing cookie (`view_request` on the next request). Proves session fixation or scope escalation, not just reflection.

### Rung 7 — Email header injection

On invite, reset, contact, share, and receipt flows, inject `%0d%0aBcc: <your mailbox>` and `%0d%0aContent-Type: text/html` into the display name and subject. Oracle: `check_mailbox` shows the injected recipient received the message, or the message arrives as HTML. Use `configure_callback_endpoint` for the address and `check_callback_hits` if the mail contains a link. This is the branch most likely to pay on a mature target.

### Rung 8 — Downstream consumer

- `Location` → does a server-side fetcher follow it? Point at `http://169.254.169.254/latest/meta-data/` and at an internal hostname; check for internal content or a callback from the server's IP.
- `X-Accel-Redirect: /internal/...` → request an internal path and compare to a direct 404.
- `Content-Disposition` → does a browser or download client execute the filename? Test `filename="x.html"` and `filename*=UTF-8''x%0d%0a...`.

### Rung 9 — Cache header injection

If you can inject `Cache-Control` or `Vary` into a response, check whether a per-user response becomes `public` and whether a second principal receives it. `Cache-Control: public, max-age=31536000` plus a cacheable path is a cross-user leak; `Vary: X-Random` per request is a fragmentation DoS.

### Rung 10 — h2 downgrade

Send the CRLF payload as an h2 header value; a compliant edge rejects it. If the edge is an h2→h1 translator, retest at the h1 origin or through a path that bypasses the h2 validator. Oracle: the origin's response contains the injected header while the edge's own response does not.

## Verification discipline

- **Baseline:** the same request with a benign value. **Control:** the same payload in a parameter that is not reflected. The probe must differ from both.
- The injected value must be **parsed by the consumer you claim**. A header in the response is not impact; a cookie in the jar, a `Bcc` delivery, a cache `HIT` for a second principal, or an internal file body is.
- For splitting, prove a downstream cache/proxy served the second response to a request you did not send. Otherwise downgrade to "header injection, no demonstrated impact".
- For cookie injection, show the cookie jar and the next request carrying the injected cookie; a `Set-Cookie` string alone is not fixation.
- For email, show the raw message headers from `check_mailbox`, including the injected `Bcc`/`Content-Type`, not just "an email arrived".
- For SSRF via `Location`, show internal content or a callback from the server, not a 302.
- Use `verify_boolean_differential` for the header diff and `replay_across_principals` for cross-user cache claims.

## Evidence to file

- Raw request with the exact encoding (`%0d%0a` vs raw CRLF) and the response headers.
- Baseline and control exchanges, with IDs.
- The consumer proof: cookie jar, mailbox headers, cache `HIT` on a second client, internal file body, or callback hit.
- For splitting: the second response and the request that received it.
- For email: the full received message with `Bcc`/`Content-Type` lines.
- For cache: poisoned vs clean fetch, `Age`, `X-Cache`, second IP/session.
- `record_primitive(kind="header_injection", value=<header>, source_surface=...)`.

## Dead ends

- `Location: javascript:` and `Location: data:` — modern browsers refuse to navigate; legacy-only.
- `%0d%0a` response splitting through Cloudflare, Fastly, CloudFront or a current Node/Go origin — stripped or rejected.
- CRLF in a URL path on a CDN that normalises before routing — the payload never reaches the sink.
- Reflected `X-Forwarded-For` that is only logged — no consumer, no impact.
- `Set-Cookie` injection where the framework serialises attributes safely (Express `res.cookie`, Django `set_cookie`) — you can change the value, not the attributes.
- Assuming `Refresh` works in Chrome — it does, but `javascript:` does not; only an off-domain `https://` target is useful.
- Header-name injection on an HTTP/2-only edge — the protocol rejects it before the origin sees it.

## Chain opportunities

- `record_primitive(kind="header_injection", ...)` → cache poisoning (inject `Cache-Control`/`Vary` or a `Location` on a cacheable path), account takeover (reset-link `Host`/`Location`), SSRF (`X-Accel-Redirect`, `Location` fetcher), XSS (`Content-Type` sniffing, download filename).
- Email header injection plus a reset flow is a direct ATO primitive: the token lands in your mailbox.
- Outbound header injection plus an internal service is a desync primitive; load `http_request_smuggling`.
- `synthesize_attack_chains` only after a consumer proof; a reflected header alone is a note, not a chain.
