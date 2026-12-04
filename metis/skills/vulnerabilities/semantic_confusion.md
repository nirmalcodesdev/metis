---
name: semantic-confusion
description: Decision tree over parser/normalization differentials - path, JSON keys, unicode, multi-byte charset, URL parsing - where checks and sinks disagree
class: semantic_confusion
tier: methodology
display_name: Semantic Confusion & Parser Differential Techniques
---
# Semantic Confusion

Two or more components consume the same attacker-influenced value, and at least one of them assigns a different meaning to it at the moment it makes a security decision. The unit of work is a **boundary**: `security_check(representation_A)` followed by `sink(transform(A))` where A and transform(A) are not equivalent. Test one representation axis at a time so every disagreement stays attributable to one boundary. Do not load this skill for pure ownership drift where every component resolves the name identically — use `infrastructure_lifecycle`; pair `browser_security` when the final consumer is a browser context.

## When this applies

- A security decision (auth, ACL, rate limit, WAF, content filter) is made on a *representation* — raw path, header, body bytes — before any decode/rewrite, and a different component consumes the value later.
- Multi-tier stacks where two parsers coexist: CDN/proxy (Nginx, Envoy, Kong, Cloudflare, Apigee) in front of an app framework (Spring, Express, Django, PHP, ASP.NET) and downstream services.
- A request succeeds with encodings the app "should not" accept: double-encoded segments, `//`, dot segments, `;` params, weird headers.
- Upload/import/export features where a detector and a consumer see the same file differently (MIME sniff vs parser, filename vs stored key).
- Any chain where validation and consumption happen in different code paths: auth middleware vs controller, edge check vs internal dispatch, client router vs API request construction.

## Mature-program reality

Fixed: naive `%2e%2e%2f` in query params on single-framework stacks, blanket `text/plain` JSON coercion, case-only path tricks, WAF-only deployments where the app also rejects.

Still breaking 2024-2026:

- **Path differential between edge and origin**: `//admin`, `/./admin`, `/admin;`, `/admin..;/`, `%2f` once vs twice, trailing dot/slash, backslash. Spring/Tomcat matrix params (`;jsessionid=`) vs Nginx normalized-match; Express decode-before-match vs Python decode-after-match; Jetty ambiguity fixes that changed behavior per version. The auth check runs on one path, the handler dispatches on another.
- **Prefix allowlists on strings**: `startsWith("/public")` passes `/publicization/../admin` and `/public../admin`; segment-aware comparison would reject. Still extremely common in custom auth code.
- **JSON key confusion**: duplicate keys with first-wins vs last-wins consumers (auth reads `role` as string, business logic reads it as object); unicode-escaped keys (`"\u0072ole"`) matching after parse but invisible to raw-byte WAF rules; key type juggling (`"id": "1"` vs `"id": 1` vs `"id": [1]` hitting different ORM paths).
- **Unicode normalization drift**: NFC/NFD reordering, case folding differences (Turkish İ, sharp s), .NET best-fit mapping (™→TM, æ→ae) converting a blocked string into an allowed one after validation, replacement-character collapse turning a rejected code point into a delimiter later.
- **Multi-byte charset conversion**: declared charset (GBK, Big5, IBM037, UTF-16) that the WAF cannot decode but the app can — a multibyte lead byte eating a quote or backslash (classic 0x5c) escapes validation while reaching the sink intact.
- **URL parsing differentials**: `https://trusted.com@evil.com`, backslash after scheme, fragment truncation, numeric/radix IP forms, IDNA/punycode and trailing-dot hosts — the validator's host differs from the fetcher's.
- **Header/frame differentials**: duplicate headers joined differently (auth sees first, router last), HTTP/2→1.1 translation losing or reordering pseudo-headers, `Content-Length` vs `Transfer-Encoding` disagreement (lab-only).
- **Lifecycle carryover**: fields copied into internal redirects, subrequests, retries, or background jobs that no longer pass through the validating layer.

## Fingerprint first

Six shape probes against one protected route read the whole stack. Send with `repeat_request` (preserve original framing) and diff via `list_requests`:

1. `GET /admin` — baseline (expect 403).
2. `GET //admin` and `GET /./admin` — proxy/app path-normalization split.
3. `GET /admin;` — matrix-param handling (Spring/Tomcat family marker).
4. `GET /%2fadmin` vs `GET /%252fadmin` — decode pass count.
5. `GET /ADmin` and `GET /admin..;/` — case folding + segment handling.
6. Same request with `X-Forwarded-For`/`X-Original-URL` — trusted-header model.

A uniform 403/404 across all six → path branch is likely dead; any divergent status, distinct 404 body shape, framework banner, or redirect marks a component boundary and selects the branch. One extra body probe (`Content-Type: application/json` with a duplicated key, `POST` with a charset-declared body) fingerprints the JSON/charset parsers at the same time.

## Test ladder

A decision tree over where confusion actually bites. Descend only along branches your fingerprint opened.

### Branch A — path confusion (most common, cheapest)

**Probe**: ranked variants against the protected route, one axis per request: dot segments (`/public/../admin`), double-encoding (`/%252e%252e/admin`), mixed encoding (`/%2e%2e/admin`), `//admin`, `/./admin`, `;` insertion (`/admin;x=/`, `/;admin`), backslash (`/admin\`), trailing junk (`/admin..;/`, `/admin.`), absolute-form proxy request (`GET http://origin/admin HTTP/1.1`), and prefix-collision (`/publicization/../admin` for `startsWith` checks). **Oracle**: status/body differs from baseline in the direction of access (200, 30x, different error). **Proves**: the auth check and the router see different paths — record both representations. Attribute the split by replaying through direct-origin access if discoverable (`discover_origin_ip`) vs CDN edge.

### Branch B — JSON key confusion

**Probe**: for the exact payload the consumer accepts, send with `repeat_request` `transmute_zone: "json"`: duplicated keys with different values (`{"role":"user",...,"role":"admin"}` in both orders), unicode-escaped keys (`{"\u0072ole":"admin"}`), nested-vs-flat duplicates, type variants for IDs (`1` vs `"1"` vs `[1]`), and very large numbers/precision loss. **Oracle**: the security decision (authz, role check) applies to one value while the executed behavior reflects the other. **Proves**: two JSON parsers — or one parser plus a raw-byte inspector — disagreeing.

### Branch C — unicode normalization

**Probe**: NFC vs NFD forms of characters in path segments and JSON keys (`\u00c5` vs `A\u030a`), full-width variants (`／admin`, `ｅｘｅｃ`), best-fit candidates where .NET/Windows is likely (™→TM, ß→ss, æ→ae), Turkish dotless-İ case tricks against lowercased comparisons. **Oracle**: the blocked string is rejected pre-normalization but the post-normalization form collides with a protected or executable name. **Proves**: a normalization pass between check and sink. Always replay the *normalized* value directly — if it also works, the finding is plain unauthorized access, not confusion.

### Branch D — multi-byte / charset

**Probe**: declare an alternate charset on a body (`repeat_request` `charset: "ibm037"` or `"utf-16"`) keeping content identical in meaning; inject multibyte sequences whose trailing byte is `0x5c` (GBK/Big5) before quotes/backslashes in JSON and SQL-adjacent fields. **Oracle**: the WAF/validator (byte-oriented) passes what the app (charset-decoding) reads as a different string. **Proves**: charset conversion between check and sink. Verify the app actually honors the declared charset — a response echoing your bytes unchanged means no conversion happened.

### Branch E — URL parsing differentials (SSRF/redirect-facing)

**Probe**: wherever a URL enters validation before being fetched (webhooks, importers, avatar fetch, SSO redirects): userinfo (`https://trusted.com@evil.com`), backslash (`https://trusted.com\@evil.com`), fragment (`https://evil.com#@trusted.com`), radix IP (`0x7f.1`, `2130706433`), trailing dot (`trusted.com.`), IDNA/punycode homoglyphs, and `url.parse`-vs-WHATWG splits (empty-host `https:///evil.com`). **Oracle**: validation passes AND the outgoing request (or redirect) lands on your `configure_callback_endpoint` host — `check_callback_hits` is the proof. **Proves**: validator and fetcher parsed different hosts.

### Branch F — headers, framing, lifecycle

**Probe**: duplicate headers with different values (`X-Forwarded-For`, `Host`, `Authorization` copies) with `preserve_framing`; CL/TE disagreement probes only in a restartable lab with health checks; error-path replay where a validation failure triggers an internal redirect/retry that skips the middleware. **Oracle**: the control saw one value, the handler used another; or an error path reached a privileged handler. **Proves**: transport/lifecycle confusion.

**Stop rules**: single-parser stack with no edge proxy and uniform rejection across all fingerprints → stop; the remaining budget goes to other classes. Any branch where the app rejects the *normalized* variant too → the "bypass" is only visible in logs — dead.

## Verification discipline

- Pair every differential: `verify_boolean_differential(baseline_request_id, true_request_id, false_request_id)` where true = protected resource via confused representation, false = same request rejected/unauthenticated. It strips nonces/tokens/timestamps automatically.
- Attribute both interpretations: name which component saw which representation (from fingerprint banners, 404 body shapes, behavior deltas, or direct-origin replay). An unattributed differential is not a finding.
- One axis per request; re-run the exploit variant and the control at least twice — parser behavior can be cache/state dependent.
- Use `verify_canary_or_math` for canary attribution on callback-based proofs; never put target-derived secrets in callback labels.
- Malformed framing, oversized bodies, and smuggling-adjacent probes run only in a restartable lab with health monitoring and ceilings; stop at the first health regression.
- Before filing: replay the normalized/simplified variant — if it works directly, file plain unauthorized access instead; confusion findings require the two-representation story.

## Evidence to file

- Exact bytes supplied (request IDs via `view_request`), the representation the control saw, and the representation the sink consumed — all three.
- The transformation event that created the difference (decode pass, normalization, charset conversion, duplicate-header join, internal redirect) with the component attribution evidence.
- Paired control and exploit results, repeated runs; status/body/behavior diff table.
- Version/protocol/config prerequisites (HTTP/2 vs 1.1, direct-origin path, specific framework fingerprints observed).
- A minimal impact proof independent of unrelated undefined behavior — protected resource read, canary callback hit with `check_callback_hits`, or state change.

## Dead ends

- Error-message differences with identical final authorization and sink behavior — informational at best.
- WAF bypasses where the application itself rejects identically; the app is the sink, not the WAF.
- Normalization differences visible only in logs, or in a `Location` header the browser will never follow.
- Unicode tricks that do not survive to the sink (the sink sees the same string the validator saw).
- Double-decoding payloads against frameworks that decode exactly once (modern Express/Django paths) — probe once with the fingerprint, then stop.
- Cookie-parsing differentials without a demonstrable auth decision on the disagreeing representation.

## Chain opportunities

- `semantic_parser_differential` (record with `record_primitive(primitive_type="semantic_parser_differential", ...)`) → auth bypass → protected route/file access (`evaluate_differential_access` to map what the confused representation unlocks).
- Path/URL confusion → SSRF via the fetcher's interpretation — chain `configure_callback_endpoint` hits into internal-service access, then metadata/credential capture.
- Detector/consumer mismatch on uploads → active file processing (SSRF via preview/render) or inline browser execution — pair with `browser_security`.
- JSON key confusion → role/permission flip or mass-assignment-adjacent writes; chain into `replay_across_principals` sweeps.
- Unicode/multi-byte confusion → SQL/command-injection-adjacent sinks where escaping is applied pre-conversion.
- Search-path/namespace fallback (missing executable reinterpreted as a public package spec) → attacker-controlled code resolution — load `npx_confusion` when `npx`/`npm exec` is in play.
- Any proven differential → `synthesize_attack_chains()` to enumerate local gadgets (interpreters, template engines, debug endpoints, autoload paths) the confused representation can reach.
