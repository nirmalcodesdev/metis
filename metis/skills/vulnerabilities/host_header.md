---
name: host-header
description: Host header injection testing — password reset poisoning, web cache poisoning, host-based SSRF routing, path-override headers, and OAuth issuer poisoning
class: host_header
recipe: host_header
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

When an application, proxy, or mailer builds absolute URLs or routes requests from the `Host` header (or its many aliases) without validating it, attacker-controlled values reach password-reset links, cache keys, upstream routing, and OAuth configuration.

## Attack Surface

- Password-reset, email-verification, and invite endpoints that build links
- Apps behind CDNs or reverse proxies (Cloudflare, Varnish, Fastly, Akamai, Nginx, HAProxy) — anything that routes or caches by Host
- OAuth/OIDC authorize endpoints and `/.well-known/openid-configuration`
- Webhooks and notifications containing absolute URLs
- Any response reflecting a host-like header into body, headers, or redirect targets

## Header Candidates

`Host`, `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`,
`X-HTTP-Host-Override`, `Forwarded` — plus the path-override trio
`X-Original-URL` / `X-Rewrite-URL` / `X-Override-URL`.

## Techniques

**1. Password reset poisoning.** Request a reset with a controlled Host (directly, via `X-Forwarded-Host`, dual Host headers, `X-Host`, `Forwarded: host=attacker.com`, or absolute-URL form `Host: target.attacker.tld`). Use your own test account (`user_c`). Success: the reset link in the received email points at your domain, capturing the token. Confirm out-of-band using Metis OAST listeners (`configure_callback_endpoint(path="/reset-probe")`) and verify via `check_mailbox(principal="user_c")` or `check_callback_hits(token_filter=callback_token)`. A reflected string in the response does not guarantee the *email* was poisoned; many mailers rewrite links to a fixed `SITE_URL`.

**2. Web cache poisoning.** Requires reflection **plus** an unkeyed cache.
Poison with e.g. `X-Forwarded-Host: attacker-cdn.example`, then fetch the same
cache key cleanly and check whether the payload returns. Inspect `Vary`,
`X-Cache`, and `Age` to understand the key.

**3. SSRF — two separate layers, do not conflate:**
- *Routing-based*: the Host header selects the upstream — path stays on the
  request line (`Host: 169.254.169.254` reaching cloud metadata through the
  front end).
- *Path-override*: `X-Original-URL` rewrites the path the backend serves while
  the real Host stays — bypassing edge ACLs.
These act at different layers and do not compose; test each on its own.

**4. OAuth/OIDC poisoning.** Host drives `redirect_uri` or the issuer
configuration. Only a captured code or token is account takeover — a reflected
string alone is not.

**5. Header fuzzing.** Sweep host-like headers with random canary values and
grep responses for the canary; prioritize headers that appear in emails, cache
keys, or redirect targets.

## Autonomous Metis Tool Orchestration for Host Header Injection

In enterprise environments with reverse proxies and microservices, Host and forwarded header handling must be tested with precision:

### 1. Built-in OAST Listener for Password Reset Poisoning
Never guess whether a poisoned Host header is reflected in sent emails:
- Invoke `configure_callback_endpoint(path="/host-reset")` to generate an OAST URL and `correlation_token`.
- Submit password reset requests for your test account injecting the callback domain into `X-Forwarded-Host`, `Host`, and `Forwarded` headers via Caido `repeat_request`.
- Verify out-of-band receipt via `check_callback_hits(token_filter=correlation_token)`.

### 2. Edge ACL Bypasses via Path-Override Headers
When an admin route (`/admin`) returns `403 Forbidden` from an edge gateway:
- Send `repeat_request` to `/` with header `X-Original-URL: /admin` or `X-Rewrite-URL: /admin`.
- Use `verify_boolean_differential(baseline_request_id=root_id, true_request_id=override_admin_id, false_request_id=override_nonexistent_id)` to verify whether the backend routed the override header differently from `/` and a nonexistent path.

### 3. Blackboard Primitive Recording
- Record confirmed host injection via `record_primitive(primitive_type="host_header_poisoning", value="X-Forwarded-Host", source_surface=route, description="Application trusts unvalidated Host/Forwarded header for URL generation or routing")`.

## Minimum Proof

- Reset poisoning: the received email's link on your attacker host, and the
  token captured out-of-band
- Cache poisoning: a request that *omits* the injected header — fresh context,
  ideally a second IP — still returns your payload
- Routing SSRF: internal response content, or a collaborator hit from the
  front end, not a 200 that merely echoes your Host string
- Path-override: status/body diff against the directly blocked request

## False Positives

- Reflected ≠ cached; cached-for-you ≠ cached-for-others — check `Vary` and a
  second client/IP before claiming mass impact
- A 200 echoing the Host string is not SSRF unless the response *content* came
  from the internal target or your collaborator fired
- Mailers that rewrite links to a fixed `SITE_URL` defeat reset poisoning even
  when the HTTP response reflects the header
- Headers listed in `Vary`, or a cache that stays `MISS` with `Age: 0`, mean
  the input is keyed — reflection-only, un emailed, no internal reach = low

## Impact

- Account takeover via captured reset tokens or OAuth codes (critical)
- Mass cache poisoning serving attacker content to other users (high)
- Internal/metadata reach through host-based routing (high)
- ACL bypass via path-override headers (high)
