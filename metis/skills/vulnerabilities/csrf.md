---
name: csrf
description: CSRF testing covering token bypass, SameSite cookies, CORS misconfigurations, and state-changing request abuse
class: csrf
recipe: csrf
tier: conditional
display_name: CSRF (Cross-Site Request Forgery / State-Change Forgery)
cwe:
- 352
keywords:
- csrf
- cross-site request forgery
- xsrf
- anti-csrf
triggers:
- csrf token
- form post
- state changing
- state-changing
- xsrf
- form submission
closure: every state-changing endpoint enforces SameSite plus a CSRF token (or is verifiably safe), or forgery is proven
---
# CSRF

Cross-site request forgery abuses ambient authority (cookies, HTTP auth) across origins. Do not rely on CORS alone; enforce non-replayable tokens and strict origin checks for every state change.

## Attack Surface

**Session Types**
- Web apps with cookie-based sessions and HTTP auth
- JSON/REST, GraphQL (GET/persisted queries), file upload endpoints

**Authentication Flows**
- Login/logout, password/email change, MFA toggles

**OAuth/OIDC**
- Authorize, token, logout, disconnect/connect endpoints

## High-Value Targets

- Credentials and profile changes (email/password/phone)
- Payment and money movement, subscription/plan changes
- API key/secret generation, PAT rotation, SSH keys
- 2FA/TOTP enable/disable; backup codes; device trust
- OAuth connect/disconnect; logout; account deletion
- Admin/staff actions and impersonation flows
- File uploads/deletes; access control changes

## Reconnaissance

### Session and Cookies

- Inspect cookies: HttpOnly, Secure, SameSite (Strict/Lax/None)
- Lax allows cookies on top-level cross-site GET; None requires Secure
- Determine if Authorization headers or bearer tokens are used (generally not CSRF-prone) versus cookies (CSRF-prone)

### Token and Header Checks

- Locate anti-CSRF tokens (hidden inputs, meta tags, custom headers)
- Test removal, reuse across requests, reuse across sessions, binding to method/path
- Verify server checks Origin and/or Referer on state changes
- Test null/missing and cross-origin values

### Method and Content-Types

- Confirm whether GET, HEAD, or OPTIONS perform state changes
- Try simple content-types to avoid preflight: `application/x-www-form-urlencoded`, `multipart/form-data`, `text/plain`
- Probe parsers that auto-coerce `text/plain` or form-encoded bodies into JSON

### CORS Profile

- Identify `Access-Control-Allow-Origin` and `-Credentials`
- Overly permissive CORS is not a CSRF fix and can turn CSRF into data exfiltration
- Test per-endpoint CORS differences; preflight vs simple request behavior can diverge

## Key Vulnerabilities

### Navigation CSRF

- Auto-submitting form to target origin; works when cookies are sent and no token/origin checks are enforced
- Top-level GET navigation can trigger state if server misuses GET or links actions to GET callbacks

### Simple Content-Type & JSON Body Coercion CSRF

- `application/x-www-form-urlencoded` and `multipart/form-data` POSTs do not require preflight `OPTIONS` checks.
- **Text/Plain JSON Coercion**: If the backend API accepts or auto-coerces `text/plain` bodies into JSON:
  ```html
  <!-- HTML form transmits valid JSON syntax without CORS pre-flight -->
  <form action="https://target.com/api/user/email" method="POST" enctype="text/plain">
    <input name='{"email":"attacker@evil.com","padding":"' value='x"}' type="hidden" />
  </form>
  <script>document.forms[0].submit();</script>
  ```
  The browser sends the payload `{"email":"attacker@evil.com","padding":"=x"}` with header `Content-Type: text/plain`. Express (`bodyParser.json({ type: '*/*' })`), Spring Boot, or PHP backends that ignore strict MIME validation will parse this as a JSON object, executing state changes without pre-flight gating.

### Method Override & Spoofing

- Backends honoring `_method`, `_http_method`, or `X-HTTP-Method-Override` may allow `PUT`, `PATCH`, or `DELETE` actions through simple form POSTs:
  ```html
  <form action="https://target.com/api/users/123?_method=DELETE" method="POST">
    <input type="submit" value="Delete Account" />
  </form>
  ```

### Double Submit Cookie Bypasses

- If anti-CSRF protection verifies that a request header or body parameter matches a cookie (e.g. `X-CSRF-Token` == `Cookie: csrf_token`):
  - Check `list_primitives` for any XSS, CRLF header injection, or subdomain takeover on a sibling domain (`sub.target.com`).
  - An attacker who controls a sibling subdomain can write a cookie for parent `.target.com` (`Set-Cookie: csrf_token=attackers_token; Domain=.target.com`), supplying matching values in the body and bypassing validation entirely.

### Login/Logout CSRF

- Force logout to clear CSRF tokens, then chain login CSRF to bind victim to attacker's account
- Login CSRF: submit attacker credentials to victim's browser; later actions occur under attacker's account

### OAuth/OIDC Flows

- Abuse authorize/logout endpoints reachable via GET or form POST without origin checks
- Exploit relaxed SameSite on top-level navigations
- Open redirects or loose redirect_uri validation can chain with CSRF to force unintended authorizations

### File and Action Endpoints

- File upload/delete often lack token checks; forge multipart requests to modify storage
- Admin actions exposed as simple POST links are frequently CSRFable

### GraphQL CSRF

- If queries/mutations are allowed via GET or persisted queries, exploit top-level navigation with encoded payloads
- Batched operations may hide mutations within a nominally safe request

### WebSocket CSRF

- Browsers send cookies on WebSocket handshake
- Enforce Origin checks server-side; without them, cross-site pages can open authenticated sockets and issue actions

## Bypass Techniques

### SameSite Nuance

> **The single most expensive false negative in this class: "it is `SameSite=Lax`, so a cross-site
> POST cannot carry the cookie."** That is wrong for the first two minutes of a session's life.
> Chromium's Lax+POST mitigation means **a cookie at most 2 minutes old IS sent on a top-level
> cross-site POST** — the exception exists so that SSO redirect chains keep working, and it is
> still shipping.
>
> Consequence for testing: a freshly set session cookie (just logged in, just registered, just came
> back from SSO) is attackable by a cross-site POST for ~120 seconds. An agent that probes with an
> old cookie and concludes "Lax blocks it" has produced a false negative on a live bug. **Test with
> a cookie you minted seconds ago, and re-run the same attack past the two-minute mark** — the
> difference between the two results is the proof.
>
> Source: [Chromium SameSite FAQ](https://www.chromium.org/updates/same-site/faq/) (Lax+POST
> mitigation, read 2026-11-27); the `csrf/defenses` table carries the probe and its control.

- `SameSite=Lax` cookies are sent on top-level cross-site **GET**, and on top-level cross-site
  **POST within ~2 minutes of the cookie being set** (see above). Exploit GET state changes first —
  they are not time-limited — then the POST window.
- `SameSite=None` requires `Secure`; a `None` cookie sent over HTTP is dropped by the browser, which
  reads as "CSRF not possible" and is really a transport misconfiguration.
- `SameSite=Strict` still permits same-site requests from a sibling subdomain, so on a shared
  registrable domain the attack becomes cross-origin-but-same-site. Check whether a sibling subdomain
  hosts any user-content sink (an XSS there defeats `Strict` entirely).
- Legacy or nonstandard clients may ignore SameSite; validate across browsers/devices rather than
  assuming one engine's behaviour.

### Origin/Referer Obfuscation

- Sandbox/iframes can produce null Origin; some frameworks incorrectly accept null
- `about:blank`/`data:` URLs alter Referer
- Ensure server requires explicit Origin/Referer match

### Method Override

- Backends honoring `_method` or `X-HTTP-Method-Override` may allow destructive actions through a simple POST

### Token Weaknesses

- Accepting missing/empty tokens
- Tokens not tied to session, user, or path
- Tokens reused indefinitely; tokens in GET
- Double-submit cookie without Secure/HttpOnly, or with predictable token sources

### Content-Type Switching

- Switch between form, multipart, and `text/plain` to reach different code paths
- Use duplicate keys and array shapes to confuse parsers

### Header Manipulation

- Strip Referer via meta refresh or navigate from `about:blank`
- Test null Origin acceptance
- Leverage misconfigured CORS to add custom headers that servers mistakenly treat as CSRF tokens

## Special Contexts

### Mobile/SPA

- Deep links and embedded WebViews may auto-send cookies; trigger actions via crafted intents/links
- SPAs that rely solely on bearer tokens are less CSRF-prone, but hybrid apps mixing cookies and APIs can still be vulnerable

### Integrations

- Webhooks and back-office tools sometimes expose state-changing GETs intended for staff
- Confirm CSRF defenses there too

## Chaining Attacks

- CSRF + IDOR: force actions on other users' resources once references are known
- CSRF + Clickjacking: guide user interactions to bypass UI confirmations
- CSRF + OAuth mix-up: bind victim sessions to unintended clients

## Autonomous Metis Tool Orchestration for CSRF

In modern enterprise applications, CSRF defenses combine SameSite cookies, custom headers, and anti-CSRF tokens. Autonomous testing must systematically probe token binding, preflightless transmutation, and CSPT chains.

### 1. Multi-Principal Token Binding Verification
To test whether an anti-CSRF token is cryptographically bound to the authenticated user's session:
- Register two user sessions with their respective CSRF tokens:
  ```json
  register_principal(principal_id="victim", cookies={"session": "..."}, csrf_token="csrf_token_victim")
  register_principal(principal_id="attacker", cookies={"session": "..."}, csrf_token="csrf_token_attacker")
  ```
- Use `repeat_request` to submit the victim's session cookies alongside the attacker's CSRF token (or omit the token entirely).
- If the server accepts the attacker's token under the victim's session, CSRF protection is broken.

### 2. Preflightless Zonal Transmutation
Many REST APIs expect `application/json` alongside a custom header (`X-Requested-With`, `X-CSRF-Token`) which triggers browser CORS preflight. However, backend controllers often accept alternate form bodies:
- Transmute the state-changing request using `repeat_request(request_id, modifications={"transmute_zone": "form"})` or `{"transmute_zone": "multipart"}`.
- If the server processes the state change from `application/x-www-form-urlencoded` or `multipart/form-data` without preflight, standard cross-origin HTML `<form>` submissions can execute the attack.

### 3. CSPT to CSRF Chaining
- If a client-side path traversal is discovered (`fetch('/api/user/' + param)`), query the blackboard with `list_primitives(primitive_type="cspt_sink")`.
- Call `synthesize_attack_chains()`: Metis will evaluate whether the CSPT sink can reach state-changing endpoints from the browser's trusted origin context.

### 4. Blackboard Primitive Recording
- Record confirmed CSRF weaknesses via `record_primitive(primitive_type="csrf_bypass", value=method_and_param, source_surface=path, description="State-changing endpoint accepts cross-origin requests without anti-CSRF validation")`.

## Testing Methodology

1. **Inventory endpoints** - All state-changing endpoints including admin/staff
2. **Note request details** - Method, content-type, whether reachable via simple requests
3. **Assess session model** - Cookies with SameSite attrs, custom headers, tokens
4. **Check defenses** - Anti-CSRF tokens and Origin/Referer enforcement
5. **Attempt preflightless delivery** - Form POST, text/plain, multipart/form-data
6. **Test navigation** - Top-level GET navigation
7. **Cross-browser validation** - Behavior differs by SameSite and navigation context

## Validation

1. Demonstrate a cross-origin page that triggers a state change without user interaction beyond visiting
2. Show that removing the anti-CSRF control (token/header) is accepted, or that Origin/Referer are not verified
3. Prove behavior across at least two browsers or contexts (top-level nav vs XHR/fetch)
4. Provide before/after state evidence for the same account
5. If defenses exist, show the exact condition under which they are bypassed (content-type, method override, null Origin)

## Minimum Proof

- The state-changing request firing from a victim browser context, with no more interaction than you claim — show the cross-site page or request that triggers it
- The state actually changed on the server: read the new value back (password changed, email updated, transfer executed)
- The control state that makes it CSRF: no anti-CSRF token (or one the attacker page could obtain), and the relevant cookie's SameSite attribute
- A form that exists without a token is a lead; the fired request plus the changed state is the proof

## False Positives

- Token verification present and required; Origin/Referer enforced consistently
- No cookies sent on cross-site requests (SameSite=Strict, no HTTP auth) and no state change via simple requests
- Only idempotent, non-sensitive operations affected

## Impact

- Account state changes (email/password/MFA), session hijacking via login CSRF
- Financial operations, administrative actions
- Durable authorization changes (role/permission flips, key rotations) and data loss

## Pro Tips

1. Prefer preflightless vectors (form-encoded, multipart, text/plain) and top-level GET if available
2. Test login/logout, OAuth connect/disconnect, and account linking first
3. Validate Origin/Referer behavior explicitly; do not assume frameworks enforce them
4. Toggle SameSite and observe differences across navigation vs XHR
5. For GraphQL, attempt GET queries or persisted queries that carry mutations
6. Always try method overrides and parser differentials
7. Combine with clickjacking when visual confirmations block CSRF

## Summary

CSRF is eliminated only when state changes require a secret the attacker cannot supply and the server verifies the caller's origin. Tokens and Origin checks must hold across methods, content-types, and transports.
