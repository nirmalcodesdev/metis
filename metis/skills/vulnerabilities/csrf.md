---
name: csrf
description: Where ambient cookie authority survives SameSite - subdomains, Lax+POST window, GET state changes, JSON coercion, login CSRF, proven impact
class: csrf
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

CSRF abuses ambient authority (cookies, HTTP auth) across origins. On mature programs the question is not "is there a token" — mainstream framework middleware put one everywhere years ago — it is **which state changes still execute with attacker-controlled cross-origin context**, and whether the surviving gaps change state the attacker cares about. Prove impact; never recite a 2015 playbook.

## When this applies

- A state-changing endpoint whose only authority is cookies (no `Authorization`/Bearer requirement) — check the exact `Set-Cookie` attributes on the target's own responses.
- Session cookie with `SameSite=Lax` or `None`, or no SameSite attribute at all (browser default `Lax`).
- Sibling subdomains on the same registrable domain — SameSite never distinguishes same-site cross-origin, so any user-controlled content or takeover on `sub.target.com` reopens everything.
- State changes over GET, or endpoints accepting "simple" content types (`application/x-www-form-urlencoded`, `multipart/form-data`, `text/plain`).
- Login/OAuth-connect/MFA-toggle/API-key flows — low-friction state machines that often bypass the global CSRF middleware.
- Impact inventory first: email/password/MFA changes, money movement, API-key generation, admin/staff actions, OAuth connect/disconnect, file delete/upload.

## Mature-program reality

Fixed: missing-token forms on Django/Rails/Spring/Laravel defaults, blanket `SameSite=None` without Secure, JSON APIs that blindly parse `text/plain` bodies (Express `type: '*/*'` is mostly retired), plain Origin-header-absent checks.

Still alive 2024-2026:

- **Lax+POST 2-minute window**: Chromium sends a cookie at most 2 minutes old on a top-level cross-site POST (the SSO-redirect exception, still shipping). A freshly minted session — new login, new registration, return from SSO — is attackable by cross-site POST for ~120s. Probing with an old cookie produces a false negative on a live bug. [Chromium SameSite FAQ]
- **Same-site cross-origin**: `SameSite=Strict` is irrelevant once an attacker controls any `*.target.com` subdomain (hostile user content, subdomain takeover, exposed admin panel). Cookies with `Domain=.target.com` are also writable from siblings — double-submit tokens and even session cookies become attacker-settable.
- **GET-based state changes**: OAuth/OIDC callback endpoints, unsubscribe links, webhook test-fire buttons, admin console links, "continue" URLs in email flows. GET carries Lax cookies on top-level navigation with no time limit.
- **JSON endpoints without CSRF middleware that also accept form bodies**: a controller bound to `application/json` whose framework (Spring `@RequestParam`-adjacent mappings, legacy PHP/Laravel routes) also accepts `x-www-form-urlencoded` or `multipart` — preflight never fires, custom-header defenses never engage.
- **Token binding bugs**: token issued per-request but validated against a server-side pool (any live token from any session accepted); token tied to user but not session (attacker mints their own and it validates cross-session); token in GET query (leaks via Referer/history).
- **Login CSRF** on SSO-integrated apps: force the victim into the attacker's account; subsequent victim actions (saving payment cards, documents, searches) deposit data into the attacker-controlled account.
- **WebSocket handshakes without Origin checks**: browsers send cookies on the upgrade request; cross-site pages open authenticated sockets and issue actions.
- **Method override**: `_method`/`X-HTTP-Method-Override` honored by the backend turns a simple POST into DELETE/PUT — sidesteps method-scoped CSRF logic.

## Fingerprint first

Two authenticated requests decide which branches are open:

1. **Defense map**: capture any state-changing request with `view_request`. Record: cookie SameSite attribute, CSRF token presence (body/header) and its binding, and the endpoint's method. Then send the same request with `repeat_request` setting `Origin: https://evil.example` and no token. Accepted → forgery branch open now. Rejected → note *why* (token required vs origin checked), which selects the bypass branches.
2. **Content-type transmutation**: replay with `repeat_request` `transmute_zone: "form"` (and `"multipart"`). If the endpoint processes the state change from a simple content type, the preflightless branch is open regardless of what the JSON handler requires.

## Test ladder

Ordered cheapest-first. Rung 1-2 need only a browser tab; every rung ends in reading back changed state.

### Rung 1 — GET state changes

**Probe**: top-level navigation (no interaction beyond visit) to every state-changing URL reachable by GET, including OAuth connect/disconnect and email-flow links. **Oracle**: server state changed (read it back), cookie sent on cross-site top-level GET. **Proves**: unforgivable on Lax cookies, no time window, no token dependency. Stop rule: no GET state change exists → this rung is dead, don't return to it.

### Rung 2 — Lax+POST window

**Probe**: mint a **fresh** session (new login seconds ago), then trigger a top-level cross-site auto-submitting form POST within 120 seconds. **Oracle**: state changed. **Control**: re-run the identical attack after the two-minute mark — it must fail; the fresh-vs-aged differential is the proof. **Proves**: the Lax+POST mitigation applies. Report must state the 2-minute precondition and the passing control, or the report is speculative.

### Rung 3 — sibling subdomain (same-site cross-origin)

**Probe**: from any attacker-controllable `*.target.com` page (user content, takeover, open HTML sink), fire same-site XHR/form requests to the API. SameSite never blocks these; verify CSRF-token and origin checks with `verify_boolean_differential` (request with token from same origin = true control; same request from the sibling = probe; unauthenticated = false control). **Oracle**: state change from the sibling origin. **Proves**: cross-origin forgery that no SameSite attribute stops. Check `Domain=.target.com` cookie scope for double-submit forgery: a sibling that can set `csrf_token=attacker_value` plus a form field with the same value defeats any double-submit scheme.

### Rung 4 — simple content-type coercion

**Probe**: JSON endpoints accepting form-encoded bodies; if the backend is known to coerce, `text/plain` JSON smuggling via form: `<form action=... method=POST enctype="text/plain"><input name='{"email":"a@evil.com","padding":"' value='x"}'>`. **Oracle**: state change with `Content-Type: text/plain` (no preflight). **Proves**: cross-site form POST reaches a JSON handler. Also probe method override (`?_method=DELETE`) and array/duplicate-key shapes that re-enter different parser paths.

### Rung 5 — token binding across principals

**Probe**: `register_principal` for victim and attacker with their respective sessions and CSRF tokens, then `replay_across_principals`: victim's cookies + attacker's token; victim's cookies + no token; attacker's token reused across two requests. **Oracle**: any variant accepted. **Proves**: token not bound to session/user — CSRF protection present but bypassable, which is a finding even where naive tests report "protected".

### Rung 6 — origin/referrer edge cases

**Probe**: null Origin (sandboxed iframe `srcdoc`, `about:blank` popup), stripped Referer (meta refresh), Origin with port/path variance, and per-endpoint enforcement differences (`repeat_request` header variants). **Oracle**: any variant accepted server-side. **Proves**: origin validation gap. Only meaningful on endpoints that also lack tokens.

### Rung 7 — login/logout CSRF

**Probe**: cross-site POST to the login endpoint with attacker-controlled credentials; on SSO apps, the OIDC authorize endpoint via top-level GET. **Oracle**: victim's browser holds the attacker's session (verify via a personalized page readback or `check_mailbox` for the attacker's notifications). **Proves**: account binding forgery — impacts include depositing victim data into the attacker's account and clearing CSRF state via forced logout.

### Rung 8 — WebSocket / OAuth connect

**Probe**: open the WebSocket handshake cross-site (cookies ride the upgrade); fire OAuth connect/disconnect endpoints via GET or simple POST without origin checks. **Oracle**: authenticated socket established / authorization state changed. **Proves**: ambient-authority state change on transports the CSRF middleware ignores.

**Stop rule**: an endpoint enforcing a session-bound token **and** a parsed-URL origin check on every method and content type is closed — move on; do not brute-force.

## Verification discipline

- Every claim needs three controls: (1) the identical request with valid token from same origin — succeeds, proving the endpoint works; (2) the forgery request from the cross-site page — changes state; (3) an unauthenticated variant — fails, proving cookie authority is what made it work. `verify_boolean_differential` encodes this triple directly.
- Lax+POST is time-bounded: file fresh-cookie success + aged-cookie failure as a pair, with timestamps. A single fresh-cookie success without the control is a hunch.
- Same-site claims require proof of sibling control (the exact host and why you can serve content there) plus a same-origin control run.
- Browser scope: SameSite/Lax+POST behavior is engine-specific — state the browser tested and re-check at least Chromium plus one other engine; older/legacy clients may ignore SameSite entirely.
- Impact must be read back: password changed, email updated (confirm via `check_mailbox`), transfer executed. "The request fired" is not impact.
- CORS misconfiguration is a separate finding, not CSRF proof — permissive CORS without credentials does not enable forgery.

## Evidence to file

- `Set-Cookie` attributes of the session cookie (SameSite/Secure/Domain) captured from the target's own responses.
- The cross-site trigger page/HTML, minimal, with the exact request it produces (proxy request ID via `list_requests`/`view_request`).
- Before/after server state for the same principal (email, MFA flag, API key list) — the validator re-runs this.
- For token-binding bugs: the principal pair and swapped-token request IDs (`replay_across_principals` outputs).
- For Lax+POST: fresh-mint timestamp, attack timestamp (<2min), aged-cookie control failing.
- For same-site: proof of sibling content control + the request originating from that host.

## Dead ends

- Token-protected forms on mainstream framework middleware (Django/Rails/Spring/Laravel defaults) — move to binding tests (Rung 5) or leave.
- `SameSite=Strict` everywhere **with** no attacker-controllable sibling subdomain — same-site branch is dead; re-check only if subdomain control appears later.
- Bearer-token/Authorization-header-only APIs — no ambient authority, no CSRF.
- Endpoints strictly behind CORS preflight (custom headers required, no simple-content-type fallback, no method override) — preflightless branch dead.
- Reporting CORS misconfig, missing token on an unauthenticated endpoint, or a form without a token as findings on their own — these are leads, not bugs.
- `SameSite=None` cookies dropped over plain HTTP — that's a transport misconfig, not a CSRF win.
- Claiming Lax+POST without the aged-cookie control; claiming impact on idempotent, non-sensitive operations.

## Chain opportunities

- `csrf_bypass` → **account takeover**: forged email change → attacker-initiated password reset (`check_mailbox` for the reset mail) — the canonical high-impact chain.
- `csrf_bypass` → MFA/2FA disable or device-trust flip → session takeover even with password reset protections.
- `csrf_bypass` + `clickjacking` → UI-confirmation bypass when the endpoint requires a visual confirm step.
- `csrf_bypass` + OAuth: forced authorization / mix-up via GET authorize endpoints with loose `redirect_uri` handling.
- `login_csrf` → data deposition into attacker account (victim saves cards/documents/notes) and logout-CSRF to clear token state before a targeted forgery.
- Cross-principal token reuse (`replay_across_principals` result) → session-confusion class finding, chains into `replay_across_principals`-driven IDOR sweeps.
