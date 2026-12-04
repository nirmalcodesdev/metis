---
name: account_takeover
description: Account takeover testing across password reset, OAuth/OIDC/SAML, account linking, session and CORS credential flows
class: account_takeover_auth
tier: core
display_name: Account Takeover and Authentication Flaws (OAuth/SSO, Password Reset Poisoning, CORS Exfiltration, Session Hijacking)
cwe:
- 287
- 306
- 384
- 640
- 601
- 942
- 798
keywords:
- account takeover
- ato
- oauth
- password reset
- password_reset
- cors
- session fixation
- token leakage
- host header injection
- jwt bypass
- sso bypass
- magic link
- authentication bypass
- broken authentication
requires:
- destructive authentication tests target user_c only
closure: password reset, OAuth/SSO, session, and CORS credential flows verified attacker-acquisition-safe or the enforcing control named on every reachable path
---
# Account Takeover (ATO)

## When this applies

- Password reset, magic link, email/phone change, MFA reset, invite acceptance, account linking.
- OAuth/OIDC/SAML login, "Sign in with Google/GitHub", SSO-initiated flows, mobile code exchange.
- Email delivery is in scope: reset links, OTPs, verification tokens (`check_mailbox`).
- Multi-tenant or multi-IdP products where email is the join key between identities.
- Subdomain-heavy estates with cookies scoped to the registrable domain, plus CORS on token endpoints.
- Support/admin impersonation and "login as" tooling.

### The four acquisition paths

| Path | Trust question it answers | Typical surviving failure |
| :--- | :--- | :--- |
| Reset / magic link | does the requester control the mailbox now? | host-derived link, token reuse, scanner consumption |
| OAuth / OIDC | does the assertion bind to this session? | `state`/`nonce` missing, origin-only `redirect_uri`, client-supplied exchange URI |
| Account linking | is the email verified by both sides? | merge on unverified email, pre-account registration |
| Session / CORS | is the cookie bound to this origin and device? | fixation, `SameSite=None`, reflected origin |

Any one path is enough; the best reports chain two (e.g. open redirect → OAuth code → session).

## Mature-program reality

- Host-header poisoning of reset links is largely fixed by absolute `APP_URL` configuration. It still works where the link is built from `X-Forwarded-Host`, `Forwarded`, or a raw `Host` in a template — one callback probe, not a campaign.
- The live ATO surface in 2024-2026 is OAuth composition, not single bugs: an origin-only `redirect_uri` registration, an open redirect on that same trusted origin, and a client-supplied `redirect_uri` at code exchange. The Booking.com chain (Salt Labs) used exactly these three: `redirect_uri` to any path on the trusted origin, `state` decoded as base64 JSON whose `mysettings_path` was an open redirect, and a mobile `resultUri` accepted as the exchange `redirect_uri`. Each piece alone is low severity; together they are full takeover.
- Account linking by unverified email is still common: pre-register the victim's address, wait for their SSO login, and the identities merge without proof of control.
- Magic-link tokens are consumed by mail-security scanners and link previews before the user clicks — a delivery-time bug, not a crypto bug.
- The check that exists is "the email matches". The missing check is "this person controls the email/IdP **right now**, and this token is bound to this session and this action".
- Session fixation and missing MFA step-up on credential change turn a low-impact XSS or shared-device bug into persistent ATO.

## Fingerprint first

- Does the reset response differ for existing vs non-existing emails? That is enumeration, not ATO, but it gates the attack and is often paid separately.
- Is the reset link absolute and host-derived? Send one request with `X-Forwarded-Host: <callback>` and read the mailbox.
- Does the IdP assertion carry `email_verified`? Decode the ID token or SAML assertion before trusting the login.
- Is `state` present and validated? Remove it and complete the callback.
- Read `Set-Cookie` on login: `Domain`, `SameSite`, `__Host-`/`__Secure-` prefix. A cookie scoped to `.target.com` is tossable from any sibling.

## Test ladder

Ordered by cost and decisiveness.

1. **Reset-link host injection (cheap).** `POST /forgot` with `Host`, `X-Forwarded-Host`, `X-Forwarded-Proto`, `Forwarded`, and a duplicate `Host`. Oracle: the link in `check_mailbox` points at your callback. Control: a normal request points at the real host.
2. **Token lifecycle.** Request two resets and compare tokens. Reuse after success; use after a password change; use after logout; use on a different account. Oracle: an old token still resets. A token that survives the event it exists to authorize is the bug.
3. **Token leakage.** Does the reset page load third-party assets with `Referer` carrying the token? Is the token in the JSON response? Is it in a URL a scanner or prefetcher will hit (magic link consumed before the user)?
4. **OAuth `redirect_uri`.** Try `https://target.com/anything`, `https://target.com/redirect?url=//evil`, `https://target.com@evil`, `https://evil.target.com`, path traversal, `#`/`?` tricks, and a registered prefix with an appended path. Oracle: the code lands on your host.
5. **OAuth `state`/`nonce`.** Remove `state`; reuse your own `state` in the victim's flow; set `state` to a value the app decodes as a redirect (the Booking `mysettings_path` pattern). Oracle: login CSRF, or code injection into the victim's session.
6. **Code exchange with attacker `redirect_uri`.** If the mobile/back-end exchange takes a `resultUri`/`redirect_uri`, swap the victim's code in and the attack URI. Oracle: a token for the victim.
7. **Account linking by email.** Create an account with the victim's email unverified, then "Sign in with Google" as that email; or link a second IdP to an existing account without re-authentication. Oracle: two identities collapse into one account.
8. **Pre-account takeover.** Register `victim@` before the victim does; wait for them to use SSO; observe whether the accounts merge without confirmation.
9. **MFA reset / recovery.** `POST /mfa/reset` with only a session; a support flow that disables MFA on request; a recovery email change without old-email confirmation. Oracle: MFA removed using a stolen session.
10. **SAML.** Signature wrapping (move the signed assertion, add a new one), comment injection in `NameID` (`admin@x.com<!---->.evil`), `RelayState` open redirect, unsigned assertion accepted. Oracle: you become another user.
11. **CORS credential theft.** `Origin: https://target.com.evil`, `Origin: null`, reflected origin with `Allow-Credentials: true`. Oracle: a cross-origin page reads `/api/me` with the victim's cookie. This is ATO only if it exposes a token or reset secret; otherwise it is data exposure.

Stop rules: if the reset link is absolute from config, single-use, and short-lived, the reset line is closed. Move to OAuth/linking rather than grinding host-header variants.

## Verification discipline

- The takeover must end with **you** holding a session or credential for the victim account, not just a `200`.
- Use `user_c` for destructive tests; never lock out `user_a`/`user_b`, whose sessions other specialists need.
- For host injection, the mailbox link is the proof; the callback hit is corroboration.
- For OAuth, show the victim's code/token arriving at your host and a successful exchange.
- For linking, show both identities resolving to one account and the victim's data visible.
- Do not report "reset token in URL" alone; show a third party can use it (Referer leak, logs, scanner).

## Evidence to file

- Mailbox message id + link; callback hits; the token exchange request/response; the resulting session's `/api/me`.
- Principal pair (attacker/victim) and the exact victim account.
- For OAuth: authorize request, callback with code, token exchange, and the IdP configuration that allowed it.
- CWE-640 (reset), CWE-287, CWE-384 (fixation), CWE-601 (redirect), CWE-942 (CORS).

## Dead ends

- `Host: evil.com` on a framework with a configured base URL: no effect. One probe.
- Brute-forcing a 32-byte random reset token: not feasible; do not spend budget.
- `X-Forwarded-Host` on a CDN that strips it: dead.
- Account enumeration alone: not ATO; file separately if the program pays it.
- Self-XSS in the reset page: not ATO without a delivery vector.
- `state` missing on a first-party-only client with `SameSite=Strict`: real but low impact; chain it to something before filing.

## Chain opportunities

- Open redirect + OAuth → code theft.
- IDOR on email change → ATO.
- Session fixation + missing MFA step-up → persistent ATO.
- CORS + token in response → ATO.
- Subdomain XSS + cookie tossing → session hijack.
- `record_primitive(primitive_type="oauth_code_theft", ...)` → `synthesize_attack_chains` with the code-exchange sink.
