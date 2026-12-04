---
name: oauth
description: "OAuth 2.0/OIDC flow testing: redirect_uri validation matrix, state/PKCE binding, mix-up attacks, token-leakage surfaces, and ID-token claim trust"
---

# OAuth 2.0 / OIDC

OAuth and OIDC failures enable account takeover, token theft, and cross-client token confusion. Every redirect, client identifier, and token exchange is an authorization boundary. Methodology follows RFC 9700 (BCP), RFC 10017 (browser-based apps), and RFC 8252 (native apps) — deprecations there define what counts as a finding.

## Attack Surface

**Flows**: authorization code (with/without PKCE), implicit (deprecated — presence is itself a finding), device authorization, client credentials; refresh rotation, introspection, revocation.
**Endpoints**: `/authorize`, `/token`, `/userinfo`, `/introspect`, `/revoke`, `/logout`, `/.well-known/openid-configuration`, `/jwks.json`; dynamic client registration if enabled.
**Token types**: codes, access, refresh, ID tokens; opaque vs JWT.
**Clients**: public (SPA, mobile) vs confidential; multiple redirect URIs, wildcards, custom URI schemes.

## Reconnaissance

Purpose: build the flow matrix that feeds `discover_api_surface` and the principal/session tooling. Artifacts and what each proves:

- `GET /.well-known/openid-configuration` (plus `/oauth2/.well-known/...`, `/.well-known/oauth-authorization-server`) → endpoint list, supported `response_types`, `code_challenge_methods_supported`, `grant_types_supported`. Presence of `implicit`/`password` in grants or missing `S256` in challenge methods are finding leads on their own.
- JS bundles, mobile APK/IPA configs, repos → `client_id`s, redirect URIs, scopes per client. Each client is a separate test target with its own validation rules.
- Error-page differentials ("invalid redirect_uri" vs "unregistered client") → client/URI enumeration oracle.

Recon is done when: every client is enumerated with its flows and redirect URIs, discovery metadata is recorded, and you hold sessions for at least victim and attacker identities on both IdP and client.

## The redirect_uri / state / PKCE matrix

Test every client across this grid — each cell is a distinct check:

| Defense | Absent | Present-but-weak | Check |
|---|---|---|---|
| `redirect_uri` binding | Any URI accepted | Prefix/substring match, wildcard subdomains | Exact-string comparison at authorize AND token steps; fuzz per row below |
| `state` | Missing | Predictable, reusable, not session-bound | Initiate flow, swap sessions mid-flow; verify binding survives cross-session callback |
| PKCE | Missing on public client | `plain` accepted, verifier weakly matched | Replay code with wrong/missing verifier; downgrade S256→plain |
| `nonce` (OIDC) | Missing | Not compared to token claim | ID-token injection/replay into callback |
| `iss` in response | Not requested/validated | Validated only on later ID token | Mix-up defense depends on response-level `iss` validation |

RFC 9700 notes correctly-bound PKCE or OIDC `nonce` can substitute for `state` as CSRF protection — establish whether that binding survives a cross-session callback before claiming a CSRF finding.

**redirect_uri validation bypasses** (fuzz each): `https://app.com/callback.evil.com`, path/query/fragment injection, `%2f`/backslash variants, `@` tricks, trailing slash, case, port, scheme downgrade, param pollution (first vs last wins), wildcard subdomains (`*.app.com` → register `attacker.app.com` or find dangling subdomains), mobile custom schemes (`com.app://callback`) — custom schemes require app-ownership proof to be safe (verified App Links/Universal Links).

## Key Vulnerabilities

### Mix-up attacks

Two clients behind one host, or multiple IdPs per client: attacker initiates the flow with their `client_id`/`redirect_uri`, victim completes login, the code lands on attacker's redirect — or swap `client_id` between authorize and token steps. Modern defense: bind selected issuer+endpoints to the authorization transaction and validate an authorization-response `iss` (RFC 9700) — validating only the later ID token's `iss` is insufficient. Check: run the full authorize→callback→token chain with mismatched client/issuer parameters and observe whether the client detects the mismatch.

### Token leakage surfaces

Enumerate every place codes/tokens transit or persist:

- **Referer**: authorized redirect embedded as subresource on an attacker page; `Referrer-Policy` gaps leak `code`/`token` from the URL.
- **Browser history & logs**: codes/tokens in URL fragments or query on implicit/hybrid flows; server access logs, analytics beacons.
- **Extensions/sync**: full-URL history sync, malicious extensions reading tab URLs.
- **Replay windows**: codes replayed before expiry (one-time-use enforcement missing); code sent to a different `redirect_uri` when token-endpoint binding is weak.
- Check each surface with a canary code and observe where it lands (`configure_callback_endpoint`).

### PKCE and code binding

- `code_challenge_method` downgrade to `plain`; missing PKCE requirement for public clients (RFC 9700 violation — ASs must support and public clients must use PKCE); token endpoint accepting any verifier when no challenge was issued; case-insensitive or truncated verifier comparison.
- Test challenge stripping (proxy removes `code_challenge` between client and AS) and verifier injection for both client types.

### Client authentication

- Token/introspection endpoints accepting `client_id`-only auth for confidential clients; dynamic registration with attacker-controlled redirect URIs; secrets hardcoded in mobile apps/SPAs/repos; `client_secret` accepted in query strings (logged).

### Refresh tokens

- Public-client refresh tokens neither sender-constrained nor rotated-with-reuse-detection → persistent access. A non-rotating token bound to the client's key is RFC 9700-permitted — test replay **without** that key. Check rotation: refresh twice; if the first token still works and reuse detection doesn't fire, that's the finding.

### Scope & audience

- Scope escalation: server grants all requested scopes (`offline_access`, admin) beyond app registration.
- Access tokens accepted across services — missing audience/resource binding; test cross-service replay.
- Introspection returns `active:true` without authenticating the caller.

### ID-token claim trust

Claims are assertions from the IdP, not authorization inputs — each is a distinct check:

- **`email` without `email_verified`**: auto-linking OAuth profiles by email claim without verifying `email_verified: true` enables pre-account takeover — register an unverified IdP account with the victim's email. The highest-yield OAuth finding class.
- **`sub`/`iss`**: `sub` collision across issuers when `iss` isn't validated; token confusion — ID tokens accepted as access tokens at resource servers.
- **`acr`/`amr`/`auth_time`** not validated for step-up requirements; `nonce` claim not compared to the transaction.
- Claims like `roles`/`groups` from a third-party IdP trusted for local authorization — test claim injection via attacker-controlled IdP accounts.

### Device flow & account linking

- Poll `device_code` endpoint with guessed codes (rate limits only); user approving attacker-initiated device login.
- Account linking: attacker's IdP identity linked to victim's local account without re-auth; email collision across IdP providers.

## Testing Methodology

1. **Map flows** — all grant types, clients, redirect URIs per client.
2. **Redirect matrix** — fuzz each client's `redirect_uri` validation with the full bypass list.
3. **CSRF/state** — initiate without `state`; swap sessions mid-flow; test PKCE/nonce substitution claims.
4. **PKCE** — replay with wrong/missing verifier; downgrade; challenge stripping.
5. **Mix-up** — mismatched client/issuer chains end to end.
6. **Token exchange** — swap codes/tokens across clients and audiences.
7. **Mobile/deep links** — custom schemes, intent filters, universal-link hijacking.
8. **Claims** — tamper ID-token claims (`jwt_tool`) and observe client trust decisions.

## Validation

1. Demonstrated code/token theft via redirect manipulation or Referer leak.
2. Account takeover or victim-resource access from attacker's OAuth session.
3. CSRF proof: victim completes login into attacker-linked session.
4. Exact gap documented (redirect binding, PKCE, state, audience) with the full authorize→callback→token chain and before/after evidence.

## False Positives

- `redirect_uri` exact-matched and bound at both authorize and token steps.
- Public client requires PKCE S256 with strict verifier validation; confidential client likewise.
- `state`/`nonce` enforced and session-bound; CSRF test fails as expected.
- Token audience/issuer validated at every resource server; ID tokens never accepted as access tokens.
- Email linking requires `email_verified`; custom schemes require verified App Links/Universal Links.

## Tooling

The sandbox ships **jwt_tool** (cloned at `/home/pentester/tools/jwt_tool`) plus `curl`:

- **jwt_tool** — inspect/tamper ID tokens and JWT access tokens:
  ```
  python3 /home/pentester/tools/jwt_tool/jwt_tool.py <ID_TOKEN>                  # decode/inspect
  python3 /home/pentester/tools/jwt_tool/jwt_tool.py <ID_TOKEN> -X a             # alg:none
  python3 /home/pentester/tools/jwt_tool/jwt_tool.py <ID_TOKEN> -X k -pk pub.pem # RS256->HS256 confusion
  ```
- **curl** — drive authorize→callback→token by hand to control every parameter (`redirect_uri`, `client_id`, `state`, PKCE pair) and test binding/downgrade cases.

Burp's EsPReSSO extension is GUI-only — prefer manual `curl` + `jwt_tool` in-sandbox.

## Pro Tips

1. Capture the full redirect chain including intermediates — mix-up and binding gaps live in the middle hops.
2. Compare authorize-step vs token-step parameter binding (`redirect_uri`, `client_id`, PKCE) — they are validated separately and drift independently.
3. Test web and mobile clients of the same app — validation rules differ.
4. Check logout/revocation: tokens often survive "logout".
5. Chain redirect weaknesses with an open redirect or XSS on the legitimate redirect_uri to exfiltrate codes.
