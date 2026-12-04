---
name: authentication_jwt
description: JWT and token-mechanism testing — algorithm pinning, key-source abuse, claim trust, audience confusion and revocation
class: authentication_jwt
tier: conditional
display_name: JWT & Token Mechanism Flaws (alg:none, kid Confusion, Weak HMAC)
cwe:
- 347
keywords:
- jwt
- json web token
- jws
- jwe
- alg none
- kid
- token signing
- jwk
triggers:
- jwt
- json web token
- bearer token
- id token
- access token
- kid header
- jwks
closure: token verification rejects alg-none, kid-traversal, and weak-HMAC variants with audience and expiry enforced on every accepting endpoint
---
# JWT & Token Mechanism Flaws

## When this applies

- A bearer token with `eyJ` prefix and three dot-separated segments, in `Authorization`, a cookie, or a URL.
- Header parameters `kid`, `jku`, `jwk`, `x5u`, `x5c`, or a `typ`/`cty` you did not expect.
- The same token accepted by more than one service (audience boundary).
- Partial/pre-auth tokens issued after the password step but before MFA (`mfa:false`, `amr:["pwd"]`).
- OAuth/OIDC ID tokens, access tokens, refresh tokens; SAML assertions alongside them.
- Legacy JVM services (Psychic Signatures), Node `jsonwebtoken`, Python `PyJWT`, `jose`, `jsonwebtoken`-style forks.

## Mature-program reality

- `alg:none` and RS→HS are rejected by default in current libraries (RFC 8725 §3.1-3.2). A rejection is a **fingerprint**: the verifier pins an algorithm. Stop treating it as a dead end and move to key source and claim trust.
- What still breaks in 2024-2026: `jku`/`jwk`/`x5u` with a weak or prefix-based allowlist; `kid` used as a filename or in a SQL query; audience not checked (a token minted for service A is accepted by B); `exp`/`nbf` not enforced; the app re-reads `role` from the database but trusts `tenant`/`sub` from the token; refresh rotation missing; pre-auth tokens accepted downstream.
- Real advisories worth knowing: the CVE-2015-9235 lineage (alg confusion) is fixed in maintained libraries; CVE-2022-21449 "Psychic Signatures" (Java 15-18 ECDSA accepts `r=0,s=0`) still bites unpatched JVM services and yields full forgery; CVE-2024-28176 (`jose`) is resource exhaustion, not forgery, but confirms the parser is reachable.
- The highest-yield modern question is not "can I forge a signature" but "**which claim does the app trust, and is the token the only identity source**".

## Fingerprint first

- Decode header and payload without verification. Record `alg`, `kid`, `jku`, `aud`, `iss`, `exp`, `sub`, `role`, `tenant`, `mfa`/`amr`.
- Flip one byte of the signature and resend. If accepted, the verifier does not check signatures at all (a `decode()`-instead-of-`verify()` bug) — stop and report.
- Change `alg` while keeping the signature. `invalid algorithm` vs `invalid signature` tells you whether the library pins the alg before or after key selection.
- Fetch `/.well-known/jwks.json` and `/.well-known/openid-configuration`. The key set and the advertised `issuer`/`audience` define the trust boundary you are testing.

### Header-parameter decision table

| Parameter | Server behaviour | Probe | Proves |
| :--- | :--- | :--- | :--- |
| `alg` | selects verifier | `none`, `HS256` over an RS key, case variants | algorithm not pinned |
| `kid` | selects a key | `../../dev/null`, SQL payload | key resolved by path/query |
| `jku` | fetches a key set | your callback URL, allowlist-bypass shapes | remote key trusted |
| `jwk` | embedded key | your public key + matching private | header key preferred over keyring |
| `x5u`/`x5c` | certificate chain | self-signed chain you control | chain not validated to a trust store |
| `cty`/`typ` | content type | `text/xml`, `application/x-java-serialized-object` | parser confusion after signature bypass |

Only the parameter that changes the server's decision is worth a report. A header the server ignores is noise.

## Test ladder

Ordered by cost and decisiveness.

1. **Signature-not-verified (cheapest, decisive).** Flip a signature byte; change `sub`/`role`. Oracle: `200`. Proves `decode()` misuse or a verifier that ignores signatures. This single probe outranks every header attack.
2. **Claim-trust ladder (four requests).** With a valid token you own, change one claim at a time: `role`/`is_admin`; `tenant`/`org`; `sub`/`user_id`; `aud`; `exp`. Oracle: behaviour follows the claim. Record which claim is load-bearing — that fact decides whether header attacks deserve the remaining budget.
3. **Audience confusion.** Present service A's token to service B. Remove `aud`; set `aud` to B; set `aud` to an array containing B. RFC 8725 §3.9 requires rejection of an absent or foreign audience. Oracle: B returns A's data.
4. **`kid` as filename or SQL.** `"kid":"../../../../dev/null"` with HS256 signed using `""`; `"kid":"key1' UNION SELECT 'x'--"` signed with `x`. Only works where `kid` resolves to a path or a query, not a JWKS map — one probe each.
5. **`jku` / `jwk` / `x5u` key injection.** Host a JWKS at your callback (`configure_callback_endpoint`), point `jku` at it, sign with your private key. Allowlist-bypass shapes, ranked: `https://trusted.com@attacker`, `https://attacker#@trusted.com`, `https://trusted.com.attacker`, a redirect on the trusted host, DNS rebinding. Oracle: the server fetches your JWKS (`check_callback_hits`) and accepts the token.
6. **Embedded `jwk` / `x5c`.** Put your public key in the header and sign with the private half. Works where the verifier prefers the header key over its keyring.
7. **`alg` case and encoding.** `none`/`None`/`NONE`, `HS256`→`hs256`, `RS256`→`PS256`. Cheap; the filter is often a literal string compare.
8. **Weak HMAC secret (offline).** `hashcat -m 16500 token wordlist`. One pass for placeholders (`secret`, `changeme`, `your-256-bit-secret`). Never brute-force online — it is a rate-limit ban with no result.
9. **Pre-auth / partial token.** Capture the token issued after the password but before MFA; call post-auth APIs. If `mfa:false` is ignored downstream, that is MFA bypass (see `mfa_bypass`).
10. **Refresh and revocation.** Log out and replay the access token; rotate the refresh token and replay the old one. Oracle: old token still valid = no revocation/rotation.
11. **Psychic signatures (legacy JVM).** For ES256 on unpatched Java 15-18, forge with `r=0,s=0` (CVE-2022-21449). A `200` is full forgery — report immediately.
12. **OIDC ID-token claims.** `email_verified:false` accepted as verified; `nonce` absent or not checked (replay); `at_hash` not validated (token substitution); `iss` not compared to the configured issuer. Oracle: a token from a test IdP or a replayed token logs you in.

Stop rules: if rung 2 shows the app re-reads every claim from the database and the signature verifies, the token is not the identity. Close the JWT line and test session/refresh instead.

## Verification discipline

- Four-probe differential: valid, anonymous, invalid-signature control, forged probe. If anonymous or invalid returns `200`, it is missing authentication, not forgery.
- The forged token must be accepted on an endpoint where the invalid-signature control is rejected. Otherwise you proved nothing about the signature.
- For claim-trust findings, show the same token with the claim changed **and** the database value unchanged (role still `member` in `/api/me` while the admin action succeeds).
- Do not report a decoded JWT, a `none` token that was rejected, or an `alg` error as a finding.

## Evidence to file

- Raw token (redacted), decoded header/payload, the exact mutation, and the four exchanges.
- JWKS URL and the fetched key for key injection; callback hits for `jku`.
- The load-bearing claim and the capability it produced.
- CWE-347 for signature, CWE-287 for auth bypass, CWE-306 for missing auth.

## Dead ends

- `alg:none` on a current library: rejected per RFC 8725 §3.2. One request, then move on.
- RS→HS with the public key: fixed in the CVE-2015-9235 lineage; keys are bound to one algorithm (RFC 8725 §3.1).
- `kid` traversal against a JWKS-backed verifier: `kid` is a map key, not a path. One `/dev/null` probe.
- Online HMAC brute force: rate-limit ban, no result. Offline only.
- `jku` to an arbitrary host: refused where an allowlist exists; the refusal **is** the control.
- Trusting a `role` claim the app re-reads from the database — the single most common false positive in this class.
- A JWT in `localStorage` with no XSS or CORS exfiltration path: storage location alone is not a finding. Report it only with a delivery primitive.
- `exp` in the past that is still accepted is a finding only if the endpoint is otherwise authenticated; otherwise it is missing auth.

## Chain opportunities

- Forged `sub`/`tenant` → `idor` / `account_takeover_auth`.
- Pre-auth token → `mfa_bypass`.
- `jku` SSRF → cloud metadata / `shadow_api`.
- Weak secret → offline crack → re-sign an admin token.
- Audience confusion → cross-service `idor`.
