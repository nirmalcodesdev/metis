---
name: mfa-bypass
description: MFA/2FA bypass testing — step skipping, OTP replay and race, response manipulation, prefix oracles, backup factors, recovery flows, and device trust
class: mfa_bypass
tier: conditional
display_name: MFA/2FA Bypass (OTP Flaws, Step-Skip, Response Tampering)
cwe:
- 308
keywords:
- mfa bypass
- otp
- 2fa
- totp
- multi factor
- two factor
triggers:
- mfa
- 2fa
- otp
- totp
- authenticator
- verification code
- one-time code
requires:
- live OTP via wait_for_user or check_mailbox when needed
closure: pre-MFA tokens cannot reach post-auth APIs, OTP replay and race fail, and response tampering flips nothing, or bypass is proven
---
# MFA / 2FA Bypass

## When this applies

- Login returns a partial session before the second factor: `pre_auth_token`, `mfa_pending`, `partial_session`.
- OTP/TOTP endpoints (`/mfa/verify`, `/challenge`, `otp`, `code`), SMS/email codes, backup codes.
- "Remember this device" cookies, device trust, passkeys/WebAuthn.
- Sensitive actions that should step up: password change, payee change, key rotation, email change.
- Recovery and reset flows that may complete without the factor.
- SSO where the service provider trusts `amr`/`acr` from the IdP.

### Factor-specific weak points

| Factor | Weak point to test | Probe |
| :--- | :--- | :--- |
| TOTP | reuse inside the 30s window; secret exposed in `/api/me` | replay same code; read `totp_secret` |
| SMS / email OTP | rate limit, session binding, delivery | 30 wrong codes; OTP swap across sessions |
| Push | fatigue / number matching | out of scope on most programs |
| Backup codes | entropy, reuse, exposure | reuse after use; read from config |
| Passkey / WebAuthn | `userVerification`, `origin`/`rpId`, password fallback | UV=0; foreign origin; fallback login |
| Device trust | binding to IP/UA/device id | replay cookie from new client |
| Recovery | factor not required at all | reset / email change / support |

## Mature-program reality

- Step-skip is usually fixed on the main web app: the pre-auth token is scoped and rejected by post-auth APIs. The remaining gaps are that **some** service accepts it (mobile API, GraphQL, a microservice), that the token carries `mfa:false`/`amr:["pwd"]` which a downstream trusts, or that the pre-auth response mints a full session cookie before the challenge.
- TOTP is RFC 6238; §5.2 says a code should be accepted once. Libraries that only check the 30-second window accept the same code many times — replay is still common and cheap.
- OTP race is a check-then-invalidate window across requests. Two requests prove nothing; 20-30 synchronized do.
- "MFA fatigue" push bombing is a real attack but out of scope on most programs; do not burn budget.
- Passkey/WebAuthn bugs are `userVerification` not required, `origin`/`rpId` not checked, and a password fallback that skips the factor.
- Recovery is the most reliable bypass: password reset, email change, and support flows that never see the second factor.

## Fingerprint first

- After the password step, capture the cookie/token. Call `/api/me` and one sensitive endpoint with it. If either returns data, the factor is not enforced server-side.
- Decode the pre-auth token if JWT: `mfa`, `amr`, `acr`, `scope`. A token that says `mfa:false` and is accepted downstream is the whole finding.
- Read the OTP response shape: a wrong code returning `200 {"success":false}` suggests client-side gating; `401` suggests server-side.
- Check `Set-Cookie` on the pre-auth response: a full session cookie minted before MFA is the bug.

## Test ladder

Ordered by cost and decisiveness.

1. **Step-skip with the pre-auth session (cheapest).** Password only → call `/api/me`, `/api/settings`, `/api/users`, GraphQL. Oracle: data or a state change. This is the single most decisive probe.
2. **Pre-auth token claim trust.** If JWT, set `mfa:true`, `amr:["otp"]`, `acr:"urn:mace:incommon:iap:silver"` and present to downstream services. Oracle: a service trusts the claim and skips the challenge.
3. **Response manipulation.** Wrong code → flip `success:false`→`true`, `mfa:false`→`true`, `401`→`200` body. If the SPA unlocks and the API accepts the session, validation is client-side.
4. **OTP replay.** Use a code, log out, log in, submit the same code. Oracle: accepted. Also replay within one session across two sensitive actions — a code consumed for login should not authorize a payment.
5. **OTP not bound to session/user.** Obtain a code for your account and submit it in the victim's pre-auth session. Oracle: the victim's session completes. This "OTP swap" is under-tested and high impact.
6. **Race on consumption.** `send_race_burst` 20-30 synchronized submissions of one valid code. Oracle: more than one success. Two requests are a false negative.
7. **Prefix oracle.** If the response distinguishes a correct first digit, walk it; ~10×N guesses. Use `verify_boolean_differential` with a known-good vs known-bad prefix to normalize dynamic tokens.
8. **Rate limit / lockout absence.** 20-30 wrong codes. If there is no `429`, CAPTCHA, or lockout, that is CWE-307 and a 10^6 space is brute-forceable. Stop before tripping a lockout that ends the test.
9. **Backup codes.** Numeric-only, reusable, regenerated on demand, readable from `/api/me` or a config endpoint. Oracle: a backup code works after being used, or is visible without the factor.
10. **Device trust.** Take the "remember device" cookie from your own account and present it from a new IP and user-agent. Oracle: MFA skipped → the trust is not bound to the client.
11. **Recovery downgrade.** Password reset, email change, support flow, or an OAuth login that skips MFA. Oracle: account access without the factor.
12. **Enrollment hijack.** With a stolen session, enroll your own TOTP/phone without re-entering the password. Oracle: persistent access that survives the victim's password reset.

Stop rules: if step-skip is blocked, the pre-auth token is rejected everywhere, and the OTP is single-use and rate-limited, the factor is real. Record coverage and move on. Never brute-force a rate-limited 6-digit code.

## Acquiring a code you can read

- **TOTP:** if enrollment exposed a Base32 secret or `otpauth://` URI, store it with `register_principal(..., totp_secret="...")` and call `generate_totp_code(principal_name=...)`. If `seconds_remaining <= 5`, wait for the next window rather than racing the boundary — a code that expires mid-burst looks like a failed bypass.
- **Email OTP / magic link:** `check_mailbox(principal="user_c", subject_filter="code")` and parse the newest message. Some products send the code in a template that a regex can lift; some send a link that completes the flow directly.
- **SMS / push / hardware key:** hand the live challenge to the operator in plain text and resume when they supply it. Do not guess codes against a live account — the lockout ends the engagement.
- **Race work needs a code that is valid for the whole burst:** generate immediately before the burst, confirm one normal success first, then replay the *same* code concurrently.

## Verification discipline

- The proof is a session, data, or a completed action **without** the factor. A UI skip is not a finding if the server still enforces.
- Race: show many attempts and more than one success; include the timing distribution.
- Prefix oracle: show the per-prefix responses, not just the final accepted code.
- Response manipulation: show the modified response **and** the resulting authenticated request.
- Do not report "no rate limit" alone unless the code space is small and the account is not locked; show the brute force is feasible.

## Evidence to file

- Pre-auth token, the post-auth request that succeeded, and the control (same request with a full session).
- For replay: the same code used twice, both exchanges.
- For race: burst size, successes, timing.
- For device trust: cookie value, new IP/UA, skipped challenge.
- CWE-308 (single-factor), CWE-287, CWE-307 (rate limit), CWE-362 (race), CWE-294 (replay).

## Dead ends

- Brute-forcing a 6-digit code behind a 5-attempt lockout: locks the account and ends the test.
- "MFA fatigue" push spam: out of scope on most programs and DoS-adjacent.
- Response tampering on a server-rendered app: no client state to flip.
- Assuming `SameSite`/CORS protects the MFA endpoint: irrelevant to the bypass.
- Re-testing step-skip on the web app after the mobile API already rejected it: check each service once, then close.

## Chain opportunities

- Pre-auth token → `authentication_jwt` claim trust.
- MFA reset via support → `account_takeover_auth`.
- Device-trust cookie + XSS → persistent ATO.
- OTP race → multiple sessions from one code.
- Backup codes exposed via over-exposure → `mass_assignment` / ATO.
