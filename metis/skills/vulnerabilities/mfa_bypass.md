---
name: mfa-bypass
description: MFA/2FA bypass testing — step skipping, OTP replay and race, response manipulation, prefix oracles, backup factors, recovery flows, and device trust
---

# MFA Bypass

MFA enforcement fails when the check lives in the UI instead of the server, when codes are validated weakly, or when a side door (recovery, backup, trusted device) never sees the second factor. Try workflow bypasses before brute force — they are faster and more likely to succeed.

## Attack Surface

- Login flows with a second step: OTP verify endpoints, `/mfa/verify`, `/challenge`, `totp`/`otp` parameters
- Sessions created *before* MFA completes (pre-auth cookies handed out at password check)
- Remember-device / trust cookies and their binding (IP, user-agent, device id)
- Backup codes and recovery factors: numeric codes, regeneration, exposure via `/api/me` or config endpoints
- Password reset and email-change flows: do they clear, require, or bypass MFA?
- Step-up authentication on sensitive actions (password change, payee change, key rotation)

## Autonomous Metis Tool Orchestration for MFA Bypass

In enterprise architectures, MFA bypasses occur through subtle state gaps, unvalidated pre-auth tokens, and race windows. Use Metis's automated primitives:

### 1. Multi-Step Authentication State Recording
- Record the initial credential validation step:
  ```json
  record_workflow_state(
    workflow_id="login_mfa_flow",
    step_name="password_authenticated",
    request_id=12,
    parameters={"pre_auth_token": "ey..."}
  )
  ```
- Record the second factor challenge prompt:
  ```json
  record_workflow_state(
    workflow_id="login_mfa_flow",
    step_name="mfa_challenge_prompted",
    request_id=13,
    parameters={"challenge_id": "ch_987"}
  )
  ```
- Invoke `synthesize_attack_chains()`: Metis will automatically formulate step-skip attack candidates, taking the pre-auth cookies/headers directly to sensitive endpoints (`/api/me`, `/dashboard`, `/settings`) without completing the challenge step.

### 2. Synchronized OTP Race Bursts
- When testing code consumption concurrency:
  - Generate a valid OTP (via `generate_totp_code`) or capture a test OTP.
  - Clone the verification request 20 times in Caido.
  - Call `send_race_burst(request_ids=[...], synchronize_last_byte=True)`.
  - Check whether multiple concurrent sessions or auth tokens were minted from a single one-time code.

### 3. Zonal Transmutation & Method Smuggling
If `/mfa/verify` enforces rate limits or strict schema checks on JSON:
- Use `repeat_request(request_id, modifications={"transmute_zone": "form"})` or `{"transmute_zone": "multipart"}`.
- Switch HTTP methods (`POST` $\rightarrow$ `GET` or `PUT`) to test whether the MFA verification handler is bound to a single HTTP verb while other verbs bypass the check.

### 4. Deterministic Prefix Oracle Evaluation
When testing digit-by-digit prefix oracles:
- Use `evaluate_boolean_differential(truthy_id=known_prefix_req_id, falsy_id=wrong_prefix_req_id, candidate_id=probe_req_id)`.
- Metis normalizes dynamic tokens and computes the differential similarity to confirm whether the server accepted the prefix chunk.

## Techniques

**1. Workflow / step skip.** Complete the password step only, then request
protected routes and APIs directly (`/dashboard`, `/api/me`, `/api/user`) with the
pre-MFA session. Data returning means the factor is enforced client-side only.

**2. OTP replay.** Complete MFA once, log out, log back in, and resubmit the same
code. Acceptance means codes are not invalidated after use.

**3. Response manipulation.** Submit a wrong code, intercept the response, and
flip the verdict (`"success": false → true`, or a 401 → 200 body). If the app
proceeds, validation is client-side.

**4. Brute force, throttled.** A 6-digit code is 10^6; if there is no per-attempt
rate limit, sweep with ffuf at low concurrency (5 threads — aggressive rates
draw 429s or lockouts that end the test). Watch for lockout thresholds and stop
before tripping them.

**5. Prefix oracle.** Test whether codes validate chunk-by-chunk: compare
responses for a correct vs. incorrect first digit, then walk digit-by-digit.
A prefix oracle collapses the space to ~10 × N guesses (≤ 60 for 6 digits).
Never re-authenticate mid-sweep — a fresh login regenerates the code and
throws away your progress.

**6. Race on code consumption.** Fire ~30 concurrent submissions of the same
valid code (single-packet or 20+ HTTP/2 streams if available) before the server
marks it used. More than one success among the "already used" replies confirms
the check-then-invalidate window. Two requests alone usually give a false
negative — races need volume.

**7. Backup and recovery factors.** Numeric-only backup codes (10^6–10^7 range)
without rate limits; codes that are reusable, predictable, or regenerated on
demand; backup codes readable from an authenticated endpoint chain directly
into account takeover.

**8. Device trust binding.** Steal a "remember this device" cookie (own test
account) and present it from a new IP and browser. If MFA is skipped, the trust
is not bound to the client — takeover from any location.

**9. Recovery-flow downgrade.** Password reset, email change, and support
flows that complete without the second factor. MFA that protects login but not
the account's credential reset does not protect the account.

## Legitimate MFA & Subdomain OTP Handling (When Testing Behind MFA)

When your goal is to authenticate *through* MFA (e.g. logging into a newly discovered subdomain `sub.example.com` to test post-auth vulnerabilities or setting up a baseline session for MFA bypass testing):

- **Programmatic TOTP (`generate_totp_code`)**: If a Base32 TOTP secret or `otpauth://` URI was provided or captured during 2FA enrollment on a test account, store it via `register_principal(..., totp_secret="...")` and call `generate_totp_code(principal_name="...")` at login time. If `seconds_remaining <= 5`, use `next_code` to avoid window-boundary expiration.
- **Cloud-Native Email OTP & Magic Links (`provision_cloud_inbox`, `poll_cloud_inbox`)**: On targets with open signup, call `provision_cloud_inbox(target_domain=...)` to allocate a Metis Cloud managed inbox. Submit the registration/login form, then call `poll_cloud_inbox(...)` to automatically extract the OTP code or confirmation link. NEVER fabricate or type `@security-mail.metis.ai` manually, and NEVER ask the human user for a `@security-mail.metis.ai` inbox! If `provision_cloud_inbox` is unavailable or the target blocks disposable domains, transition immediately to Gmail fallback by prompting the user for their personal/Gmail address and OTP via `wait_for_user`.
- **Phone / SMS OTP JIT Handover (`wait_for_user`)**: If the target mandates phone verification or SMS codes, use the two-step interactive prompt: (1) Prompt the user for a phone number via `wait_for_user(reason="Awaiting phone number for registration")`, (2) Fill the number and trigger the SMS, then prompt the user for the received OTP code via `wait_for_user(reason="Awaiting SMS OTP code")`.
- **Interactive CAPTCHA Handover (`wait_for_user`)**: If Cloudflare Turnstile, reCAPTCHA, or hCaptcha blocks access, provide the 1-click live browser link and pause with `wait_for_user(reason="Awaiting CAPTCHA solution from operator")`. Once the operator solves it, call `harvest_browser_telemetry_cookies` to capture fresh `cf_clearance` cookies and resume.
- **Mid-Scan JIT User Handoff**: If the target requires hardware security keys or SSO without credentials, prompt the user for a fresh session cookie and pause with `wait_for_user(reason=...)`, then persist the returned session with `register_principal(..., origin="https://sub.example.com")`. In headless (`-n`) mode, log an `open_proof_gap` hypothesis and `needs_follow_up` coverage entry.

## Chaining

- Cookie theft (XSS, session fixation) + no MFA step-up on password change = persistent takeover without ever facing the OTP challenge
- Password oracle or leak + OTP race = guess once, parallelize, skip brute force
- Information disclosure exposing backup codes + MFA satisfied on recovery = takeover without the code

## Minimum Proof

- A session token, protected-route data, or a completed sensitive action obtained **without completing the second factor** — that is the bypass
- Race claims: many concurrent attempts shown, with more than one success
- Prefix-oracle claims: the digit-walk evidence (per-prefix responses), not just a final accepted code
- Response-manipulation claims: the modified response *and* the resulting authenticated state

## False Positives

- Client-side gating where the server still enforces MFA on every sensitive operation — the UI skip is cosmetic, not a bypass
- Correctly rate-limited and lockout-protected flows (respect the lockout; stop)
- A race "failure" from too few concurrent requests — two attempts prove nothing either way; escalate volume before concluding the control holds
- MFA absent by design on a low-sensitivity flow the product does not claim to protect (state the intent question in counterevidence)

## Impact

- Full account takeover when the second factor is bypassable or side-doored
- Persistent access via unbound device trust or reusable backup codes
- Downgrade of the authentication strength the product claims to users and auditors
---

## Mandatory Interactive Collaboration Protocol for 2FA/OTP (DO NOT SILENTLY COMPLETE)

When assigned to test MFA or authentication bypass, **YOU ARE STRICTLY FORBIDDEN from saying "I don't have access to 2FA/OTP, so I mark as complete"**. 

### 1. Zero-Credential Bypasses (Execute FIRST Before Requiring Any OTP)
Before asking for an OTP code, systematically test the vulnerabilities that do NOT require a valid code:
1. **Pre-MFA Step-Skipping**:
   - Submit username and password.
   - Capture the pre-auth session cookie or token (e.g. `pre_auth_token`, `partial_session`).
   - Immediately send requests with that cookie to sensitive post-auth endpoints: `/api/me`, `/dashboard`, `/api/users`, `/settings`.
   - If data returns without 2FA, MFA is only enforced client-side!
2. **Response Manipulation**:
   - Submit a dummy code: `000000`.
   - Intercept the failure response (e.g. `{"success": false, "mfa": false}` or `401 Unauthorized`).
   - Tamper response to `{"success": true, "mfa": true}` or `200 OK`.
   - Check if the single-page application unlocks the dashboard and allows API calls.
3. **HTTP Verb / Method Tampering**:
   - If `/api/mfa/verify` is `POST`, send `GET`, `PUT`, `PATCH`, or `DELETE` with the pre-auth session.
4. **Rate-Limit / Lockout Absence**:
   - Spray 20–30 invalid 6-digit codes.
   - If the server never responds with HTTP 429, CAPTCHA, or temporary lockout, report **CWE-307: Missing Rate Limiting on MFA Verification** (brute-forceable space of 10^6).

### 2. Live User Assistance via `wait_for_user` (For Replay & Race Condition Testing)
If the zero-credential tests do not bypass MFA, you NEED a valid code to test **OTP Replay** and **OTP Concurrency Race Conditions**:
- **In Interactive Mode**:
  - Output a clear message to the user:
    *"I have tested step-skipping and response manipulation on the 2FA gateway. To test OTP replay, race conditions, and session binding, please provide the current 2FA/OTP code (or complete the MFA prompt on your device)."*
  - Call `wait_for_user(reason="Awaiting 2FA/OTP code from user for <target_url>")`.
  - **DO NOT** call `agent_finish` claiming lack of access.
- **When User Supplies the Code**:
  - **Legitimate Login**: Complete login and verify the full session token.
  - **OTP Replay**: Log out, immediately re-submit the same OTP code. If accepted, file **CWE-287 / CWE-294: Reusable One-Time Password**.
  - **OTP Race Burst**: Send 20–30 concurrent requests of the same code using `send_race_burst(..., synchronize_last_byte=True)`. If multiple sessions or auth tokens are issued, file **CWE-362 / CWE-287: Race Condition in MFA Code Invalidation**.
