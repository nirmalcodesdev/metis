---
name: account_takeover
description: Account takeover (ATO) and authentication vulnerability testing covering password reset poisoning, OAuth hijacking, MFA bypass, and session tampering
class: account_takeover_auth
recipe: account_takeover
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
# Account Takeover (ATO) & Authentication Specialist Playbook

Account Takeover (ATO) encompasses vulnerabilities that allow an attacker to gain unauthorized control of a victim user's account. In Metis, the ATO Coordinator (`role="coordinator"`) and its leaf solvers (`role="solver"`) systematically evaluate authentication flows, identity lifecycles, and credential recovery mechanisms.

## Critical Operational Rules

1. **Strict Isolation to `user_c`**:
   - **MANDATORY**: All destructive authentication testing -- including password resets, account lockouts, OAuth binding manipulation, and profile modifications -- **MUST EXCLUSIVELY TARGET `user_c`** (`METIS_MAIL_USER_C_EMAIL`).
   - Never execute destructive authentication tests against `user_a` (Owner) or `user_b` (Attacker). Their active sessions and valid credentials are required across the engagement for IDOR, BOLA, and business logic testing.
2. **Consult the Authentication Specialist's Playbook**:
   - Before attempting to craft signup, login, or recovery requests, read the shared `"Authentication & Onboarding Playbook"` note created by the Authentication Specialist.
   - The playbook contains exact URL routes, required parameters, CSRF header names, session lifespans, and anti-bot handling strategies.
3. **Session Expiry Delegation**:
   - If an account's session tokens expire during testing (`stale_owner_session` or HTTP 401 across endpoints), do NOT attempt to re-invent the login mechanics.
   - Call `refresh_principal_session(principal="user_c")` (which executes `/workspace/.metis/auth_refresh.py`) or invoke the Authentication Specialist to restore the active session in `PrincipalVault`.
4. **Autonomous Mailbox Polling for Proof**:
   - When evaluating password reset poisoning or email verification token leakage, poll the victim inbox via `check_mailbox(principal="user_c", subject_filter="reset")` to verify whether poisoned links or OTPs arrived.

---

## 1. Password Reset Flaws & Poisoning

### Methodology
1. **Password Reset Surface Mapping**:
   - Identify the forgot-password endpoint (`/forgot-password`, `/auth/reset-password`, API mutations).
   - Test password reset flow with custom scripts or `repeat_request` targeting `user_c`.
2. **Host Header Poisoning**:
   - Send password reset requests with manipulated host headers:
     ```http
     POST /api/auth/forgot-password HTTP/1.1
     Host: target.com
     X-Forwarded-Host: attacker-controlled.com
     X-Forwarded-Proto: https
     Content-Type: application/json

     {"email": "<user_c_email>"}
     ```
   - Check mailbox via `check_mailbox(principal="user_c")` to see if the generated reset link points to `attacker-controlled.com`.
3. **Token Analysis & Leakage**:
   - **Referer Leakage**: Inspect if navigating to the reset page triggers external assets (images, analytics, fonts) leaking the reset token in the `Referer` header.
   - **Response Leakage**: Verify whether the password reset token or OTP code is returned in the API JSON response body.
   - **Token Predictability / Weak Entropy**: Check if reset tokens are generated using timestamp seeds or sequential IDs.
4. **Token Replay & Expiration**:
   - Test if the reset token remains valid after being used once (lack of one-time invalidation).
   - Test if the reset token expires within a reasonable timeframe (e.g., 15-30 minutes).

---

## 2. OAuth 2.0 & OIDC Takeover

### Methodology
1. **OAuth Flow Audit**:
   - Test OAuth/SSO flows with custom scripts or `repeat_request`.
2. **Subdomain Cookie Tossing for OAuth State / Session Hijacking**:
   - If an attacker controls or discovers HTML/XSS injection on any sibling subdomain (e.g. `sandbox.target.com` or `blog.target.com`), the attacker can toss cookies scoped to the root parent domain (`.target.com`):
     `Set-Cookie: oauth_state=ATTACKER_STATE; Domain=target.com; Path=/`
   - This overwrites the victim's OAuth state cookie on `target.com`. When the victim logs in via OAuth, the state validation matches the attacker's authorization code, binding the victim's account to the attacker's OAuth identity.
3. **State Parameter Integrity (OAuth CSRF)**:
   - Verify whether the authorization request includes a cryptographically random, unpredictable `state` parameter:
     `GET /oauth/authorize?client_id=...&redirect_uri=...&state=<random>`
   - Test callback completion without `state` or with an arbitrary `state` value. If accepted, an attacker can associate their victim profile with the attacker's OAuth provider.
3. **Redirect URI Manipulation**:
   - Attempt overriding `redirect_uri` with attacker domains, path traversal, or subdomains:
     - Open redirect chaining: `redirect_uri=https://target.com/redirect?url=https://attacker.com`
     - Parameter pollution: `redirect_uri=https://target.com/callback?dummy=&redirect_uri=https://attacker.com`
     - Subdomain / wildcard bypass: `redirect_uri=https://attacker.target.com/callback`
4. **Pre-Account Takeover via Unverified Email**:
   - If the application allows creating an account with `user_c`'s email without email verification, and later allows "Login with Google/GitHub" matching by email without linking confirmation, an attacker can pre-create the account to capture victim data.

---

## 3. MFA / 2FA Bypass

### Methodology
1. **MFA Flow Audit**:
   - Test MFA enforcement and step-skipping with custom scripts or `repeat_request`.
2. **Forced Browsing / Stage Skipping**:
   - Complete Step 1 (username + password). Note the intermediate session cookie or pre-MFA token.
   - Without submitting the MFA code, attempt directly accessing protected post-login endpoints (`/dashboard`, `/api/user/profile`, `/api/settings`).
3. **Rate Limiting & Brute Force on Verification Codes**:
   - Send requests testing multiple 4-digit or 6-digit OTP codes.
   - Verify whether the backend implements strict rate limiting and account/session invalidation after 3-5 failed attempts.
4. **Parameter Manipulation / Response Tampering**:
   - In responses from `/api/verify-mfa`, test modifying `{"mfa_verified": false}` to `{"mfa_verified": true}` or HTTP status code manipulation if the frontend controls session state.

---

## 4. Profile Email & Password Change IDOR

### Methodology
1. **Unprotected Email Modification**:
   - Inspect profile update endpoints (`POST /api/user/email` or `PUT /api/user/profile`).
   - Check if changing the email address requires current password verification.
   - Check if confirmation is sent to both the *old* email (`user_c`) and the *new* email. If only sent to the new email without confirmation from the old email, ATO can occur.
2. **Cross-Tenant IDOR in User Profile**:
   - Test mutating `user_id` or `uuid` in profile update requests from `user_b` to modify `user_c`'s email address or password.

---

## Reporting ATO Vulnerabilities

When filing an ATO vulnerability report via `create_vulnerability_report`:
- State the exact victim account affected (`user_c`).
- Provide reproducible steps with exact HTTP requests and Caido `http_exchange_ids`.
- Highlight concrete business impact: complete takeover of victim session, unauthorized data access, or privilege elevation.
