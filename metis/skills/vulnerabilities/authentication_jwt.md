---
name: authentication_jwt
description: Authentication and JWT security testing covering token forgery, algorithm confusion, and session bypass
---

# Authentication & Broken Auth Specialist Playbook

Authentication vulnerabilities allow attackers to bypass login gates, forge identity tokens,
impersonate legitimate users, or escalate privileges across an application. As an autonomous
penetration testing agent, your objective is to discover, validate, and document authentication
flaws using deterministic differential proofs, while distinguishing true backend acceptance
from superficial client-side state.

## Core Rules for the Agent

1. **Client-Side Decoding is NOT Proof of Vulnerability**:
   Decoding a JWT in a web browser or JavaScript console is normal behavior. To prove a JWT or
   authentication vulnerability, you MUST prove that the **backend server** accepts an unsigned,
   tampered, or forged token to authorize access to protected resources.
2. **Execute the 4-Probe Differential Verification**:
   To mathematically certify an authentication bypass, execute and capture 4 requests via Caido
   `repeat_request`:
   - **Baseline ($R_{\text{auth}}$)**: Valid authenticated request ($\rightarrow$ 200 OK).
   - **Unauthenticated ($R_{\text{anon}}$)**: Request with no `Authorization` or cookie ($\rightarrow$ 401/403).
   - **Invalid Control ($R_{\text{invalid}}$)**: Request with a junk/corrupted signature ($\rightarrow$ 401/403).
   - **Forged Probe ($R_{\text{forged}}$)**: Request with the forged/tampered token ($\rightarrow$ 200 OK).
   If $R_{\text{anon}}$ or $R_{\text{invalid}}$ returns 200 OK, the endpoint has missing auth, not a
   token forgery flaw.
3. **Capture Exact HTTP Exchange IDs**:
   Always record the Caido `request_id` values for the baseline, controls, and successful forged
   probe to attach to `http_exchange_ids`.

---

## 1. Multi-Tier Authentication Waterfall & Origin-Scoped Sessions

When onboarding or testing across multiple subdomains (`app.target.com`, `admin.target.com`,
`auth.target.com`):

1. **Tier 1 - Origin-Scoped Vault Check**:
   Call `list_principals(origin=...)` to check if a valid session already exists for the specific
   host. If SSO cookies are present, navigate to `/login` in `agent-browser` to test silent OIDC
   delegation.
2. **Tier 2 - Stored Credentials & Dynamic TOTP**:
   If credentials exist in `list_principals()`, authenticate against the target login endpoint. If
   a TOTP 2FA code is prompted, call `generate_totp_code(principal_name=...)` to generate a live
   RFC 6238 code.
3. **Tier 3 - Autonomous Cloud Mail Self-Signup (`provision_cloud_inbox`)**:
   If no credentials exist or registration is open (`/register`, `/signup`, `/api/v1/users`),
   autonomously register two fresh accounts (`user_a`, `user_b`):
   - Call `provision_cloud_inbox()` to provision a dedicated managed test-user inbox.
   - **CRITICAL**: NEVER invent or type `@security-mail.metis.ai` manually unless `provision_cloud_inbox` returns `success: True`. NEVER ask the human user for a `@security-mail.metis.ai` inbox!
   - Fill and submit the registration form in `agent-browser`.
   - Call `poll_cloud_inbox(domain_id=..., user_id=...)` to automatically retrieve the OTP or verification link.
   - If `provision_cloud_inbox` fails (e.g. running self-hosted without Metis Cloud) or if the target rejects disposable emails, transition immediately to Gmail Fallback: prompt the operator for their personal/Gmail address and incoming OTP via `wait_for_user`.
   - Register both accounts via `register_principal(name="user_a", ...)` and `register_principal(name="user_b", ...)`.
4. **Tier 4 - Mid-Scan JIT User Handoff & Operator-as-Solver**:
   If blocked by SMS verification, CAPTCHAs, or SSO gates:
   - **Phone/SMS OTP**: Ask the user for their phone number, submit the form, then ask for the SMS OTP via `wait_for_user`.
   - **Interactive CAPTCHA (Turnstile/reCAPTCHA)**: Print the DevTools screencast link (`http://localhost:9222/devtools/...`) or prompt for cookie paste, then call `wait_for_user(reason="Awaiting CAPTCHA solution from operator")`. Upon resume, call `harvest_browser_telemetry_cookies`.
   - **Headless Mode (`-n`)**: `wait_for_user` records an `open_proof_gap` and `needs_follow_up` coverage entry so the operator can supply credentials on `metis --resume`.

### 1.1 Session Resilience, Isolated Browser Profiles & Destructive Testing Safety

Web applications frequently employ sliding inactivity timeouts (5–15 minutes) or issue memory-only session cookies that vanish upon browser closure. Furthermore, multiple subagents run in parallel across the sandbox:

1. **Dedicated Isolated Browser Profile**: The Authentication Specialist MUST maintain its own dedicated Chromium profile at `--user-data-dir=/workspace/.metis_browser_profiles/auth_specialist` and session `--session auth-specialist` (or call `get_isolated_browser_profile("auth_specialist")`). NEVER use the shared default browser session or `/workspace/.metis_browser_profile`, as logout operations or cookie clearing will kill active sessions for other concurrent agents.
2. **Protected Primary Principals**: Once `user_a` and `user_b` are registered in the Principal Vault, they are protected primary principals (`is_protected=True`). Multiple concurrent subagents (IDOR, BOLA, BFLA, business logic) rely on their active sessions. NEVER perform logout or session invalidation on `user_a` or `user_b`.
3. **Safe Logout & Session Revocation Testing (CWE-613)**: To test whether the server properly destroys session tokens upon logout:
   - Onboard an ephemeral disposable account (`disposable_auth_probe` or `user_c`) or clone a session via `clone_principal(source_name="user_a", new_name="user_a_logout_probe")`.
   - Run the logout flow inside an isolated sandbox session:
     `agent-browser --session auth-destructive --user-data-dir=/workspace/.metis_browser_profiles/auth_destructive`
   - Test whether the post-logout token still accesses protected endpoints. The primary `user_a` and `user_b` accounts remain completely unaffected and active for the rest of the scan.
4. **Session Keep-Alive Heartbeat**: Dispatch lightweight authenticated pings (`HEAD /` or `GET /api/me`) every 60–90 seconds via Caido or curl to reset sliding backend inactivity timers.
5. **Passive 401 Watchdog & Deterministic Playbook Re-Auth**:
   - During Phase 1.5 registration/login, the Auth Specialist records the HTTP login recipe via `record_login_playbook(name=..., login_url=..., method="POST", headers=..., body_template=..., csrf_header=..., token_path=..., cookie_names=[...])`.
   - When any subagent (IDOR, BOLA, SQLi) hits HTTP 401/403 or session invalidation, it calls `reauthenticate_principal(principal_name=...)`.
   - The tool serializes execution via `get_principal_reauth_lock(principal_name)`, enforces a 15-second grace window (returning fresh tokens immediately if another agent just re-authenticated), replays the login with live RFC 6238 TOTP, updates the Principal Vault, and returns fresh tokens in 1 turn with zero token-wasting browser interaction.
   - If no playbook exists or replay fails, it returns `requires_auth_agent: True` to dispatch the Auth Specialist.

---

## 2. Autonomous JWT Testing & Vulnerability Methodology

### Autonomous Execution via `test_jwt_vulnerabilities`
Instead of manually guessing signatures or writing custom HMAC scripts, always run the autonomous verification tool against any captured request carrying a JWT in `Authorization: Bearer <jwt>` or cookies (`token`, `jwt`, `session`, `access_token`):

```json
test_jwt_vulnerabilities(request_id="<caido_request_id>")
```
The tool automatically extracts the token, executes paired baseline ($R_{\text{auth}}$) and anonymous ($R_{\text{anon}}$) controls, tests the 7 attack vectors below in parallel via Caido, records `jwt_forgery_primitive` on confirmed bypass, and returns exact `http_exchange_ids` ready for report filing.

### Step 1: JWT Inspection & Anatomy
Extract JWT from `Authorization: Bearer <token>` or session cookies:
- **Header**: Base64Url-encoded JSON (`{"alg":"RS256","typ":"JWT","kid":"..."}`)
- **Payload**: Base64Url-encoded JSON (`{"sub":"123","role":"member","exp":...}`)
- **Signature**: Cryptographic signature over `Header.Payload`

Inspect the `alg` header:
- Is it asymmetric (`RS256`, `ES256`, `PS256`) or symmetric (`HS256`, `HS384`, `HS512`)?
- Does it contain optional headers: `kid`, `jku`, `x5u`, `jwk`?

### Step 2: Algorithm "None" Attack
Some vulnerable JWT libraries accept the `none` algorithm, treating the token as unsigned:

1. Decode the token header and payload.
2. Modify the header: `{"alg": "none", "typ": "JWT"}` (also test `None`, `NONE`, `noNe`).
3. Modify the payload claims to elevate privileges (e.g. `"role": "admin"`, `"is_admin": true`,
   or change `"sub"` to target user ID).
4. Reassemble the token: `Base64Url(Header) + "." + Base64Url(Payload) + "."` (keep the trailing dot
   with an empty signature).
5. Send via Caido `repeat_request` and check if access is granted.

### Step 3: RS256 to HS256 Algorithm Confusion
When a server signs tokens using RSA (RS256) but fails to enforce that incoming tokens must use
asymmetric verification:

1. Obtain the server's public key (from `/.well-known/jwks.json`, `/oauth/keys`, or public certificates).
2. Change the token header to `{"alg": "HS256", "typ": "JWT"}`.
3. Modify the payload claims as desired.
4. Sign the token using HMAC-SHA256 (`HS256`), using the server's public key string (in PEM or raw
   bytes format) as the secret HMAC key.
5. Replay the request. If the backend uses the public key for verification without checking `alg`,
   it treats the public key as the symmetric secret, verifying the forged signature!

### Step 4: Key ID (`kid`) Manipulation
The `kid` header tells the server which key to retrieve:

- **Directory Traversal**: Set `"kid": "/dev/null"` or `"kid": "../../../../../dev/null"`. If the
  library reads the key file from disk, it signs/verifies with an empty string (`""`). Sign the
  token with HS256 using an empty string key.
- **SQL Injection in `kid`**: If the `kid` is queried in a database (`SELECT key FROM keys WHERE kid = '...'`),
  inject SQL: `"kid": "key1' UNION SELECT 'my_secret_key'-- -"` and sign with `my_secret_key`.
- **Command Injection**: If `kid` is passed to a key retrieval script, test command delimiters.

### Step 5: Header Injection (`jwk` / `jku` / `x5u`)
- **Embedded JWK**: Inject an attacker-generated RSA public key directly into the header under `"jwk": {...}`.
  If the server prioritizes the embedded key over its own keyring, sign the token with your matching
  private key.
- **JKU Abuse**: Point `"jku": "https://attacker.com/jwks.json"` to an external key server. If the
  backend does not enforce a strict domain allowlist, it fetches and trusts the foreign key.

### Step 6: Zonal Transmutation & Middleware Auth Bypass
When testing protected routes where edge gateways or modern middleware enforce JWT checks on `application/json`:
- Convert the request to `application/x-www-form-urlencoded` or `multipart/form-data` using:
  ```json
  repeat_request(request_id, modifications={"transmute_zone": "multipart"})
  ```
- In many enterprise architectures, edge authentication middleware only inspects and verifies JSON requests, while legacy backend handlers process multipart or urlencoded bodies without validating the Authorization header.
- Use `replay_across_principals(request_id, principal_id)` to automatically test cross-role token swaps with synchronized session tokens and anti-CSRF nonces.

---

## 3. Autonomous Perimeter & Access Control Testing via `test_auth_bypass`

For any protected endpoint, administration panel, or sensitive API route, invoke:
```json
test_auth_bypass(request_id="<caido_request_id>")
```
This tests for Missing Authentication (CWE-306), Next.js Middleware Bypass (CVE-2025-29927), reverse proxy routing desyncs, and verb tampering in a single automated turn.

---

## 4. Modern Enterprise Authentication Flaws

### 4.1 Next.js & Edge Gateway Middleware Bypass (CVE-2025-29927)
Next.js applications prior to patched versions (`12.3.5`, `13.5.9`, `14.2.25`, `15.2.3`) rely on internal subrequest headers to track middleware routing:
- **The Vector**: Injecting `x-middleware-subrequest: 1` or `x-middleware-subrequest: 1, 1` tricks the framework routing engine into believing middleware has already executed.
- **Impact**: All authentication, session validation, and RBAC checks implemented in `middleware.ts` are completely bypassed, granting direct unauthenticated access to protected administrative dashboards and APIs.
- **Verification**: Replay the target route with `x-middleware-subrequest: 1` stripped of all cookies and tokens. If HTTP 200 is returned, file CWE-287 / CVE-2025-29927.

### 4.2 OAuth 2.0 & OIDC Implementation Flaws
1. **Flawed `redirect_uri` Validation**:
   - Test parameter pollution: `/oauth/authorize?client_id=...&redirect_uri=https://client.com&redirect_uri=https://attacker.com`
   - Test open redirect chaining: `redirect_uri=https://client.com/oauth/callback/../../redirect?to=https://attacker.com`
2. **Missing or Static `state` Parameter**:
   - If `/oauth/authorize` omits `state` or accepts arbitrary client-generated values without session binding, OAuth CSRF allows an attacker to bind their account credentials to a victim's session.
3. **Pre-Account Takeover (Unverified Email Collision)**:
   - When an application supports both native email/password signup and social OAuth (Google/GitHub/Apple):
   - If the application allows creating a local account with `victim@company.com` without email verification, or automatically merges unverified OAuth accounts with existing accounts, test logging in via OAuth to hijack or overwrite the victim's profile.

### Step 1: Missing Authentication on Sensitive Endpoints
1. Enumerate administrative, billing, or export endpoints (`/api/admin/users`, `/api/billing/invoices`).
2. Send request without any `Authorization` header or session cookies.
3. If protected data or state modification occurs without authentication, report CWE-306.

### Step 2: Session Fixation & Logout Invalidation
1. **Session Fixation**: Verify whether the session identifier/cookie changes upon logging in. If the
   pre-login cookie remains valid and authenticated post-login, the session is fixated.
2. **Missing Invalidation on Logout**: Capture session token, issue `/logout`, and replay the token.
   If the server still honors the session, report missing session revocation.

### Step 3: Password Reset Token Weaknesses
1. Request password resets for two accounts.
2. Analyze the token format: Is it timestamp-based, sequential, MD5/SHA1 of known parameters
   (`md5(email + timestamp)`), or guessable?
3. Test **Host Header Injection**: Send a password reset request with `Host: attacker.com` or
   `X-Forwarded-Host: attacker.com`. Verify whether the reset email link uses the poisoned host.

---

## 5. Exploitation & Chaining

1. **Authentication Bypass to Full RCE / Admin Control**:
   Forge an administrative JWT to access restricted administration endpoints, internal consoles,
   or file upload functionalities.
2. **Chaining IDOR with Auth Bypass**:
   Use an authenticated low-privilege token to access session impersonation endpoints (`/api/impersonate?user_id=1`).
3. **CORS Misconfiguration + Token Extraction**:
   Use `synthesize_attack_chains` to link an overly permissive CORS header (`Access-Control-Allow-Origin: *`
   with credentials) with private authentication endpoints to steal active tokens.

---

## 6. Verification Checklist Before Reporting

Before calling `create_vulnerability_report`, ensure your proof meets the highest evidentiary standard:

- [ ] **Exact Flaw Type**: Specify whether it is Algorithm Confusion, Alg:None, `kid` Injection,
      Missing Authentication, or Session Fixation.
- [ ] **4-Probe Differential Proof**: Document the baseline ($R_{\text{auth}}$), anonymous ($R_{\text{anon}}$),
      invalid control ($R_{\text{invalid}}$), and forged probe ($R_{\text{forged}}$) results.
- [ ] **HTTP Exchange IDs**: Attach Caido exchange IDs (`http_exchange_ids=[...]`).
- [ ] **Privilege Impact**: State the exact identity or permissions gained (e.g. member to admin).
- [ ] **CWE Tagging**:
  - Broken Authentication / Token Forgery: Set `cwe="CWE-287"`.
  - Missing Authentication for Critical Function: Set `cwe="CWE-306"`.
---

## 2FA & Multi-Factor Challenge Protocol

When assessing authentication gateways protected by 2FA / MFA:
1. **Never Silently Abort**: Do not terminate with "no access to 2FA/OTP".
2. **Execute Pre-Auth Probes**: Probe whether issued pre-auth JWTs carry full permissions or bypass claims (e.g. `mfa_verified: false` ignored by downstream microservices).
3. **Interactive OTP Request**: If testing live session issuance or OTP replay, use `wait_for_user(reason="Requesting 2FA/OTP code from user")` to collaborate with the tester.
