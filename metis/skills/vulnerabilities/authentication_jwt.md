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

3. **Tier 3 - Autonomous Quad-Principal Self-Registration (PyPasser + 3 Mailboxes)**:

   When registration routes exist (`/register`, `/signup`, API endpoints), the Authentication Specialist

   autonomously provisions three separate accounts:

   - `user_a` (Owner / High-privilege / Tenant A): Tied to `METIS_MAIL_USER_A_EMAIL`. Dedicated to IDOR/BOLA baseline.

   - `user_b` (Attacker / Tenant B): Tied to `METIS_MAIL_USER_B_EMAIL`. Dedicated to cross-tenant attack replays.

   - `user_c` (Dedicated ATO Testbed): Tied to `METIS_MAIL_USER_C_EMAIL`. Dedicated target for ATO & destructive auth testing.

   Automate CAPTCHA bypass via `solve_captcha`, poll emails/OTPs via `check_mailbox(principal="user_a"|"user_b"|"user_c")`,

   harvest cookies and tokens by executing a custom Python script in `/workspace`, and register each principal directly via `register_principal`:

   - `register_principal(name="user_a", role="owner", cookies=..., auth_headers=..., origin=...)`

   - `register_principal(name="user_b", role="attacker", cookies=..., auth_headers=..., origin=...)`

   - `register_principal(name="user_c", role="ato_target", cookies=..., auth_headers=..., origin=...)`

   - `register_principal(name="unauth", role="anonymous", origin=...)`

   Persist `/workspace/.metis/auth_refresh.py` and file the "Authentication & Onboarding Playbook" note for downstream agents.

   - **CAPTCHA, reCAPTCHA Enterprise & IP Rotation Protocol**:

     * On encountering IP reputation blocks or rate limits (`ip_blocked: true`, `rc-doscaptcha`), invoke `manage_proxy(action="rotate")` to immediately acquire a clean residential IP and retry. If a proxy hop fails with HTTP 407 or network errors, `solve_captcha` automatically falls back to direct sandbox egress.

     * **reCAPTCHA Enterprise & Action Strings**: Modern targets often use reCAPTCHA Enterprise (`recaptcha.net/enterprise.js` or `enterprise/anchor`). In live-attach mode, `solve_captcha` automatically discovers sitekey and action from loaded chunks, mints tokens via `grecaptcha.enterprise`, and auto-attaches them to `g-recaptcha-response`. If the backend returns `bad_captcha` (action mismatch), specify the explicit action (e.g. `action="register"`, `action="signup"`) or inspect the application's auth chunks.

     * **NO ML/VISION FRAMEWORK INSTALLS**: Never attempt to install machine learning frameworks (PyTorch, torchvision, Ultralytics) or download YOLO models to classify CAPTCHA image grids. Model downloads fail on sandbox networks and waste tokens.

     * If an interactive image grid challenge cannot be solved autonomously, action discovery fails, or audio is persistently blocked, immediately fall back to Tier 4 (Interactive Browser Gateway).

4. **Tier 4 - Interactive Browser Gateway (Fallback Only)**:

   Only if autonomous signup fails, an interactive CAPTCHA image grid requires human completion, or external physical MFA (e.g. FIDO2/SMS to human phone) blocks registration,

   engage the Interactive Browser Gateway via `launch_interactive_browser_gateway(target_url=...)` and yield via `wait_for_user(reason="Encountered interactive CAPTCHA/MFA. Please complete the prompt.")`.

   Upon completion, extract the authenticated cookies and tokens, vault them via `register_principal`, and proceed.



---



## 2. JWT Vulnerability Testing Methodology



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



## 3. Session & Access Control Flaws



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



## 4. Exploitation & Chaining



1. **Authentication Bypass to Full RCE / Admin Control**:

   Forge an administrative JWT to access restricted administration endpoints, internal consoles,

   or file upload functionalities.

2. **Chaining IDOR with Auth Bypass**:

   Use an authenticated low-privilege token to access session impersonation endpoints (`/api/impersonate?user_id=1`).

3. **CORS Misconfiguration + Token Extraction**:

   Use `synthesize_attack_chains` to link an overly permissive CORS header (`Access-Control-Allow-Origin: *`

   with credentials) with private authentication endpoints to steal active tokens.



---



## 5. Verification Checklist Before Reporting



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

