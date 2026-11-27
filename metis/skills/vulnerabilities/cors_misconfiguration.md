---
name: cors_misconfiguration
description: Cross-Origin Resource Sharing (CORS) trust-boundary evaluation, credentialed origin reflection, and cross-origin data exposure verification
class: cors_misconfiguration
recipe: cors_misconfiguration
tier: conditional
display_name: CORS Misconfiguration (Origin Reflection, Credential Exfiltration)
cwe:
- 942
keywords:
- cors
- origin reflection
- allow-origin
- cross origin
triggers:
- cors
- access-control-allow-origin
- cross origin
- origin header
- cors policy
closure: ACAO/ACAC behavior enumerated across attacker origins with no credential-bearing reflection, or exfiltration is proven
---
# CORS Misconfiguration

Cross-Origin Resource Sharing (CORS) vulnerabilities occur when an application dynamically reflects or overly broadens `Access-Control-Allow-Origin` (ACAO) on authenticated or sensitive endpoints — particularly alongside `Access-Control-Allow-Credentials: true` — allowing an untrusted origin to read confidential responses across origin boundaries.

## Attack Surface & High-Value Targets

Focus on endpoints that return sensitive user or tenant data using ambient credentials (cookies, client certificates, or cached session state):
- User profile, API key, or session token endpoints (`/api/me`, `/api/v1/token`, `/graphql`)
- Account settings, billing, and export routes
- Internal SSO/OAuth metadata or token exchange endpoints

> **Critical Calibration**: `Access-Control-Allow-Origin: *` **without** `Access-Control-Allow-Credentials: true` on public, unauthenticated resources is standard behavior and not a vulnerability unless the endpoint resides on an internal network reachable via browser pivot. Moreover, browsers reject `ACAO: *` combined with `ACAC: true`. A high-impact finding requires **concrete origin reflection or trust-list bypass** on a sensitive resource.

## Systematic Verification Matrix

Use `repeat_request` on captured authenticated requests in Caido, injecting `Origin` headers to test how the server's origin validator parses trust boundaries:

1. **Arbitrary Origin Reflection**:
   - `Origin: https://attacker.example`
   - Check if `diff_from_baseline` shows `Access-Control-Allow-Origin: https://attacker.example` and `Access-Control-Allow-Credentials: true`.
2. **Prefix / Suffix Regex Bypass**:
   - `Origin: https://<target-domain>.attacker.example` (missing anchored `$` in regex)
   - `Origin: https://evil<target-domain>` (missing anchored `^` or dot boundary)
   - `Origin: https://sub.<target-domain>` (unescaped `.` matching any character, e.g. `https://subXtarget.com`)
3. **Null Origin Trust (`Origin: null`)**:
   - `Origin: null`
   - Sandboxed `iframe` elements emit `Origin: null`. When `ACAO: null` and `ACAC: true` are configured, any third-party website can exfiltrate sensitive data via a sandboxed iframe without needing origin trust:
     ```html
     <iframe sandbox="allow-scripts allow-forms" srcdoc="
       <script>
         fetch('https://target.com/api/user/keys', {credentials: 'include'})
           .then(r => r.text())
           .then(data => parent.postMessage(data, '*'));
       </script>
     "></iframe>
     ```
4. **Subdomain Trust + Chain Primitives**:
   - If the server permits `Origin: https://*.target.com`, check `list_primitives` for any `xss`, `open_redirect`, or `subdomain_takeover` on a sibling subdomain (e.g. `community.target.com`).
   - Record the CORS reflection via `record_primitive(primitive_type="cors_reflection", value="api.target.com", source_surface="GET /api/me", description="CORS allows *.target.com")`.
   - Call `synthesize_attack_chains()` to generate an exploit chain combining sibling XSS with credentialed CORS data exfiltration.
5. **Pre-flight & Cache Poisoning Interaction**:
   - Inspect whether `Vary: Origin` is present. If `ACAO` reflects the `Origin` header without `Vary: Origin` on a cacheable response, test whether a cached response can cause cross-origin denial of service or cache poisoning.

## Browser Security Context & SameSite Cookie Constraints

Modern browsers (Chrome, Firefox, Safari) enforce strict cookie policies on cross-origin JavaScript `fetch`:
- **SameSite=Lax (Default)**: Cookies with `SameSite=Lax` (or without an explicit `SameSite` attribute in modern browsers) are **withheld** on cross-site asynchronous `fetch()` calls, even when `credentials: 'include'` is specified.
- **SameSite=None; Secure**: Ambient credentials are only transmitted on cross-site fetches if explicitly configured with `SameSite=None; Secure`.
- **Subdomain Context**: If the CORS policy trusts `*.target.com`, cross-subdomain requests (`app.target.com` -> `api.target.com`) are considered **same-site** (same eTLD+1), meaning `SameSite=Lax` cookies ARE sent by the browser. This makes sibling subdomain trust bypasses exceptionally impactful on modern web applications.

## Autonomous Metis Tool Orchestration for CORS

- **Browser Execution Verification**: If `ACAO` reflection with `ACAC: true` is detected, test the cross-origin fetch in `agent-browser`:
  ```javascript
  fetch("https://target.com/api/me", {credentials: "include"})
    .then(r => r.json())
    .then(data => { window.__cors_stolen = JSON.stringify(data); });
  ```
  Verify whether `SameSite=Lax` or `SameSite=Strict` cookies prevent cross-origin transmission from an arbitrary external domain.
- **Attack Chain Synthesis**: When the server only allows trusted subdomains (`*.target.com`):
  - Call `list_primitives()` to inspect whether an `xss_sink` or `subdomain_takeover` primitive was discovered on any sibling host (`blog.target.com`).
  - Use `synthesize_attack_chains()` to chain the sibling vulnerability with the CORS endpoint to achieve full credentialed data theft.

## Evidence & Reporting Bar

- Capture both the baseline request and the `Origin`-modified replay in Caido (`http_exchange_ids`).
- Verify that the response body actually contains sensitive, user-specific data when requested with ambient credentials (or explain why the authentication mechanism is browser-ambient such as `SameSite=None` cookies).
- State the exact `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials` headers returned and verify whether `SameSite` cookie restrictions affect cross-origin delivery.
