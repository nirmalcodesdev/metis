---
name: cors_misconfiguration
description: One-request CORS discriminator across closed, noisy-but-safe, and credentialed origin-trust policies, plus browser-side impact proof
class: cors_misconfiguration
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

## When this applies

- Any authenticated JSON endpoint (`/api/me`, `/api/v1/token`, `/graphql`, billing/profile/export routes) read by a browser using ambient credentials (cookies, client certs, IP allowlists).
- Responses containing per-user or per-tenant secrets: API keys, tokens, PII, internal IDs.
- Endpoints where you can control the `Origin` request header and observe `Access-Control-*` response headers.
- Apps that assemble CORS policy dynamically: reflection, subdomain wildcards, or regex matching on origin.
- Sibling subdomains that host user-controlled content (communities, file hosts, CMS instances) — any `*.target.com` trust makes those attacker-reachable origins.

## Mature-program reality

Hardened programs have killed the classic bug: `Origin: https://evil.example` echoed with `Access-Control-Allow-Credentials: true` on `/api/me`. Scanners found that years ago. What still exists in 2024-2026 programs:

- **Subdomain-scoped trust** (`*.target.com`, `api.*.target.com`) with `ACAC: true` — safe-looking until one sibling subdomain hosts attacker HTML (forum avatars, file previews, marketing CMS, takeover-able CNAME).
- **Null-origin trust** (`Origin: null` reflected with credentials) — configured for sandboxed-iframe embeds (payments, OAuth popups) and forgotten.
- **Prefix/suffix and unanchored-regex matching** — validators that "start with target.com" or use unescaped dots; survives because it looks deliberate in code review.
- **`Vary: Origin` omissions** on cacheable reflected responses — a cache/header-normalization differential rather than a direct read.
- The rest of reported CORS is **noise**: `ACAO: *` on public endpoints, reflection without `ACAC`, or reflection on responses that carry no sensitive data. These are informative at best and should be closed fast — see the discriminator below.

## Fingerprint first

One authenticated request decides everything. Replay a captured sensitive request (`repeat_request`) with `Origin: https://evil-metis.example` — nothing else changed — and read three headers:

| Observed response | Classification | Action |
|---|---|---|
| No ACAO | **Closed** | Stop. Record coverage, move on. |
| `ACAO: https://evil-metis.example`, no `ACAC` | **Noisy but safe** | Browser blocks the read (no credentials mode allowed). Only reportable if the response is readable via `credentials: 'omit'` AND contains data an anonymous origin shouldn't have — usually it isn't. |
| `ACAO: *` on an authenticated, credentialed endpoint | **Broken but likely inert** | Browsers reject `*` with credentials. Check if the endpoint works token-in-header instead of cookie — then any origin can read it only if the token leaks elsewhere; usually informative. |
| `ACAO: https://evil-metis.example` + `ACAC: true` | **Exploitable (classic)** | Proceed to verification. |
| `ACAO: null` + `ACAC: true` | **Exploitable (null)** | Sandbox-iframe exploit path. |
| `ACAO: https://target.com` only, but `Origin: https://evil-target.com` or `https://target.com.evil-metis.example` also reflects | **Exploitable (regex)** | Prefix/suffix/dot-bypass path. |

Second fingerprint: send `Origin: https://app.target.com.attacker-own.example` and `Origin: https://attacker-target.com` in the same pass — hits here cost nothing and immediately confirm regex weakness. Check `Vary: Origin` on every response where ACAO varies.

## Test ladder

Ordered by cost. Stop at the first decisive negative.

1. **Arbitrary-origin reflection probe** — `Origin: https://evil-metis.example` on your 2-3 most sensitive endpoints (via `repeat_request` with only the header changed).
   Oracle: ACAO echoes the origin. ACAC present?
   Proves: reflection at minimum. With ACAC: candidate exploitable. Without ACAC: dead unless token-in-header auth.
2. **Null-origin probe** — `Origin: null` (literal, lowercase) on the same endpoints.
   Oracle: ACAO `null` with ACAC true.
   Proves: sandboxed-iframe exfiltration: `<iframe sandbox="allow-scripts allow-forms" srcdoc="<script>fetch('https://target/api/me',{credentials:'include'}).then(r=>r.text()).then(d=>parent.postMessage(d,'*'))</script>">`.
3. **Trust-boundary probes** (when a domain-scoped policy is visible):
   - Unescaped dot: `Origin: https://apitarget.com` or `https://apiXtarget.com` against `api\.target\.com` regexes.
   - Suffix: `https://api.target.com.evil-metis.example` (unanchored `$`).
   - Prefix: `https://api.target.com.evil-metis.example` vs `https://evil.com/api.target.com` (unanchored `^`).
   Oracle: any of these reflected with ACAC true.
   Proves: full attacker-controlled-origin read without needing a sibling host.
4. **Sibling-subdomain reachability** (when policy is `*.target.com`): enumerate sibling hosts, look for user-controlled HTML (CMS, file share, forum, dev panels) and takeover candidates. Any XSS or HTML injection there becomes an origin inside the trust set.
   Oracle: attacker content served from `*.target.com` origin.
   Proves: CORS trust + sibling origin = credentialed read, without touching the API itself.
5. **Browser-side reality check** — run the actual cross-origin `fetch('https://target/api/me',{credentials:'include'})` from an attacker-controlled page in the sandbox browser and observe whether the response body is readable in JS.
   Oracle: body accessible from `window` context, not just headers present.
   Proves: end-to-end exfiltration; this is where SameSite rules kill half the paper findings.
6. **SameSite interaction** — inspect the session cookie attributes from `Set-Cookie`.
   Oracle: `SameSite=None; Secure` → cookies ride cross-site fetches from any origin. `SameSite=Lax`/unset → withheld on cross-site fetch, **unless** the trusted origin is a sibling subdomain (same eTLD+1 = same-site, Lax cookies are sent). Chrome's Lax+POST 2-minute grace window exists for top-level POST navigations only — not fetch, do not count on it.
   Proves: which origins can actually trigger credentialed reads today.

Stop rules: no ACAO on any sensitive endpoint after fingerprinting across the endpoint set → closed; `ACAO` present but never with ACAC and never domain-scoped → noisy-but-safe, close as informative; reflection only on responses with no user-specific body → informative.

## Verification discipline

- **Baseline/control pair**: same request with `Origin: https://evil-metis.example` and with `Origin: https://attacker-expected.example` (the app's own domain). Reflection of yours and not a random control domain proves dynamic matching, not a static header. Also replay with the `Origin` header removed — some stacks return ACAO unconditionally, which is a different (usually weaker) bug.
- **Body sensitivity**: the response must contain user-specific data when sent with ambient credentials. A credentialed CORS read of `{}` or a public config blob is not a finding.
- **Credential carriage**: verify cookies are actually attached. Confirm `SameSite=None; Secure` (or same-site sibling origin) before claiming exfiltration from an arbitrary origin — this is the #1 false positive on modern Chrome.
- **Pre-flight honesty**: if the endpoint requires `Authorization: Bearer` headers, the exploit needs the attacker to know the token; CORS alone then only grants *reading* a response the attacker's own request produced. Cookie-ambient endpoints are the real target.
- **Cache differential**: if ACAO reflects without `Vary: Origin` on a cacheable path, prove a poisoned cache entry serves attacker-origin ACAO to a victim using `repeat_request` with identical URLs and different Origins; header presence alone is not impact.
- `evaluate_differential_access` across two registered principals: response must differ per user, proving ambient-auth dependence.

## Evidence to file

- Baseline exchange (no Origin header) vs probe exchanges (`Origin: null`, `Origin: https://evil-metis.example`, boundary probes) — all `http_exchange_ids`.
- Full header set: `ACAO`, `ACAC`, `Vary`, `Access-Control-Allow-Headers/Methods`.
- Screenshot/JS proof from the sandbox browser showing cross-origin JS reading the response body, including the cookie attributes that made it possible.
- If chained: the sibling-subdomain primitive ID (`record_primitive`) that puts attacker HTML inside the trust set.
- One-paragraph impact statement naming the exact fields exposed (tokens, PII) and who loses them.

## Dead ends

- `ACAO: *` on public, unauthenticated endpoints — standard config, not a bug.
- Reflection without `ACAC: true` on cookie-authenticated endpoints — the browser will not send credentials, the read fails, report gets closed.
- `ACAO: *` + `ACAC: true` combination claims — browsers reject it; the exploit does not exist (though it signals intent worth one null/regex probe).
- Origin echo in response *body* or non-`Access-Control-*` headers — no browser effect.
- `Origin: null` reflection on endpoints requiring CSRF-token headers — the sandboxed iframe can fetch, but with `credentials:'include'` cross-site the session cookie still must be `SameSite=None`; check before celebrating.
- document.domain / `document.domain` relaxation tricks for cross-origin reads — deprecated and removed in modern Chrome; dead.
- Spending requests fuzzing ACAO on marketing/static endpoints — no credentials, no secrets, no finding.

## Chain opportunities

- `cors_trust` primitive (`record_primitive(primitive_type="cors_trust", value="*.target.com with ACAC", source_surface="GET /api/v1/me", ...)`) + sibling-subdomain XSS/HTML-injection → credentialed PII/token exfiltration as one chain via `synthesize_attack_chains`.
- `null_origin_reflection` + any OAuth flow that uses sandboxed iframes → token interception.
- Unanchored regex reflection → direct read, no chain needed; still record as its own primitive since it survives sibling-host fixes.
- Missing `Vary: Origin` on a cached credentialed response → cache-delivered ACAO poisoning; chains into persistent cross-origin read against all users.
