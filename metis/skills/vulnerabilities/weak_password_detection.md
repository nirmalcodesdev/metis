---
name: weak-password-detection
description: Credential-stuffing surface and lockout-gap testing on program-owned auth; reframed away from brute force with an honest evidence bar for reporting
class: weak_password_detection
tier: conditional
display_name: Weak Passwords & Credential Defenses (Policy, Lockout, Enumeration)
cwe:
- 521
keywords:
- weak password
- default credential
- password policy
- credential stuffing
- brute force
triggers:
- login
- sign in
- password
- authentication form
- registration
- signup
closure: password policy, lockout and throttling, and enumeration responses meet the target's stated baseline across auth flows, or the gap is proven impactful
aliases:
- passwords
- credentials
---
# Weak Passwords / Credential-Stuffing Surface

## When this applies

- The program **owns its auth** (first-party login, self-hosted IdP) rather than delegating to a major SSO — behind an IdP the password policy, lockout, and breach-screening are the IdP's, and findings are closed as informational.
- Login endpoints reachable by an attacker: web form, `/api/login`, `/oauth/token` (`grant_type=password`), GraphQL login mutations, mobile-only API variants that bypass web-tier defenses.
- Self-registration with a policy you can probe (register `Password1!`-class passwords), password change/reset flows that enforce (or skip) the same policy.
- Rate-limit/lockout state you can measure: attempt counters, CAPTCHA triggers, 429s, lock duration, per-IP vs per-account scoping.
- Programs whose policy explicitly names password-stuffing/lockout testing as in-scope or out-of-scope — read the policy first; it decides this whole skill's budget.

## Mature-program reality

"Brute force" on a mature program is a dead class: WAF rate limits, account lockouts, CAPTCHA, and the fact that every researcher tried `admin/admin` mean generic attempts yield nothing and get closed as informational. Where the class still has value in 2024-2026:

- **Endpoint differentials**: the mobile API, the legacy `/v1/login`, the GraphQL mutation, or an SSO-adjacent token endpoint lacking the rate limiting the main form has — one unprotected door on the same account store.
- **Lockout-state gaps**: counters keyed per-IP only (bypassed from the sandbox's rotating egress), counters updated asynchronously without row locks (race window), lockout on a *different* flow than login, or lockout the attacker can weaponize against *other users* (lock anyone by submitting their email).
- **Policy-implementation gaps**: registration accepts breached passwords despite a stated policy; password *change* endpoint skips the checks registration enforces; max-length truncation (bcrypt 72-byte cut) weakening long passphrases.
- **Provable stuffing success**: the program states it screens against breached passwords (HIBP-style) but demonstrably accepts a known-breached password on a test account you own — that turns "no breach screening" from policy nagging into a reproducible control failure.
- What gets closed every time: weak policy complaints alone, username enumeration alone (often out-of-scope), "no lockout" without demonstrated guessing capability or user harm, and credential-stuffing *traffic* against accounts the tester doesn't own.

## Fingerprint first

Three cheap observations decide whether any budget goes here:

1. **Who owns auth?** Check the login flow for SSO delegation (redirect to a known IdP, SAML/OIDC dance). Oracle: redirects to `login.microsoftonline.com`/`okta`/Auth0-hosted pages → password policy is the IdP's; program findings here are informational. First-party form → continue.
2. **Defense model, in one burst-free probe**: send 4-5 failed logins on **your own test account** with increasing delays. Oracle: hard lockout (423/429 + duration), soft lockout, CAPTCHA after N, per-IP throttle, or nothing. Also observe whether the counter is per-account, per-IP, or per-session (rotate session but not IP, then IP but not session — one probe each).
3. **Policy surface**: register (or change password on) your test account with a policy-violating but breached password (`Summer2024!`, `Password1!`). Oracle: accepted → implementation gap, worth a controlled stuffing test; rejected → stated policy enforced at all entry points.

## Test ladder

Ordered by cost. **Never test credentials against accounts you don't own** — stuffing other users is out of scope for every serious program.

1. **Endpoint inventory differential**: enumerate every login-shaped endpoint (`discover_api_surface`, plus mobile API paths from the app, `/oauth/token`, GraphQL `login` mutations). Replay your failed-login probe (4 attempts, own account) against each.
   Oracle: one endpoint lacks the throttle/CAPTCHA/lockout the primary form shows.
   Proves: an unprotected door — the precondition for any stuffing claim; without it, the class is closed.
2. **Lockout counter race window** (only if a lockout exists): prepare 15-20 failed-attempt requests on your own account, dispatch with `send_race_burst(request_ids=[...], synchronize_last_byte=True)`.
   Oracle: >N failed attempts accepted before lockout commits; verify by continuing to submit after the "lock".
   Proves: lockout bypass by counter race. Decisive only if the window is reproducible across bursts; a single over-count is a false positive.
3. **Counter scoping bypass**: same probe from a second session/IP (sandbox egress rotation) while the first IP is throttled.
   Oracle: guessing budget resets per IP while the account-level counter never fires.
   Proves: IP-only throttling → unlimited guessing with infrastructure rotation. This is the most common surviving gap.
4. **Lockout-weaponization check** (the user-DoS angle): submit N failed attempts against a **program-sanctioned test account** (or ask the program to designate one — never a real user's email) and observe lock behavior.
   Oracle: account locks for minutes/hours from unauthenticated requests.
   Proves: unauthenticated denial-of-login against arbitrary users — the second reportable shape of this class (DoS on the user, not ATO).
5. **Breached-password screening proof** (only if the program claims screening): on your test account, set a password from a public breach corpus, then attempt the documented "known-compromised" login flow. `verify_canary_or_math` nothing here — the proof is the accepted login itself, captured.
   Oracle: login succeeds with a breached password despite stated screening.
   Proves: control failure vs stated baseline — reportable as policy-implementation gap, still usually low severity unless combined with no rate limit.
6. **Controlled stuffing simulation** (only after rung 1-3 prove an unprotected door): limit to your own test accounts (register 2-3 with breached passwords), replay those pairs through the unprotected endpoint.
   Oracle: ATO-equivalent success on accounts **you own**, session established.
   Proves: the stuffing chain end-to-end with zero third-party impact — the evidence bar triage will actually accept.
7. **Policy truncation/edge checks**: max-length cutoff behavior (submit a 100-char passphrase, then login with the bcrypt-72-byte prefix), Unicode normalization (passwd vs password), trailing-whitespace handling. Oracle: alternate forms of the same password authenticate. Proves: storage/normalization weakness — pairs with the enumeration/ATO skill surface.

Stop rules: SSO-owned auth AND no first-party endpoints → close, record coverage; all doors share rate limiting + lockout with per-account counters → class closed honestly, do not report "no findings"; no unprotected door and no lockout-weaponization → the policy complaints alone are informational — do not file.

## Verification discipline

- **Baseline control**: every defense claim ("rate limit exists") needs the negative control — the same request volume against your own account on the primary endpoint showing the defense, vs the unprotected endpoint showing its absence. Single-endpoint observations get closed.
- **Own-account rule**: every credential used must be for an account the program sanctioned for you (register it, or the program issued it). ATO of any other account is out of scope, full stop — even "to prove impact".
- **Reproducibility**: race windows must reproduce ≥2 times with the same burst shape (`send_race_burst` params recorded); async-counter artifacts show up once and then settle.
- **Distinguish throttle from lockout**: 429-with-retry-after (IP throttle, rotates away) vs account-state lock (persists) — severity and remediation differ, and conflating them is the classic false positive here.
- **Honeypot awareness**: some programs run honeytoken accounts; a "successful" login on an account you didn't create should be treated as possible honeypot until the program confirms scope.
- **Impact honesty**: "weak password policy" claims without (a) proven ATO on a test account, or (b) lockout bypass enabling guessing at scale or user DoS, are informational by program policy everywhere. Check the policy before `create_vulnerability_report`.

## Evidence to file

- Endpoint table: primary login (defended, with the defense evidence) vs unprotected endpoint (un defended, exchange IDs) — the differential is the finding.
- `http_exchange_ids` for the full sequence: failed attempts → burst (`send_race_burst` task ID) → continued successes past the nominal lock → successful login on your test account (session token captured).
- The test account provenance (registered by you, or program-issued) stated explicitly in the report.
- Breached-password evidence: the password class, its breach-corpus source, and the accepted-login exchange.
- `record_primitive(primitive_type="lockout_bypass", value="per-IP counter only", source_surface="/api/v1/login", description="Unlimited guessing on program-owned test account; ATO proven")` — plus `register_principal` for the compromised test session so chains (`synthesize_attack_chains`) can show what an attacker reaches post-ATO.
- If weaponized lockout: video or exchange sequence showing unauthenticated lock of the sanctioned account, with lock duration.

## Dead ends

- Spraying breached credential lists against arbitrary user accounts — out of scope everywhere, causes lockouts for real users, and risks program ban. Your own accounts only.
- `rockyou.txt`-scale brute force on a defended endpoint — the throttle makes it mathematically pointless; the 2019 scanner already proved the defense works.
- Default-credential probes against modern SaaS apps (`admin/admin` on the main domain) — dead; only plausibly live on forgotten admin panels/staging, which the subdomain-takeover/recon skills own.
- Username enumeration as the headline finding — programs close it as informational in most policies; use it only as an enabler for a stuffing chain that has its own proof.
- Policy-compliance essays (NIST 800-63B-4 gaps without demonstration) — the standard is the baseline, but a report needs a demonstrated control failure, not a standards comparison.
- Mobile-API "weaknesses" that are actually the same backend with the same limits — fingerprint the actual defense per endpoint before claiming a differential.
- NSE service brute (`ssh-brute`, `mysql-brute`, etc.) against production hosts in a web-bounty program — almost always out of scope and hostile-looking; check scope before any non-HTTP authentication attempt.

## Chain opportunities

- `lockout_bypass` + unprotected endpoint → sustained credential-guessing capability; when paired with the program's user model (email format derivable), chain hypothesis: scaled stuffing → mass ATO risk assessment (framed as risk, demonstrated only on test accounts).
- Proven ATO on a test account (`register_principal`) → feed into the post-auth skills (privilege escalation, tenant access) to demonstrate what stuffing actually costs — this is what turns "no rate limit" into a paid report.
- Weaponized lockout (`user_dos` primitive) → pairs with any endpoint that locks state server-side; chains into the denial-of-service policy discussion programs actually respond to.
- Breached-password acceptance + password-reset flow → reset-path policy bypass chain (does reset enforce the same screening?).
- Over-exposed password hash (from the mass-assignment/over-exposure surface) + weak storage (`bcrypt` cost 4, unsalted MD5) → offline-cracking risk — the only route where "weak passwords" becomes hardware-accelerated; hash evidence required.
