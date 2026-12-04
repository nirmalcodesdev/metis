---
name: severity-calibration
description: Qualitative rubric for what actually deserves high/critical severity, and an acceptance checklist to apply before rating a finding
---

# Severity Calibration

CVSS gives you a number once you have chosen the metrics. This skill is
about choosing them honestly — deciding what class of issue genuinely
belongs at each severity before you fill in the vector.

Calibrate severity **after** you have established reachability and run
the counterevidence pass, never before. Severity is a conclusion, not an
opening position.

## The Test That Matters

Before rating anything high or critical, ask:

> What does an attacker ACTUALLY do with this?

The answer must be a demonstrated outcome — data leaked, money moved,
an account taken, persistent code execution, admin access — not a
missing control. "An attacker could enumerate IDs" is a capability;
"an attacker read another tenant's invoices" is impact. Then ask:

> Would this be accepted as high/critical in serious audit or bug bounty
> triage, by a firm putting its reputation on the line?

If the honest answer is "only if you accept a chain of assumptions", it
is not high. Rate the weakness you proved, not the worst case you can
imagine reaching from it.

**Rate the last proven link of a chain.** A primitive (missing rate limit,
enumeration, CORS, an information leak) inherits severity only through what
you actually demonstrated next. "This leak enables account takeover" is
speculation until the takeover ran; until then the leak is rated as a leak.
Conversely, once a chain is proven end-to-end, the severity comes from the
final impact — not from the sum of the steps.

**Constraint asymmetry.** Evidence of a constraint (internal-only, admin-only,
a required precondition) downgrades severity. Absence of evidence about
exposure downgrades *confidence*, never severity. Never rate "could not
confirm internet exposure" as if it were "internal-only".

## Critical

Reserve for findings where a realistic attacker gets decisive control or
mass data access, with evidence:

- Unauthenticated remote code execution, or command/code execution
  reachable by any user on internet-exposed surface.
- Full authentication bypass, or trivially forgeable authentication
  (accepted unsigned tokens, `alg: none`, signature not verified).
- Mass extraction of other users' or other tenants' sensitive data.
- Compromise of signing keys, control-plane credentials, or credentials
  granting broad infrastructure access.
- Complete cross-tenant isolation failure in a multi-tenant system.
- Direct financial manipulation, balance exhaustion, or ledger corruption via
  concurrency / race condition (e.g., currency duplication, payment bypass).
- Tenant-level administrative account takeover via mass assignment or
  BOLA/IDOR without prior privileged access.

Factors that push a high up to critical: no authentication required,
internet reachable, zero user interaction, wormable/self-propagating,
direct financial impact, or the impact spans all tenants rather than one.
Each factor must be evidenced — "internet reachable" means you observed it
or traced the deployment, not that you assumed it.

## High

- Authenticated RCE, or RCE requiring a common non-privileged role.
- Privilege escalation crossing a real trust boundary (user → admin,
  tenant → tenant, read → write on protected objects).
- Object-level authorization failures (IDOR/BOLA) exposing or modifying
  other users' sensitive data or private resources.
- Privilege escalation via mass assignment (e.g. self-promoting role,
  tampering with permissions, bypass of verification flags).
- Concurrency / single-packet race conditions causing business logic bypass
  (e.g. coupon/gift card reuse, one-time token reuse, reward duplication).
- State machine bypass (e.g. skipping payment or 2FA verification steps,
  order workflow bypass).
- SQL injection or equivalent injection reaching real data.
- SSRF that demonstrably reaches internal services, cloud metadata, or
  credentials.
- Sensitive credential or PII exposure that an attacker can actually
  reach.

## Medium

- Stored XSS in a limited context, or reflected XSS requiring user
  interaction.
- CSRF on a meaningful state-changing action.
- Authorization gaps on lower-value objects.
- Information disclosure that materially aids a further attack.
- Findings whose high-impact version is blocked by a real constraint you
  confirmed (internal-only exposure, a required privileged role, a
  narrow precondition).
- A verified control defect whose exploitation could not be triggered in
  this environment (e.g. SSRF filter accepting metadata IPs, delivery
  dormant on a free tier) — file at medium with the untested delivery path
  named in `severity_change_conditions`.

## Low / Informational

- Missing security headers, cookie flag issues, verbose errors.
- Self-XSS, or XSS requiring the victim to paste a payload.
- Open redirect with no credential or token leakage.
- Rate-limiting and enumeration issues without a demonstrated impact.
- Defense-in-depth gaps with no reachable exploitation path.

## Usually NOT High or Critical

These are over-rated constantly. Each needs unusual, demonstrated
circumstances to exceed medium:

- Self-XSS and clickjacking on non-sensitive actions.
- Missing headers, cookie attributes, TLS configuration nits.
- Open redirect on its own.
- Theoretical memory-safety issues with no reachable attacker input.
- "Could matter if chained with several unproven assumptions."
- Anything already requiring admin, shell, or physical access — if the
  attacker already has that, the finding adds little.
- Session-management weaknesses that require the attacker to already
  hold a victim secret (a stolen cookie, an intercepted link). The
  acquisition of that secret is not free; unless the *same* finding shows
  how to obtain it, this is usually low/medium.
- Enumeration that only confirms an account, domain, or version exists.
- Login CSRF or session fixation that only places the victim into the
  attacker's session — that is not account takeover of the victim;
  prove a material consequence or rate it low.
- An exposed credential with proven liveness but unproven authority —
  liveness proves the value is real, not that it matters. Rate what the
  credential actually grants.
- Missing rate limiting or brute-force protection with no guessed
  credential and no working enumeration oracle — a hardening miss.
- Standalone CORS misconfigurations, enumeration, and timing oracles
  that enable no demonstrated takeover or mass-data chain.

## Downgrade, Don't Delete

A finding that turns out to be constrained gets a lower severity — not a
silent drop. Internal-only reachability, a required privileged role, or a
narrow precondition are all reasons to reduce severity and say so in the
report. They are not reasons to withhold the finding.

Equally: missing evidence about deployment or exposure lowers your
**confidence**, not the severity floor. Do not treat "I could not confirm
this is internet-facing" as if it were "this is internal-only".

## Acceptance Checklist for High / Critical

All of these must be true. If any is not, drop a level:

- [ ] The attack path is realistic and in scope — not a lab-only
      condition, not dependent on an unproven prior compromise.
- [ ] The attacker position required is one an attacker can actually
      obtain, and the CVSS `privileges_required` / `attack_complexity`
      reflect that honestly.
- [ ] The impact is material and demonstrated, not asserted — `C:H` /
      `I:H` mean proven broad or systemic read/write, not one record.
- [ ] The counterevidence pass found no constraint that meaningfully
      limits exploitation, or you have explained why the constraint does
      not hold.
- [ ] You have concrete evidence of reachability, not an assumption
      about how the application is deployed.
- [ ] You would defend this rating in a client debrief.

## Output

Severity still comes from the CVSS vector — this rubric decides which
vector is honest. When your intuitive rating and the computed CVSS
severity disagree, re-examine the metrics: usually one of
`privileges_required`, `attack_complexity`, or the impact triad was set
optimistically. Fix the metric, do not override the result.

## Report Hygiene

The report is a machine-written deliverable, so guard against the
writing patterns that make a triager distrust it:

- **Every fact must appear in your evidence.** Endpoints, parameters,
  versions, headers, response fragments, CVE ids — if it is not in a
  captured exchange or the source, it is not in the report.
- **Impact is past tense.** "The attacker read B's invoice" — not
  "could allow an attacker to read". Unproven follow-ons belong in
  `severity_change_conditions`, never in `impact`.
- **The CVSS vector must match the narrative.** `PR:N` only when an
  attacker needs no account and registration is open; `S:C` only with a
  demonstrated trust-boundary crossing; unguessable object IDs mean
  `AC:H`, not `AC:L`. A missing rate limit does not make
  `attack_complexity` low — the attack must succeed reliably without
  preconditions you cannot control.
- **Impact longer than the PoC means you are claiming more than you
  proved.** Cut the impact.
- **Remediation is concrete and stack-specific or omitted** — "validate
  user input" adds nothing.
- **Payloads and code must survive copy-paste**: ASCII quotes and
  hyphens only; no typographic punctuation inside code blocks.

Before filing, run the draft against this list plus the acceptance
checklist above; file only what would pass an independent triage.
