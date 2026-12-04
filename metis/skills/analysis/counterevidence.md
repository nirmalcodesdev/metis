---
name: counterevidence
description: Closure discipline for security findings — what counts as proof of safety, what does not, and how to record an unresolved candidate instead of silently dropping it
---

# Counterevidence and Closure Discipline

Proving a candidate is *not* real is where both false positives and false
negatives come from. This governs how every candidate closes — scanner, code
read, crawl, or hunch.

## Three Closure States

Every candidate ends in exactly one of these. "I moved on" is not a state.

**1. `confirmed`** — a working PoC, or in white-box a complete
source → control → sink → impact trace with evidence the path is reachable.
File it as a vulnerability report.

**2. `ruled_out`** — you can name the **specific control** that makes the code
safe, at a specific location, and it actually runs on the attacker's path.
Complete this sentence with concrete detail: *"This is safe because `<control>`
at `<file:line or observed behavior>` `<does what>` before `<sink>`, on every
path an attacker can reach."* If you cannot complete it, you are not in
`ruled_out`.

**3. `open_proof_gap`** — plausible, unconfirmed, and no named control rules it
out. A legitimate, expected outcome. Record it with
`record_coverage(outcome="needs_follow_up")`, carry it up via
`agent_finish(open_items=[...])`, and reflect it in `counterevidence` /
`confidence_rationale` if you file a related report. Never convert it to
`ruled_out` to tidy your worklist — that mislabel is how real vulnerabilities
get missed.

## What Does NOT Rule Out a Candidate

None of these is sufficient alone:

- **Generic trust in a library or helper.** "The framework escapes this / the ORM
  handles it" is not counterevidence. Confirm *that* call, with *those*
  arguments, in *that* context. Escaping helpers are context-specific: an HTML
  escaper does nothing in a JS or attribute context, a SQL identifier quoter is
  not a value quoter, a path joiner is not a containment check.
- **A control on a different path.** Middleware or a guard protecting the common
  route does not protect a sibling route, an internal caller, a batch/async job,
  or an admin alias reaching the same sink. Check the specific path.
- **A control at the wrong time.** Validation *before* a redirect,
  canonicalization *after* the path is materialized, an ownership check *after*
  the object was fetched and returned — ordering bugs, not controls. The control
  must run before the dangerous effect.
- **A control that can fail open.** Hardening inside a `try`/`except` that
  swallows failures, a parser feature the caller can override, a caller-supplied
  factory or config object, an allowlist empty by default — candidate still
  alive.
- **A safe sibling.** One guarded call site says nothing about the others. Never
  let a safe instance close a vulnerable one, and never collapse instances
  sharing a root cause into one candidate — each reachable instance stands alone.
- **Missing information.** "Could not find a caller / tell if this is deployed /
  determine if the route is exposed / stand up the service" — every one is an
  `open_proof_gap`. Missing evidence is not evidence of absence.
- **Difficulty or environmental preconditions.** "Build failed", "needs
  credentials I don't have", "asset creation is disabled", "requires a licensed
  tenant" — environment constraints, NOT proof of safety. A proven control
  defect (e.g. a webhook URL validator accepting `127.0.0.1`, RFC1918, or
  metadata IPs) is a real defect. In interactive runs, collaborate with the
  operator to execute the needed event; in headless (`-n`) or blocked runs, file
  the confirmed validation bypass at calibrated severity. Missing provisioning
  is never a reason to file zero findings.
- **Operator configurability.** "An operator *could* configure a filter", "it's
  a documented feature", "it's off by default" are not controls. What ships and
  what is reachable is what matters.
- **Being internal.** Internal-only, admin-only, authenticated-only — reduces
  severity, not existence. Downgrade; do not delete.

## Is This Intended Behaviour?

The counterevidence pass runs before severity; the intent question runs before
filing. Answer honestly:

> When the product team triages this, what will they say?

If the honest answer is **"that's by design"**, the finding does not exist — do
not file it. The operational test is the actor: **name who is authorized to do
what you observed.** If the actor in your PoC is exactly the actor the feature
exists for, you described the feature, not a vulnerability.

- *"It's behind authentication."* Reduces severity, not intent. An
  authenticated user reading another tenant's data is not intended behaviour.
- *"It's a documented feature."* Documentation describes intent; it does not
  enforce it.
- *"The developer probably knows."* Assumption, not intent. If you cannot say
  what the feature is *for*, that is an `open_proof_gap`, not a closure.
- *"It's a demo/staging target."* Deliberately vulnerable labs still have real,
  reportable vulnerabilities. Environment factors into severity and confidence,
  not existence.

**Check the product's own words.** Docs, API references, changelogs, help pages
are the cheapest intent evidence. `DOCUMENTED AND MATCHES` — the behaviour is
exactly what the docs promise — is a delete. `DOCUMENTED BUT EXCEEDED` — a role
documented read-only can in fact write — is a finding about the *excess*. Quote
the doc line in `counterevidence` either way.

**If you already filed it** and the intent answer is "by design", delete the
report with `delete_vulnerability_report`, citing intent — a report that exists
reads as a finding. A real-but-weaker finding is revised, not deleted; a finding
that describes the product working as designed never existed.

The classic false positive: an admin panel responding 200 to an admin's token,
or a public endpoint serving public data, filed as broken access control.
Reachability is not vulnerability — *unauthorized* reachability is.

## The Attacker-Acquisition Test

A finding describes what an *attacker* can do — every value the PoC depends on
must be one the attacker can obtain. For each identifier, token, cookie, role,
or victim interaction, answer: **how does an attacker get this?**

- **REACHABLE** — obtainable or derivable: sequential IDs, a public profile, a
  leaking response, a registration flow.
- **NOT REACHABLE** — you searched for a source (list/search endpoints,
  autocomplete, JS bundles, GraphQL, error messages, notifications, redirects)
  and documented that none exists.
- **BLOCKED** — you could not test acquisition; that is `open_proof_gap`, never
  REACHABLE.

**A value copied from your own test account proves only the sink mechanic.**
Owning both accounts and pasting the victim's ID shows the check is missing —
not that a real attacker can reach a real victim. A high-entropy UUID with no
leak or enumeration path stays at `open_proof_gap` (or `ruled_out` if you
searched hard and found no source), never `confirmed`. Sequential or leaked IDs
are reachable. Every identifier in a filed report carries its acquisition story;
an unexplained pasted UUID, token, or email is the signature of an untested
prerequisite.

## Kill Rules

Any one kills the candidate or caps it at low, regardless of how clean the
final request looks:

- **Missing rate limit or brute-force control** is hardening, not a finding,
  until a credential is actually guessed, an account is actually taken over, or
  a working enumeration oracle runs. Exception: low-entropy redeemable codes
  (gift cards, invite tokens) where the missing control *is* the whole exploit.
- **XSS with no delivery path** — a clean reflection with no victim context
  that renders it is not a finding.
- **External-only SSRF vs filter bypass.** An ordinary outbound fetch to an
  external URL (image preview, webhook to a public IP) with sound destination
  validation is expected functionality. But if the destination validator
  demonstrably accepts internal, loopback, or cloud-metadata IP formats
  (`127.0.0.1`, `169.254.169.254`, RFC1918, or prefix/DNS-rebinding bypasses),
  that is a verified **SSRF Filter Bypass (CWE-20/CWE-918)**. Do NOT drop it
  because delivery is dormant on a free tier or needs a licensed trigger:
  1. Seek alternative triggers (profile changes, exports, invitations, API keys).
  2. In interactive runs, prompt the operator to trigger the event; in
     autonomous `-n` mode, skip to step 3.
  3. If still untriggered, file as a Medium-severity SSRF Filter Bypass with
     exact reproduction steps rather than zero findings.
- **Escalation needing a missing primitive is speculation** — record the
  primitive as the gap.
- **Login CSRF / session fixation placing the victim into the attacker's
  account** is not takeover of the victim; prove a material consequence or
  downgrade.
- **Exposed credential with proven liveness** — liveness proves it is real, not
  that it matters. Probe what it authorizes before rating.
- **Standalone CORS misconfiguration, enumeration, or timing oracle** — file
  only when it enables a demonstrated account-takeover or mass-data chain.

## Testing Discipline

- **Marker discipline.** Probe reflections with unique 8+ character random
  markers — never `test`, `evil`, or repeated filler — and grep the *baseline*
  response for the marker before claiming reflection. A marker already occurring
  naturally (a CSS class, help text, an internal identifier) causes most false
  reflection reports; one baseline grep catches it.
- **Body-diff, not status codes.** A bypass claim needs a response-*body*
  differential between attack and control requests. A 200 with a byte-identical
  body to baseline is a non-event; an initial 403 confirms a restricted route
  exists. But an endpoint is not `ruled_out` on a single 403 until bypass
  testing has tried path normalization desyncs (`;`, `//`, `/%2e/`), proxy trust
  headers (`X-Original-URL`, `X-Forwarded-For`), verb tampering, and client
  context.
- **Statistics for timing claims.** Interleaved trials — at least ten per
  group, attack and control alternating in one run — with the attack mean at
  least two standard deviations above control. A single 2× outlier is jitter;
  drift only counts as signal when both groups share it.
- **Content-type discipline.** Match the endpoint's encoding: an HTML form
  takes form-encoding; `/api/...` and JSON responses take JSON. JSON to a form
  endpoint dies in parsing before the payload is evaluated — the most common
  cause of a *missed* injection that a lazy conclusion records as "not
  vulnerable".
- **Layer ordering & schema oracle.** A 400/422 on a tampered request does not
  mean your field reached business logic — an input-shape error means a parser
  or sanitizer stopped you. Treat the 400 as an oracle: call `adapt_400_request`
  to parse the error body, satisfy missing field constraints, and re-send until
  the request reaches the business logic layer. Do not abandon the test there.

## Recording Closure

Every surface assessed gets a `record_coverage` entry:

- `confirmed` → outcome `reported`, once the report is filed.
- `ruled_out` → outcome `ruled_out`, with the named control in `evidence`.
  No nameable control → this is not `ruled_out`.
- `open_proof_gap` → outcome `needs_follow_up`, with the specific gap in
  `evidence`.
- Tested thoroughly with nothing to show → `no_issue_found`.
- The risk cannot apply to this surface at all → `not_applicable`, with the
  reason.

A scan that records only findings leaves every clean area indistinguishable
from an unvisited one. Closure is not permanent: a surface left at
`needs_follow_up` is an invitation — if you had the credentials, the running
service, or the reachability proof they lacked, move their entry with
`update_coverage` rather than recording a parallel one. It runs both ways: a
`ruled_out` whose named control does not cover the path you just found goes
back to `reported` or `needs_follow_up`, with what changed in `evidence`.
History is kept, so correcting the record costs nothing and leaving it wrong
costs a finding.

## What DOES Rule Out a Candidate

- You executed the attack and it demonstrably failed, and you understand *why*
  (not just that the response was a 403).
- You can point at the control, at a location, and show it runs on every
  attacker-reachable path to the sink, before the effect, without a fail-open
  branch.
- The sink is not actually dangerous in this context, and you can say what
  makes it inert.
- The input is not actually attacker-controlled, and you traced it to a trusted
  origin rather than assuming it.

Negative controls strengthen `ruled_out`: send the payload that *should* work
if the bug were real and show it blocked, while a benign variant succeeds. That
distinguishes "the control works" from "the endpoint is broken/unreachable for
unrelated reasons".

## The Positive Control Rule

A negative result is only evidence if the probe could have produced a positive.
Before any `ruled_out`, answer: **what would this probe have returned if the
flaw were present**, and did I observe that the probe can return it?

Without a control, three separate errors look identical from outside:

| What you think happened | What may actually have happened | How the control tells them apart |
|---|---|---|
| The payload was blocked | The sink never received it (WAF, proxy, encoding, wrong parameter) | Send the same payload to a known-vulnerable sibling; if it fires there, the channel works |
| The endpoint validated the input | The endpoint dropped the request silently (empty-body 400, redirect to a generic page) | Read status AND body; a 400 whose body you never saw is not a pass |
| The server checked authorization | The object does not exist for anyone (wrong id shape, deleted, another id space) | Request the same id as the OWNER; if the owner also gets 404, you learned nothing about authz |

Practical controls, cheapest first:

- **A sibling you know is weak.** Same payload against a parameter with no
  encoder, a pre-patch build, or a route the middleware skips.
- **A header-only differential.** Re-fetch with the defense removed at the
  proxy (drop the CSP header, WAF rule, nosniff) and confirm the payload then
  fires. The most valuable control in the corpus: it converts "CSP blocked it"
  into a proven finding with a named blocker.
- **A deliberately broken input.** An unresolvable path, an id of the wrong
  shape, a corrupted signature. If that also returns the "safe" response, your
  oracle cannot discriminate and every negative from it is void.
- **The owner's own view.** For any authorization claim, the owner must see the
  object. If the owner cannot, the object is not there and the stranger's 403
  means nothing.

If you cannot construct a control, the honest state is `open_proof_gap`, not
`ruled_out`.

## Where the Primary Probe Is Blind By Construction

The standard probe is a synchronous request, as the owner, reading the response
body. Four families are invisible to it — each needs its own probe, and each is
a place a scan reports "clean" while the bug is live. When you close a class,
say which of the four you covered; a closure line that omits them claims
synchronous-owner-only coverage.

**1. Deferred work.** The request enqueues; a worker executes later with a
service identity. Probe: trigger the job and read its OUTPUT, never its
`202 Accepted`. Hides in: exports, report generation, PDF/invoice renderers,
digest emails, webhook deliveries, batch imports, scheduled syncs. Oracle: the
canary appears in the produced artifact; `/jobs/{id}/result` frequently
authorizes the job id rather than the payload.

**2. A different medium.** The value renders somewhere you are not looking: a
PDF, CSV cell, email body, log viewer, admin dashboard, mobile push. Probe:
complete the flow to delivery and read the delivered artifact. Classic:
injection stored through a public form, rendered in an admin console the agent
never opens. Encoded on write is not encoded at every read.

**3. A different identity.** The action is performed by a service, bot, admin,
or second tenant with its own privileges. Probe: write as principal A, observe
as principal B; or trigger an event owned by B and read what B receives.
Classic: a notification or webhook built at event time from the object,
ignoring the requester's scope.

**4. A different time.** Check and effect separated by a window: cache TTL,
token expiry, capture window, settlement cycle, subscription renewal. Probe:
act inside the window-allowed state, then read state after it closes. Classic:
a coupon validated at first invoice only; a refund allowed after the capture
window; a proration computed from the rendered quote rather than the settled
amount.

## Rule 6 — Distinguish Edge WAF Blocks from Application-Layer Controls

When a probe returns `403 Forbidden`, `406 Not Acceptable`, or `429 Too Many
Requests`, inspect the response headers and body (`Server: cloudflare`,
`cf-ray`, `AkamaiGHost`, `x-amzn-RequestId`, AWS WAF / DataDome / Imperva
signatures) before interpreting the status code:

- An edge WAF block means the **transport/filter layer** rejected the request
  signature; it does not prove the backend application lacks or enforces
  authorization or input parameterization.
- Conversely, bypassing a WAF block to receive a `200 OK` SPA catch-all shell
  or a standard login redirect is **not** a vulnerability unless the backend
  actually executes the unauthorized action or returns protected data verified
  against a 404/unauthenticated baseline.

## Before You File a Report

1. **Argue the other side.** Spend real effort building the strongest case that
   this is *not* exploitable, or less severe than you think — the guard you
   might have missed, the deployment context that constrains it, the
   precondition you assumed.
2. **Record what you found** in `counterevidence`. A real constraint: say what
   it is and why it does not neutralize the finding. Nothing found: say what
   you checked — "no input validation, WAF, or authorization check was found on
   this path; tested authenticated and unauthenticated" — not just "none".
3. **Set `confidence` honestly.** A working PoC against a live target is
   `high`. A complete static trace you could not execute is at best `medium`,
   and `confidence_rationale` must name the gap. An accurate `medium` beats a
   `high` that does not survive triage.
4. **State what would move severity** in `severity_change_conditions` — the one
   concrete piece of evidence that would raise or lower it ("confirmation that
   this route is exposed to unauthenticated internet traffic would raise this
   to critical").
5. **Name the control you ran** and what it returned. A report whose evidence
   has no control asks the reader to trust the probe; one that says "the same
   payload on the pre-patch build returned the marker" asks them to check one
   fact.
6. **State the reproduction count.** Once is a demonstration; twice with a
   fresh session and a fresh payload marker is a reproduction. Say which, and
   if once, say so rather than implying more.

## Reporting an Unconfirmed Candidate

Dynamic proof is the standard. But with a complete
source → control → sink → impact trace and runtime reproduction genuinely out
of reach (no credentials, unavailable internal services, a build that cannot
run in the sandbox), a static-only finding is still reportable — at
`confidence: medium` or `low`, with the missing runtime proof named explicitly
in `confidence_rationale`.

Not acceptable: a scanner hit with no trace, a "this pattern is usually
dangerous" claim, a finding where you never identified the attacker-controlled
input. Those are non-findings, not proof gaps.

**The final bar:** the candidate clears it if you can name the input, the
path, the missing or broken control, and the effect. It does not if any one of
those is a guess.
