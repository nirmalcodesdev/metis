---
name: counterevidence
description: Closure discipline for security findings — what counts as proof of safety, what does not, and how to record an unresolved candidate instead of silently dropping it
---

# Counterevidence and Closure Discipline

Proving a bug is real is only half the job. The other half is proving a
candidate is *not* real — and that half is where both false positives and
false negatives come from.

This skill governs how you close a candidate. It applies to every
candidate you open, whether it came from a scanner, a code read, a crawl,
or a hunch.

## Three Closure States

Every candidate you open ends in exactly one of these. There is no fourth
state, and "I moved on" is not one of them.

**1. `confirmed`** — you have a working PoC or, in white-box, a complete
source → control → sink → impact trace plus evidence the path is
reachable. File it as a vulnerability report.

**2. `ruled_out`** — you can name the **specific control** that makes the
code safe, at a specific location, and you have checked that the control
actually runs on the attacker's path. "Named control" means you can
complete this sentence with concrete detail: *"This is safe because
`<control>` at `<file:line or observed behavior>` `<does what>` before
`<sink>`, on every path an attacker can reach."* If you cannot complete
that sentence, you are not in `ruled_out`.

**3. `open_proof_gap`** — the candidate is plausible, you could not
confirm it, and you also could not name a control that rules it out. This
is a legitimate, expected outcome. Record it with
`record_coverage(outcome="needs_follow_up")`, carry it up in
`agent_finish(open_items=[...])`, and reflect it in `counterevidence` /
`confidence_rationale` if you file a related report. Do **not** convert
it to `ruled_out` to tidy up your worklist.

The failure mode this exists to prevent: an agent reads code, feels
uncertain, and quietly closes the candidate. That is an
`open_proof_gap` being mislabelled as `ruled_out`, and it is how real
vulnerabilities get missed.

## What Does NOT Rule Out a Candidate

Each of these is a common, plausible-sounding reason to drop a candidate.
None of them is sufficient on its own.

**Generic trust in a library or helper.** "It uses a well-known
sanitizer / the framework escapes this / the ORM handles it" is not
counterevidence. You must confirm *that* call, with *those* arguments, in
*that* context. Escaping helpers are context-specific: an HTML escaper
does nothing in a JS or attribute context, a SQL identifier quoter is not
a value quoter, and a path joiner is not a containment check.

**A control that runs on a different path.** Middleware, a decorator, or
a guard that protects the common route does not protect a sibling route,
an internal caller, a batch/async job, or an admin alias that reaches the
same sink. Check the specific path.

**A control that runs at the wrong time.** Validation *before* a
redirect, canonicalization *after* a path is already materialized, a
containment check *after* extraction, or an ownership check *after* the
object was already fetched and returned — these are ordering bugs, not
controls. Establish that the control runs before the dangerous effect.

**A control that can fail open.** Hardening flags set inside a
`try`/`except` that swallows failures, a parser feature that a caller can
override, a factory or config object supplied by the caller, or a
allow-list that is empty by default — all leave the candidate alive.

**A safe sibling.** If one call site is correctly guarded, that says
nothing about the other call sites of the same helper. Never let a safe
instance close a vulnerable one, and never collapse multiple instances
into one candidate just because they share a root cause — each reachable
instance stands or falls on its own.

**Missing information.** "I could not find a caller", "I could not tell
if this is deployed", "I could not determine whether this route is
exposed", "I could not stand up the service" — every one of these is an
`open_proof_gap`, not proof of safety. Missing evidence is missing
evidence; it is not evidence of absence.

**Difficulty or Environmental Preconditions.** "The build failed", "it needs
credentials I don't have", "the test account is on a free tier", "asset creation is
disabled", or "requires a licensed cloud tenant" are environment constraints, NOT
proof of safety. If you have proven a security control defect (such as a webhook URL
validator accepting loopback `127.0.0.1` or internal IPs), you have found a real defect.
Never drop it as clean. In interactive runs, collaborate with the operator to
execute the required event; in headless (`-n`) or blocked runs, report the
confirmed validation bypass at calibrated severity. Missing environment
provisioning is never a reason to file zero findings.

**Operator configurability.** "An operator *could* configure a filter",
"this is a documented feature", "it's off by default" are not controls.
What ships and what is reachable is what matters.

**Being internal.** Internal-only, admin-only, or authenticated-only
reduces severity — it does not make the finding unreal. Downgrade it;
do not delete it.

## Is This Intended Behaviour?

The counterevidence pass runs before severity; the intent question runs
before filing. Before writing any report, answer one question honestly:

> When the product team triages this report, what will they say?

If the honest answer is **"that's by design"**, the finding does not
exist — do not file it. Intended behaviour means the observed behaviour
*is the product's function*: an admin panel an authenticated admin can
reach, a public API returning records that are public by design, a
feature that keeps other sessions alive when concurrent sessions are the
documented behaviour. The operational test is the actor: **name who is
authorized to do the thing you observed.** If the actor in your PoC is
exactly the actor the feature exists for, you have described the
feature, not a vulnerability.

**None of these makes behaviour intended:**

- *"It's behind authentication."* That reduces severity — it does not
  make the behaviour intended. An authenticated user reading another
  tenant's data is not intended behaviour (see *Being internal* above).
- *"It's a documented feature,"* offered as proof of safety.
  Documentation describes intent; it does not enforce it (see *Operator
  configurability* above).
- *"The developer probably knows."* Assumption, not intent. If you
  cannot say what the feature is *for*, you have not established intent
  — that is an `open_proof_gap`, not a closure.
- *"It's a demo/staging target."* A deliberately vulnerable lab still
  has real, reportable vulnerabilities. Environment context factors into
  severity and confidence, not into existence.

**Check the product's own words.** Documentation, API references, changelogs,
and help pages are the cheapest intent evidence available: compare the
observed behaviour against what the product says it does. `DOCUMENTED AND
MATCHES` — the behaviour is exactly what the docs promise — is a delete.
`DOCUMENTED BUT EXCEEDED` — the behaviour goes beyond the docs (a role
documented as read-only can in fact write) — is a finding about the
*excess*, not the documented part. Quote the doc line in `counterevidence`
either way.

**If you already filed it** and the intent answer is "by design", delete
the report with `delete_vulnerability_report` and the intent as the
reason — a report that exists is read as a finding. A finding that is
real but weaker than filed is revised, not deleted; a finding that
describes the product working as designed never existed.

The failure mode this prevents: an agent observes an admin panel respond
200 to an admin's token, or a public endpoint serve public data, and
files it as broken access control or information disclosure. The PoC
"works" and the finding is still false. Reachability is not
vulnerability — *unauthorized* reachability is.

## The Attacker-Acquisition Test

A finding describes what an *attacker* can do — so every value the PoC
depends on must be one the attacker can obtain. For each identifier,
token, cookie, role, or victim interaction your PoC uses, answer: **how
does an attacker get this?**

- **REACHABLE** — the attacker can obtain or derive it: sequential IDs,
  a public profile, a response that leaks it, a registration flow.
- **NOT REACHABLE** — you searched for a source (list and search
  endpoints, autocomplete, JS bundles, GraphQL, error messages,
  notifications, redirects) and documented that none exists.
- **BLOCKED** — you could not test acquisition; that is an
  `open_proof_gap`, never REACHABLE.

**A value copied from your own test account proves only the sink
mechanic.** Owning both accounts and pasting the victim's ID into the
request shows the check is missing — it does not show that a real
attacker can reach a real victim. A high-entropy UUID with no leak or
enumeration path keeps the candidate at `open_proof_gap` (or
`ruled_out`, if you searched hard and found no source), never
`confirmed`. Sequential or leaked IDs are reachable.

Every identifier in a filed report carries its acquisition story. An
unexplained pasted UUID, token, or email in a PoC is the signature of
an untested prerequisite.

## Kill Rules

Each of these is a common near-miss. Any one kills the candidate or
caps it at low — regardless of how clean the final request looks:

- **Missing rate limit or brute-force control** is a hardening
  observation, not a finding, until a credential is actually guessed,
  an account is actually taken over, or a working enumeration oracle
  runs. Exception: low-entropy redeemable codes (gift cards, invite
  tokens) where the missing control *is* the whole exploit.
- **XSS with no delivery path** — a clean reflection with no victim
  context that renders it is not a finding.
- **External-only SSRF vs. Insecure SSRF Filter Logic** — an ordinary outbound
  fetch to an external URL (e.g. image preview, webhook to public IP) with
  sound destination validation is expected functionality, not a finding.
  However, if the destination validator demonstrably accepts internal, loopback,
  or cloud-metadata IP formats (`127.0.0.1`, `169.254.169.254`, RFC1918,
  or prefix/DNS rebinding bypasses), this is a verified **SSRF Filter Bypass /
  Improper Input Validation (CWE-20/CWE-918)** defect.
  DO NOT drop it as a null finding if delivery is dormant on a free tier or
  requires a licensed trigger! Instead:
  1. Seek alternative event triggers (profile changes, exports, invitations, API keys).
  2. In interactive runs, prompt the operator to trigger an event if blocked by tier (skipping cleanly to step 3 in autonomous `-n` mode).
  3. If still untriggered, file as a Medium-severity SSRF Filter Bypass with exact
     reproduction steps rather than zero findings.
- **Escalation that needs a missing primitive is not escalation, it is
  speculation** — record the primitive as the gap.
- **Login CSRF / session fixation that places the victim into the
  attacker's account** is not account takeover of the victim; prove a
  material consequence or downgrade.
- **Exposed credential with proven liveness** — liveness proves the
  value is real, not that it matters. Probe what the credential
  authorizes before rating.
- **Standalone CORS misconfiguration, enumeration, or timing oracle** —
  file only when it enables a demonstrated account-takeover or
  mass-data chain.

## Testing Discipline

Evidence that survives triage comes from disciplined probing, not volume. Five
rules apply to every class:

- **Marker discipline.** Probe reflections with unique 8+ character random
  markers — never `test`, `evil`, or a repeated filler — and grep the
  *baseline* response for the marker before claiming reflection. A marker
  that already occurs naturally in the page (a CSS class, help text, an
  internal identifier) accounts for most false reflection reports, and one
  baseline grep catches it.
- **Body-diff, not status codes.** A bypass claim needs a response-*body*
  differential between the attack request and a control request. A 200 with
  a byte-identical body to baseline is a non-event; an initial 403 on an attack
  confirms a restricted route exists. However, an endpoint cannot be marked
  `ruled_out` on a single 403 until custom 4-quadrant bypass scripts
  has tested path normalization desyncs (`;`, `//`, `/%2e/`), proxy trust headers
  (`X-Original-URL`, `X-Forwarded-For`), verb tampering, and client context.
- **Statistics for timing claims.** A timing oracle needs interleaved
  trials — at least ten per group, attack and control alternating in the
  same run — with the attack mean at least two standard deviations above
  the control. A single 2× outlier is jitter; environmental drift only
  counts as signal when the two groups share it.
- **Content-type discipline.** Match the endpoint's encoding: an HTML form
  takes form-encoding; `/api/...` and JSON responses take JSON. Sending
  JSON to a form endpoint dies in parsing before the payload is ever
  evaluated — the most common cause of a *missed* injection, which a
  lazy conclusion then records as "not vulnerable".
- **Layer ordering & Schema Oracle.** A 400 or 422 on a tampered request does not mean
  your modified field reached business logic. Input-shape errors mean a parser or
  sanitizer layer stopped you. Do NOT abandon the test: treat the 400 as an oracle
  by calling `adapt_400_request` to parse the error body, satisfy missing field
  constraints, and re-send until the request reaches the business logic layer.

## Recording Closure

Closure is only useful if it is written down. Every surface you assess
gets a `record_coverage` entry:

- `confirmed` → outcome `reported`, once the report is filed.
- `ruled_out` → outcome `ruled_out`, with the named control in
  `evidence`. If you cannot name it, this is not `ruled_out`.
- `open_proof_gap` → outcome `needs_follow_up`, with the specific gap in
  `evidence`.
- Tested thoroughly with nothing to show for it → `no_issue_found`.
- The risk cannot apply to this surface at all → `not_applicable`, with
  the reason.

A scan that records only findings cannot tell the reader what was
reviewed and cleared, which makes every clean area indistinguishable
from an unvisited one.

Closure is not permanent. The ledger is shared across every agent, and
a surface someone left at `needs_follow_up` is an invitation: if you
had the credentials, the running service, or the reachability proof
they lacked, move their entry with `update_coverage` rather than
recording a parallel one. This runs both ways — a `ruled_out` whose
named control does not cover the path you just found goes back to
`reported` or `needs_follow_up`, with what changed in `evidence`. The
previous state is kept as history, so correcting the record costs
nothing and leaving it wrong costs a finding.

## What DOES Rule Out a Candidate

- You executed the attack and it demonstrably failed, and you understand
  *why* it failed (not just that the response was a 403).
- You can point at the control, at a location, and show it runs on every
  attacker-reachable path to the sink, before the effect, without a
  fail-open branch.
- The sink is not actually dangerous in this context, and you can say
  what makes it inert.
- The input is not actually attacker-controlled, and you traced it to a
  trusted origin rather than assuming it.

Negative controls make a `ruled_out` much stronger: send the payload that
*should* work if the bug were real, and show it is blocked, while a
benign variant succeeds. That distinguishes "the control works" from "the
endpoint is broken/unreachable for unrelated reasons".

## The Positive Control Rule

A negative result is only evidence if the probe could have produced a positive one. Before
recording any `ruled_out`, answer: **what would this probe have returned if the flaw were
present,** and did I observe that the probe is capable of returning it?

Without a control, three separate errors all look identical from the outside:

| What you think happened | What may actually have happened | How the control tells them apart |
|---|---|---|
| The payload was blocked | The sink never received it (WAF, proxy, encoding, wrong parameter) | Send the same payload to a known-vulnerable sibling; if it fires there, the channel works |
| The endpoint validated the input | The endpoint dropped the request silently (400 with an empty body, a redirect to a generic page) | Read the status AND the body; a 400 whose body you never saw is not a pass |
| The server checked authorization | The object does not exist for anyone (wrong id shape, deleted, another id space) | Request the same id as the OWNER; if the owner also gets 404, you learned nothing about authz |

Practical controls, cheapest first:

- **A sibling you know is weak.** The same payload against a parameter with no encoder, a
  pre-patch build, or a route the middleware skips.
- **A header-only differential.** Re-fetch with the defense removed at the proxy (drop the CSP
  header, the WAF rule, the nosniff) and confirm the payload then fires. This is the single most
  valuable control in the corpus because it converts "CSP blocked it" into a proven finding with
  a named blocker.
- **A deliberately broken input.** A path that cannot resolve, an id of the wrong shape, a
  signature you corrupted. If that also returns the "safe" response, your oracle cannot
  discriminate and every negative from it is void.
- **The owner's own view.** For any authorization claim, the owner must be able to see the object.
  If the owner cannot, the object is not there and the stranger's 403 means nothing.

If you cannot construct a control, the honest state is `open_proof_gap`, not `ruled_out`.

## Where the Primary Probe Is Blind By Construction

The standard probe is a synchronous request, as the owner, reading the response body. Four whole
families of vulnerability are invisible to it. Each needs its own probe, and each is a place
where a scan reports "clean" while the bug is live.

**1. Deferred work.** The request enqueues; a worker executes later with a service identity.
- Probe: trigger the job and read its OUTPUT, never its `202 Accepted`.
- Where it hides: exports, report generation, PDF/invoice renderers, digest emails, webhook
  deliveries, batch imports, scheduled syncs.
- Oracle: the canary appears in the produced artifact. The job's own status page is the second
  place to look, and `/jobs/{id}/result` frequently authorizes the job id rather than the payload.

**2. A different medium.** The value is rendered somewhere you are not looking: a PDF, a CSV cell,
  an email body, a log viewer, an admin dashboard, a mobile push notification.
- Probe: complete the flow to the point of delivery and read the delivered artifact.
- The classic: injection stored through a public form, rendered in an internal admin console that
  the agent never opens. Encoded on write is not encoded at every read.

**3. A different identity.** The action is performed by a service, a bot, an admin, or a second
  tenant, with its own privileges.
- Probe: perform the write as principal A, then observe as principal B; or trigger an event owned
  by B and read what B receives.
- The classic: a notification or webhook built at event time from the object, ignoring the
  requester's scope.

**4. A different time.** The check and the effect are separated by a window: a cache TTL, a token
  expiry, a capture window, a settlement cycle, a subscription renewal.
- Probe: act inside the window allowed state, then read the state after the window closes.
- The classic: a coupon validated at first invoice only; a refund allowed after the capture
  window; a proration computed from the rendered quote rather than the settled amount.

When you close a class, say explicitly which of these four you covered. A closure line that does
not mention them is claiming synchronous-owner-only coverage, and saying so is more useful than
implying more.

## Before You File a Report

Run this pass on every finding before filing it:

1. **Argue the other side.** Spend real effort building the strongest
   case that this is *not* exploitable, or not as severe as you think.
   Look for the guard you might have missed, the deployment context that
   constrains it, the precondition you assumed.
2. **Record what you found** in `counterevidence`. If you found a real
   constraint, say what it is and why it does not neutralize the finding.
   If you genuinely found nothing, say what you checked — "no input
   validation, WAF, or authorization check was found on this path; tested
   both authenticated and unauthenticated" — not just "none".
3. **Set `confidence` honestly.** A working PoC against a live target is
   `high`. A complete static trace you could not execute is at best
   `medium`, and `confidence_rationale` must name the gap. Do not inflate
   confidence to make a finding look better; an accurate `medium` is far
   more useful to the reader than a `high` that does not survive triage.
4. **State what would move the severity** in `severity_change_conditions`
   — the one concrete piece of evidence that would raise or lower it
   (e.g. "confirmation that this route is exposed to unauthenticated
   internet traffic would raise this to critical").
5. **Name the control you ran**, and what it returned. A report whose
   evidence section has no control is asking the reader to trust that the
   probe worked; a report that says "the same payload on the pre-patch build
   returned the marker" is asking them to check one fact.
6. **State the reproduction count.** Once is a demonstration; twice with a
   fresh session and a fresh payload marker is a reproduction. Say which one
   you did, and if it was once, say so rather than implying more.

## Reporting an Unconfirmed Candidate

Dynamic proof is the standard. But when you have a complete
source → control → sink → impact trace and runtime reproduction is
genuinely out of reach (no credentials, unavailable internal services, a
build that cannot run in the sandbox), a static-only finding is still
reportable — at `confidence: medium` or `low`, with the missing runtime
proof named explicitly in `confidence_rationale`.

What is **not** acceptable is a scanner hit with no trace, a "this
pattern is usually dangerous" claim, or a finding where you never
identified the attacker-controlled input. Those are not proof gaps, they
are non-findings.

### Rule 6 — Distinguish Edge WAF Blocks from Application-Layer Controls

When a probe returns `403 Forbidden`, `406 Not Acceptable`, or `429 Too Many Requests`, inspect the response headers and body (`Server: cloudflare`, `cf-ray`, `AkamaiGHost`, `x-amzn-RequestId`, AWS WAF / DataDome / Imperva signatures) before interpreting the status code:
- An edge WAF block means the **transport/filter layer** rejected the request signature; it does not prove that the backend application lacks or enforces authorization or input parameterization.
- Conversely, bypassing a WAF block to receive a `200 OK` SPA catch-all shell or a standard login redirect is **not** a vulnerability unless the backend actually executes the unauthorized action or returns protected data verified against a 404/unauthenticated baseline.

### Rule 6 — Distinguish Edge WAF Blocks from Application-Layer Controls

When a probe returns `403 Forbidden`, `406 Not Acceptable`, or `429 Too Many Requests`, inspect the response headers and body (`Server: cloudflare`, `cf-ray`, `AkamaiGHost`, `x-amzn-RequestId`, AWS WAF / DataDome / Imperva signatures) before interpreting the status code:
- An edge WAF block means the **transport/filter layer** rejected the request signature; it does not prove that the backend application lacks or enforces authorization or input parameterization.
- Conversely, bypassing a WAF block to receive a `200 OK` SPA catch-all shell or a standard login redirect is **not** a vulnerability unless the backend actually executes the unauthorized action or returns protected data verified against a 404/unauthenticated baseline.

If you are unsure whether a candidate clears this bar: it clears it if
you can name the input, the path, the missing or broken control, and the
effect. It does not if any one of those is a guess.
