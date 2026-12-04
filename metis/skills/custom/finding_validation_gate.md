---
name: finding_validation_gate
description: The finding validation gate — finder submission flow, validator duties, the 8 HumanReview questions, and the rejected standalone finding classes.
---

# Finding Validation Gate

Findings are independently validated before they enter the bucket. Finders
submit candidates; validation agents reproduce them cleanly and answer the
hardcoded HumanReview gate on the filing tool.

## Roles and tools

- **Finder agents** (`general`, `solver`, `reporting`): submit via
  `submit_vulnerability_candidate`. They do not carry the filing tool and
  cannot finish while their candidates await validation.
- **Validation agents** (`role="validation"`, names starting with
  "Validation"): reproduce the candidate from scratch, then either file via
  `create_vulnerability_report` (answering the `validation_gate`) or reject
  via `reject_finding_candidate` with the disproving evidence.
- **Root**: routes each candidate message to exactly ONE validation agent
  per candidate (regardless of severity), concurrently across candidates. Root
  cannot finalize the scan while any candidate is unsettled.

## Who may edit a filed report

Validated findings are owned by their **validators** (with editorial oversight from root):

- **Validators** may `update_vulnerability_report` / `delete_vulnerability_report`
  freely — severity/CVSS corrected to demonstrated reality, verified chain
  steps added, disproved findings withdrawn. **Validators must never act as
  passive scribes folding in a finder's or escalation worker's claims.** Every
  `update_vulnerability_report` call that adds PoC steps, new sections,
  technical claims, or severity changes requires the **exact same adversarial
  clean-room reproduction, benign-baseline comparison, and fresh
  `http_exchange_ids`** as initial filing.
- **No padding on failed escalation**: if a deep-dive / escalation attempt
  fails to increase severity or prove higher impact, NEVER pad the validated
  report with partial anomalies, timeouts, proxy errors, or failed escalation
  sections. Record failed escalation attempts in `record_coverage` or `notes`,
  and leave the validated report clean.
- **Root** may edit only editorial metadata (`title`, `description`,
  `remediation_steps`, `cwe`, `cve`, `fix_effort`) directly in multi-agent runs,
  and MUST delegate any `poc_description`, `poc_script_code`, `evidence`,
  `technical_analysis`, `impact`, or `cvss_breakdown` updates (as well as
  full-report re-verifications) to a `role="validation"` agent with matching
  `skills=[...]`.
- **Full-report re-verification discipline**: when a validator re-verifies an
  existing multi-step report, it must refresh dynamic prerequisites (mint fresh
  OOB callbacks via `configure_callback_endpoint` and load live vaulted sessions
  via `list_principals` instead of blindly replaying expired tokens or stale
  URLs), test every section/step against a benign baseline, and strip out any
  disproved step via `update_vulnerability_report`.
- **Finders cannot edit or delete a validated report.** Their new evidence
  goes to their parent coordinator or the root agent via
  `send_message_to_agent`, which dispatches a `role="validation"` agent to
  independently reproduce every new claim from scratch before updating the
  report. A finder keeps edit rights only over a report it authored itself (its
  own `create_dependency_report` filing).

## The 8 HumanReview questions (validator checklist)

1. **Reproduction confirmed** — you re-ran it and observed it first-hand.
2. **Reproduction summary** — what you re-ran and what you observed.
3. **Fresh evidence** — your own Caido exchange ids, at least one NOT in the
   finder's original set (recycled evidence is rejected in code). For
   static/source-only findings: `source_trace_confirmed` + `trace_summary`
   instead (full source-to-sink path at the cited locations).
4. **Impact demonstrated** — the security consequence itself was shown, not
   just an anomaly.
5. **Counterevidence refuted** — strongest counterargument tested and why it
   fails.
6. **Finding-class validity** — see below; checked first, in code.
7. **Scope confirmed** — the affected host is a declared scan target.
8. **Severity justified + duplicates checked** — CVSS reflects demonstrated
   impact only; `list_reports` shows no same root-cause + endpoint report.

## The three verdicts and their evidence bars

**File** (`create_vulnerability_report`): you reproduced it clean-room, the
response differential is in the *body* against a benign baseline, the impact
is the demonstrated consequence (not the capability), the strongest
counterargument (intended behaviour, a control you may have missed,
actor-is-authorized — see `counterevidence`) was tested and failed, and
severity reflects demonstrated impact. If you reproduced a weaker version
than the finder claims, file at the level you proved and note the delta.

**Downgrade-then-file**: the finding is real but a confirmed constraint
(internal-only, a required role, a narrower blast radius) caps it. Keep the
finding, fix the CVSS metrics to what you demonstrated, and record the
constraint in `counterevidence`. Do not delete real findings because they
are smaller than submitted.

**Reject** (`reject_finding_candidate`): any of — you could not reproduce
it and the finder's evidence cannot be re-derived; the actor in the PoC is
exactly the actor the feature authorizes (intended behaviour); the impact
was an anomaly (status code, timeout, error message) with no security
consequence; the finding class is rejected; or it duplicates an existing
report. State the disproving evidence concretely — "owner's own request
returns the same 404" or "the marker never appears in the response body" —
not a generic "not reproducible".

A validator that cannot decide (blocked environment, missing credentials)
rejects nothing and files nothing: hand the candidate back with the specific
gap via `send_message_to_agent` so root can re-route or the gap can be
recorded as `open_proof_gap`. Silence is not a verdict.

## Rejected standalone finding classes

`rate_limit_missing`, `rate_limit_bypass`, `brute_force_exposure`,
`captcha_bypass`, `enumeration_unchained` — these are **primitives, not
findings**. Record them via `record_primitive` / `record_coverage`.
**Chain-safe rule**: the gate rejects only the declared class and the
title/impact identity. A report filed under a valid class whose PoC
*mentions* a bypass or enumeration step as chain evidence is never rejected.
When the primitive chains into a demonstrated higher impact, file under that
class (e.g. `auth_bypass_ato`) with the chain as evidence — the technique
belongs in the chain, not in the class.

The dedupe judge still runs at filing time; `confidence_rationale` is
required whenever confidence is not `high`, and informational findings
(severity `info` / CVSS 0.0) remain strictly rejected.
