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

Validated findings are owned by their **validators** (and the root agent):

- **Validators** may `update_vulnerability_report` / `delete_vulnerability_report`
  freely — severity/CVSS corrected to demonstrated reality, late
  counterevidence folded in, disproved findings withdrawn.
- **Root** may edit any report (consolidation, merge, correction).
- **Finders cannot edit or delete a validated report.** Their new evidence
  goes to the root agent via `send_message_to_agent`, and a validator folds it
  in. A finder keeps edit rights only over a report it authored itself (its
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
