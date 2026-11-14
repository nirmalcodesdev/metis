"""``submit_vulnerability_candidate`` — finder-side submission into the validation gate.

Finder agents never file reports directly: this tool stages a structured
candidate and routes it to the root agent, which spawns independent
validation agent(s). The validators reproduce the finding cleanly, answer the
hardcoded HumanReview gate on ``create_vulnerability_report``, and only then
does the finding land in the bucket.

Standalone technique primitives (rate limiting, brute force, CAPTCHA bypass,
enumeration) are rejected here already — they are chain/coverage material,
not findings.
"""

from __future__ import annotations

import json
from typing import Any

from agents import RunContextWrapper, function_tool

from metis.report.candidates import class_rejection_reason, get_global_candidate_registry
from metis.tools.nullish import clean_optional
from metis.tools.reporting.tool import _verify_http_exchange_ids


def _root_agent_id(coordinator: Any) -> str | None:
    """Return the root agent's id (the registered agent without a parent)."""
    parent_of = getattr(coordinator, "parent_of", None)
    if isinstance(parent_of, dict):
        for agent_id, parent_id in parent_of.items():
            if parent_id is None:
                return str(agent_id)
    return None


@function_tool(timeout=120, strict_mode=False)
async def submit_vulnerability_candidate(
    ctx: RunContextWrapper,
    title: str,
    description: str,
    impact: str,
    target: str,
    technical_analysis: str,
    poc_description: str,
    poc_script_code: str,
    evidence: str,
    assumptions: str,
    counterevidence: str,
    confidence: str,
    severity_change_conditions: str,
    cvss_breakdown: dict[str, str],
    finding_class: str,
    fix_effort: str | None = None,
    endpoint: str | None = None,
    method: str | None = None,
    cve: str | None = None,
    cwe: str | None = None,
    code_locations: list[dict[str, Any]] | None = None,
    http_exchange_ids: list[str] | None = None,
    confidence_rationale: str | None = None,
) -> str:
    """Submit a finding CANDIDATE for independent validation — do not file it yourself.

    This is the only way a finder agent reports a vulnerability. The candidate
    is routed to the root agent, which spawns one or more independent
    validation agents. A validator re-runs your reproduction cleanly, answers
    the hardcoded HumanReview gate (fresh proxy evidence, counterevidence
    pass, scope, severity honesty, duplicate check), and only a validated
    report lands in the finding bucket.

    After submitting, DO NOT re-submit the same finding and DO NOT try to
    file it via any other tool. You are never blocked on validation: the root
    agent's validators settle your candidate while you keep testing or call
    `agent_finish` whenever your task is done.

    Finding-class rule: rate limiting, brute force, CAPTCHA bypass, and
    enumeration observations are NOT findings. They are primitives — chain
    them into a demonstrated higher impact (e.g. account takeover) and submit
    under that class, or record them via ``record_primitive`` /
    ``record_coverage``. Standalone primitive candidates are rejected here.

    Args:
        title: Specific finding title naming the vulnerability class and
            location (e.g. ``SQL Injection in /api/users login parameter``).
        description: Concise non-technical overview (1-3 sentences).
        impact: The demonstrated security consequence — what boundary was
            crossed, what data was exposed. Not the technique.
        target: Affected URL / domain / repository.
        technical_analysis: Mechanism and root cause.
        poc_description: Step-by-step reproduction instructions with the
            exact HTTP request / curl command per step.
        poc_script_code: Working exploit script or payload.
        evidence: Raw server responses and observed behavior proving it.
        assumptions: Every identifier, token, credential, or access the PoC
            depends on.
        counterevidence: The strongest case that this is intended behavior
            and why it fails.
        confidence: ``high`` / ``medium`` / ``low``.
        confidence_rationale: Required when confidence is not ``high`` — name
            the specific gap that keeps it from high.
        severity_change_conditions: What would move the severity up or down.
        cvss_breakdown: Object with all 8 CVSS metrics (single uppercase
            letters), derived from the demonstrated attack.
        finding_class: One of the valid finding classes (e.g.
            ``idor_bola``, ``auth_bypass_ato``, ``sqli``, ``xss``, ``rce``,
            ``ssrf``, ``business_logic``, ``secrets_exposure``,
            ``mass_assignment``, ``jwt_flaw``, ``path_traversal``).
            Rate limiting, brute force, CAPTCHA, and enumeration classes are
            rejected as standalone findings.
        fix_effort: Rough remediation effort (e.g. ``low``/``medium``/``high``).
        endpoint: Affected endpoint path.
        method: HTTP method of the affected endpoint.
        cve: Bare CVE id, only when 100% certain.
        cwe: Bare CWE id (most specific child), only when certain.
        code_locations: White-box source locations (``file``, ``line``,
            ``code_before``, ``code_after``).
        http_exchange_ids: Caido exchange IDs proving the finding (from
            ``list_requests``). The validator must produce its OWN fresh ids
            on top of these.
    """
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    coordinator = inner.get("coordinator")
    me = inner.get("agent_id")
    if coordinator is None or me is None:
        return json.dumps(
            {"success": False, "error": "Agent coordinator or agent_id missing in run context"},
            ensure_ascii=False,
            default=str,
        )

    finding_class_clean = clean_optional(finding_class)
    title_clean = (title or "").strip()

    rejection = class_rejection_reason(finding_class_clean, title_clean, impact or "")
    if rejection is not None:
        return json.dumps(
            {
                "success": False,
                "error": f"CANDIDATE_INVALID_CLASS: {rejection}",
            },
            ensure_ascii=False,
            default=str,
        )

    (
        http_exchange_ids,
        http_exchange_errors,
        _http_exchange_warning,
    ) = await _verify_http_exchange_ids(ctx, http_exchange_ids)
    if http_exchange_errors:
        return json.dumps(
            {
                "success": False,
                "error": "Validation failed",
                "errors": http_exchange_errors,
            },
            ensure_ascii=False,
            default=str,
        )

    agent_name = inner.get("agent_name") if isinstance(inner.get("agent_name"), str) else None
    registry = get_global_candidate_registry()
    candidate = registry.submit(
        finder_id=str(me),
        finder_name=agent_name,
        payload={
            "title": title_clean,
            "description": description,
            "impact": impact,
            "target": target,
            "technical_analysis": technical_analysis,
            "poc_description": poc_description,
            "poc_script_code": poc_script_code,
            "evidence": evidence,
            "assumptions": assumptions,
            "counterevidence": counterevidence,
            "confidence": confidence,
            "confidence_rationale": clean_optional(confidence_rationale),
            "severity_change_conditions": severity_change_conditions,
            "fix_effort": clean_optional(fix_effort),
            "cvss_breakdown": cvss_breakdown,
            "finding_class": finding_class_clean,
            "endpoint": clean_optional(endpoint),
            "method": clean_optional(method),
            "cve": clean_optional(cve),
            "cwe": clean_optional(cwe),
            "code_locations": code_locations,
            "http_exchange_ids": http_exchange_ids,
        },
    )

    root_id = _root_agent_id(coordinator)
    if root_id is not None and root_id != me:
        await coordinator.send(
            root_id,
            {
                "from": str(me),
                "type": "candidate",
                "priority": "high",
                "content": (
                    f"Finding candidate {candidate['id']} submitted by "
                    f"{agent_name or me}: {title_clean} "
                    f"(class={finding_class}). Spawn independent validation "
                    f"agent(s) (role=validation) to reproduce it cleanly and "
                    f"answer the HumanReview gate before it is filed. The "
                    f"full payload is in the candidate registry under "
                    f"{candidate['id']}."
                ),
                "candidate_id": candidate["id"],
            },
        )

    return json.dumps(
        {
            "success": True,
            "candidate_id": candidate["id"],
            "status": "submitted_for_validation",
            "message": (
                f"Candidate {candidate['id']} routed to the root agent for "
                "independent validation. Do NOT re-submit or file it yourself. "
                "You may keep testing or call `agent_finish`; validation proceeds "
                "independently."
            ),
        },
        ensure_ascii=False,
        default=str,
    )


@function_tool(timeout=60, strict_mode=False)
async def reject_finding_candidate(
    ctx: RunContextWrapper,
    candidate_id: str,
    reason: str,
) -> str:
    """Reject a finding candidate after independent validation disproved it.

    Validation agents use this when the clean reproduction FAILED — the PoC
    did not reproduce, the evidence was misread, or the behavior is intended.
    A rejected candidate settles immediately: the finder is unblocked and the
    finding never enters the bucket. State the specific disproving evidence.

    Args:
        candidate_id: The candidate id (``cand-NNNN``) from your validation task.
        reason: What the clean reproduction showed and why the finding is not
            real (include the disproving evidence).
    """
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    coordinator = inner.get("coordinator")
    me = inner.get("agent_id")
    if coordinator is None or me is None:
        return json.dumps(
            {"success": False, "error": "Agent coordinator or agent_id missing in run context"},
            ensure_ascii=False,
            default=str,
        )
    if not str(reason).strip():
        return json.dumps(
            {
                "success": False,
                "error": "A rejection reason with the disproving evidence is required.",
            },
            ensure_ascii=False,
            default=str,
        )

    registry = get_global_candidate_registry()
    candidate = registry.get(candidate_id)
    if candidate is None:
        return json.dumps(
            {
                "success": False,
                "error": f"CANDIDATE_NOT_FOUND: {candidate_id} is not in the candidate registry.",
            },
            ensure_ascii=False,
            default=str,
        )
    if not registry.mark_rejected(candidate_id, reason.strip(), str(me)):
        return json.dumps(
            {
                "success": False,
                "error": (
                    f"CANDIDATE_ALREADY_SETTLED: {candidate_id} is already "
                    f"{candidate['status']} — no rejection needed."
                ),
            },
            ensure_ascii=False,
            default=str,
        )

    finder_id = candidate.get("finder_id")
    root_id = _root_agent_id(coordinator)
    for target in {root_id, finder_id} - {None, str(me)}:
        await coordinator.send(
            str(target),
            {
                "from": str(me),
                "type": "candidate_verdict",
                "priority": "high",
                "content": (
                    f"Candidate {candidate['id']} REJECTED by validation: "
                    f"{candidate['payload'].get('title', '')} — {reason.strip()}"
                ),
                "candidate_id": candidate["id"],
            },
        )

    return json.dumps(
        {
            "success": True,
            "candidate_id": candidate["id"],
            "status": "rejected",
            "message": (
                f"Candidate {candidate['id']} rejected. The finder has been "
                "unblocked and the finding will not enter the bucket."
            ),
        },
        ensure_ascii=False,
        default=str,
    )
