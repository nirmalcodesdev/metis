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
from metis.tools.reporting.tool import (
    _normalize_code_locations,
    _validate_code_locations,
    _verify_http_exchange_ids,
)


def _root_agent_id(coordinator: Any) -> str | None:
    """Return the root agent's id (the registered agent without a parent)."""
    parent_of = getattr(coordinator, "parent_of", None)
    if isinstance(parent_of, dict):
        for agent_id, parent_id in parent_of.items():
            if parent_id is None:
                return str(agent_id)
    return None


def _parent_agent_id(
    coordinator: Any, agent_id: str | None, inner: dict[str, Any] | None = None
) -> str | None:
    """Return the parent id for ``agent_id`` if recorded on ``coordinator`` or in ``inner``."""
    if not agent_id:
        return None
    parent_of = getattr(coordinator, "parent_of", None)
    if isinstance(parent_of, dict):
        parent = parent_of.get(agent_id)
        if parent is not None:
            return str(parent)
    if inner and inner.get("parent_id"):
        return str(inner["parent_id"])
    return None


def _format_candidate_message(
    *,
    candidate_id: str,
    finder_label: str,
    title: str,
    finding_class: str,
    payload: dict[str, Any],
) -> str:
    """Format the validation dispatch message including white-box patch metadata."""
    lines = [
        f"Finding candidate {candidate_id} submitted by {finder_label}: {title} "
        f"(class={finding_class}). Spawn independent validation agent(s) "
        "(role=validation) to reproduce it cleanly and answer the HumanReview gate "
        f"before it is filed. The full payload is in the candidate registry under {candidate_id}."
    ]
    if payload.get("trace_summary"):
        lines.append(f"Trace summary: {str(payload['trace_summary'])[:300]}")
    locs = payload.get("code_locations") or []
    patch_files = [
        f"{loc.get('file')}:{loc.get('start_line')}"
        for loc in locs
        if isinstance(loc, dict) and loc.get("file") and loc.get("fix_after")
    ]
    if patch_files:
        lines.append(f"Attached white-box patches for: {', '.join(patch_files)}")
    if payload.get("remediation_steps"):
        lines.append(f"Remediation steps: {str(payload['remediation_steps'])[:240]}")
    if payload.get("fix_verification"):
        lines.append(f"Fix verification: {str(payload['fix_verification'])[:240]}")
    if payload.get("fix_pr_title"):
        lines.append(f"Suggested PR title: {payload['fix_pr_title']}")
    return "\n".join(lines)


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
    remediation_steps: str | None = None,
    fix_verification: str | None = None,
    fix_pr_title: str | None = None,
    fix_pr_body: str | None = None,
    trace_summary: str | None = None,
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
        code_locations: White-box source locations (``file``, ``start_line``,
            ``end_line``, ``snippet``, ``label``, ``fix_before``, ``fix_after``).
        http_exchange_ids: Caido exchange IDs proving the finding (from
            ``list_requests``). The validator must produce its OWN fresh ids
            on top of these.
        remediation_steps: Concrete code/config changes needed to remediate the flaw.
        fix_verification: How the proposed fix was (or should be) verified against the PoC.
        fix_pr_title: Optional pull-request title for the white-box remediation patch.
        fix_pr_body: Optional pull-request description for the white-box patch.
        trace_summary: End-to-end static source-to-sink trace summary for static findings.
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

    normalized_locations = _normalize_code_locations(code_locations)
    workspace_root = inner.get("workspace_root")
    if normalized_locations and workspace_root is not None:
        loc_errors = _validate_code_locations(
            normalized_locations,
            workspace_root=workspace_root,
        )
        if loc_errors:
            return json.dumps(
                {
                    "success": False,
                    "error": "Validation failed",
                    "errors": loc_errors,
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
    payload: dict[str, Any] = {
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
        "code_locations": normalized_locations
        if normalized_locations is not None
        else code_locations,
        "http_exchange_ids": http_exchange_ids,
        "remediation_steps": clean_optional(remediation_steps),
        "fix_verification": clean_optional(fix_verification),
        "fix_pr_title": clean_optional(fix_pr_title),
        "fix_pr_body": clean_optional(fix_pr_body),
        "trace_summary": clean_optional(trace_summary),
    }
    registry = get_global_candidate_registry()
    candidate = registry.submit(
        finder_id=str(me),
        finder_name=agent_name,
        payload=payload,
    )

    msg_content = _format_candidate_message(
        candidate_id=candidate["id"],
        finder_label=str(agent_name or me),
        title=title_clean,
        finding_class=finding_class,
        payload=payload,
    )
    if str(finding_class_clean or "").lower() in {"denial_of_service", "dos_availability"}:
        msg_content += (
            "\n\n[DoS Circuit Breaker Alert] A Denial-of-Service candidate was submitted. "
            "If the target is now persistently unresponsive, stop any non-DoS sibling solvers "
            "via stop_agent so they do not burn turns polling a dead target."
        )
    root_id = _root_agent_id(coordinator)
    parent_id = _parent_agent_id(coordinator, str(me), inner)

    if parent_id is not None and parent_id != root_id and parent_id != str(me):
        # Direct parent coordinator owns validation
        await coordinator.send(
            parent_id,
            {
                "from": str(me),
                "type": "candidate",
                "priority": "high",
                "content": msg_content,
                "candidate_id": candidate["id"],
            },
        )
        if root_id is not None and root_id != str(me):
            names = getattr(coordinator, "names", {})
            parent_name = names.get(parent_id, parent_id) if isinstance(names, dict) else parent_id
            finder_label = str(agent_name or me)
            await coordinator.send(
                root_id,
                {
                    "from": str(me),
                    "type": "candidate_notification",
                    "priority": "normal",
                    "content": (
                        f"[Candidate Notification] Candidate {candidate['id']} ({title_clean}) was submitted by "
                        f"leaf worker {finder_label} to its coordinator {parent_name}. "
                        f"The coordinator {parent_name} owns spawning the validation agent. "
                        f"Root MUST NOT spawn a validator for this candidate; wait for the coordinator to settle it."
                    ),
                    "candidate_id": candidate["id"],
                },
            )
        recipient_desc = "your parent coordinator"
    else:
        # Finder was spawned directly by Root (flat run or 2-tier)
        target_id = parent_id or root_id
        if target_id is not None and target_id != str(me):
            await coordinator.send(
                target_id,
                {
                    "from": str(me),
                    "type": "candidate",
                    "priority": "high",
                    "content": msg_content,
                    "candidate_id": candidate["id"],
                },
            )
        recipient_desc = "the root agent"

    return json.dumps(
        {
            "success": True,
            "candidate_id": candidate["id"],
            "status": "submitted_for_validation",
            "message": (
                f"Candidate {candidate['id']} routed to {recipient_desc} for "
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
    parent_id = _parent_agent_id(coordinator, str(finder_id) if finder_id else None)
    for target in {root_id, finder_id, parent_id} - {None, str(me)}:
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
