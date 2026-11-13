"""``finish_scan`` — root-agent termination + executive report persistence."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from typing import Any

from agents import RunContextWrapper, function_tool

from metis.core.agents import coordinator_from_context


logger = logging.getLogger(__name__)

_CORE_HIGH_IMPACT_CLASSES: dict[str, dict[str, Any]] = {
    "idor": {
        "display_name": (
            "IDOR/BOLA (Insecure Direct Object Reference / Broken Object Level Authorization)"
        ),
        "cwe_numbers": frozenset({"639", "284", "285", "862", "863", "915"}),
        "keywords": (
            "idor",
            "bola",
            "bfla",
            "object level",
            "direct object",
            "authorization bypass",
            "broken authorization",
            "privilege escalation",
            "access control",
            "mass assignment",
            "mass_assignment",
        ),
    },
    "account_takeover_auth": {
        "display_name": (
            "Account Takeover and Authentication Flaws (OAuth/SSO, Password Reset Poisoning, CORS Exfiltration, Session Hijacking)"
        ),
        "cwe_numbers": frozenset({"287", "306", "384", "640", "601", "942", "798"}),
        "keywords": (
            "account takeover",
            "ato",
            "oauth",
            "password reset",
            "password_reset",
            "cors",
            "session fixation",
            "token leakage",
            "host header injection",
            "jwt bypass",
            "sso bypass",
            "magic link",
            "authentication bypass",
            "broken authentication",
        ),
    },
    "sqli": {
        "display_name": ("SQL Injection (SQLi - Blind, Error-based, Time-based, In-band)"),
        "cwe_numbers": frozenset({"89", "564", "943"}),
        "keywords": (
            "sqli",
            "sql injection",
            "sql_injection",
            "database injection",
            "blind sql",
            "time-based sql",
            "boolean-based sql",
            "union select",
        ),
    },
    "xss": {
        "display_name": "XSS (Cross-Site Scripting - Reflected, Stored, DOM)",
        "cwe_numbers": frozenset({"79", "80", "83", "87"}),
        "keywords": (
            "xss",
            "cross-site scripting",
            "cross site scripting",
            "stored xss",
            "reflected xss",
            "dom xss",
            "script injection",
        ),
    },
    "rce": {
        "display_name": (
            "RCE (Remote Code Execution / Command Injection / SSTI / Deserialization)"
        ),
        "cwe_numbers": frozenset({"78", "94", "95", "1336", "502"}),
        "keywords": (
            "rce",
            "remote code execution",
            "command injection",
            "code injection",
            "ssti",
            "template injection",
            "deserialization",
        ),
    },
    "ssrf": {
        "display_name": ("SSRF (Server-Side Request Forgery - Cloud Metadata, Internal Pivot)"),
        "cwe_numbers": frozenset({"918"}),
        "keywords": (
            "ssrf",
            "server-side request forgery",
            "server side request forgery",
            "metadata injection",
            "169.254.169.254",
            "internal port scan",
            "internal network access",
        ),
    },
    "business_logic": {
        "display_name": (
            "Business Logic Flaws (Workflow Bypass, State Invariant Violations, Race Conditions)"
        ),
        "cwe_numbers": frozenset({"840", "841", "362", "799", "670"}),
        "keywords": (
            "business logic",
            "workflow bypass",
            "domain invariant",
            "race condition",
            "state manipulation",
            "double spending",
            "price tampering",
            "step skipping",
            "coupon reuse",
        ),
    },
    "secrets_exposed_assets": {
        "display_name": (
            "Secrets and Exposed Assets (Information Disclosure, Credential Leakage, "
            "Exposed Backups/Admin)"
        ),
        "cwe_numbers": frozenset({"200", "540", "552", "538", "798"}),
        "keywords": (
            "exposed asset",
            "exposed assets",
            "secret leakage",
            "leaked secret",
            "credential leakage",
            "sensitive information disclosure",
            "information disclosure",
            "exposed git",
            "exposed env",
            "backup file",
            "source map",
            "api key exposure",
            "token leakage",
        ),
    },
    "mass_assignment_api_exposure": {
        "display_name": (
            "Mass Assignment and API Over-exposure (Object Injection, Shadow APIs, "
            "Excessive Data Exposure)"
        ),
        "cwe_numbers": frozenset({"915", "213", "1059"}),
        "keywords": (
            "mass assignment",
            "api over-exposure",
            "api overexposure",
            "excessive data exposure",
            "object injection",
            "parameter binding",
            "shadow api",
            "undocumented endpoint",
            "zombie api",
        ),
    },
}


def _matches_target_class(item: dict[str, Any], target_class: str) -> bool:
    spec = _CORE_HIGH_IMPACT_CLASSES.get(target_class)
    if not spec:
        return False

    cwe_val = str(item.get("cwe") or "")
    cwe_nums = set(re.findall(r"\d+", cwe_val))
    if cwe_nums & spec["cwe_numbers"]:
        return True

    finding_class = (
        str(item.get("finding_class") or item.get("vulnerability_class") or "").strip().lower()
    )
    if finding_class and any(kw in finding_class for kw in spec["keywords"]):
        return True

    text_corpus = " ".join(
        str(item.get(field) or "").lower()
        for field in (
            "title",
            "description",
            "technical_analysis",
            "target",
            "poc_description",
            "surface",
            "vulnerability_class",
            "hypothesis",
            "falsification_test",
            "preconditions",
            "evidence",
            "risk_area",
        )
    )
    for kw in spec["keywords"]:
        if len(kw) <= 4:
            if re.search(rf"\b{re.escape(kw)}\b", text_corpus):
                return True
        elif kw in text_corpus:
            return True

    return False


def _is_target_covered_or_ruled_out(target_class: str) -> bool:
    spec = _CORE_HIGH_IMPACT_CLASSES.get(target_class)
    if not spec:
        return False

    try:
        from metis.tools.hypotheses.tools import get_hypotheses_snapshot

        hyps = get_hypotheses_snapshot()
        for hyp in hyps.values():
            if hyp.get("status") in {"ruled_out", "refuted"} and _matches_target_class(
                hyp, target_class
            ):
                return True
    except (ImportError, AttributeError):
        pass

    try:
        from metis.tools.coverage.tools import get_coverage_entries

        entries = get_coverage_entries()
        matching_surfaces: set[str] = set()
        for entry in entries:
            if entry.get("outcome") in {
                "no_issue_found",
                "ruled_out",
                "not_applicable",
                "reported",
            }:
                cwe_val = str(entry.get("cwe") or "")
                cwe_nums = set(re.findall(r"\d+", cwe_val))
                matched = bool(cwe_nums & spec["cwe_numbers"])
                if not matched:
                    text = f"{entry.get('risk_area', '')} {entry.get('surface', '')}".lower()
                    for kw in spec["keywords"]:
                        if len(kw) <= 4:
                            if re.search(rf"\b{re.escape(kw)}\b", text):
                                matched = True
                                break
                        elif kw in text:
                            matched = True
                            break
                if matched:
                    surface_name = str(entry.get("surface") or entry.get("risk_area") or "")
                    matching_surfaces.add(surface_name)

        # If total coverage entries across target > 3, require at least 2 distinct surfaces
        # to consider the vulnerability class addressed.
        if len(entries) > 3:
            return len(matching_surfaces) >= 2
        return len(matching_surfaces) >= 1
    except (ImportError, AttributeError):
        pass

    return False


def _check_unsettled_candidates(*, force: bool, is_budget_stopped: bool) -> str | None:
    """Refuse scan finalization while finding candidates await validation."""
    if force or is_budget_stopped:
        return None
    try:
        from metis.report.candidates import get_global_candidate_registry

        unsettled = get_global_candidate_registry().any_unsettled()
    except Exception:  # noqa: BLE001
        return None
    if not unsettled:
        return None
    ids = ", ".join(str(c["id"]) for c in unsettled[:6])
    return (
        f"CANDIDATES_UNSETTLED: Cannot finalize scan. {len(unsettled)} finding "
        f"candidate(s) are still awaiting independent validation ({ids}). "
        "Spawn validation agents (role=validation) to reproduce each candidate "
        "cleanly and file or reject it through the HumanReview gate — every "
        "candidate must settle into a validated report or an explicit "
        "rejection before the scan can finalize. You may call finish_scan "
        "with force=True only to abandon them deliberately."
    )


def _check_mandatory_high_impact_targets(
    report_state: Any,
    agent_graph: dict[str, Any],
    *,
    force: bool = False,
    is_budget_stopped: bool = False,
) -> str | None:
    if force or is_budget_stopped or report_state is None:
        return None

    vulns = getattr(report_state, "vulnerability_reports", [])
    agent_names = agent_graph.get("names", {})
    if not vulns and len(agent_names) <= 1:
        return None

    found_targets = {
        cls_key
        for cls_key in _CORE_HIGH_IMPACT_CLASSES
        if any(_matches_target_class(v, cls_key) for v in vulns)
    }

    missing_targets: list[str] = []
    for cls_key, spec in _CORE_HIGH_IMPACT_CLASSES.items():
        if cls_key not in found_targets and not _is_target_covered_or_ruled_out(cls_key):
            missing_targets.append(str(spec["display_name"]))

    if missing_targets:
        names_str = "; ".join(missing_targets)
        return (
            "MANDATORY_TARGETS_INCOMPLETE: Cannot finalize scan. Metis mandates thorough investigation "
            "and testing for primary high-impact targets (IDOR/BOLA, Account Takeover & Authentication, SQLi, XSS, RCE, SSRF, "
            "Business Logic, Secrets & Exposed Assets, Mass Assignment & API Over-exposure) "
            f"before finishing. Missing target investigations: [{names_str}]. Even if other high/critical findings exist, "
            "you MUST NOT leave these major attack classes uninvestigated! Deploy specialized subagents to vigorously "
            "test these attack surfaces. If these surfaces have been exhaustively tested and "
            "proven absent on this target, record explicit coverage (record_coverage with "
            "outcome='no_issue_found' or 'ruled_out') or resolve hypotheses ruling them out. "
            "If you have verified all surfaces, you may call finish_scan with force=True."
        )

    return None


def _sweep_late_oob_callbacks(report_state: Any) -> dict[str, Any]:
    """Poll OAST listeners one final time and identify any unreported callback hits."""
    try:
        from metis.tools.callbacks.tools import sweep_all_pending_callbacks

        reports_list = list(getattr(report_state, "vulnerability_reports", {}).values())
        reported_texts = [json.dumps(r, default=str) for r in reports_list]
        return sweep_all_pending_callbacks(reported_texts=reported_texts, poll_remote=True)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Late OOB callback sweep skipped: %s", exc)
        return {
            "total_registered_routes": 0,
            "total_hits": 0,
            "unreported_hits": [],
            "has_unreported_oob_hits": False,
        }


def _do_finish(  # noqa: PLR0911
    *,
    parent_id: str | None,
    executive_summary: str,
    methodology: str,
    technical_analysis: str,
    recommendations: str,
    agent_graph: dict[str, Any],
    force: bool = False,
    is_budget_stopped: bool = False,
    hunt_time_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if parent_id is not None:
        return {
            "success": False,
            "error": (
                "This tool can only be used by the root/main agent. "
                "If you are a subagent, use agent_finish instead"
            ),
        }

    errors: list[str] = []
    if not executive_summary.strip():
        errors.append("Executive summary cannot be empty")
    if not methodology.strip():
        errors.append("Methodology cannot be empty")
    if not technical_analysis.strip():
        errors.append("Technical analysis cannot be empty")
    if not recommendations.strip():
        errors.append("Recommendations cannot be empty")
    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}

    # Time-based hunt gate: if a hunt duration is active, prevent early termination
    # unless budget limit or reserve stop is hit.
    if hunt_time_status and hunt_time_status.get("is_time_gate_active") and not is_budget_stopped:
        duration_min = hunt_time_status.get("hunt_duration_seconds", 0) / 60
        elapsed_min = hunt_time_status.get("elapsed_seconds", 0) / 60
        remaining_min = hunt_time_status.get("remaining_seconds", 0) / 60
        pct = hunt_time_status.get("elapsed_pct", 0) * 100
        phase = (
            hunt_time_status.get("phase") or hunt_time_status.get("wave_name") or "Active Hunting"
        )
        return {
            "success": False,
            "scan_completed": False,
            "error": (
                f"TIME_GATE_ACTIVE: Cannot finalize scan yet. Hunt duration is set to {duration_min:.0f} minutes. "
                f"Only {elapsed_min:.1f} minutes have elapsed ({pct:.1f}%). "
                f"Currently in: {phase}. "
                f"Remaining hunt time: {remaining_min:.1f} minutes. "
                "Metis mandates continuous autonomous testing across the allocated duration. "
                "DO NOT finish early! Use this remaining time to: "
                "1) Spawn leaf workers on un-probed endpoints and query/body parameters. "
                "2) Test business logic state machines, race conditions, and role-separation invariants. "
                "3) Execute parser differentials and mutation-based injection payloads. "
                "4) Check synthesized attack chains across discovered primitives. "
                "Once the hunt time reaches 85%+, you will be prompted to begin final report synthesis."
            ),
            "hunt_time_status": hunt_time_status,
        }

    try:
        from metis.report.state import get_global_report_state

        report_state = get_global_report_state()
        if report_state is None:
            logger.warning("No global report state; scan results not persisted")
            return {
                "success": True,
                "scan_completed": True,
                "message": "Scan completed (not persisted)",
                "warning": "Results could not be persisted - report state unavailable",
            }

        gate_error = _check_mandatory_high_impact_targets(
            report_state,
            agent_graph,
            force=force,
            is_budget_stopped=is_budget_stopped,
        )
        if gate_error is not None:
            return {
                "success": False,
                "scan_completed": False,
                "error": gate_error,
            }

        candidate_gate = _check_unsettled_candidates(
            force=force,
            is_budget_stopped=is_budget_stopped,
        )
        if candidate_gate is not None:
            return {
                "success": False,
                "scan_completed": False,
                "error": candidate_gate,
            }

        oob_sweep = _sweep_late_oob_callbacks(report_state)
        if oob_sweep.get("has_unreported_oob_hits") and not force and not is_budget_stopped:
            unreported = oob_sweep.get("unreported_hits") or []
            return {
                "success": False,
                "scan_completed": False,
                "error": (
                    "UNREPORTED_ASYNC_OAST_CALLBACKS: Cannot finalize scan yet. A final "
                    "Out-of-Band (OAST) callback sweep detected "
                    f"{len(unreported)} delayed HTTP/DNS callback interaction(s) (e.g. from "
                    "background queues, webhooks, PDF renderers, or Blind XSS) that have not "
                    "been reported via create_vulnerability_report. Review 'unreported_oob_hits', "
                    "file the confirmed blind vulnerability (citing its correlation_token or "
                    "callback path), or pass force=True if verified benign."
                ),
                "unreported_oob_hits": unreported,
            }

        report_state.update_scan_final_fields(
            executive_summary=executive_summary.strip(),
            methodology=methodology.strip(),
            technical_analysis=technical_analysis.strip(),
            recommendations=recommendations.strip(),
        )
        vuln_count = len(report_state.vulnerability_reports)
        coverage_summary = _coverage_summary(agent_graph)
        coverage_summary["oob_callback_summary"] = {
            "total_registered_routes": oob_sweep.get("total_registered_routes", 0),
            "total_hits": oob_sweep.get("total_hits", 0),
            "unreported_hits_count": len(oob_sweep.get("unreported_hits") or []),
        }
    except (ImportError, AttributeError) as e:
        logger.exception("finish_scan persistence failed")
        return {"success": False, "error": f"Failed to complete scan: {e!s}"}

    logger.info(
        "finish_scan: completed scan with %d vulnerability report(s)",
        vuln_count,
    )
    result: dict[str, Any] = {
        "success": True,
        "scan_completed": True,
        "message": "Scan completed successfully",
        "vulnerabilities_found": vuln_count,
    }
    result.update(coverage_summary)
    return result


def _coverage_summary(agent_graph: dict[str, Any]) -> dict[str, Any]:
    """Coverage counts, unresolved surfaces, and gaps the runtime can see.

    The gap list is derived from the agent graph rather than from the ledger,
    so it catches the failure the ledger cannot: a risk class an agent was
    equipped for and never accounted for. Surfacing it here — in the response
    to the call that ends the scan — is the last point at which the root agent
    can still dispatch work or record the class as unresolved instead of
    letting the report imply it was clean.
    """
    from metis.report.coverage import agents_from_graph, skill_coverage_gaps
    from metis.tools.coverage.tools import get_coverage_entries, outcome_counts
    from metis.tools.hypotheses.tools import get_unresolved_hypotheses

    unresolved_hyps = get_unresolved_hypotheses()
    entries = get_coverage_entries()
    if not entries:
        base_summary: dict[str, Any] = {
            "coverage_recorded": 0,
            "coverage_warning": (
                "No coverage was recorded for this scan. The report cannot show which "
                "surfaces were reviewed and cleared — only what was found. Use "
                "record_coverage during testing so future scans can report negative space."
            ),
        }
        if unresolved_hyps:
            base_summary["unresolved_hypotheses"] = [
                {
                    "id": h.get("id", ""),
                    "surface": h.get("surface", ""),
                    "vuln_class": h.get("vuln_class", ""),
                    "status": h.get("status", ""),
                }
                for h in unresolved_hyps
            ]
            base_summary["hypothesis_warning"] = (
                f"{len(unresolved_hyps)} hypothesis(es) remain unresolved (proposed/testing). "
                "Confirm, refute, or mark them inconclusive before closing out."
            )
        return base_summary

    counts = outcome_counts()
    summary: dict[str, Any] = {
        "coverage_recorded": len(entries),
        "coverage_outcomes": counts,
    }
    if unresolved_hyps:
        summary["unresolved_hypotheses"] = [
            {
                "id": h.get("id", ""),
                "surface": h.get("surface", ""),
                "vuln_class": h.get("vuln_class", ""),
                "status": h.get("status", ""),
            }
            for h in unresolved_hyps
        ]
        summary["hypothesis_warning"] = (
            f"{len(unresolved_hyps)} hypothesis(es) remain unresolved (proposed/testing). "
            "Confirm, refute, or mark them inconclusive before closing out."
        )
    unresolved = [e for e in entries if e.get("outcome") == "needs_follow_up"]
    if unresolved:
        summary["coverage_warning"] = (
            f"{len(unresolved)} surface(s) closed as 'needs_follow_up' and remain "
            "unresolved. These should be represented in the report as areas requiring "
            "further review rather than omitted."
        )
        summary["unresolved_surfaces"] = [
            {"surface": e.get("surface", ""), "risk_area": e.get("risk_area", "")}
            for e in unresolved
        ]

    gaps = skill_coverage_gaps(entries, agents_from_graph(agent_graph))
    if gaps:
        summary["coverage_gaps"] = [gap["detail"] for gap in gaps]
        summary["coverage_gap_warning"] = (
            f"{len(gaps)} risk class(es) assigned to agents have no coverage entry and "
            "will be published as unexamined. Record them (or a needs_follow_up row) "
            "before the report goes out."
        )
    return summary


@function_tool(timeout=60)
async def finish_scan(
    ctx: RunContextWrapper,
    executive_summary: str,
    methodology: str,
    technical_analysis: str,
    recommendations: str,
    force: bool = False,
) -> str:
    """Finalize the scan — persist the customer-facing report.

    **Root-agent only.** Subagents must call ``agent_finish`` from the
    multi-agent graph tools instead. Calling this finalizes everything:

    1. Verifies you are the root agent.
    2. Writes the four narrative sections to the scan record.
    3. Marks the scan completed and stops execution.

    **This is a terminal action, not a status probe.** Whatever you pass
    is persisted VERBATIM as the final, customer-facing report and then
    execution stops. There is no draft mode and no second chance: never
    submit placeholder, provisional, or "checking if done" text in any
    field, and never call ``finish_scan`` to poll whether subagents are
    done (use ``view_agent_graph`` / ``wait_for_agents`` for that).
    Call it exactly ONCE, only when every field holds genuine, finished
    assessment prose.

    **Pre-flight checklist (mandatory — do not skip):**

    1. **Call ``view_agent_graph`` first.** Inspect every entry in the
       summary. If ANY agent is in ``running`` / ``waiting`` state,
       you MUST NOT call ``finish_scan`` yet —
       wrap them up first via ``send_message_to_agent`` (ask them to
       finish), ``wait_for_agents`` (block until their report
       arrives), or ``stop_agent`` (graceful cancel). Only ``completed``
       / ``crashed`` / ``stopped`` agents are safe to leave behind.
       Calling ``finish_scan`` while children are alive orphans their
       work and produces an incomplete report.
    2. It's a good idea to call ``list_reports`` before finishing to
       review every finding filed in this scan (use ``get_report`` for
       full detail on any of them) so your ``executive_summary`` /
       ``technical_analysis`` are grounded in what was actually reported
       — don't invent or omit findings. All vulnerabilities you found are
       filed via ``create_vulnerability_report`` — or, for known-CVE
       dependency findings, ``create_dependency_report`` (un-reported
       findings are not tracked and not credited). A dependency CVE
       already filed via ``create_dependency_report`` counts as reported;
       it does NOT need re-filing here and does NOT block finishing.
    3. Don't double-report — one report per distinct vulnerability.
    4. **Attack-chaining gate.** Do NOT finish until you have genuinely
       considered chaining the confirmed findings into higher-impact,
       end-to-end attack paths and tested every plausibly-related
       combination. You may rule out combinations you can confidently
       call unrelated — note why instead of padding chains. Any
       validated chain must already be filed via
       ``create_vulnerability_report`` — a demonstrated end-to-end chain
       is a PoC-backed vulnerability, so it uses that tool even when one
       link is a dependency CVE (the standalone CVE stays in its own
       ``create_dependency_report``) — and surfaced prominently in
       ``executive_summary`` / ``technical_analysis``. Finding no real
       chain after a serious attempt is acceptable; skipping the
       chaining reasoning, or ignoring a plausibly-related combination,
       is not.
    5. **Coverage reconciliation.** Call ``list_coverage`` and check
       what was actually assessed against the surfaces you enumerated
       during reconnaissance. Every surface you dispatched work on
       should have a coverage entry; anything still open should be a
       ``needs_follow_up`` row, not a silent omission. If a significant
       surface has no entry at all, dispatch an agent to cover it or
       record it as ``needs_follow_up`` before finishing. The response
       from this tool reports coverage counts and any unresolved rows.
    6. **Mandatory high-impact targets gate.** Informational observations
       (such as missing headers, TLS ciphers, or cookie flags) are primitives
       for chaining and must NEVER be filed as standalone vulnerability reports.
       A scan that only produces Low or Medium findings without attempting
       the primary targets is considered incomplete. You MUST NOT finish without
       actively investigating and seeking findings for the primary targets: (1) IDOR/BOLA, (2) SQLi, (3) XSS,
       (4) RCE, (5) SSRF, (6) Business Logic Flaws, (7) Secrets and Exposed
       Assets, and (8) Mass Assignment and API Over-exposure. If these attack
       surfaces have been thoroughly tested and proven absent, record
       coverage or hypotheses ruling them out before finishing, or
       provide force=True if all targets have been verified.

    **Calling this multiple times overwrites the previous report.**
    Make the single call comprehensive.

    **Report output rules** (this content may be rendered into generated
    reports):

    - Never mention internal infrastructure: no local/absolute paths
      (``/workspace/...``), no agent names, no sandbox/orchestrator/
      tooling references, no system prompts, no model-internal errors.
      Never leak internal identifiers (proxy request IDs, internal
      vulnerability report IDs, or any system-generated IDs) into any
      field.
    - Tone: formal, third-person, objective, concise. This is a
      consultant deliverable, not an engineering log.
    - Each section has a specific role:

        - ``executive_summary`` — for non-technical leadership. Risk
          posture, business impact (data exposure / compliance /
          reputation), notable criticals, overarching remediation
          theme.
        - ``methodology`` — frameworks followed (OWASP WSTG, PTES,
          OSSTMM, NIST), engagement type (black/gray/white box), scope
          and constraints, categories of testing performed. **No**
          internal execution detail.
        - ``technical_analysis`` — consolidated findings overview with
          severity model and systemic root causes. Reference individual
          vuln reports for repro steps; don't duplicate raw evidence.
        - ``recommendations`` — prioritized actions grouped by urgency
          (Immediate / Short-term / Medium-term), each with concrete
          remediation steps. End with retest/validation guidance.

    - **Formatting — use markdown in every field.** These fields may be
      rendered into generated reports, so structure them clearly: use
      ``**bold**`` for labels/emphasis, ``inline code`` for
      identifiers/paths/parameters, bullet or numbered lists for
      enumerations, and fenced code blocks (```` ```language ````) for
      any code/payload excerpts. Never emit one flat wall of prose or
      leave code unformatted.
    - **Each field is a section body, not a document.** The report adds
      the section title ("Executive Summary", "Methodology", ...) itself,
      so do NOT start a field with a heading such as ``# Executive
      Summary`` — it would print twice. Sub-headings (``##``) inside a
      field are fine.
    - If **zero** vulnerabilities were found, say so plainly and
      characterize the posture positively; ``technical_analysis`` should
      summarize the areas tested and confirm no issues, and
      ``recommendations`` should focus on general hardening.

    Example (abbreviated — mirror this structure, not the wording)::

        executive_summary:
            An external assessment of the **Acme Customer Portal**
            identified multiple weaknesses that could lead to
            unauthorized access to customer data.

            **Overall risk posture:** Elevated.

            **Key findings**
            - Confirmed SSRF in a URL-preview feature reaching internal
              network ranges.
            - Broken tenant isolation enabling cross-tenant data access.

            **Business impact**
            - Potential exposure of customer records across tenants.

        methodology:
            Conducted per the **OWASP WSTG**.

            **Engagement type:** Gray-box external test.
            **Scope:** `https://app.acme.example`, `.../api/v1/`.

            **Activities:** recon, authn/session review, authorization
            and tenant-isolation testing, input/SSRF testing.

        technical_analysis:
            **Severity model** reflects exploitability x impact.

            1. **SSRF in URL preview** (Critical) — insufficient
               destination validation; reaches link-local addresses.
            2. **Broken tenant isolation** (High) — object identifiers
               accepted without ownership checks.

            **Systemic themes:** authorization enforced inconsistently;
            no deny-by-default egress policy.

        recommendations:
            **Immediate**
            1. Remediate SSRF: enforce a destination allowlist,
               deny-by-default, re-validate on every redirect hop.

            **Short-term**
            2. Centralize authorization with deny-by-default middleware.

            **Retest & validation:** re-test immediate items to confirm
            SSRF and tenant-isolation controls hold.

    Args:
        executive_summary: Business-level summary for leadership.
        methodology: Frameworks, scope, and approach.
        technical_analysis: Consolidated findings + systemic themes.
        recommendations: Prioritized, actionable remediation.
        force: Bypass the mandatory high-impact targets gate (IDOR/BOLA, SQLi, XSS,
            RCE, SSRF, Business Logic, Secrets, Mass Assignment) if testing was
            exhaustively completed or surfaces are genuinely absent.
    """
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    coordinator = coordinator_from_context(inner)
    me = inner.get("agent_id")
    parent_id = inner.get("parent_id")
    is_budget_stopped = bool(
        coordinator is not None and (coordinator.reserve_stopped or coordinator.budget_stopped)
    )
    if coordinator is not None and parent_id is None and me is not None:
        active_agents = await coordinator.active_agents_except(me)
        if active_agents and coordinator.reserve_stopped:
            active_agents = []
    else:
        active_agents = []

    if active_agents:
        return json.dumps(
            {
                "success": False,
                "scan_completed": False,
                "error": (
                    "Cannot finish scan while child agents are still active. "
                    "Wait for completion, send them finish instructions, or stop them first"
                ),
                "active_agents": active_agents,
            },
            ensure_ascii=False,
            default=str,
        )

    hunt_time_status = coordinator.get_hunt_time_status() if coordinator is not None else None

    result = await asyncio.to_thread(
        _do_finish,
        parent_id=parent_id,
        executive_summary=executive_summary,
        methodology=methodology,
        technical_analysis=technical_analysis,
        recommendations=recommendations,
        agent_graph=await coordinator.snapshot() if coordinator is not None else {},
        force=force,
        is_budget_stopped=is_budget_stopped,
        hunt_time_status=hunt_time_status,
    )
    if (
        result.get("success")
        and result.get("scan_completed")
        and coordinator is not None
        and isinstance(me, str)
    ):
        await coordinator.set_status(me, "completed")
    return json.dumps(result, ensure_ascii=False, default=str)
