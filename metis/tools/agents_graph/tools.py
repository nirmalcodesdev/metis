"""Multi-agent graph tools backed by AgentCoordinator."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import uuid
from collections import Counter
from datetime import UTC, datetime
from typing import Any, Literal, get_args

from agents import RunContextWrapper, function_tool

from metis.core.agents import ACTIVE_STATUSES, AgentCoordinator, Status, coordinator_from_context
from metis.core.execution import notify_parent_on_terminal
from metis.core.hooks import LLM_TURN_KEY
from metis.report.state import get_global_report_state
from metis.skills import (
    infer_skills_from_context,
    normalize_skill_name,
    resolve_related_skills,
    validate_requested_skills,
)
from metis.tools.principals.tools import count_authenticated_principals


logger = logging.getLogger(__name__)


def _ctx(ctx: RunContextWrapper) -> dict[str, Any]:
    return ctx.context if isinstance(ctx.context, dict) else {}


def _filed_reports_by(agent_id: str) -> list[dict[str, Any]]:
    """Vulnerability reports the agent actually filed, from report state.

    The narrative ``findings`` an agent hands to ``agent_finish`` is prose; a
    parent that wants to act on a child's work needs the report ids. Read them
    from the report state rather than trusting the child's description.
    """
    state = get_global_report_state()
    if state is None:
        return []
    filed: list[dict[str, Any]] = []
    seen: set[str] = set()
    for report in state.get_existing_vulnerabilities():
        if report.get("agent_id") != agent_id:
            continue
        report_id = str(report.get("id") or "")
        if not report_id or report_id in seen:
            continue
        seen.add(report_id)
        filed.append(report)
    return filed


def _render_filed_report(report: dict[str, Any]) -> str:
    line = f"- {report.get('id')}"
    severity = report.get("severity")
    if severity:
        line += f" [{str(severity).upper()}]"
    title = report.get("title")
    if title:
        line += f" {title}"
    return line


def _render_completion_report(
    *,
    agent_name: str,
    agent_id: str,
    task: str,
    success: bool,
    result_summary: str,
    findings: list[str],
    recommendations: list[str],
    open_items: list[str],
    filed_reports: list[dict[str, Any]] | None = None,
) -> str:
    """Render a child's completion report as plain structured text.

    Goes into the parent's SDK session with coordinator-added sender
    metadata, so this body just carries the contents. No XML — no
    escaping concerns, no parser ambiguity.
    """
    status = "SUCCESS" if success else "FAILED"
    completion_time = datetime.now(UTC).isoformat()

    lines: list[str] = [
        f"== Completion report from {agent_name} ({agent_id}) ==",
        f"Status: {status}",
        f"Time: {completion_time}",
    ]
    if task:
        lines.append(f"Task: {task}")
    lines.append("")
    lines.append("Summary:")
    lines.append(result_summary or "(none)")
    if findings:
        lines.append("")
        lines.append("Findings:")
        lines.extend(f"- {f}" for f in findings)
    lines.append("")
    lines.append("Vulnerability reports filed by this agent (authoritative; use these ids):")
    if filed_reports:
        lines.extend(_render_filed_report(r) for r in filed_reports)
    else:
        lines.append("- (none)")
    lines.append("")
    lines.append("Open items (unresolved, need follow-up):")
    if open_items:
        lines.extend(f"- {o}" for o in open_items)
    else:
        lines.append("- (none)")
    if recommendations:
        lines.append("")
        lines.append("Recommendations:")
        lines.extend(f"- {r}" for r in recommendations)
    return "\n".join(lines)


@function_tool(timeout=30)
async def view_agent_graph(ctx: RunContextWrapper) -> str:
    """Print the multi-agent tree — every agent, its parent, its status.

    Use before spawning a new agent (don't duplicate work — check whether
    something specialized for that task already exists) and any time you
    want a snapshot of who's still ``running`` / ``waiting`` /
    ``completed`` / ``crashed`` / ``stopped``. Output is an indented
    bullet list with status in brackets; the agent that called this tool
    is marked ``← you``.
    """
    inner = _ctx(ctx)
    coordinator = coordinator_from_context(inner)
    me = inner.get("agent_id")
    if coordinator is None:
        return json.dumps(
            {"success": False, "error": "Agent coordinator not initialized in context"},
            ensure_ascii=False,
            default=str,
        )

    parent_of, statuses, names, _ = await coordinator.graph_snapshot()

    lines: list[str] = []

    def render(aid: str, depth: int) -> None:
        status = statuses.get(aid, "?")
        marker = "  ← you" if aid == me else ""
        lines.append(f"{'  ' * depth}- {names.get(aid, aid)} ({aid}) [{status}]{marker}")
        for child, p in parent_of.items():
            if p == aid:
                render(child, depth + 1)

    roots = [aid for aid, parent in parent_of.items() if parent is None]
    for root in roots:
        render(root, 0)

    counts = Counter(statuses.values())
    summary: dict[str, int] = {"total": len(parent_of)}
    for status_name in get_args(Status):
        summary[status_name] = counts.get(status_name, 0)
    result_data: dict[str, Any] = {
        "success": True,
        "graph_structure": "\n".join(lines) or "(no agents)",
        "summary": summary,
    }
    time_status = (
        coordinator.get_hunt_time_status() if hasattr(coordinator, "get_hunt_time_status") else {}
    )
    if time_status.get("has_duration"):
        result_data["hunt_clock"] = {
            "duration_minutes": round(time_status.get("duration_seconds", 0) / 60.0, 1),
            "elapsed_minutes": round(time_status.get("elapsed_seconds", 0) / 60.0, 1),
            "remaining_minutes": round(time_status.get("remaining_seconds", 0) / 60.0, 1),
            "pct_elapsed": round(time_status.get("pct_elapsed", 0), 1),
            "phase": time_status.get("phase", "Active Hunting"),
            "active_wave": time_status.get("active_wave"),
            "wave_name": time_status.get("wave_name"),
            "is_time_gate_active": time_status.get("is_time_gate_active"),
        }

    return json.dumps(
        result_data,
        ensure_ascii=False,
        default=str,
    )


@function_tool(timeout=30)
async def send_message_to_agent(
    ctx: RunContextWrapper,
    target_agent_id: str,
    message: str,
    message_type: Literal["query", "instruction", "information"] = "information",
    priority: Literal["low", "normal", "high", "urgent"] = "normal",
) -> str:
    """Send a message to another agent's inbox — sparingly.

    Inter-agent messages are appended to the target's SDK session and
    interrupt any active target turn so the next run cycle sees them.
    Use only when essential:

    - Sharing a discovered finding/credential another agent needs.
    - Asking a specialist a focused question.
    - Coordinating who covers what (avoid overlap).
    - Telling a child to wrap up or change course.

    **Don't** use for routine "hello/status" pings, for context the
    target already has (children inherit parent history), or when
    parent/child completion via ``agent_finish`` already covers the
    flow. In interactive runs a message wakes the target regardless of
    status, so a follow-up can restart a completed/stopped/failed agent.
    In non-interactive runs a finished agent is gone for good: the call
    fails with the target's status, and you should read its filed
    reports (``list_reports``) or spawn a new agent instead of waiting.

    Args:
        target_agent_id: Recipient's 8-char id.
        message: The full message body. Be specific — include payloads,
            URLs, or what you want them to do, not just headlines.
        message_type: ``query`` (you want a reply), ``instruction``
            (you're directing them), ``information`` (FYI, no reply
            expected). Default ``information``.
        priority: ``low`` / ``normal`` / ``high`` / ``urgent``.
    """
    inner = _ctx(ctx)
    coordinator = coordinator_from_context(inner)
    me = inner.get("agent_id")
    if coordinator is None or me is None:
        return json.dumps(
            {"success": False, "error": "Agent coordinator or agent_id missing in context"},
            ensure_ascii=False,
            default=str,
        )
    if target_agent_id == me:
        return json.dumps(
            {
                "success": False,
                "error": (
                    "Cannot send a message to yourself; use `think` to record a "
                    "private note, or `agent_finish` / `finish_scan` to terminate"
                ),
            },
            ensure_ascii=False,
            default=str,
        )

    msg_id = f"msg_{uuid.uuid4().hex[:8]}"
    delivered = await coordinator.send(
        target_agent_id,
        {
            "id": msg_id,
            "from": me,
            "content": message,
            "type": message_type,
            "priority": priority,
        },
    )
    if not delivered:
        _, status = await coordinator.reachability(target_agent_id)
        if status is None:
            error = f"Target agent '{target_agent_id}' not found"
        else:
            error = (
                f"Target agent '{target_agent_id}' is '{status}' and cannot be woken in "
                "this run; it will never read this message. Its filed reports are in "
                "list_reports / get_report. Do not wait_for_agents on it - spawn a new "
                "agent if more work is needed."
            )
        return json.dumps(
            {
                "success": False,
                "error": error,
                "target_agent_id": target_agent_id,
                "target_status": status,
                "delivery_status": "not_delivered",
            },
            ensure_ascii=False,
            default=str,
        )
    return json.dumps(
        {
            "success": True,
            "message_id": msg_id,
            "target_agent_id": target_agent_id,
            "delivery_status": "delivered",
        },
        ensure_ascii=False,
        default=str,
    )


def _session_items_payload(items: list[Any]) -> list[dict[str, Any]]:
    payload: list[dict[str, Any]] = []
    for item in items:
        if isinstance(item, dict):
            role = item.get("role")
            content = item.get("content")
            payload.append({"role": role, "content": content})
        else:
            payload.append({"content": str(item)})
    return payload


_WAIT_DEFAULT_TIMEOUT_S = 300
# Enforced by the SDK around the whole tool call, so it caps an oversized
# ``timeout_seconds`` the model asks for. One second of headroom lets the
# tool's own timeout fire first and return a clean result.
_WAIT_HARD_CEILING_S = _WAIT_DEFAULT_TIMEOUT_S + 1
_WAITED_TURN_KEY = "waited_llm_turn"


@function_tool(timeout=_WAIT_HARD_CEILING_S)
async def wait_for_agents(  # noqa: PLR0911
    ctx: RunContextWrapper,
    reason: str = "Waiting for messages from other agents",
    timeout_seconds: int = _WAIT_DEFAULT_TIMEOUT_S,
) -> str:
    """Pause until another AGENT messages you (or the timeout elapses).

    Use when you have nothing useful to do until a child or peer
    responds — typically after spawning subagents and you want their
    completion reports. You resume the instant any message arrives, so
    size ``timeout_seconds`` to the work you're awaiting.

    **Issue exactly one wait, then stop and react to what it returns.**
    This call blocks and resumes on its own; it is not a poll you repeat.
    Do not write out a wait/check loop ahead of time — a second wait in
    the same turn returns immediately without waiting.

    **This tool is only for waiting on other agents.** Two things it is
    NOT for:

    - **Waiting for the user.** Write your reply as plain text, then call
      ``wait_for_user`` to hand control back.
    - **Waiting for a long-running command.** This tool does not watch
      processes at all — it sleeps until a *message* arrives, so it
      burns the full timeout even if your command finished a second
      later. Poll the process instead: ``exec_command`` returns a
      session/process id, and ``write_stdin`` with ``chars=""`` returns
      as soon as there is new output or the process exits.

    **Critical caveats:**

    - **Never** call this if you have no agents left to hear from —
      that just strands you until the timeout. Call ``finish_scan``
      (root) or ``agent_finish`` (subagent) instead.
    - If you're waiting on an agent that **isn't your child**, message
      it first asking it to ping you when done — otherwise it has no
      reason to send to your inbox and you'll wait the full timeout.
    - Children update the parent automatically via ``agent_finish``
      → no extra coordination needed.

    Args:
        reason: One-line note shown in graph snapshots while you're
            waiting (helps a human or sibling agent debug who's stuck
            on what).
        timeout_seconds: Max seconds to wait (default 300, and values above
            that are cut short by a hard ceiling). This is only
            a cap — the tool returns the INSTANT a message arrives, so a
            larger value never makes you wait longer when the reply does
            come. Right-size it to what you're waiting on: a short wait
            (e.g. 10-60s) for a quick ack or a small/fast subtask, and a
            longer one (e.g. ~100-200s) only for genuinely long-running
            work (deep recon, exploitation, a full sub-scan). The cap only
            bites when the expected message never arrives — so an oversized
            timeout on a trivial wait just strands you idle until it
            elapses. On timeout the tool returns and you decide whether to
            keep working or wait again.
    """
    inner = _ctx(ctx)
    coordinator = coordinator_from_context(inner)
    me = inner.get("agent_id")
    interactive = bool(inner.get("interactive", False))
    if coordinator is None or me is None:
        return json.dumps(
            {"success": False, "error": "Agent coordinator or agent_id missing in context"},
            ensure_ascii=False,
            default=str,
        )

    turn = inner.get(LLM_TURN_KEY)
    if turn is not None and inner.get(_WAITED_TURN_KEY) == turn:
        return json.dumps(
            {
                "success": True,
                "wait_outcome": "already_waited",
                "reason": reason,
                "note": (
                    "You already waited in this turn. A single wait_for_agents blocks and "
                    "resumes on its own, so queueing more waits only strands you — issue one "
                    "wait, then react to what it returns."
                ),
            },
            ensure_ascii=False,
            default=str,
        )
    inner[_WAITED_TURN_KEY] = turn

    async with coordinator._lock:
        stopped = coordinator.statuses.get(me) == "stopped"
    if stopped:
        return json.dumps(
            {
                "success": True,
                "wait_outcome": "stopped",
                "reason": reason,
                "note": "Wait ended because this agent is stopped.",
            },
            ensure_ascii=False,
            default=str,
        )

    pending, items = await coordinator.consume_pending(me, include_items=True)
    if pending > 0:
        await coordinator.mark_running(me)
        return json.dumps(
            {
                "success": True,
                "wait_outcome": "message_arrived",
                "pending_messages": pending,
                "messages": _session_items_payload(items),
                "reason": reason,
            },
            ensure_ascii=False,
            default=str,
        )

    if interactive:
        await coordinator.park_waiting(me, wait_kind="agents")
        return json.dumps(
            {
                "success": True,
                "wait_outcome": "waiting",
                "reason": reason,
                "note": "Agent parked; execution will resume when a message arrives.",
            },
            ensure_ascii=False,
            default=str,
        )

    # Non-interactive agents cannot be woken once terminal, so with nobody
    # running or waiting there is no message left to wait for.
    if not await coordinator.active_agents_except(me):
        _, statuses, names, _ = await coordinator.graph_snapshot()
        return json.dumps(
            {
                "success": True,
                "wait_outcome": "no_active_agents",
                "reason": reason,
                "agents": [
                    {"agent_id": aid, "name": names.get(aid, aid), "status": status}
                    for aid, status in statuses.items()
                    if aid != me
                ],
                "note": (
                    "No other agent is running or waiting, so no message can arrive. "
                    "Finished agents' results are in list_reports / get_report and their "
                    "completion reports are already in your history. Continue your own "
                    "work, spawn a new agent, or finish."
                ),
            },
            ensure_ascii=False,
            default=str,
        )

    await coordinator.park_waiting(me, wait_kind="agents")
    try:
        await asyncio.wait_for(coordinator.wait_for_message(me), timeout_seconds)
    except TimeoutError:
        await coordinator.mark_running(me)
        active_children = await coordinator.active_descendants(me)
        if active_children:
            timeout_note = (
                "No messages within timeout — your child workers are still running or waiting. "
                "Call wait_for_agents() again to await their completion. "
                "Do NOT call agent_finish while your child workers are active."
            )
        else:
            timeout_note = "No messages within timeout — continue work or call agent_finish."

        return json.dumps(
            {
                "success": True,
                "wait_outcome": "timeout",
                "timeout_seconds": timeout_seconds,
                "reason": reason,
                "note": timeout_note,
            },
            ensure_ascii=False,
            default=str,
        )

    async with coordinator._lock:
        stopped = coordinator.statuses.get(me) == "stopped"
    if stopped:
        return json.dumps(
            {
                "success": True,
                "wait_outcome": "stopped",
                "reason": reason,
                "note": "Wait ended because this agent is stopped.",
            },
            ensure_ascii=False,
            default=str,
        )

    pending, items = await coordinator.consume_pending(me, include_items=True)
    await coordinator.mark_running(me)

    return json.dumps(
        {
            "success": True,
            "wait_outcome": "message_arrived",
            "pending_messages": pending,
            "messages": _session_items_payload(items),
            "reason": reason,
        },
        ensure_ascii=False,
        default=str,
    )


def _check_spawn_permissions_and_gates(
    *,
    coordinator: AgentCoordinator,
    parent_id: str,
    parent_ctx: dict[str, Any],
    name: str,
    task: str,
    skills: list[str],
) -> str | None:
    """Validate orchestration role permissions and authentication gates before spawning.

    Returns an error message string if spawning is prohibited, or None if valid.
    """
    is_parent_root = coordinator.parent_of.get(parent_id) is None
    parent_meta = coordinator.metadata.get(parent_id) or {}
    parent_role = parent_meta.get("role") or parent_ctx.get("role")

    depth = coordinator.depth_of(parent_id) if hasattr(coordinator, "depth_of") else 0
    if depth >= 2:
        return (
            f"MAX_DEPTH_REACHED: Agent '{parent_id}' is at depth {depth} (leaf worker tier). "
            "Hierarchical agent spawning is capped at depth 2 (Root -> Coordinator -> Leaf Worker). "
            "Leaf workers must execute their testing directly using their own tools and report back."
        )

    if not is_parent_root and parent_role != "coordinator":
        return (
            f"PERMISSION_DENIED: Specialist subagent '{parent_id}' cannot spawn child agents. "
            "Only the Root Coordinator or Tier-1 Coordinator subagents can spawn child agents. Workers must accomplish their tasks "
            "directly using their own tools, or report back to the coordinator."
        )

    # Authentication Gate: Prevent premature IDOR/BOLA/authorization subagent spawns
    # when 0 authenticated principals are registered in the Principal Vault.
    is_access_control = bool(
        (skills and any(s in {"idor", "broken_function_level_authorization"} for s in skills))
        or re.search(
            r"\b(idor|bola|bfla|horizontal privilege escalation|broken object level auth)\b",
            f"{name} {task}",
            re.IGNORECASE,
        )
    )

    if is_access_control:
        allow_unauth = bool(
            re.search(
                r"\b(unauthenticated|unauth|anonymous|public|allow_unauth|"
                r"source code|static|code review|sast)\b",
                task,
                re.IGNORECASE,
            )
        )
        if not allow_unauth and count_authenticated_principals() == 0:
            return (
                f"AUTHENTICATION_GATE_REQUIRED: Cannot spawn access control specialist '{name}' "
                "because 0 authenticated principals are registered in the Principal Vault. "
                "IDOR and authorization testing strictly require authenticated accounts "
                "('user_a', 'user_b') to test cross-account authorization boundaries. As Root "
                "Coordinator, you must first execute Milestone 1 (Authentication Gate / Phase 1.5): spawn an Auth/Registration agent "
                "to onboard 'user_a' and 'user_b' via launch_interactive_browser_gateway or credential login, "
                "call wait_for_agents until it completes, verify with list_principals(), and "
                "only then spawn this specialist."
            )

    return None


@function_tool(timeout=120)
async def create_agent(
    ctx: RunContextWrapper,
    name: str,
    task: str,
    inherit_context: bool = True,
    skills: list[str] | None = None,
    role: str | None = None,
    inject_hunt_clock: bool = False,
) -> str:
    """Spawn a specialist child agent to run in parallel.

    Decompose complex pentests by handing focused subtasks to dedicated
    children. The child runs asynchronously — the parent continues
    immediately and can ``wait_for_agents`` later (or just keep
    working in parallel). When the child calls ``agent_finish``, its
    completion report lands in the parent's inbox.

    **Before spawning, call ``view_agent_graph``** to confirm no
    existing agent already covers this scope — duplicate specialists
    waste turns and create coordination headaches.

    **Specialization principles:**

    - Most agents need at least one ``skill`` to be useful.
    - Aim for **1-3 related skills** per agent. Up to 5 only when the
      task genuinely spans them.
    - One skill = most focused (e.g., XSS-only). Five skills = upper
      bound.
    - Match the ``name`` to the focus (``XSS Specialist``,
      ``SQLi Validator``, ``Auth Specialist``).

    **When to spawn vs do it yourself:**

    - Spawn when the subtask is large, parallelizable, or needs
      different specialization than what you're already doing.
    - Don't spawn for trivial one-shot probes — just run the tool
      yourself.

    Args:
        name: Human-readable child name (used in graph views and
            ``send_message_to_agent`` flows).
        task: Specific objective. Be concrete — what to test, what
            success looks like, any constraints. Name the target the
            child should call ``get_threat_model`` on, and any shared
            state it should build on rather than rediscover — what
            recon already mapped, which surfaces are already covered,
            which coverage entry it is picking up. A child that is not
            told what is already known repeats it.
        inherit_context: Default ``True``. The child receives the
            parent's input history as background; only set ``False``
            when starting a clean-slate task.
        skills: List of skill names (e.g. ``["xss", "sql_injection"]``).
            Max 5; prefer 1-3.
        role: Optional role enforcement profile for the child agent
            (``discovery``, ``validation``, ``reporting``, ``coordinator``,
            ``general``, or ``auto``).
        inject_hunt_clock: Whether to inject the global hunt duration clock into
            this child agent (default ``False``). Keep ``False`` for focused task
            specialists (recon, discovery, auth, specific endpoint testers) so
            they finish their objective quickly and return results via
            ``agent_finish`` without getting distracted by the hunt clock. Set
            ``True`` only for long-running domain coordinators expected to pace
            themselves across the full scan duration.
    """
    inner = _ctx(ctx)
    coordinator = coordinator_from_context(inner)
    parent_id = inner.get("agent_id")
    spawner = inner.get("spawn_child_agent")

    if coordinator is None or parent_id is None:
        return json.dumps(
            {"success": False, "error": "Agent coordinator or agent_id missing in context"},
            ensure_ascii=False,
            default=str,
        )
    if not callable(spawner):
        return json.dumps(
            {
                "success": False,
                "error": "Scan runner did not provide a child-agent spawner in context",
            },
            ensure_ascii=False,
            default=str,
        )

    skill_list = list(skills or [])
    if not skill_list:
        skill_list = infer_skills_from_context(name=name, task=task)
        if skill_list:
            logger.info("create_agent: auto-inferred skills %s for subagent '%s'", skill_list, name)
    else:
        skill_list = [normalize_skill_name(s) or s for s in skill_list]
        skill_list = resolve_related_skills(skill_list, max_skills=3)

    skill_error = validate_requested_skills(skill_list)
    if skill_error:
        return json.dumps(
            {"success": False, "error": skill_error, "agent_id": None},
            ensure_ascii=False,
            default=str,
        )

    gate_error = _check_spawn_permissions_and_gates(
        coordinator=coordinator,
        parent_id=parent_id,
        parent_ctx=inner,
        name=name,
        task=task,
        skills=skill_list,
    )
    if gate_error:
        return json.dumps(
            {"success": False, "error": gate_error, "agent_id": None},
            ensure_ascii=False,
            default=str,
        )

    parent_history = list(ctx.turn_input) if inherit_context and ctx.turn_input else []
    spawn_kwargs: dict[str, Any] = {
        "parent_ctx": inner,
        "name": name,
        "task": task,
        "skills": skill_list,
        "parent_history": parent_history,
        "inject_hunt_clock": inject_hunt_clock,
    }
    if role is not None:
        spawn_kwargs["role"] = role
    try:
        result = await spawner(**spawn_kwargs)
    except Exception as e:
        logger.exception("create_agent: scan runner failed to spawn child '%s'", name)
        return json.dumps(
            {"success": False, "error": f"child spawn failed: {e!s}"},
            ensure_ascii=False,
            default=str,
        )

    logger.info(
        "create_agent: spawned %s (%s) parent=%s skills=%d task_len=%d",
        result.get("agent_id"),
        name,
        parent_id or "-",
        len(skill_list),
        len(task or ""),
    )

    # Bind any candidate ids mentioned in the task to the spawned validator:
    # the candidate lifecycle gates (agent_finish / finish_scan) read these
    # assignments to know which candidates are in validation.
    import re  # noqa: PLC0415

    from metis.report.candidates import get_global_candidate_registry  # noqa: PLC0415

    candidate_registry = get_global_candidate_registry()
    for candidate_id in sorted(set(re.findall(r"cand-\d{4,}", task or ""))):
        candidate_registry.mark_in_validation(candidate_id, result.get("agent_id"))

    return json.dumps(
        result,
        ensure_ascii=False,
        default=str,
    )


@function_tool(timeout=30)
async def agent_finish(
    ctx: RunContextWrapper,
    result_summary: str,
    findings: list[str] | None = None,
    open_items: list[str] | None = None,
    success: bool = True,
    report_to_parent: bool = True,
    final_recommendations: list[str] | None = None,
) -> str:
    """Subagent termination — post a completion report to the parent.

    **Subagents only.** Root agents must call ``finish_scan`` instead;
    this tool refuses to run for root agents. Calling this:

    1. Marks the subagent as ``completed``.
    2. Posts a structured completion report to the parent's inbox
       (when ``report_to_parent`` is true).
    3. Stops this subagent's execution.

    **Vulnerability findings must already be filed via
    ``create_vulnerability_report`` (or ``create_dependency_report``
    for known-CVE dependency/supply-chain findings) before calling
    this.** The ``findings`` field here is for narrative summary only
    — it does not register vulns in the scan report.

    Write the summary as if the parent has no idea what you were
    doing: what did you test, what did you find/confirm/rule out,
    what's still open.

    **Close out honestly.** Before calling this, every surface you
    assessed should have a ``record_coverage`` entry, and anything you
    could neither confirm nor rule out belongs in ``open_items`` — an
    unresolved candidate handed up to the parent is useful, a silently
    dropped one is a missed vulnerability. Reporting nothing and
    listing no open items asserts the area is clean; only say that if
    you mean it.

    Args:
        result_summary: What you accomplished and discovered. Concrete
            and specific (URLs, parameters, payloads that worked).
        findings: Optional bullet list of confirmed observations. For
            credit-bearing vulnerabilities, file
            ``create_vulnerability_report`` first (or
            ``create_dependency_report`` for dependency CVEs); this is
            for narrative.
        open_items: Candidates you could NOT confirm and could NOT rule
            out with a named control, plus anything you ran out of time
            or access to test. State the specific gap (e.g. "password
            reset token entropy — could not obtain a second account to
            compare tokens"). Pass an empty list only when nothing is
            genuinely left open.
        success: Whether the assigned subtask was completed
            successfully. Default ``True``.
        report_to_parent: Whether to deliver the completion report to
            the parent's inbox. Default ``True``.
        final_recommendations: Optional next-step suggestions for the
            parent (e.g., "prioritize testing X", "spawn an agent to
            cover Y").
    """
    inner = _ctx(ctx)
    coordinator = coordinator_from_context(inner)
    me = inner.get("agent_id")
    if coordinator is None or me is None:
        return json.dumps(
            {"success": False, "error": "Agent coordinator or agent_id missing in context"},
            ensure_ascii=False,
            default=str,
        )

    parent_id = inner.get("parent_id")
    if parent_id is None:
        return json.dumps(
            {
                "success": False,
                "error": (
                    "agent_finish is for subagents. Root/main agents must call "
                    f"{coordinator.root_finish_tool} instead"
                ),
            },
            ensure_ascii=False,
            default=str,
        )

    # Coordinator completion gate: Tier-1 coordinators and any subagents that spawned child
    # workers must NOT finish while those children are still active (running, waiting, or paused).
    if not coordinator.reserve_stopped:
        active_children = await coordinator.active_descendants(me)
        if active_children:
            child_summary = ", ".join(
                f"{c['name']} ({c['agent_id']}) [{c['status']}]" for c in active_children
            )
            return json.dumps(
                {
                    "success": False,
                    "error": (
                        f"CHILD_AGENTS_STILL_RUNNING: Cannot complete while child workers ({child_summary}) "
                        "are still active (running or waiting). You are a coordinator and must wait for all your "
                        "workers to return their completion reports before calling agent_finish. "
                        "Call wait_for_agents() to wait for them. If a worker is stalled or no longer needed, "
                        "call stop_agent on that specific worker before finishing."
                    ),
                    "active_children": active_children,
                },
                ensure_ascii=False,
                default=str,
            )

    # Candidate gate removed: a finder may call agent_finish while its finding
    # candidates are still awaiting validation — settlement is owned by the
    # root agent's validators, and only finish_scan gates the scan on them.
    interactive = bool(inner.get("interactive", False))
    if interactive:
        async with coordinator._lock:
            called_user = bool(coordinator.metadata.get(me, {}).get("called_wait_for_user", False))

        if not called_user:
            combined_text = (
                f"{result_summary} {' '.join(open_items or [])} {' '.join(findings or [])}"
            ).lower()
            access_blockers = (
                "don't have access",
                "do not have access",
                "no access",
                "cannot access",
                "unable to access",
                "lacking access",
                "lack of access",
                "without access",
                "needs 2fa",
                "need 2fa",
                "needs otp",
                "need otp",
                "requires 2fa",
                "requires otp",
                "blocked by 2fa",
                "blocked by otp",
                "blocked by mfa",
                "requires authenticator",
            )
            auth_targets = (
                "2fa",
                "otp",
                "totp",
                "mfa",
                "authenticator",
                "sms code",
                "verification code",
                "two-factor",
                "second factor",
            )
            if any(blocker in combined_text for blocker in access_blockers) and any(
                target in combined_text for target in auth_targets
            ):
                return json.dumps(
                    {
                        "success": False,
                        "error": (
                            "Cannot complete task by claiming lack of access to 2FA/OTP while in "
                            "interactive mode! The user is actively running this session and can "
                            "provide the 2FA/OTP code or complete the challenge. First, test "
                            "step-skipping and response manipulation (which do not require valid "
                            "OTP). Then, write a message to the user explaining what you need and "
                            "call `wait_for_user(reason=...)` to request the live code or "
                            "assistance. Only call agent_finish after attempting these tests "
                            "or if the user explicitly declines."
                        ),
                    },
                    ensure_ascii=False,
                    default=str,
                )

    filed_reports = _filed_reports_by(me)
    filed_report_ids = [str(r.get("id")) for r in filed_reports]

    # Shallow exit prevention: when an autonomous hunt time gate is active,
    # subagents must not terminate early claiming success with 0 findings,
    # 0 open items, and 0 recorded coverage entries.
    time_status = (
        coordinator.get_hunt_time_status() if hasattr(coordinator, "get_hunt_time_status") else {}
    )
    if (
        time_status.get("is_time_gate_active")
        and not filed_report_ids
        and not (findings or [])
        and not (open_items or [])
    ):
        try:
            from metis.tools.coverage.tools import get_coverage_entries  # noqa: PLC0415

            agent_entries = [e for e in get_coverage_entries() if e.get("agent_id") == me]
        except Exception as exc:  # noqa: BLE001
            logger.debug("Failed checking coverage entries for finish gate: %s", exc)
            agent_entries = []

        if not agent_entries and len(result_summary.strip()) < 80:
            return json.dumps(
                {
                    "success": False,
                    "error": (
                        "SHALLOW_EXIT_REJECTED: Cannot finish subtask without recording coverage, "
                        "findings, or open items while hunt time remains. "
                        "You reported 0 findings and 0 open items, and have recorded no coverage "
                        "entries (via `record_coverage`) demonstrating what was tested. "
                        "An elite pentester never declares an endpoint clean without documented negative space. "
                        "Before calling `agent_finish`, you MUST either: "
                        "1) Record coverage for the surfaces you tested (`record_coverage` with outcome='no_issue_found' and evidence), "
                        "2) Record any inconclusive areas (`outcome='needs_follow_up'`), or "
                        "3) List remaining hypotheses or gaps in 'open_items'."
                    ),
                },
                ensure_ascii=False,
                default=str,
            )

    parent_notified = False
    if report_to_parent and await coordinator.claim_parent_notice(me):
        async with coordinator._lock:
            agent_name = coordinator.names.get(me, me)
        report = _render_completion_report(
            agent_name=agent_name,
            agent_id=me,
            task=str(inner.get("task", "")),
            success=success,
            result_summary=result_summary,
            findings=list(findings or []),
            recommendations=list(final_recommendations or []),
            open_items=list(open_items or []),
            filed_reports=filed_reports,
        )
        await coordinator.send(
            parent_id,
            {
                "id": f"report_{uuid.uuid4().hex[:8]}",
                "from": me,
                "content": report,
                "type": "completion",
                "priority": "high",
                "filed_report_ids": filed_report_ids,
            },
        )
        parent_notified = True

    await coordinator.set_status(me, "completed")
    if not parent_notified:
        # Silence here would leave a parent waiting on a report that is never coming.
        await notify_parent_on_terminal(coordinator, me, "completed")

    logger.info(
        "agent_finish: %s success=%s findings=%d filed_reports=%d parent_notified=%s",
        me,
        success,
        len(findings or []),
        len(filed_report_ids),
        parent_notified,
    )

    return json.dumps(
        {
            "success": True,
            "agent_completed": True,
            "parent_notified": parent_notified,
            "agent_id": me,
            "summary": result_summary,
            "filed_report_ids": filed_report_ids,
            "findings_count": len(findings or []),
            "open_items_count": len(open_items or []),
            "has_recommendations": bool(final_recommendations),
        },
        ensure_ascii=False,
        default=str,
    )


@function_tool(timeout=30)
async def stop_agent(
    ctx: RunContextWrapper,
    target_agent_id: str,
    cascade: bool = True,
    reason: str = "",
) -> str:
    """Gracefully stop a running agent (and optionally its descendants).

    Uses the SDK's ``RunResultStreaming.cancel(mode="after_turn")`` so the
    target's current turn finishes — including saving items to its
    session — before the run loop honors the cancel. The agent's
    interactive outer loop parks as ``stopped``; later user/peer
    messages can wake it again.

    Use sparingly. Prefer ``send_message_to_agent`` (asking the agent
    to wrap up) for soft-stop scenarios. Reach for ``stop_agent`` when
    a child has gone off-track and won't self-correct.

    Args:
        target_agent_id: The 8-char id from ``view_agent_graph`` /
            ``create_agent``. Cannot stop yourself.
        cascade: If ``True`` (default), also stop every descendant of
            ``target_agent_id`` leaves-first. ``False`` stops only the
            target.
        reason: Optional human-readable reason for the stop, surfaced
            in logs and telemetry.
    """
    inner = _ctx(ctx)
    coordinator = coordinator_from_context(inner)
    me = inner.get("agent_id")
    if coordinator is None or me is None:
        return json.dumps(
            {"success": False, "error": "Agent coordinator or agent_id missing in context"},
            ensure_ascii=False,
            default=str,
        )
    if target_agent_id == me:
        return json.dumps(
            {
                "success": False,
                "error": "Cannot stop yourself; call agent_finish or finish_scan instead",
            },
            ensure_ascii=False,
            default=str,
        )
    _, statuses, _, _ = await coordinator.graph_snapshot()
    if target_agent_id not in statuses:
        return json.dumps(
            {"success": False, "error": f"Unknown agent_id: {target_agent_id}"},
            ensure_ascii=False,
            default=str,
        )

    current_status = statuses[target_agent_id]
    if current_status not in ACTIVE_STATUSES:
        return json.dumps(
            {
                "success": False,
                "error": (
                    f"Agent {target_agent_id} is already '{current_status}'; "
                    "stop_agent only acts on running/waiting/paused agents — use "
                    "view_agent_graph to find still-active descendants and "
                    "stop them individually, or send_message_to_agent if you "
                    "want to wake this one with new instructions"
                ),
                "target_agent_id": target_agent_id,
                "current_status": current_status,
            },
            ensure_ascii=False,
            default=str,
        )

    if cascade:
        stopped = await coordinator.cancel_descendants_graceful(target_agent_id)
    else:
        await coordinator.request_stop(target_agent_id)
        stopped = [target_agent_id]

    # The stopper knows what it just did; anyone else waiting on those agents does not.
    async with coordinator._lock:
        orphaned = [aid for aid in stopped if coordinator.parent_of.get(aid) not in (None, me)]
    for aid in orphaned:
        await notify_parent_on_terminal(coordinator, aid, "stopped")

    logger.info(
        "stop_agent: target=%s cascade=%s reason=%r",
        target_agent_id,
        cascade,
        reason,
    )
    return json.dumps(
        {
            "success": True,
            "target_agent_id": target_agent_id,
            "cascade": cascade,
            "reason": reason,
            "note": "Cancellation is graceful — current turn completes first.",
        },
        ensure_ascii=False,
        default=str,
    )


@function_tool(timeout=30)
async def configure_hunt_clock(
    ctx: RunContextWrapper,
    duration_minutes: float | None = None,
    duration_seconds: float | None = None,
    reset_start: bool = True,
    reason: str = "",
) -> str:
    """Configure or update the global hunt clock duration for the security assessment.

    Use this tool whenever the user specifies, updates, or extends the hunt duration
    (e.g., 'test for 30 minutes', 'run a 2 hour pentest', 'spend 45m on this domain').
    This registers the duration with the orchestration engine, activates the countdown
    clock in the user's TUI interface, and gates autonomous pacing across milestones.

    Args:
        duration_minutes: Target hunt duration in minutes (e.g., 30 for 30 minutes, 120 for 2 hours).
        duration_seconds: Alternative target hunt duration in seconds (e.g., 1800 for 30 minutes).
            Provide either duration_minutes or duration_seconds.
        reset_start: Whether to reset the start timer to now (default True). Keep True when
            starting a new testing phase so the full duration counts from the moment
            testing begins, rather than idle time spent in chat.
        reason: Optional brief reason or user instruction that prompted this duration.
    """
    inner = _ctx(ctx)
    coordinator = coordinator_from_context(inner)
    me = inner.get("agent_id")
    if coordinator is None or me is None:
        return json.dumps(
            {"success": False, "error": "Agent coordinator or agent_id missing in context"},
            ensure_ascii=False,
            default=str,
        )

    sec: float | None = None
    if duration_seconds is not None and duration_seconds > 0:
        sec = float(duration_seconds)
    elif duration_minutes is not None and duration_minutes > 0:
        sec = float(duration_minutes) * 60.0

    if sec is None or sec <= 0:
        return json.dumps(
            {
                "success": False,
                "error": "Must specify a positive duration_minutes or duration_seconds",
            },
            ensure_ascii=False,
            default=str,
        )

    status = (
        coordinator.set_hunt_duration(sec, reset_start=reset_start)
        if hasattr(coordinator, "set_hunt_duration")
        else coordinator.get_hunt_time_status()
    )
    dur_m = sec / 60.0
    logger.info("configure_hunt_clock: agent=%s duration_min=%.1f reason=%r", me, dur_m, reason)

    return json.dumps(
        {
            "success": True,
            "duration_minutes": dur_m,
            "duration_seconds": sec,
            "reset_start": reset_start,
            "reason": reason,
            "hunt_status": status,
            "message": f"Global hunt clock successfully set to {dur_m:.1f} minutes ({sec:.0f} seconds). TUI countdown and pacing gates are active.",
        },
        ensure_ascii=False,
        default=str,
    )
