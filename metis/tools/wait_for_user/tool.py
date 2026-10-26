"""``wait_for_user`` — hand control back to the user and wait for their reply."""

from __future__ import annotations

import json
from typing import Any

from agents import RunContextWrapper, function_tool

from metis.core.agents import coordinator_from_context


def _ctx(ctx: RunContextWrapper) -> dict[str, Any]:
    return ctx.context if isinstance(ctx.context, dict) else {}


@function_tool
async def wait_for_user(ctx: RunContextWrapper, reason: str | None = None) -> str:
    """Hand control to the user and wait for their reply.

    This is the ONLY way to yield to the user. Call this whenever you or any
    subagent need any requirement, credential, 2FA code, CAPTCHA solution,
    or clarification from the user. Write your question/requirement first, as
    plain text, then call this tool to stop and wait. Never restate in
    any form what you have already written.

    Call it when you have nothing to do until the user replies — you answered
    their question, you need a decision or a credential only they can give,
    or you finished a chunk of work and want direction. You resume exactly
    where you left off when they reply, with everything you have done so far
    intact.

    Do NOT call it to narrate progress or to think out loud: plain text is
    shown to the user as you work, so say whatever you like mid-task without
    stopping. Every call costs the user their attention.

    Not for these:

    - **Waiting on another agent** (a child's report, a peer's reply) —
      use ``wait_for_agents``.
    - **Ending the engagement** — use ``finish_scan`` (root) or
      ``agent_finish`` (subagent). Those are terminal; this is a pause.

    Args:
        reason: Optional brief description or reminder of what is needed from
            the user (e.g. credentials, 2FA code, CAPTCHA solution).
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

    if not interactive:
        return json.dumps(
            {
                "success": False,
                "wait_outcome": "headless_skipped",
                "error": (
                    "No user is attached to an autonomous run. Keep working, and call "
                    "finish_scan (root) or agent_finish (subagent) when the task is done. "
                    "Record an open_proof_gap and needs_follow_up coverage entry for the "
                    "missing requirement so the operator can supply it on resume."
                ),
            },
            ensure_ascii=False,
            default=str,
        )

    async with coordinator._lock:
        stopped = coordinator.statuses.get(me) == "stopped"
    if stopped:
        return json.dumps(
            {"success": True, "wait_outcome": "stopped"},
            ensure_ascii=False,
            default=str,
        )

    # A message that arrived while this turn was running is the user already
    # talking: take it now instead of parking for one they have sent.
    pending, _ = await coordinator.consume_pending(me)
    if pending > 0:
        await coordinator.mark_running(me)
        return json.dumps(
            {
                "success": True,
                "wait_outcome": "message_arrived",
                "pending_messages": pending,
                "note": "The user had already sent a new message; keep going.",
            },
            ensure_ascii=False,
            default=str,
        )

    async with coordinator._lock:
        if me not in coordinator.metadata:
            coordinator.metadata[me] = {}
        coordinator.metadata[me]["called_wait_for_user"] = True

    await coordinator.park_waiting(me, wait_kind="user")
    res: dict[str, Any] = {
        "success": True,
        "wait_outcome": "waiting",
        "note": "Parked until the user responds.",
    }
    if reason:
        res["reason"] = reason
    return json.dumps(
        res,
        ensure_ascii=False,
        default=str,
    )
