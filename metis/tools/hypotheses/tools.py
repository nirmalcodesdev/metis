"""Structured hypothesis ledger for prioritizing and falsifying vulnerability candidates.

Tracks explicit vulnerability hypotheses from initial formulation through testing
to a terminal disposition (``confirmed``, ``ruled_out``, or ``open_proof_gap``).
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from agents import function_tool


VALID_HYPOTHESIS_STATUSES: frozenset[str] = frozenset(
    {
        "open",
        "testing",
        "confirmed",
        "ruled_out",
        "open_proof_gap",
    }
)

_hypotheses_storage: dict[str, dict[str, Any]] = {}


def clear_hypotheses() -> None:
    """Clear all stored hypotheses."""
    _hypotheses_storage.clear()


def get_hypotheses_snapshot() -> dict[str, dict[str, Any]]:
    """Return a deep-enough copy of the hypothesis ledger for persistence."""
    return {k: dict(v) for k, v in _hypotheses_storage.items()}


def restore_hypotheses_snapshot(snapshot: dict[str, dict[str, Any]] | None) -> None:
    """Restore the hypothesis ledger from a saved snapshot."""
    _hypotheses_storage.clear()
    if snapshot and isinstance(snapshot, dict):
        for k, v in snapshot.items():
            if isinstance(v, dict):
                _hypotheses_storage[str(k)] = dict(v)


@function_tool
def create_hypothesis(
    title: str,
    surface: str,
    cwe: str,
    falsification_test: str,
    priority_score: int = 50,
    preconditions: str | None = None,
) -> str:
    """Register a structured vulnerability hypothesis with an explicit falsification test.

    Args:
        title: Concise statement of the suspected flaw.
        surface: Concrete endpoint, route, or file:line under investigation.
        cwe: Target CWE identifier (e.g. ``CWE-639``, ``CWE-78``, ``CWE-89``).
        falsification_test: Concrete probe or control experiment that will
            either prove or disprove the hypothesis.
        priority_score: Numeric priority score between 1 and 100 (higher means investigate first).
        preconditions: Optional prerequisites required to reach or trigger the flaw.
    """
    title_clean = (title or "").strip()
    surface_clean = (surface or "").strip()
    cwe_clean = (cwe or "").strip().upper()
    falsification_clean = (falsification_test or "").strip()

    if not title_clean or not surface_clean or not falsification_clean:
        return json.dumps(
            {
                "success": False,
                "error": "title, surface, and falsification_test are required and cannot be empty",
            }
        )

    bounded_priority = max(1, min(100, int(priority_score)))
    hyp_id = f"hyp-{uuid.uuid4().hex[:6]}"
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

    record: dict[str, Any] = {
        "id": hyp_id,
        "title": title_clean,
        "surface": surface_clean,
        "cwe": cwe_clean or "UNSPECIFIED",
        "priority_score": bounded_priority,
        "preconditions": (preconditions or "").strip() or None,
        "falsification_test": falsification_clean,
        "status": "open",
        "evidence": None,
        "http_exchange_ids": [],
        "created_at": now,
        "updated_at": now,
    }
    _hypotheses_storage[hyp_id] = record
    return json.dumps({"success": True, "hypothesis_id": hyp_id, "hypothesis": record})


@function_tool
def update_hypothesis(
    hypothesis_id: str,
    status: str,
    evidence: str | None = None,
    http_exchange_ids: list[str] | None = None,
    priority_score: int | None = None,
) -> str:
    """Update the status, evidence, or priority of an existing hypothesis.

    Args:
        hypothesis_id: Identifier of the hypothesis to update (e.g. ``hyp-a1b2c3``).
        status: New lifecycle status (``open``, ``testing``, ``confirmed``,
            ``ruled_out``, or ``open_proof_gap``).
        evidence: Concrete observation from the probe explaining why the
            hypothesis was confirmed, ruled out, or blocked.
        http_exchange_ids: Optional list of Caido proxy request IDs supporting the disposition.
        priority_score: Optional updated priority score between 1 and 100.
    """
    hid = (hypothesis_id or "").strip()
    if hid not in _hypotheses_storage:
        return json.dumps({"success": False, "error": f"Hypothesis '{hid}' not found"})

    norm_status = (status or "").strip().lower()
    if norm_status not in VALID_HYPOTHESIS_STATUSES:
        valid = sorted(VALID_HYPOTHESIS_STATUSES)
        return json.dumps(
            {"success": False, "error": f"Invalid status '{status}'. Must be one of: {valid}"}
        )

    if norm_status in {"confirmed", "ruled_out", "open_proof_gap"} and not (evidence or "").strip():
        return json.dumps(
            {
                "success": False,
                "error": f"evidence is required when transitioning hypothesis to '{norm_status}'",
            }
        )

    record = _hypotheses_storage[hid]
    record["status"] = norm_status
    if evidence is not None and evidence.strip():
        record["evidence"] = evidence.strip()
    if http_exchange_ids is not None:
        record["http_exchange_ids"] = [str(x).strip() for x in http_exchange_ids if str(x).strip()]
    if priority_score is not None:
        record["priority_score"] = max(1, min(100, int(priority_score)))
    record["updated_at"] = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

    return json.dumps({"success": True, "hypothesis_id": hid, "hypothesis": record})


@function_tool
def list_hypotheses(
    status: str | None = None,
    surface_filter: str | None = None,
) -> str:
    """List tracked vulnerability hypotheses ordered by priority score descending.

    Args:
        status: Optional status filter (``open``, ``testing``, ``confirmed``,
            ``ruled_out``, or ``open_proof_gap``).
        surface_filter: Optional case-insensitive substring to filter by target surface.
    """
    items = list(_hypotheses_storage.values())
    if status and status.strip():
        target_status = status.strip().lower()
        items = [h for h in items if h.get("status") == target_status]
    if surface_filter and surface_filter.strip():
        sub = surface_filter.strip().lower()
        items = [h for h in items if sub in str(h.get("surface") or "").lower()]

    items.sort(key=lambda h: (-int(h.get("priority_score") or 0), str(h.get("id") or "")))
    return json.dumps(
        {
            "success": True,
            "total_count": len(items),
            "hypotheses": items,
        }
    )
