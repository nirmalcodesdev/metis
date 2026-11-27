"""Structured hypothesis ledger for prioritizing and falsifying vulnerability candidates.

Tracks explicit vulnerability hypotheses from initial formulation through testing
to a terminal disposition (``confirmed``, ``ruled_out``, or ``open_proof_gap``).
Mirrored to ``{state_dir}/hypotheses.json`` for scan resume and coverage auditing.
"""

from __future__ import annotations

import json
import logging
import re
import tempfile
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agents import function_tool


logger = logging.getLogger(__name__)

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
_hypotheses_lock = threading.RLock()
_hypotheses_path: Path | None = None


def clear_hypotheses() -> None:
    """Clear all stored hypotheses."""
    with _hypotheses_lock:
        _hypotheses_storage.clear()


def hydrate_hypotheses_from_disk(state_dir: Path) -> None:
    """Point the hypothesis ledger at ``state_dir/hypotheses.json`` and load existing entries."""
    global _hypotheses_path  # noqa: PLW0603
    _hypotheses_path = state_dir / "hypotheses.json"
    with _hypotheses_lock:
        _hypotheses_storage.clear()
        if not _hypotheses_path.exists():
            return
        try:
            data = json.loads(_hypotheses_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            logger.exception(
                "hypotheses.json at %s is unreadable; starting with empty ledger",
                _hypotheses_path,
            )
            return
        if not isinstance(data, dict):
            return
        _hypotheses_storage.update(
            {
                hid: entry
                for hid, entry in data.items()
                if isinstance(hid, str) and isinstance(entry, dict)
            }
        )
        logger.info(
            "hypotheses hydrated from %s (%d entr(ies))",
            _hypotheses_path,
            len(_hypotheses_storage),
        )


def _persist_locked() -> None:
    """Mirror the hypothesis ledger to disk. Callers must hold ``_hypotheses_lock``."""
    path = _hypotheses_path
    if path is None:
        return
    try:
        payload = json.dumps(_hypotheses_storage, ensure_ascii=False, default=str)
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp.write(payload)
            tmp_path = Path(tmp.name)
        tmp_path.replace(path)
    except OSError:
        logger.exception("hypotheses persist to %s failed", path)


def get_hypotheses_snapshot() -> dict[str, dict[str, Any]]:
    """Return a deep-enough copy of the hypothesis ledger for persistence."""
    with _hypotheses_lock:
        return {k: dict(v) for k, v in _hypotheses_storage.items()}


def restore_hypotheses_snapshot(snapshot: dict[str, dict[str, Any]] | None) -> None:
    """Restore the hypothesis ledger from a saved snapshot."""
    with _hypotheses_lock:
        _hypotheses_storage.clear()
        if snapshot and isinstance(snapshot, dict):
            for k, v in snapshot.items():
                if isinstance(v, dict):
                    _hypotheses_storage[str(k)] = dict(v)
        _persist_locked()


def get_unresolved_hypotheses() -> list[dict[str, Any]]:
    """Return hypotheses still in ``open``, ``testing``, or ``open_proof_gap`` state."""
    with _hypotheses_lock:
        items = [
            dict(h)
            for h in _hypotheses_storage.values()
            if h.get("status") in {"open", "testing", "open_proof_gap"}
        ]
    items.sort(key=lambda h: (-int(h.get("priority_score") or 0), str(h.get("id") or "")))
    return items


def seed_hypothesis_from_preflight(
    *,
    title: str,
    surface: str,
    cwe: str,
    falsification_test: str,
    priority_score: int = 70,
    preconditions: str | None = None,
) -> str | None:
    """Idempotently seed a hypothesis from preflight indexing if not already present."""
    title_clean = (title or "").strip()
    surface_clean = (surface or "").strip()
    cwe_clean = (cwe or "").strip().upper() or "UNSPECIFIED"
    falsification_clean = (falsification_test or "").strip()
    if not title_clean or not surface_clean or not falsification_clean:
        return None

    with _hypotheses_lock:
        for existing in _hypotheses_storage.values():
            if (
                existing.get("surface") == surface_clean
                and existing.get("cwe") == cwe_clean
                and existing.get("title") == title_clean
            ):
                return str(existing.get("id"))

        hyp_id = f"hyp-{uuid.uuid4().hex[:6]}"
        now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        record: dict[str, Any] = {
            "id": hyp_id,
            "title": title_clean,
            "surface": surface_clean,
            "cwe": cwe_clean,
            "priority_score": max(1, min(100, int(priority_score))),
            "preconditions": (preconditions or "").strip() or None,
            "falsification_test": falsification_clean,
            "status": "open",
            "evidence": None,
            "http_exchange_ids": [],
            "created_at": now,
            "updated_at": now,
        }
        _hypotheses_storage[hyp_id] = record
        _persist_locked()
        return hyp_id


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
    with _hypotheses_lock:
        _hypotheses_storage[hyp_id] = record
        _persist_locked()
    return json.dumps({"success": True, "hypothesis_id": hyp_id, "hypothesis": record})


def _validate_closure_basis(
    hypothesis_id: str,
    evidence: str | None,
    kill_basis: str | None,
) -> str | None:
    """A ruled-out closure must name the control that was observed.

    Only applies to hypotheses seeded from a recipe ``where`` row (they carry a
    ``seed_row``), because only those have a declared kill to check against.
    """
    from metis.skills.recipes.closure import closure_evidence_errors  # noqa: PLC0415

    with _hypotheses_lock:
        record = _hypotheses_storage.get(hypothesis_id.strip())
        seed_row = dict(record.get("seed_row") or {}) if record is not None else None
    if not seed_row or not seed_row.get("kill"):
        # Not a recipe-seeded hypothesis: nothing to check the closure against.
        return None
    problems = closure_evidence_errors(
        status="ruled_out",
        evidence=evidence,
        kill_basis=kill_basis,
        seed_row=seed_row,
    )
    if not problems:
        return None
    return "CLOSURE_EVIDENCE_WEAK: " + "; ".join(problems)


def _validate_ruled_out_evidence(
    evidence: str | None,
    http_exchange_ids: list[str] | None,
) -> str | None:
    ev_text = (evidence or "").strip()
    ev_lower = ev_text.lower()
    clean_exchanges = [str(x).strip() for x in (http_exchange_ids or []) if str(x).strip()]
    has_code_ref = bool(
        re.search(
            r"(?:[a-zA-Z0-9_./-]+\.(?:py|js|ts|tsx|jsx|go|java|rb|php|cs|rs):\d+"
            r"|line\s+\d+|`[a-zA-Z0-9_.]+\()`",
            ev_text,
        )
    )
    roadblock_only_patterns = (
        "400 bad request",
        "422 unprocessable",
        "missing csrf",
        "invalid csrf",
        "rate limit",
        "429 too many",
        "connection timed out",
    )
    if (
        any(rb in ev_lower for rb in roadblock_only_patterns)
        and not has_code_ref
        and not any(
            ctrl in ev_lower
            for ctrl in ("parameterized", "prepared statement", "allowlist", "ownership check")
        )
    ):
        return (
            "ROADBLOCK_NOT_RULED_OUT: A parser, CSRF, or rate-limit rejection (400/422/429) "
            "is an input-formatting obstacle, not proof that the vulnerability is absent. "
            "Use status='open_proof_gap' (or repair the request via adapt_400_request / "
            "principal session refresh) instead of ruling out the hypothesis."
        )

    lazy_canned_patterns = (
        "audit_",
        "canned tool returned false",
        "is_vulnerable: false",
        "shallow test returned no anomalies",
        "tool found nothing",
        "scan showed clean",
    )
    has_control_explanation = any(
        proof in ev_lower
        for proof in (
            "control",
            "sanitiz",
            "authoriz",
            "validat",
            "allowlist",
            "denied",
            "enforced",
            "parameterized",
            "prepared statement",
            "escaped",
            "403",
            "401",
        )
    )
    if any(p in ev_lower for p in lazy_canned_patterns) and (
        not has_control_explanation or (not clean_exchanges and not has_code_ref)
    ):
        return (
            "LAZY_RULE_OUT_REJECTED: A hypothesis cannot be ruled out solely because a canned audit/fuzzer tool "
            "returned clean. You must cite http_exchange_ids or a source file:line reference AND name the "
            "specific defensive control, validation boundary, or authorization check enforced by the target."
        )
    if not clean_exchanges and not has_code_ref and not has_control_explanation:
        return (
            "COUNTER_EVIDENCE_REQUIRED: To mark a hypothesis 'ruled_out', provide either "
            "http_exchange_ids, a concrete source code citation (file:line), or name the "
            "exact defensive control/validation check observed. If blocked, use 'open_proof_gap'."
        )
    return None


@function_tool
def update_hypothesis(
    hypothesis_id: str,
    status: str,
    evidence: str | None = None,
    http_exchange_ids: list[str] | None = None,
    priority_score: int | None = None,
    kill_basis: str | None = None,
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
        kill_basis: When closing as ``ruled_out`` for a recipe-seeded hypothesis,
            quote the kill mechanism that was observed (the recipe row's
            ``kill.mechanism``). A closure that cannot name the control is a
            guess, not a result.
    """
    hid = (hypothesis_id or "").strip()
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

    if norm_status == "ruled_out":
        rule_out_err = _validate_ruled_out_evidence(evidence, http_exchange_ids)
        if rule_out_err is not None:
            return json.dumps({"success": False, "error": rule_out_err})
        closure_err = _validate_closure_basis(hid, evidence, kill_basis)
        if closure_err is not None:
            return json.dumps({"success": False, "error": closure_err})

    with _hypotheses_lock:
        if hid not in _hypotheses_storage:
            return json.dumps({"success": False, "error": f"Hypothesis '{hid}' not found"})

        record = _hypotheses_storage[hid]
        record["status"] = norm_status
        if evidence is not None and evidence.strip():
            record["evidence"] = evidence.strip()
        if http_exchange_ids is not None:
            record["http_exchange_ids"] = [
                str(x).strip() for x in http_exchange_ids if str(x).strip()
            ]
        if priority_score is not None:
            record["priority_score"] = max(1, min(100, int(priority_score)))
        if kill_basis is not None and kill_basis.strip():
            record["kill_basis"] = kill_basis.strip()
        record["updated_at"] = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        _persist_locked()
        snapshot = dict(record)

    return json.dumps({"success": True, "hypothesis_id": hid, "hypothesis": snapshot})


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
    with _hypotheses_lock:
        items = [dict(h) for h in _hypotheses_storage.values()]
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
