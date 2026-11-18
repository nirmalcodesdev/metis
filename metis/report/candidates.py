"""Finding-candidate registry: the pre-validation staging area.

Finders never file reports directly. They submit a *candidate* — the evidence
payload plus their own proxy exchange ids — and the candidate is routed to the
root agent, which spawns independent validation agent(s) (one or more per
candidate). A candidate settles only when a validator files it (through the
gated ``create_vulnerability_report``) or rejects it with a reason.

Only the scan-level finish gate reads this registry: ``finish_scan`` refuses
to finalize while any candidate is unsettled (``force=True`` escape for
budget-stopped runs). Agents may call ``agent_finish`` with unsettled
candidates — settlement is owned by the root agent's validators.

Chain safety: the finding-class validity check (``class_rejection_reason``)
rejects *standalone* primitive findings — rate-limit / CAPTCHA / brute-force /
enumeration observations filed as findings. It inspects only the declared
class, the title, and the impact claim; it never scans the description, PoC
script, or chain narrative, so a report filed under a valid class that
*mentions* a bypass step as chain evidence is unaffected.
"""

from __future__ import annotations

import json
import logging
import re
import tempfile
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)


# Finding classes rejected as standalone findings. The techniques themselves
# are valid recon/primitive work: record them via ``record_primitive`` and/or
# ``record_coverage``; when one is chained into a demonstrated higher impact,
# file under that higher-impact class (e.g. auth_bypass_ato) and reference the
# chain — the technique belongs in the chain, not in the class.
REJECTED_FINDING_CLASSES: frozenset[str] = frozenset(
    {
        "rate_limit_missing",
        "rate_limit_bypass",
        "brute_force_exposure",
        "captcha_bypass",
        "enumeration_unchained",
    }
)

# Title/impact patterns that claim a primitive as the finding's identity.
# Matched case-insensitively against the *title* and the *impact* claim only;
# descriptions and PoC text are never scanned, so chain narratives are
# unaffected.
_REJECTED_IDENTITY_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"^\W*rate[ -]?limit",
        r"^\W*brute[ -]?forc",
        r"^\W*captcha\b",
        r"^\W*(?:user(?:name)?|email|account|id)\b[^\n]{0,40}?enumerat",
        r"^\W*enumeration\b",
    )
)

_CHAIN_GUIDANCE = (
    "Record the technique as a primitive (record_primitive) and/or a coverage "
    "entry (record_coverage). If you chained it into a demonstrated higher "
    "impact, file under that class (e.g. auth_bypass_ato) with the chain as "
    "evidence — the technique belongs in the chain, not in the class."
)


def class_rejection_reason(finding_class: str | None, title: str, impact: str) -> str | None:
    """Return a rejection reason when the finding is a standalone primitive.

    Chain-safe by construction: only the declared ``finding_class``, the
    ``title``, and the ``impact`` claim are inspected. Descriptions, PoC
    scripts, and chain narratives that mention the same techniques are not
    looked at.
    """
    declared = (finding_class or "").strip().lower()
    if declared in REJECTED_FINDING_CLASSES:
        return f"'{declared}' findings are not accepted. {_CHAIN_GUIDANCE}"
    identity_texts = [(title or "").strip(), (impact or "").strip()]
    for text in identity_texts:
        for pattern in _REJECTED_IDENTITY_PATTERNS:
            if pattern.search(text):
                return (
                    "The title/impact presents a technique primitive (rate "
                    "limiting, brute force, CAPTCHA, enumeration) as the "
                    "finding itself. Primitives are not findings: chain it "
                    "into a demonstrated higher impact and file under that "
                    f"class, or {_CHAIN_GUIDANCE}"
                )
    return None


class CandidateRegistry:
    """Per-scan registry of finding candidates awaiting validation."""

    def __init__(self) -> None:
        self._candidates: dict[str, dict[str, Any]] = {}
        self._counter = 0
        self._lock = threading.Lock()
        self._path: Path | None = None

    def _persist_locked(self) -> None:
        """Mirror the candidate registry to disk. Callers must hold ``self._lock``."""
        path = self._path
        if path is None:
            return
        try:
            payload = json.dumps(
                {"counter": self._counter, "candidates": self._candidates},
                ensure_ascii=False,
                default=str,
            )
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
            logger.exception("candidates persist to %s failed", path)

    def hydrate_from_disk(self, state_dir: Path) -> None:
        """Point this registry at ``state_dir/candidates.json`` and load existing entries."""
        with self._lock:
            self._path = state_dir / "candidates.json"
            self._candidates.clear()
            self._counter = 0
            if not self._path.exists():
                return
            try:
                data = json.loads(self._path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                logger.exception(
                    "candidates.json at %s is unreadable; starting empty",
                    self._path,
                )
                return
            if not isinstance(data, dict):
                return
            raw_candidates = data.get("candidates")
            if isinstance(raw_candidates, dict):
                for cid, entry in raw_candidates.items():
                    if isinstance(cid, str) and isinstance(entry, dict):
                        self._candidates[cid] = entry
            elif isinstance(raw_candidates, list):
                for entry in raw_candidates:
                    if isinstance(entry, dict) and isinstance(entry.get("id"), str):
                        self._candidates[entry["id"]] = entry
            counter = data.get("counter")
            if isinstance(counter, int) and counter >= 0:
                self._counter = counter
            for cid in self._candidates:
                match = re.match(r"^cand-(\d+)$", cid)
                if match:
                    self._counter = max(self._counter, int(match.group(1)))

    def submit(
        self,
        *,
        finder_id: str | None,
        finder_name: str | None,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Register a new candidate in ``pending`` state and return it."""
        with self._lock:
            self._counter += 1
            candidate_id = f"cand-{self._counter:04d}"
            candidate: dict[str, Any] = {
                "id": candidate_id,
                "status": "pending",
                "finder_id": finder_id,
                "finder_name": finder_name,
                "payload": payload,
                "validators": [],
                "verdicts": [],
                "report_id": None,
                "submitted_at": datetime.now(UTC).isoformat(),
                "settled_at": None,
            }
            self._candidates[candidate_id] = candidate
            self._persist_locked()
            return candidate

    def get(self, candidate_id: str) -> dict[str, Any] | None:
        with self._lock:
            return self._candidates.get(candidate_id.strip())

    def mark_in_validation(self, candidate_id: str, validator_id: str | None) -> None:
        """Record that a spawned validation agent is working on the candidate."""
        with self._lock:
            candidate = self._candidates.get(candidate_id.strip())
            if candidate is None:
                return
            if validator_id and validator_id not in candidate["validators"]:
                candidate["validators"].append(validator_id)
                self._persist_locked()

    def mark_filed(self, candidate_id: str, report_id: str, validator_id: str | None) -> bool:
        """Settle a candidate as ``filed``; return False when already settled."""
        with self._lock:
            candidate = self._candidates.get(candidate_id.strip())
            if candidate is None or candidate["status"] != "pending":
                return False
            candidate["status"] = "filed"
            candidate["report_id"] = report_id
            candidate["settled_at"] = datetime.now(UTC).isoformat()
            if validator_id and validator_id not in candidate["validators"]:
                candidate["validators"].append(validator_id)
            self._persist_locked()
            return True

    def mark_rejected(self, candidate_id: str, reason: str, validator_id: str | None) -> bool:
        """Settle a candidate as ``rejected``; return False when already settled."""
        with self._lock:
            candidate = self._candidates.get(candidate_id.strip())
            if candidate is None or candidate["status"] != "pending":
                return False
            candidate["status"] = "rejected"
            candidate["rejection_reason"] = reason
            candidate["settled_at"] = datetime.now(UTC).isoformat()
            if validator_id and validator_id not in candidate["validators"]:
                candidate["validators"].append(validator_id)
            self._persist_locked()
            return True

    def record_corroboration(
        self, candidate_id: str, validator_id: str | None, notes: str
    ) -> dict[str, Any]:
        """Record a second validator's independent confirmation of a filed candidate."""
        with self._lock:
            candidate = self._candidates.get(candidate_id.strip())
            if candidate is None:
                raise KeyError(candidate_id)
            candidate["verdicts"].append(
                {
                    "validator_id": validator_id,
                    "verdict": "corroborated",
                    "notes": notes,
                    "at": datetime.now(UTC).isoformat(),
                }
            )
            self._persist_locked()
            return candidate

    def any_unsettled(self) -> list[dict[str, Any]]:
        with self._lock:
            return [c for c in self._candidates.values() if c["status"] == "pending"]

    def all(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._candidates.values())

    def reset(self) -> None:
        with self._lock:
            self._candidates.clear()
            self._counter = 0
            self._path = None

    def serialize(self) -> list[dict[str, Any]]:
        return self.all()


_global_candidate_registry: CandidateRegistry | None = None


def hydrate_candidates_from_disk(state_dir: Path) -> None:
    """Point the global candidate registry at ``state_dir/candidates.json`` and load entries."""
    get_global_candidate_registry().hydrate_from_disk(state_dir)


def get_global_candidate_registry() -> CandidateRegistry:
    """Return the per-scan candidate registry, creating it on first use."""
    global _global_candidate_registry  # noqa: PLW0603
    if _global_candidate_registry is None:
        _global_candidate_registry = CandidateRegistry()
    return _global_candidate_registry


def set_global_candidate_registry(registry: CandidateRegistry | None) -> None:
    global _global_candidate_registry  # noqa: PLW0603
    _global_candidate_registry = registry


def reset_global_candidate_registry() -> None:
    """Drop the global registry entirely (test isolation)."""
    global _global_candidate_registry  # noqa: PLW0603
    _global_candidate_registry = None
