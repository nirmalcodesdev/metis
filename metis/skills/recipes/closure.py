"""A ruled-out hypothesis must name the kill basis that closed it.

The kill row is the *candidate* signal from the recipe; the hypothesis's
evidence is what actually closed the line. This couples them: closing a
recipe-seeded hypothesis as ``ruled_out`` fails unless the evidence names the
control that was observed, and the hypothesis carries a ``kill_basis`` field so
the closure is auditable later.

Design notes (METIS_MASTER_PLAN section 4.6): a gate may not be satisfiable by
prose, and a kill ends a line in one step. Requiring the evidence to reference
an observable - a status, a header, a diff, a marker - is the minimum that
distinguishes "I looked and found the control" from "I gave up".
"""

from __future__ import annotations

import re
from typing import Any

from metis.skills.recipes.kill_control import OBSERVABLE_TOKENS


#: Minimum evidence length that can plausibly describe an observation.
MIN_EVIDENCE_CHARS = 40


def _has_observable(text: str) -> bool:
    lowered = f" {text.lower()} "
    return any(token in lowered for token in OBSERVABLE_TOKENS)


def closure_evidence_errors(
    *,
    status: str,
    evidence: str | None,
    kill_basis: str | None = None,
    seed_row: dict[str, Any] | None = None,
) -> list[str]:
    """Problems with closing a hypothesis on this evidence.

    Only ``ruled_out`` is constrained: confirmations carry a proof artifact and
    ``open_proof_gap`` is explicitly an unresolved state.
    """
    if (status or "").strip().lower() != "ruled_out":
        return []

    text = (evidence or "").strip()
    basis = (kill_basis or "").strip()

    if len(text) < MIN_EVIDENCE_CHARS:
        return [
            "closing as ruled_out needs concrete evidence of the control observed "
            f"(at least {MIN_EVIDENCE_CHARS} characters), not a one-line assertion"
        ]

    problems: list[str] = []
    if not _has_observable(text):
        problems.append(
            "evidence names no observable (status, header, body pattern, diff, marker); "
            "state what the probe returned that proves the control"
        )

    if seed_row is not None:
        mechanism = str((seed_row.get("kill") or {}).get("mechanism") or "").strip()
        if mechanism:
            tokens = [
                token for token in re.split(r"[^a-z0-9]+", mechanism.lower()) if len(token) >= 5
            ]
            lowered = f"{text} {basis}".lower()
            if tokens and not any(token in lowered for token in tokens):
                problems.append(
                    f"evidence does not reference the row's kill mechanism "
                    f"({mechanism[:60]!r}); record which control you checked"
                )
    if not basis and seed_row is not None:
        problems.append(
            "kill_basis is required when closing a recipe-seeded hypothesis "
            "(quote the mechanism that was observed)"
        )
    return problems
