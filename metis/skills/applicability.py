"""Applicability mapper: recon signals -> applicable risk classes.

A conditional risk class becomes a scan obligation once its trigger phrase is
observed in *recon* signal sources: the shared threat model, the shared notes,
and the configured target descriptors. Closure evidence (coverage rows,
hypotheses, filed findings) is deliberately NOT a signal source — rule-out text
like "Host header ignored" must never make a class applicable.

The mapper is deterministic and zero-LLM, mirroring the preflight indexer's
philosophy: breadth guarantees belong to the runtime, not to model volition.
"""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING, Any

from metis.skills.registry import RiskClass, risk_class_registry


if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping


logger = logging.getLogger(__name__)


def collect_scan_signals() -> list[str]:
    """Recon signal texts available to the applicability mapper.

    Sources: every threat model derived this scan (amendments included) and
    every shared note. Both stores are process-global singletons written by
    agents during recon; failures are logged and contribute no signal, so the
    mapper degrades to core classes instead of breaking a render or a finish.
    """
    texts: list[str] = []
    try:
        from metis.tools.threat_model.tools import threat_model_texts

        texts.extend(threat_model_texts())
    except Exception:  # noqa: BLE001
        logger.debug("threat model unavailable as applicability signal", exc_info=True)
    try:
        from metis.tools.notes.tools import note_texts

        texts.extend(note_texts())
    except Exception:  # noqa: BLE001
        logger.debug("notes unavailable as applicability signal", exc_info=True)
    try:
        from metis.recon.surface import get_global_surface, surface_is_bound

        if surface_is_bound():
            texts.extend(get_global_surface().signal_texts())
    except Exception:  # noqa: BLE001
        logger.debug("surface model unavailable as applicability signal", exc_info=True)
    return texts


def evaluate_applicable_classes(
    signals: Iterable[str],
    registry: Mapping[str, RiskClass] | None = None,
) -> dict[str, str]:
    """Registry key -> applicability reason, for every class that must be covered.

    Core classes apply unconditionally; conditional classes apply when a
    trigger phrase matches the joined signal text; methodology playbooks never
    apply. ``registry`` is injectable for tests and callers with their own
    snapshot.
    """
    registry = registry if registry is not None else risk_class_registry()
    joined = " ".join(" ".join(str(text).split()).lower() for text in signals if text)
    applicable: dict[str, str] = {}
    for spec in registry.values():
        if spec.tier == "core":
            applicable[spec.key] = "core tier — mandatory on every scan"
        elif spec.tier == "conditional":
            trigger = spec.trigger_reason(joined)
            if trigger is not None:
                applicable[spec.key] = f"recon trigger {trigger!r} observed"
    return applicable


def evaluate_scan_applicability(extra_signals: Iterable[str] = ()) -> dict[str, str]:
    """Full-scan applicability: recon stores plus caller-provided target facts."""
    signals: list[str] = [*collect_scan_signals()]
    signals.extend(str(text) for text in extra_signals if text)
    return evaluate_applicable_classes(signals)


def applicable_with_targets(targets_info: Any) -> dict[str, str]:
    """Applicability with scan target descriptors added as signal text.

    ``targets_info`` is the run record's target list (dicts or strings); only
    well-formed entries are consumed, so mock or malformed state degrades to
    store-only signals.
    """
    extra: list[str] = []
    if isinstance(targets_info, list):
        for entry in targets_info:
            if isinstance(entry, dict):
                try:
                    extra.append(json.dumps(entry, default=str, sort_keys=True))
                except Exception:  # noqa: BLE001
                    logger.debug("unserializable target entry skipped", exc_info=True)
            elif isinstance(entry, str):
                extra.append(entry)
    return evaluate_scan_applicability(extra_signals=extra)
