"""Risk-class registry: the vulnerability skill catalog as structured obligations.

Every skill under ``skills/vulnerabilities/`` declares its risk class in YAML
front-matter, making the catalog — not prompt prose or gate code — the single
source of truth for what a scan must investigate:

- ``class``: canonical registry key (defaults to the filename stem). The nine
  legacy finish-gate keys (``idor``, ``sqli``, ``xss``, ``rce``, ``ssrf``,
  ``business_logic``, ``account_takeover_auth``, ``secrets_exposed_assets``,
  ``mass_assignment_api_exposure``) are preserved as front-matter values so
  gate messages and tests keep working.
- ``tier``: ``core`` (mandatory on every scan), ``conditional`` (mandatory once
  an applicability trigger is observed in recon signals), or ``methodology``
  (a cross-cutting playbook with no coverage obligation of its own).
- ``display_name``: human-readable class name used in gate errors and prompts.
- ``cwe``: CWE numbers tying filed findings to the class.
- ``keywords``: phrases tying findings, coverage rows, and hypotheses to the
  class (the closure evidence match).
- ``triggers``: recon signal phrases that make a conditional class applicable
  (matched against the threat model, notes, and target descriptors only —
  never against coverage or hypothesis text, which are closure evidence).
- ``requires``: prerequisites worth restating in prompts (e.g. two principals).
- ``closure``: what legitimately closes the class (the rule-out criterion).
- ``aliases``: extra skill-name aliases beyond the built-in alias map.

Adding a vulnerability class therefore means adding one skill file with
complete front-matter; the prompt registry, the applicability mapper, and the
``finish_scan`` coverage gate all update themselves from it.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any


logger = logging.getLogger(__name__)

_SKILL_CATEGORY = "vulnerabilities"

VALID_TIERS: frozenset[str] = frozenset({"core", "conditional", "methodology"})

#: Tiers that carry a coverage obligation at ``finish_scan``. ``methodology``
#: playbooks (chaining, browser operation, confusion techniques) are selected
#: on demand and never gate the scan.
OBLIGATION_TIERS: frozenset[str] = frozenset({"core", "conditional"})


@dataclass(frozen=True)
class RiskClass:
    """One vulnerability class declared by a skill's front-matter."""

    key: str
    skill: str
    display_name: str
    tier: str
    description: str
    cwe_numbers: frozenset[str]
    keywords: tuple[str, ...]
    triggers: tuple[str, ...]
    requires: tuple[str, ...]
    closure: str

    def matches_item(self, item: Mapping[str, Any]) -> bool:
        """True when a finding/coverage/hypothesis item belongs to this class."""
        cwe_val = str(item.get("cwe") or "")
        cwe_nums = set(re.findall(r"\d+", cwe_val))
        if cwe_nums & self.cwe_numbers:
            return True

        finding_class = (
            str(item.get("finding_class") or item.get("vulnerability_class") or "").strip().lower()
        )
        if finding_class and any(kw in finding_class for kw in self.keywords):
            return True

        corpus = " ".join(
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
        return _corpus_contains(corpus, self.keywords)

    def matched_closed_surfaces(self, entries: list[dict[str, Any]]) -> set[str]:
        """Coverage entries with a closing outcome that speak for this class."""
        matching: set[str] = set()
        for entry in entries:
            if entry.get("outcome") not in {
                "no_issue_found",
                "ruled_out",
                "not_applicable",
                "reported",
            }:
                continue
            cwe_val = str(entry.get("cwe") or "")
            if set(re.findall(r"\d+", cwe_val)) & self.cwe_numbers:
                matching.add(str(entry.get("surface") or entry.get("risk_area") or ""))
                continue
            text = f"{entry.get('risk_area', '')} {entry.get('surface', '')}".lower()
            if _corpus_contains(text, self.keywords):
                matching.add(str(entry.get("surface") or entry.get("risk_area") or ""))
        return matching

    def explicit_closed_surfaces(self, entries: list[dict[str, Any]]) -> set[str]:
        """Closed surfaces whose ``risk_area`` explicitly names this class.

        An operator who writes "Server-Side Request Forgery" in the risk area
        made a decisive class-level statement; that is stronger evidence than
        an incidental keyword match inside a surface path, and it must be able
        to close the class on its own (accounting, plan section 7.1).
        """
        matching: set[str] = set()
        for entry in entries:
            if entry.get("outcome") not in {
                "no_issue_found",
                "ruled_out",
                "not_applicable",
                "reported",
            }:
                continue
            area = str(entry.get("risk_area") or "").lower()
            if area and _corpus_contains(area, self.keywords):
                matching.add(str(entry.get("surface") or area))
        return matching

    def trigger_reason(self, signals_text: str) -> str | None:
        """The first applicability trigger present in ``signals_text``, if any."""
        for trigger in self.triggers:
            if _corpus_contains(signals_text, (trigger,)):
                return trigger
        return None


def _corpus_contains(corpus: str, phrases: tuple[str, ...]) -> bool:
    """Phrase match: word-boundary regex for short phrases, substring otherwise."""
    for phrase in phrases:
        if len(phrase) <= 4:
            if re.search(rf"\b{re.escape(phrase)}\b", corpus):
                return True
        elif phrase in corpus:
            return True
    return False


def _as_str_tuple(value: Any) -> tuple[str, ...]:
    """Front-matter list fields accept a YAML list or a comma-separated string."""
    if value is None or value == "":
        return ()
    if isinstance(value, str):
        return tuple(part.strip() for part in value.split(",") if part.strip())
    if isinstance(value, Mapping):
        return ()
    if isinstance(value, (list, tuple, set, frozenset)):
        return tuple(str(part).strip() for part in value if str(part).strip())
    return (str(value).strip(),)


def _as_cwe_numbers(value: Any) -> frozenset[str]:
    """CWE field: tolerate ``79``, ``CWE-79``, ``[79, "CWE-80"]`` forms."""
    numbers: set[str] = set()
    for part in _as_str_tuple(value):
        numbers.update(re.findall(r"\d+", part))
    return frozenset(numbers)


_VALIDATION_WARNED = False


def _registry_from_metadata() -> dict[str, RiskClass]:
    global _VALIDATION_WARNED
    from metis.skills import get_available_skills, get_skill_metadata

    entries = get_available_skills().get(_SKILL_CATEGORY, [])
    registry: dict[str, RiskClass] = {}
    for entry in entries:
        name = str(entry.get("name") or "")
        if not name:
            continue
        meta = get_skill_metadata(_SKILL_CATEGORY, name)
        # §4.7 rule 5: four files were never vulnerability classes — the engine
        # owns them (attack_chaining → lattice, 403_waf_bypass → shared branch
        # table, crypto_timing_oracles → hop primitive, browser_security →
        # verification service). Frontmatter ``class_registry: false`` keeps
        # them loadable as reference while removing them from this registry.
        if meta.get("class_registry") is False:
            continue
        key = str(meta.get("class") or "").strip() or name
        tier = str(meta.get("tier") or "").strip().lower() or "conditional"
        if tier not in VALID_TIERS:
            logger.warning(
                "Skill %s/%s has unknown tier %r; treating as conditional",
                _SKILL_CATEGORY,
                name,
                tier,
            )
            tier = "conditional"
        registry[key] = RiskClass(
            key=key,
            skill=name,
            display_name=str(meta.get("display_name") or "").strip() or key,
            tier=tier,
            description=" ".join(str(meta.get("description") or "").split()),
            cwe_numbers=_as_cwe_numbers(meta.get("cwe")),
            keywords=_as_str_tuple(meta.get("keywords")),
            triggers=_as_str_tuple(meta.get("triggers")),
            requires=_as_str_tuple(meta.get("requires")),
            closure=" ".join(str(meta.get("closure") or "").split()),
        )
    if not _VALIDATION_WARNED:
        errors = registry_validation_errors(registry)
        if errors:
            logger.warning("risk-class registry incomplete: %s", "; ".join(errors))
        _VALIDATION_WARNED = True
    return registry


def risk_class_registry() -> dict[str, RiskClass]:
    """The full risk-class registry, keyed by registry key (front-matter ``class``)."""
    return _registry_from_metadata()


def registry_validation_errors(registry: Mapping[str, RiskClass]) -> list[str]:
    """Completeness problems that make a skill unable to carry obligations."""
    errors: list[str] = []
    for spec in registry.values():
        where = f"{_SKILL_CATEGORY}/{spec.skill}"
        if spec.tier not in OBLIGATION_TIERS:
            continue  # methodology playbooks carry no obligations
        if not spec.keywords:
            errors.append(f"{where}: tier '{spec.tier}' requires non-empty keywords")
        if not spec.closure:
            errors.append(f"{where}: tier '{spec.tier}' requires a closure criterion")
        if spec.tier == "conditional" and not spec.triggers:
            errors.append(f"{where}: conditional tier requires at least one applicability trigger")
    return errors


def obligations(registry: Mapping[str, RiskClass]) -> list[RiskClass]:
    """Classes that carry a coverage obligation, core first then conditional."""
    return sorted(
        (spec for spec in registry.values() if spec.tier in OBLIGATION_TIERS),
        key=lambda spec: (0 if spec.tier == "core" else 1, spec.display_name),
    )


def core_class_keys(registry: Mapping[str, RiskClass]) -> set[str]:
    """Registry keys whose classes apply to every scan regardless of signals."""
    return {spec.key for spec in registry.values() if spec.tier == "core"}


def infer_registry_skills(text: str, limit: int = 5) -> list[str]:
    """Skill names of obligation classes whose keywords/triggers appear in ``text``.

    Complements the legacy keyword patterns in :mod:`metis.skills`: any class
    matched here carries its playbook onto a specialist spawned without
    explicit skills. Short high-collision phrases (3 chars or fewer, e.g.
    ``xss``) are skipped — the legacy patterns already cover those.
    """
    lowered = " ".join(str(text).lower().split())
    hits: list[str] = []
    for spec in obligations(risk_class_registry()):
        phrases = tuple(p for p in (*spec.keywords, *spec.triggers) if len(p) > 3)
        if phrases and _corpus_contains(lowered, phrases) and spec.skill not in hits:
            hits.append(spec.skill)
            if len(hits) >= limit:
                break
    return hits
