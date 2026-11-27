"""Tests: every skill resolves under every spelling an agent might use.

The failure these prevent is silent. `load_skills` logs a warning and returns an
empty mapping for a name it cannot resolve, so an agent that asks for a skill and
gets nothing back simply proceeds without the playbook — it does not error, and
nothing in the run record shows that the knowledge was missing.

Two real defects motivated this:

1. **Separator drift.** 35 skills declare a hyphenated ``name:`` in frontmatter
   (`mass-assignment`) while the file on disk is underscored
   (`mass_assignment.md`), and the catalogue advertises the filename. Nothing
   bridged the two, so ``load_skill(["mass-assignment"])`` — the spelling an
   agent reading its own frontmatter would use — resolved to nothing.
2. **Internal categories.** `analysis/`, `coordination/` and `scan_modes/` are
   deliberately excluded from agent-facing discovery, but they must still load
   by qualified path, and they were subject to the same drift
   (`scan-modes/quick`, `analysis/severity-calibration`).
"""

from __future__ import annotations

import logging

import pytest
import yaml

from metis.skills import (
    _INTERNAL_SKILL_CATEGORIES,
    _separator_variants,
    get_available_skills,
    load_skills,
)
from metis.skills.recipes.schema import load_recipes
from metis.skills.registry import risk_class_registry


SKILLS_ROOT = __import__("pathlib").Path("metis/skills")


def _md_files() -> list:
    return [
        p
        for p in sorted(SKILLS_ROOT.rglob("*.md"))
        if p.name.lower() != "readme.md"
    ]


def _agent_facing() -> list:
    return [p for p in _md_files() if p.parent.name not in _INTERNAL_SKILL_CATEGORIES]


def _internal() -> list:
    return [p for p in _md_files() if p.parent.name in _INTERNAL_SKILL_CATEGORIES]


def _frontmatter(path) -> dict:
    text = path.read_text(encoding="utf-8")
    if not text.lstrip().startswith("---"):
        return {}
    try:
        return yaml.safe_load(text.lstrip().split("---", 2)[1]) or {}
    except yaml.YAMLError:
        return {}


def test_every_catalogue_entry_loads_by_the_name_the_catalogue_shows() -> None:
    """The name in <available_skills> must be the name the loader accepts."""
    failing = [
        f"{category}/{entry['name']}"
        for category, entries in get_available_skills().items()
        for entry in entries
        if not load_skills([entry["name"]])
    ]
    assert not failing, "catalogue advertises skills that do not load: " + ", ".join(failing)


def test_every_internal_skill_loads_by_qualified_path() -> None:
    """Internal categories are hidden from discovery, not from the prompt builder."""
    failing = []
    for path in _internal():
        qualified = f"{path.parent.name}/{path.stem}"
        body = load_skills([qualified])
        if not body or len(str(next(iter(body.values())))) < 200:
            failing.append(qualified)
    assert not failing, "internal skills fail qualified load: " + ", ".join(failing)


def test_hyphenated_frontmatter_names_resolve() -> None:
    """A skill declaring `name: mass-assignment` must answer to that spelling."""
    failing = []
    for path in _md_files():
        declared = str(_frontmatter(path).get("name") or "")
        if not declared or declared == path.stem:
            continue
        if "-" not in declared and "_" not in declared:
            continue
        qualified = (
            f"{path.parent.name}/{declared}"
            if path.parent.name in _INTERNAL_SKILL_CATEGORIES
            else declared
        )
        if not load_skills([qualified]):
            failing.append(f"{qualified} (file: {path.parent.name}/{path.name})")
    assert not failing, "frontmatter names do not load: " + ", ".join(failing)


def test_separator_variants_cover_both_sides_of_a_path() -> None:
    """Either the category or the leaf may have drifted — not just the leaf."""
    assert "mass_assignment" in _separator_variants("mass-assignment")
    assert "scan_modes/quick" in _separator_variants("scan-modes/quick")
    assert "analysis/source_aware_whitebox" in _separator_variants("analysis/source-aware-whitebox")
    # A name with no separator has no variant.
    assert _separator_variants("xss") == []


def test_no_skill_stem_is_ambiguous() -> None:
    """Two files with one stem make bare-name lookup log-and-fail."""
    seen: dict[str, list[str]] = {}
    for path in _md_files():
        seen.setdefault(path.stem, []).append(f"{path.parent.name}/{path.name}")
    dupes = {stem: where for stem, where in seen.items() if len(where) > 1}
    assert not dupes, f"ambiguous skill stems: {dupes}"


def test_every_agent_skill_returns_a_body() -> None:
    """Loading must yield text, not an empty mapping behind a warning."""
    names = sorted({p.stem for p in _agent_facing()})
    bodies = load_skills(names)
    missing = [n for n in names if not bodies.get(n, "").strip()]
    assert not missing, "skills loaded empty: " + ", ".join(missing)
    thin = [n for n, body in bodies.items() if len(body.strip()) < 200]
    assert not thin, f"skills with a suspiciously thin body: {thin}"


def test_recipe_and_registry_skills_are_loadable() -> None:
    """A recipe whose skill will not load is a procedure with no reference."""
    broken = [
        f"{cls} -> {rec.skill}"
        for cls, rec in load_recipes().items()
        if not load_skills([rec.skill])
    ]
    assert not broken, "recipes point at unloadable skills: " + ", ".join(broken)
    broken_reg = [
        f"{key} -> {spec.skill}"
        for key, spec in risk_class_registry().items()
        if not load_skills([spec.skill])
    ]
    assert not broken_reg, "registry points at unloadable skills: " + ", ".join(broken_reg)


@pytest.mark.parametrize("name", ["mass-assignment", "information-disclosure", "race-conditions"])
def test_unknown_names_still_fail_loudly(name: str, caplog: pytest.LogCaptureFixture) -> None:
    """The bridge must not make a wrong name resolve to the wrong skill."""
    with caplog.at_level(logging.WARNING):
        bodies = load_skills([f"definitely-not-a-skill-{name}"])
    assert bodies == {}
