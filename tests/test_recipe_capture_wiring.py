"""Test every recipe's declared capture capability is usable by the chain engine.

A recipe that declares a capability the lattice cannot reason about is a dead
end for the chain engine (METIS_MASTER_PLAN section 5).
"""

from __future__ import annotations

from metis.skills.recipes.schema import load_recipes, recipe_missing_for_classes
from metis.skills.registry import risk_class_registry
from metis.tools.primitives.lattice import get_lattice


def test_recipe_captures_are_lattice_reachable() -> None:
    lattice = get_lattice()
    known_caps: set[str] = set()
    for spec in lattice.kinds.values():
        known_caps |= set(lattice.expand(spec.produces))
        known_caps |= set(lattice.expand(spec.consumes))
    for hop in lattice.hops.values():
        known_caps |= set(lattice.expand(hop.produces)) | set(lattice.expand(hop.requires))
    for objective in lattice.objectives.values():
        known_caps |= set(lattice.expand(objective.requires))
    for cap in list(lattice.implications):
        known_caps |= set(lattice.expand([cap]))

    recipes = load_recipes()
    assert len(recipes) == 35

    problems: list[str] = []
    for cls, recipe in sorted(recipes.items()):
        capture = recipe.capture_stage
        assert capture is not None, f"{cls}: no capture stage"
        emits = capture.emits_primitive or {}
        caps = emits.get("capabilities_produced") or []
        caps = [caps] if isinstance(caps, str) else list(caps)
        if not caps:
            problems.append(f"{cls}: capture declares no capability")
        for cap in caps:
            canonical = lattice.canonical(str(cap))
            if canonical not in known_caps:
                problems.append(f"{cls}: capability '{cap}' is unknown to the lattice")

    assert not problems, "unknown capture capabilities: " + "; ".join(problems)


def test_every_obligation_class_has_a_recipe() -> None:

    assert recipe_missing_for_classes(risk_class_registry().keys()) == []
