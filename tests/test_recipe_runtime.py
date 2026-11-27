"""Recipe runtime tests (METIS_MASTER_PLAN §4).

Covers: gate evaluator safety, recipe lint (the eight laws), the runtime flow
(surface → fingerprint → branches → verify → impact → capture), hypothesis
seeding from where rows, the shadow-mode probe gate, capture emission into the
chain blackboard with recipe-declared capabilities, and recipe-incomplete
detection.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

from metis.skills.recipes.gates import GateSyntaxError, evaluate_gate, parse_gate
from metis.skills.recipes.runtime import (
    clear_recipes,
    hydrate_recipes_from_disk,
    recipe_playbook,
    recipe_runtime_status,
    record_observation,
    register_probe,
    seed_where_hypotheses,
)
from metis.skills.recipes.schema import (
    Recipe,
    lint_all_recipes,
    lint_recipe,
    load_recipes,
    recipe_from_dict,
    recipe_missing_for_classes,
)
from metis.tools.hypotheses.tools import clear_hypotheses
from metis.tools.primitives.tools import clear_primitives, get_primitives_snapshot


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def _reset_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    clear_primitives()
    clear_recipes()
    clear_hypotheses()
    hydrate_recipes_from_disk(tmp_path)
    monkeypatch.delenv("METIS_PROBE_GATE_ENFORCE", raising=False)
    yield
    clear_primitives()
    clear_recipes()
    clear_hypotheses()


# ------------------------------------------------------------------- gates


def test_gate_evaluates_state_not_prose() -> None:
    state: dict[str, Any] = {
        "sinks": {"count": 2},
        "situation": {"matched": 1},
        "profile": {"<": "raw"},
        "waf_status": 403,
        "proof_artifact": None,
        "binding": {"method": "GET"},
        "second_order": {"answered": True},
    }
    assert evaluate_gate("sinks.count >= 1 and situation.matched >= 1", state) is True
    assert evaluate_gate("profile['<'] == 'raw'", state) is True
    assert evaluate_gate("proof_artifact != null", state) is False
    assert evaluate_gate("binding != null and second_order.answered == true", state) is True
    assert evaluate_gate("waf_status == 403", state) is True
    assert evaluate_gate("unknown_thing == null", state) is True


@pytest.mark.parametrize(
    "expression",
    [
        "__import__('os').system('rm -rf /')",
        "exec('x')",
        "open('/etc/passwd')",
        "().__class__",
        "[].append(1)",
        "f(x)",
        "1 if true else 2",
    ],
)
def test_gate_rejects_non_data_expressions(expression: str) -> None:
    with pytest.raises(GateSyntaxError):
        parse_gate(expression)


# -------------------------------------------------------------------- lint


def test_all_bundled_recipes_lint_clean() -> None:
    errors = lint_all_recipes()
    assert errors == []


def _broken_recipe(cls: str, **overrides: Any) -> Recipe:
    data: dict[str, Any] = {
        "class": cls,
        "archetype": "ladder",
        "principals": ["user_a", "user_b"],
        "cost_profile": "read",
        "where": [
            {
                "situation": "s",
                "mistake": "m",
                "probe": "p",
                "kill": "k",
            }
        ],
        "stages": [
            {
                "id": "surface",
                "gate": {"require": "sinks.count >= 1"},
                "on_fail": "STOP_AND_RECORD_NO_SURFACE",
            },
            {
                "id": "capture",
                "gate": {"require": "binding != null and second_order.answered == true"},
                "on_fail": "RECORD_AS_NOTE",
                "emits_primitive": {
                    "capabilities_produced": ["cap:x"],
                    "next_hop_hints": ["hint"],
                    "binding": "required",
                },
                "second_order": {"question": "where else?", "answered_by": ["route"]},
            },
        ],
    }
    data.update(overrides)
    return recipe_from_dict(data, cls=cls)


def test_lint_rejects_prose_gate() -> None:
    recipe = _broken_recipe(
        "broken_prose",
        stages=[
            {
                "id": "surface",
                "gate": {"require": "the agent has tried hard enough"},
                "on_fail": "STOP",
            },
            {
                "id": "capture",
                "gate": {"require": "binding != null and second_order.answered == true"},
                "on_fail": "RECORD_AS_NOTE",
                "emits_primitive": {
                    "capabilities_produced": ["cap:x"],
                    "next_hop_hints": ["h"],
                    "binding": "required",
                },
                "second_order": {"question": "q"},
            },
        ],
    )
    errors = lint_recipe(recipe)
    assert any("not runtime-evaluable" in str(e) for e in errors)


def test_lint_rejects_unknown_on_fail() -> None:
    recipe = _broken_recipe("broken_onfail")
    object.__setattr__(recipe, "stages", ())  # empty stages triggers the missing-stage error too
    errors = lint_recipe(recipe)
    assert any("on_fail" in str(e) or "no stages" in str(e) for e in errors)


def test_lint_rejects_dangling_branch() -> None:
    recipe = _broken_recipe(
        "broken_branch",
        stages=[
            {
                "id": "surface",
                "gate": {"require": "sinks.count >= 1"},
                "on_fail": "STOP_AND_RECORD_NO_SURFACE",
                "branches": [{"when": "sinks.count > 0", "goto:": "", "goto": "nowhere"}],
            },
            {
                "id": "capture",
                "gate": {"require": "binding != null and second_order.answered == true"},
                "on_fail": "RECORD_AS_NOTE",
                "emits_primitive": {
                    "capabilities_produced": ["cap:x"],
                    "next_hop_hints": ["h"],
                    "binding": "required",
                },
                "second_order": {"question": "q"},
            },
        ],
    )
    errors = lint_recipe(recipe)
    assert any("branch targets not found" in str(e) for e in errors)


def test_lint_requires_two_principals_and_capture_declares() -> None:
    recipe = _broken_recipe("broken_principals", principals=["user_a"])
    errors = lint_recipe(recipe)
    assert any("two principals" in str(e) for e in errors)


# ----------------------------------------------------------------- runtime


def test_playbook_serves_where_and_current_stage_only() -> None:
    raw = recipe_playbook("xss")
    assert raw["success"] is True
    assert raw["class"] == "xss"
    assert len(raw["where"]) >= 3
    assert raw["current_stage"]["id"] == "surface"
    # Sliced: only the sections this stage references.
    assert isinstance(raw["current_stage"]["reference_sections"], dict)


def test_surface_pass_seeds_where_hypotheses_and_advances() -> None:
    result = record_observation(
        "xss",
        "surface",
        {"sinks": {"count": 2}, "situation": {"matched": 1}},
        surface="https://t.com/search?q=",
    )
    assert result["gate_passed"] is True
    assert result["next_stage"] == "fingerprint"
    assert len(result["hypotheses_seeded"]) >= 3


def test_fingerprint_fail_returns_record_inconclusive() -> None:
    record_observation("xss", "surface", {"sinks": {"count": 1}, "situation": {"matched": 1}})
    result = record_observation(
        "xss",
        "fingerprint",
        {"encoding_profile": {"complete": False}},
        surface="https://t.com/search?q=",
    )
    assert result["gate_passed"] is False
    assert result["on_fail"] == "RECORD_INCONCLUSIVE"


def test_fingerprint_pass_branches_to_context() -> None:
    record_observation("xss", "surface", {"sinks": {"count": 1}, "situation": {"matched": 1}})
    result = record_observation(
        "xss",
        "fingerprint",
        {"encoding_profile": {"complete": True}, "profile": {"<": "raw"}},
        surface="https://t.com/search?q=",
    )
    assert result["gate_passed"] is True
    assert result["branch_taken"] == "context"


def test_capture_without_binding_records_note_not_primitive() -> None:
    recipe = load_recipes()["idor"]
    state_kwargs: dict[str, Any] = {}
    _ = recipe
    result = record_observation(
        "idor",
        "capture",
        {"binding": None, "second_order": {"answered": False}},
        surface="https://t.com/api/orders/1",
        **state_kwargs,
    )
    assert result["gate_passed"] is False
    assert result["on_fail"] == "RECORD_AS_NOTE"
    assert get_primitives_snapshot() == {}


def test_capture_emits_primitive_with_recipe_declared_capabilities() -> None:
    result = record_observation(
        "idor",
        "capture",
        {
            "binding": {
                "method": "GET",
                "url": "https://t.com/api/v0/internal/orders/99",
                "headers": {"Authorization": "Bearer live-user-b-session"},
                "auth_principal": "user_b",
            },
            "oracle": {"contains": ["order-99"]},
            "second_order": {"answered": True, "route": "/exports", "actor": "admin"},
            "value": "order-99 read as user_b",
            "primitive_kind": "idor_object_access",
        },
        surface="https://t.com/api/v0/internal/orders/99",
    )
    assert result["gate_passed"] is True
    emitted = result["primitive_emitted"]
    assert emitted["success"] is True
    assert emitted["capabilities"] == ["tenant:cross", "data:foreign_tenant"]
    assert emitted["second_order_answered"] is True
    snapshot = get_primitives_snapshot()
    assert len(snapshot) == 1
    prim = next(iter(snapshot.values()))
    assert prim["primitive_type"] == "idor_object_access"
    assert "tenant:cross" in prim["capabilities_produced"]
    assert prim["binding_status"] == "bound"
    # Secret redacted at rest.
    assert prim["binding"]["headers"]["Authorization"] == "<redacted:user_b>"
    assert "admin bot" in prim["description"] or "next-hop hints" in prim["description"]


def test_probe_gate_shadow_mode_counts_but_allows() -> None:
    result = register_probe("https://t.com/x", "xss")
    assert result["verdict"] == "shadow_would_refuse"
    assert result["backed"] is False
    status = recipe_runtime_status()
    assert status["probe_gate"]["would_refuse"] == 1
    assert status["probe_gate"]["enforced"] is False


def test_probe_gate_enforce_mode_refuses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("METIS_PROBE_GATE_ENFORCE", "1")
    result = register_probe("https://t.com/x", "xss")
    assert result["verdict"] == "refused"


def test_probe_gate_allows_backed_probes() -> None:
    seeded = seed_where_hypotheses("xss", "https://t.com/search?q=")
    assert seeded
    result = register_probe("https://t.com/search?q=", "xss")
    assert result["verdict"] == "allowed"
    assert result["backed"] is True


def test_recipe_status_reports_stages_and_capture() -> None:
    record_observation("idor", "surface", {"sinks": {"count": 1}, "situation": {"matched": 1}})
    status = recipe_runtime_status()
    idor = status["classes"]["idor"]
    assert idor["current_stage"] == "principals"
    assert "surface" in idor["stages_reached"]
    assert idor["capture_reached"] is False


def test_recipe_incomplete_detection() -> None:
    # Every registry class resolves to a recipe (via class or skill name).
    from metis.skills.registry import risk_class_registry

    assert recipe_missing_for_classes(risk_class_registry().keys()) == []
    assert recipe_missing_for_classes(["xss", "idor", "sqli"]) == []
    # A class with no recipe is recipe-incomplete.
    assert recipe_missing_for_classes(["not_a_real_class"]) == ["not_a_real_class"]
