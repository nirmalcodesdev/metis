"""Tests: the recipe corpus stays machine-checkable and its tables stay served.

Two failures these tests prevent, both of which were live in the corpus and both
of which read as "no findings" from the outside:

1. A ``table_ref`` naming a file nobody wrote. The playbook rendered a pointer,
   the agent received no rows, and the ladder stage stalled at the step the plan
   says must not stall.
2. A branch that restates its own gate. It can only fire when the gate already
   passed, so the branch table pretended a decision had been made where the gate
   had already made it — and the real decision table was absent.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from metis.skills.recipes.runtime import (
    clear_recipes,
    hydrate_recipes_from_disk,
    recipe_playbook,
    record_observation,
)
from metis.skills.recipes.schema import (
    Branch,
    _resolve_reference,
    lint_all_recipes,
    lint_recipe,
    load_recipes,
    recipe_from_dict,
    stage_reference_errors,
)
from metis.skills.recipes.tables import (
    lint_all_tables,
    load_table,
    orphan_tables,
    referenced_tables,
    table_errors,
    table_slice_for,
)


if TYPE_CHECKING:
    from pathlib import Path


# --------------------------------------------------------------------- tables


def test_every_referenced_table_exists_and_is_servable() -> None:
    """No recipe may point at a table the runtime cannot serve."""
    problems: list[str] = [
        f"{ref} (used by {', '.join(stages)}): {problem}"
        for ref, stages in sorted(referenced_tables().items())
        for problem in table_errors(ref)
    ]
    assert not problems, "dead table references: " + "; ".join(problems)


def test_every_table_file_passes_the_row_contract() -> None:
    """Rows carry a sendable probe, an oracle and a source with a date."""
    errors = lint_all_tables()
    assert not errors, "table contract violations: " + "; ".join(errors)


def test_no_table_is_an_orphan() -> None:
    """An unreferenced table is weight that still reads as authority."""
    orphans = orphan_tables()
    assert not orphans, (
        "tables nothing references (wire them to a recipe stage or delete them): "
        + ", ".join(orphans)
    )


def test_table_slice_promotes_the_decided_row() -> None:
    """A fingerprint that decided a value must surface that value's row."""
    table = load_table("fingerprints/template_engines")
    assert table is not None
    unpromoted = table.slice(limit=3)
    promoted = table.slice(decided={"engine": "twig"}, limit=3)
    assert unpromoted[0].id != "twig"
    assert promoted[0].id == "twig"


def test_table_slice_is_bounded_and_never_empty_for_a_real_table() -> None:
    payload = table_slice_for("ssrf/cloud_metadata", limit=4)
    assert payload["available"] is True
    assert payload["rows_served"] <= 4
    assert payload["rows"]
    first = payload["rows"][0]
    for field in ("id", "do", "oracle", "source", "checked"):
        assert first.get(field), f"served row missing {field}"


def test_missing_table_reports_rather_than_crashing() -> None:
    payload = table_slice_for("no/such/table")
    assert payload["available"] is False
    assert "error" in payload


def test_playbook_stays_within_a_bounded_prompt_budget(tmp_path: Path) -> None:
    """One playbook call must stay small enough to read on every stage.

    A table is served in a slice precisely so this stays bounded. Without a
    guard, the cheapest way to "improve" a table -- add more rows -- quietly
    turns every stage call into a wall of text the model skims, which is the
    failure mode the slice exists to prevent.
    """
    clear_recipes()
    hydrate_recipes_from_disk(tmp_path)
    record_observation(
        "sql_injection",
        "surface",
        {"sinks": {"count": 2}, "situation": {"matched": 1}},
        surface="https://t.com/item?id=1",
    )
    payload = recipe_playbook("sql_injection")
    table = payload["current_stage"].get("table") or {}
    assert table.get("available") is True
    assert table["rows_served"] <= 8
    size = len(json.dumps(payload))
    assert size < 30_000, (
        f"playbook payload grew to {size} chars; trim the where block or the slice"
    )


# ----------------------------------------------------------------------- lint


def test_all_bundled_recipes_lint_clean() -> None:
    errors = lint_all_recipes()
    assert errors == [], "\n".join(str(e) for e in errors)


def _recipe(**overrides: Any) -> Any:
    data: dict[str, Any] = {
        "class": "probeclass",
        "archetype": "ladder",
        "principals": ["user_a", "user_b"],
        "cost_profile": "read",
        "where": [
            {
                "situation": "a parameter reaches a query",
                "mistake": "the escape hatch interpolates",
                "probe": "send a quote and diff the row count",
                "kill": {
                    "mechanism": "bound parameter on the raw path",
                    "observation": "the quote returns the same row count as the baseline",
                    "control": "a concatenating sibling returns 500 on the quote",
                    "basis": "CWE-89 parameterization guidance",
                },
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
    return recipe_from_dict(data, cls=str(data["class"]))


def test_lint_rejects_a_table_ref_with_no_file() -> None:
    recipe = _recipe()
    stages = list(recipe.stages)
    stages.insert(
        1,
        recipe.stages[0].__class__(
            id="ladder",
            gate=recipe.stages[1].gate,
            on_fail="next_ladder_rung",
            table_ref="payloads/does_not_exist",
        ),
    )
    object.__setattr__(recipe, "stages", tuple(stages))
    errors = lint_recipe(recipe)
    assert any("no file at skills/data" in str(e) for e in errors), errors


def test_lint_rejects_a_branch_that_restates_the_gate() -> None:
    recipe = _recipe()
    surface = recipe.stages[0]
    object.__setattr__(
        surface,
        "branches",
        (surface.__class__.__mro__[0],)[0:0] or surface.branches,
    )
    object.__setattr__(
        surface,
        "branches",
        (Branch(when="sinks.count >= 1", goto="capture"),),
    )
    errors = lint_recipe(recipe)
    assert any("restates the gate" in str(e) for e in errors), errors


def test_lint_rejects_an_unknown_stage_scope() -> None:
    recipe = _recipe()
    surface = recipe.stages[0]
    object.__setattr__(surface, "scope", "global")
    errors = lint_recipe(recipe)
    assert any("scope" in str(e) for e in errors), errors


def test_class_scoped_stages_exist_where_a_matrix_is_involved() -> None:
    """A role/principal matrix must be able to see more than one surface."""
    recipes = load_recipes()
    idor = recipes["idor"]
    assert idor.stage("matrix") is not None
    assert idor.stage("matrix").scope == "class"
    # A probe stage must not be class-scoped, or one endpoint's evidence would
    # satisfy another endpoint's gate.
    assert idor.stage("second_id").scope == "surface"
    assert idor.stage("capture").scope == "surface"


@pytest.mark.parametrize("cls", ["xss", "sql_injection", "ssrf", "ssti", "idor"])
def test_probe_stages_are_surface_scoped(cls: str) -> None:
    recipe = load_recipes()[cls]
    for stage in recipe.stages:
        if stage.id in {"surface", "fingerprint", "ladder", "verify", "impact", "capture"}:
            assert stage.scope == "surface", f"{cls}/{stage.id} must be surface-scoped"


def test_per_surface_state_does_not_leak_between_endpoints(tmp_path: Path) -> None:
    """A positive on one endpoint must not advance another endpoint."""
    clear_recipes()
    hydrate_recipes_from_disk(tmp_path)
    common = {
        "sinks": {"count": 1},
        "situation": {"matched": 1},
        "encoding_profile": {"complete": True},
    }
    record_observation("xss", "surface", common, surface="https://t.com/a?q=1")
    # A raw '<' on endpoint A is a positive that branches into `context`.
    record_observation(
        "xss",
        "fingerprint",
        {**common, "profile": {"<": "raw"}},
        surface="https://t.com/a?q=1",
    )
    # Endpoint B only ever saw the (passing) fingerprint gate, never a raw '<'.
    result = record_observation(
        "xss",
        "fingerprint",
        {**common, "profile": {"<": "html_encoded", '"': "html_encoded"}},
        surface="https://t.com/b?q=1",
    )
    assert result["gate_passed"] is True
    # B must NOT inherit A's raw-'<' branch decision.
    assert result.get("branch_taken") is None, result
    assert result["next_stage"] == "context"


def test_every_stage_reference_lands_on_a_heading() -> None:
    """A stale reference serves no skill text, silently.

    This caught a regression this work introduced: inserting a section into
    `ssrf.md` renumbered the verification heading and the `verify` stage's
    pointer went stale. Editorial edits to a skill must not break stage wiring.
    """
    errors = stage_reference_errors()
    assert not errors, "dangling stage references:\n" + "\n".join(errors)


def test_reference_resolution_tolerates_a_renumbered_heading() -> None:
    """A section number in the pointer must not be load-bearing."""
    headings = ["## 7. Verification Checklist Before Reporting"]
    assert _resolve_reference("## 6. Verification Checklist Before Reporting", headings)
    assert _resolve_reference("## Verification Checklist Before Reporting", headings)
    assert _resolve_reference("## No Such Section", headings) is None


def test_reference_lint_rejects_a_wrong_heading_level() -> None:
    """A pointer at `##` must not resolve against an `###` heading.

    This was live: `subdomain_takeover/channel` pointed at `## DNS Indicators`
    when the skill has `### DNS Indicators`. A prefix-tolerant resolver accepted
    it, which hides level drift across the corpus. The core-text pass is still
    allowed to tolerate a renumbered section, because inserting a heading
    legitimately shifts `## 6.` to `## 7.`.
    """
    headings = ["## Reconnaissance", "### DNS Indicators", "### HTTP Fingerprints"]
    assert _resolve_reference("### DNS Indicators", headings) == "### DNS Indicators"
    assert _resolve_reference("## DNS Indicators", headings) is None
    # Renumbering is still tolerated.
    numbered = ["## 7. Verification Checklist Before Reporting"]
    assert _resolve_reference("## 6. Verification Checklist Before Reporting", numbered)
