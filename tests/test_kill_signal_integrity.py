"""Tests: a kill signal must be falsifiable, and a closure must name it.

METIS_MASTER_PLAN section 4.1 / 4.6. The failure these tests prevent is the
quiet one: a class closed on a claim nobody could disprove, producing a
confident false negative.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from metis.skills.recipes.closure import closure_evidence_errors
from metis.skills.recipes.kill_control import (
    KillControl,
    kill_control_errors,
    kill_control_from_value,
)
from metis.skills.recipes.schema import Recipe, lint_recipe, load_recipes, recipe_from_dict


if TYPE_CHECKING:
    from pathlib import Path


GOOD = KillControl(
    mechanism=(
        "parameterized-query binding: the ORM passes the value as a bound parameter, "
        "so quotes and comment markers stay inside the string literal"
    ),
    observation=(
        "the same payload that shifted the row count in the baseline now returns 200 "
        "with an identical row count for both boolean values"
    ),
    control=(
        "the raw-concatenation baseline endpoint returns 500 on the quote payload, "
        "so the probe is proven able to detect the flaw"
    ),
    basis="CWE-89 parameterization guidance",
)


def _recipe_with_kill(kill: Any) -> Recipe:
    data: dict[str, Any] = {
        "class": "testclass",
        "archetype": "ladder",
        "principals": ["user_a", "user_b"],
        "cost_profile": "read",
        "where": [
            {
                "situation": "a parameter is concatenated into a query",
                "mistake": "the value is interpolated into SQL text",
                "probe": "quote payload then boolean differential on the query",
                "kill": kill,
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
                    "capabilities_produced": ["data:db:read"],
                    "next_hop_hints": ["hint"],
                    "binding": "required",
                },
                "second_order": {"question": "where else?", "answered_by": ["route"]},
            },
        ],
    }
    return recipe_from_dict(data, cls="testclass")


# ----------------------------------------------------------------- parser


def test_prose_kill_parses_as_unstructured() -> None:
    control = kill_control_from_value("the server enforces the second factor")
    assert control.observation == "the server enforces the second factor"
    assert control.structured is False


def test_mapping_kill_parses_fully() -> None:
    control = kill_control_from_value(
        {
            "mechanism": "SameSite=Lax cookie plus a server-side token check",
            "observation": "cross-site POST returns 403 with the token absent",
            "control": "same POST with the token returns 200, so the probe works",
            "basis": "RFC 6265bis s5.3",
        }
    )
    assert control.structured is True
    assert "RFC 6265bis" in control.basis
    assert "SameSite" in control.summary()


# ------------------------------------------------------------------ lint


def test_good_kill_passes_lint() -> None:
    assert kill_control_errors(GOOD, probe="quote payload then boolean differential") == []
    assert lint_recipe(_recipe_with_kill(GOOD.to_dict())) == []


def test_prose_kill_fails_lint() -> None:
    recipe = _recipe_with_kill("the server enforces the second factor on every path")
    errors = lint_recipe(recipe)
    assert any("unstructured prose" in str(e) for e in errors)


def test_absolute_quantifier_fails_lint() -> None:
    control = KillControl(
        mechanism="the framework rejects every option prefix",
        observation="the payload returns 400 bad request",
        control="a vulnerable build returns 200, so the probe works",
        basis="vendor docs",
    )
    assert any("absolute" in e for e in kill_control_errors(control, probe="option prefix probe"))


def test_observation_without_observable_fails_lint() -> None:
    control = KillControl(
        mechanism="prepared statement binding",
        observation="it is properly secured",
        control="a vulnerable build returns 200, so the probe works",
        basis="CWE-89",
    )
    assert any("not checkable" in e for e in kill_control_errors(control, probe="quote payload"))


def test_control_repeating_observation_fails_lint() -> None:
    same = "the endpoint returns 200 with an identical body"
    control = KillControl(
        mechanism="prepared statement binding",
        observation=same,
        control=same,
        basis="CWE-89",
    )
    assert any("repeats the observation" in e for e in kill_control_errors(control, probe="quote"))


def test_kill_mechanism_unaddressed_by_probe_fails_lint() -> None:
    control = KillControl(
        mechanism="hardware security module key attestation chain",
        observation="the endpoint returns 403",
        control="a vulnerable build returns 200, so the probe works",
        basis="vendor docs",
    )
    errors = kill_control_errors(control, probe="quote payload boolean differential")
    assert any("copied from another class" in e for e in errors)


def test_bundled_corpus_has_no_unstructured_kills() -> None:
    for cls, recipe in load_recipes().items():
        for i, row in enumerate(recipe.where):
            assert row.kill.structured, f"{cls} row {i} kill is not a falsifiable control"
            assert row.kill.basis, f"{cls} row {i} kill has no basis"
            problems = kill_control_errors(
                row.kill,
                probe=row.probe,
                context=f"{row.situation} {row.mistake}",
            )
            assert not problems, f"{cls} row {i}: {problems}"


# --------------------------------------------------------------- closure


def test_ruled_out_requires_an_observable_in_evidence() -> None:
    problems = closure_evidence_errors(
        status="ruled_out",
        evidence="I tested it thoroughly and it looked secure to me overall",
    )
    assert any("no observable" in p for p in problems)


def test_ruled_out_rejects_short_assertion() -> None:
    problems = closure_evidence_errors(status="ruled_out", evidence="not vulnerable")
    assert problems


def test_recipe_seeded_closure_must_name_the_mechanism() -> None:
    seed = {"kill": GOOD.to_dict()}
    problems = closure_evidence_errors(
        status="ruled_out",
        evidence="request returned 403 and the body was empty for the stranger principal",
        seed_row=seed,
    )
    assert any("does not reference the row's kill mechanism" in p for p in problems)


def test_recipe_seeded_closure_passes_with_mechanism_and_basis() -> None:
    seed = {"kill": GOOD.to_dict()}
    problems = closure_evidence_errors(
        status="ruled_out",
        evidence=(
            "the ORM bound the value as a parameter: quote payload returned 200 with an "
            "identical row count for both boolean values"
        ),
        kill_basis=GOOD.mechanism,
        seed_row=seed,
    )
    assert problems == []


def test_confirmations_are_not_constrained() -> None:
    assert closure_evidence_errors(status="confirmed", evidence="x") == []
    assert closure_evidence_errors(status="open_proof_gap", evidence=None) == []


# ------------------------------------------------- ledger integration


@pytest.mark.asyncio
async def test_update_hypothesis_requires_kill_basis_for_seeded_rows(
    tmp_path: Path,
) -> None:
    from metis.tools.hypotheses.tools import (  # noqa: PLC0415
        _hypotheses_lock,
        _hypotheses_storage,
        clear_hypotheses,
        hydrate_hypotheses_from_disk,
        update_hypothesis,
    )

    clear_hypotheses()
    hydrate_hypotheses_from_disk(tmp_path)
    with _hypotheses_lock:
        _hypotheses_storage["hyp-x"] = {
            "id": "hyp-x",
            "title": "sqli in search",
            "surface": "GET /search?q=",
            "cwe": "CWE-89",
            "status": "open",
            "seed_row": {"kill": GOOD.to_dict()},
            "http_exchange_ids": [],
        }
    args = {
        "hypothesis_id": "hyp-x",
        "status": "ruled_out",
        "evidence": (
            "parameterized binding confirmed: the quote payload returned 200 with an "
            "identical row count for both boolean values"
        ),
    }
    weak = json.loads(await update_hypothesis.on_invoke_tool(_ctx(args), json.dumps(args)))
    assert weak["success"] is False
    assert "CLOSURE_EVIDENCE_WEAK" in weak["error"]

    args_ok = {**args, "kill_basis": GOOD.mechanism}
    strong = json.loads(await update_hypothesis.on_invoke_tool(_ctx(args_ok), json.dumps(args_ok)))
    assert strong["success"] is True
    assert strong["hypothesis"]["kill_basis"].startswith("parameterized-query")
    clear_hypotheses()


def _ctx(args: dict[str, Any]) -> Any:
    from agents.tool_context import ToolContext  # noqa: PLC0415

    return ToolContext(
        context={},
        tool_name="update_hypothesis",
        tool_call_id="call-1",
        tool_arguments=json.dumps(args),
    )
