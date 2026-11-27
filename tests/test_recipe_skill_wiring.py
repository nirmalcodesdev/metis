"""Recipes must be reachable by the agents that test, not just present in the repo.

Real-world runs never loaded a recipe. Two causes, both covered here:

1. Nothing advertised the recipe where an agent reads — no vulnerability skill
   mentioned it, and the only prompt instruction lived in the applicability block.
   Now every skill body carries a generated ``GATED RECIPE`` pointer, a numbered
   rule is always rendered, and ``load_skill`` returns the pointer too.
2. ``record_recipe_observation`` declared ``observations: str``, so the SDK
   rejected the object every instruction tells the agent to pass — the first
   advance call failed. It now accepts an object or a JSON string.
"""

from __future__ import annotations

import asyncio
import json
import types

import pytest

from metis.agents.factory import _BASE_TOOLS
from metis.agents.prompt import render_system_prompt
from metis.skills.recipes.runtime import (
    clear_recipes,
    get_recipe_playbook,
    recipe_brief_for_skill,
    record_recipe_observation,
)
from metis.tools.load_skill.tool import load_skill


def _ctx(name: str) -> types.SimpleNamespace:
    return types.SimpleNamespace(tool_name=name, run_config=None, context={}, tool_call_id="t")


async def _call(tool, args: dict) -> dict:
    raw = await tool.on_invoke_tool(_ctx(tool.name), json.dumps(args))
    text = raw if isinstance(raw, str) else json.dumps(raw)
    return json.loads(text)


@pytest.fixture(scope="module")
def child_prompt() -> str:
    return render_system_prompt(scan_mode="deep", is_root=False, skills=["xss"], interactive=False)


# --- the pointer ---------------------------------------------------------------


def test_brief_names_class_stages_and_both_tools() -> None:
    brief = recipe_brief_for_skill("xss")
    assert "GATED RECIPE" in brief
    assert "`xss`" in brief
    assert "get_recipe_playbook" in brief
    assert "record_recipe_observation" in brief
    assert "surface" in brief


@pytest.mark.parametrize(
    "name", ["mass_assignment", "mass-assignment", "vulnerabilities/mass_assignment"]
)
def test_separator_and_path_forms_resolve(name: str) -> None:
    assert recipe_brief_for_skill(name)


@pytest.mark.parametrize("name", ["browser_security", "recon", "does_not_exist", ""])
def test_skills_without_a_recipe_get_nothing(name: str) -> None:
    assert recipe_brief_for_skill(name) == ""


def test_brief_is_attached_to_the_preloaded_skill_body(child_prompt: str) -> None:
    assert "### GATED RECIPE" in child_prompt
    # it must sit inside the skill section, not float in the rules
    skill_idx = child_prompt.find("### GATED RECIPE")
    close_idx = child_prompt.find("</specialized_knowledge>", skill_idx)
    assert 0 < skill_idx < close_idx


def test_load_skill_returns_the_pointer() -> None:
    out = asyncio.run(
        load_skill.on_invoke_tool(_ctx("load_skill"), json.dumps({"skills": ["xss"]}))
    )
    text = out if isinstance(out, str) else str(out)
    assert "### GATED RECIPE" in text


# --- the always-rendered rule --------------------------------------------------


@pytest.mark.parametrize("is_root", [True, False])
def test_recipe_rule_renders_regardless_of_class_registry(is_root: bool) -> None:
    prompt = render_system_prompt(
        scan_mode="deep", is_root=is_root, skills=[] if is_root else ["idor"], interactive=False
    )
    assert "17. RECIPE-FIRST" in prompt
    assert "get_recipe_playbook(<class>)" in prompt


# --- the tools are actually offered -------------------------------------------


def test_recipe_tools_are_in_the_shared_tool_list() -> None:
    names = {tool.name for tool in _BASE_TOOLS}
    assert "get_recipe_playbook" in names
    assert "record_recipe_observation" in names


# --- the advance call accepts what the prompt tells the agent to send ----------


def test_observations_accepts_an_object() -> None:
    clear_recipes()
    out = asyncio.run(
        _call(
            record_recipe_observation,
            {
                "class_name": "idor",
                "stage": "surface",
                "observations": {"sinks": {"count": 2}, "situation": {"matched": 1}},
                "surface": "https://target/api/users/1",
            },
        )
    )
    assert out.get("gate_passed") is True
    assert out.get("next_stage") == "principals"
    assert out.get("hypotheses_seeded")


def test_observations_still_accepts_a_json_string() -> None:
    clear_recipes()
    out = asyncio.run(
        _call(
            record_recipe_observation,
            {
                "class_name": "idor",
                "stage": "surface",
                "observations": json.dumps({"sinks": {"count": 1}, "situation": {"matched": 1}}),
            },
        )
    )
    assert out.get("gate_passed") is True


def test_a_failing_gate_returns_the_on_fail_action() -> None:
    clear_recipes()
    out = asyncio.run(
        _call(
            record_recipe_observation,
            {"class_name": "idor", "stage": "surface", "observations": {"sinks": {"count": 0}}},
        )
    )
    assert out.get("gate_passed") is False
    assert out.get("on_fail")
    assert out.get("guidance")


def test_playbook_advances_after_a_pass() -> None:
    clear_recipes()
    asyncio.run(
        _call(
            record_recipe_observation,
            {
                "class_name": "idor",
                "stage": "surface",
                "observations": {"sinks": {"count": 1}, "situation": {"matched": 1}},
            },
        )
    )
    pb = asyncio.run(_call(get_recipe_playbook, {"class_name": "idor"}))
    assert pb["success"] is True
    assert pb["current_stage"]["id"] == "principals"


def test_unknown_class_lists_what_is_available() -> None:
    pb = asyncio.run(_call(get_recipe_playbook, {"class_name": "nope"}))
    assert pb["success"] is False
    assert pb["available_classes"]
