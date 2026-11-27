"""Tests ensuring subagents always resolve, load, and announce their specialist skills."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock

import pytest
from agents.tool_context import ToolContext

from metis.agents import factory
from metis.core.agents import AgentCoordinator
from metis.core.inputs import build_leaf_worker_brief, child_initial_input
from metis.skills import (
    get_all_skill_names,
    infer_skills_from_context,
    normalize_skill_name,
    resolve_related_skills,
    validate_requested_skills,
)
from metis.tools.agents_graph.tools import create_agent
from metis.tools.load_skill.tool import load_skill


def _tctx(
    tool_name: str,
    args: dict[str, Any],
    ctx_dict: dict[str, Any] | None = None,
) -> ToolContext[Any]:
    raw = json.dumps(args)
    return ToolContext(
        context=ctx_dict or {},
        tool_name=tool_name,
        tool_call_id=f"call-{tool_name}",
        tool_arguments=raw,
    )


async def _call_create_agent(args: dict[str, Any], ctx_dict: dict[str, Any]) -> dict[str, Any]:
    raw = await create_agent.on_invoke_tool(_tctx("create_agent", args, ctx_dict), json.dumps(args))
    return json.loads(raw) if isinstance(raw, str) else raw


def test_normalize_skill_name() -> None:
    """Verify alias normalization to canonical skill names."""
    assert normalize_skill_name("sqli") == "sql_injection"
    assert normalize_skill_name("sql") == "sql_injection"
    assert normalize_skill_name("jwt") == "authentication_jwt"
    assert normalize_skill_name("auth") == "authentication_jwt"
    assert normalize_skill_name("login") == "authentication_jwt"
    assert normalize_skill_name("2fa") == "mfa_bypass"
    assert normalize_skill_name("mfa") == "mfa_bypass"
    assert normalize_skill_name("lfi") == "path_traversal_lfi_rfi"
    assert normalize_skill_name("rfi") == "path_traversal_lfi_rfi"
    assert normalize_skill_name("waf") == "403_waf_bypass"
    assert normalize_skill_name("idor") == "idor"
    assert normalize_skill_name("vulnerabilities/idor") == "vulnerabilities/idor"
    assert normalize_skill_name("non_existent_skill_xyz") is None


def test_resolve_related_skills_loads_two_or_more_skills() -> None:
    """Verify that single skills are automatically expanded to 2 or more synergistic related skills."""
    # XSS expands with browser security and prototype pollution (CSPT2XSS era)
    xss_cluster = resolve_related_skills(["xss"], max_skills=3)
    assert len(xss_cluster) >= 2
    assert xss_cluster == ["xss", "browser_security", "prototype_pollution"]

    # IDOR expands with BFLA and mass assignment
    idor_cluster = resolve_related_skills(["idor"], max_skills=3)
    assert len(idor_cluster) >= 2
    assert idor_cluster == ["idor", "broken_function_level_authorization", "mass_assignment"]

    # Auth expands with MFA and OAuth
    auth_cluster = resolve_related_skills(["authentication_jwt"], max_skills=3)
    assert len(auth_cluster) >= 2
    assert auth_cluster == ["authentication_jwt", "mfa_bypass", "oauth"]

    # Business logic expands with race conditions
    logic_cluster = resolve_related_skills(["business_logic"], max_skills=3)
    assert len(logic_cluster) >= 2
    assert logic_cluster == ["business_logic", "race_conditions", "mass_assignment"]

    # SQLi expands with NoSQLi
    sqli_cluster = resolve_related_skills(["sql_injection"], max_skills=3)
    assert len(sqli_cluster) >= 2
    assert sqli_cluster == ["sql_injection", "nosql_injection"]

    # WAF bypass expands with header injection
    waf_cluster = resolve_related_skills(["403_waf_bypass"], max_skills=3)
    assert len(waf_cluster) >= 2
    assert waf_cluster == ["403_waf_bypass", "header_injection"]


def test_infer_skills_from_context_loads_related_skills() -> None:
    """Verify auto-inference loads primary + related synergistic skills (two or more)."""
    # XSS infers related cluster
    xss_inferred = infer_skills_from_context("XSS Specialist", "Test /search for reflected XSS")
    assert "xss" in xss_inferred
    assert len(xss_inferred) >= 2

    # SQLi infers related cluster
    sqli_inferred = infer_skills_from_context("SQLi Hunter", "Test /api/products for SQL injection")
    assert "sql_injection" in sqli_inferred
    assert len(sqli_inferred) >= 2

    # IDOR infers related cluster
    idor_inferred = infer_skills_from_context("Access Control Specialist", "Audit IDOR between user_a and user_b")
    assert "idor" in idor_inferred
    assert len(idor_inferred) >= 2

    # Auth infers related cluster
    auth_inferred = infer_skills_from_context("Auth Specialist", "Test login flow and 2FA bypass")
    assert "authentication_jwt" in auth_inferred
    assert len(auth_inferred) >= 2

    # WAF infers related cluster
    waf_inferred = infer_skills_from_context("Bypass Worker", "Encountered 403 Forbidden and WAF block")
    assert "403_waf_bypass" in waf_inferred
    assert len(waf_inferred) >= 2


@pytest.mark.asyncio
async def test_create_agent_auto_infers_and_expands_related_skills() -> None:
    """When create_agent is called, it passes two or more related skills to spawner."""
    coord = AgentCoordinator()
    root_id = "root_001"
    await coord.register(root_id, "Root Agent", None, role="coordinator")

    spawner = AsyncMock(return_value={"success": True, "agent_id": "child_001"})
    ctx_payload = {
        "coordinator": coord,
        "agent_id": root_id,
        "spawn_child_agent": spawner,
    }

    # Spawning without passing 'skills'
    res = await _call_create_agent(
        {
            "name": "XSS Specialist",
            "task": "Test /search for reflected and stored XSS vulnerabilities",
        },
        ctx_payload,
    )
    assert res["success"] is True
    assert spawner.call_count == 1
    passed_skills = spawner.call_args.kwargs["skills"]
    assert "xss" in passed_skills
    assert len(passed_skills) >= 2
    assert "browser_security" in passed_skills


@pytest.mark.asyncio
async def test_create_agent_normalizes_and_expands_skill_aliases() -> None:
    """When create_agent is called with aliases like 'sqli', it normalizes and adds related skills."""
    coord = AgentCoordinator()
    root_id = "root_001"
    await coord.register(root_id, "Root Agent", None, role="coordinator")

    spawner = AsyncMock(return_value={"success": True, "agent_id": "child_002"})
    ctx_payload = {
        "coordinator": coord,
        "agent_id": root_id,
        "spawn_child_agent": spawner,
    }

    res = await _call_create_agent(
        {
            "name": "Database Tester",
            "task": "Audit products endpoint",
            "skills": ["sqli"],
        },
        ctx_payload,
    )
    assert res["success"] is True
    assert spawner.call_count == 1
    passed_skills = spawner.call_args.kwargs["skills"]
    assert "sql_injection" in passed_skills
    assert "nosql_injection" in passed_skills


def test_build_metis_agent_infers_and_inlines_skills() -> None:
    """A subagent built without explicit skills auto-infers from name and inlines into system prompt."""
    agent = factory.build_metis_agent(
        name="XSS Specialist",
        is_root=False,
    )
    instructions = agent.instructions
    assert "<specialized_knowledge>" in instructions
    assert "<xss>" in instructions
    assert "</xss>" in instructions


def test_child_initial_input_announces_loaded_skills() -> None:
    """The initial input message to a subagent explicitly announces and lists loaded specialist skills."""
    initial = child_initial_input(
        name="XSS Specialist",
        child_id="c_123",
        parent_id="root_001",
        task="Test /search for reflected XSS",
        parent_history=[],
        skills=["xss", "cors_misconfiguration"],
    )
    assert len(initial) == 1
    content = initial[0]["content"]
    assert "== Assigned Specialist Skills ==" in content
    assert "- xss" in content
    assert "- cors_misconfiguration" in content
    assert "preloaded in your system prompt" in content
    assert "load_skill" in content


def test_build_leaf_worker_brief_includes_skills() -> None:
    """Leaf worker brief includes loaded skills when provided."""
    brief = build_leaf_worker_brief(
        task="Audit IDOR",
        name="IDOR Tester",
        skills=["idor", "broken_function_level_authorization"],
    )
    assert "Loaded Specialist Skills: idor, broken_function_level_authorization" in brief


def test_all_leaf_worker_roles_have_load_skill_tool() -> None:
    """Verify that every leaf worker role (solver, discovery, validation, reporting) has load_skill."""
    for role in ("solver", "discovery", "validation", "reporting", "general"):
        agent = factory.build_metis_agent(
            name=f"{role.capitalize()} Agent",
            is_root=False,
            role=role,
        )
        tool_names = {t.name for t in agent.tools}
        assert "load_skill" in tool_names, f"load_skill missing in role {role}"


@pytest.mark.asyncio
async def test_leaf_worker_can_dynamically_load_waf_bypass_skill() -> None:
    """Verify a leaf worker can dynamically invoke load_skill to pull WAF bypass and related skills inline."""
    ctx = _tctx("load_skill", {"skills": ["403_waf_bypass"]})
    res = await load_skill.on_invoke_tool(ctx, json.dumps({"skills": ["403_waf_bypass"]}))
    assert "403 Forbidden, WAF & Dynamic Obstacle Bypass Playbook" in res
    # Verifies related skill (header_injection) is also dynamically loaded inline
    assert "Header Injection" in res


@pytest.mark.asyncio
async def test_leaf_worker_can_load_skill_using_alias() -> None:
    """Verify a leaf worker calling load_skill('waf') resolves and returns the playbook."""
    ctx = _tctx("load_skill", {"skills": ["waf"]})
    res = await load_skill.on_invoke_tool(ctx, json.dumps({"skills": ["waf"]}))
    assert "403 Forbidden, WAF & Dynamic Obstacle Bypass Playbook" in res
