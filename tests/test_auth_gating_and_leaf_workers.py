"""Tests for Phase 1.5 Authentication Gate and Leaf Worker Orchestration Enforcement."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock

import pytest
from agents.tool_context import ToolContext

from metis.agents import factory
from metis.core.agents import AgentCoordinator
from metis.tools.agents_graph.tools import create_agent
from metis.tools.principals.tools import (
    clear_principals,
    count_authenticated_principals,
    has_authenticated_principals,
    register_principal,
)


@pytest.fixture(autouse=True)
def _reset_principals() -> None:
    clear_principals()
    yield
    clear_principals()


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


async def _call_register(
    args: dict[str, Any],
    ctx_dict: dict[str, Any] | None = None,
) -> dict[str, Any]:
    tctx = _tctx("register_principal", args, ctx_dict)
    raw = await register_principal.on_invoke_tool(tctx, json.dumps(args))
    return json.loads(raw) if isinstance(raw, str) else raw


async def _call_create_agent(args: dict[str, Any], ctx_dict: dict[str, Any]) -> dict[str, Any]:
    raw = await create_agent.on_invoke_tool(_tctx("create_agent", args, ctx_dict), json.dumps(args))
    return json.loads(raw) if isinstance(raw, str) else raw


def test_leaf_workers_do_not_have_orchestration_tools() -> None:
    """Verify discovery, validation, and reporting roles strip create_agent and stop_agent."""
    # 1. Root coordinator has orchestration tools
    coord = factory.build_metis_agent(is_root=True, role="coordinator")
    coord_tools = {t.name for t in coord.tools}
    assert "create_agent" in coord_tools
    assert "stop_agent" in coord_tools

    # 2. Discovery subagent (leaf worker) does not have orchestration tools
    disc = factory.build_metis_agent(
        name="IDOR Discovery Agent",
        is_root=False,
        role="discovery",
    )
    disc_tools = {t.name for t in disc.tools}
    assert "create_agent" not in disc_tools
    assert "stop_agent" not in disc_tools

    # 3. Validation subagent (leaf worker) does not have orchestration tools
    val = factory.build_metis_agent(
        name="IDOR Validation Agent",
        is_root=False,
        role="validation",
    )
    val_tools = {t.name for t in val.tools}
    assert "create_agent" not in val_tools
    assert "stop_agent" not in val_tools

    # 4. Reporting subagent does not have orchestration tools
    rep = factory.build_metis_agent(
        name="Reporting Agent",
        is_root=False,
        role="reporting",
    )
    rep_tools = {t.name for t in rep.tools}
    assert "create_agent" not in rep_tools
    assert "stop_agent" not in rep_tools

    # 5. Default child agent (not root, not coordinator) does not have orchestration tools
    child = factory.build_metis_agent(
        name="Generic Child Agent",
        is_root=False,
    )
    child_tools = {t.name for t in child.tools}
    assert "create_agent" not in child_tools
    assert "stop_agent" not in child_tools


@pytest.mark.asyncio
async def test_subagent_calling_create_agent_rejected_with_permission_denied() -> None:
    """Verify non-coordinator subagents are defensively rejected if calling create_agent."""
    coord = AgentCoordinator()
    root_id = "root_001"
    child_id = "child_001"

    await coord.register(root_id, "Root Agent", None, role="coordinator")
    await coord.register(child_id, "IDOR Specialist", root_id, role="discovery")

    spawner = AsyncMock(return_value={"success": True, "agent_id": "grandchild_001"})
    ctx_payload = {
        "coordinator": coord,
        "agent_id": child_id,
        "spawn_child_agent": spawner,
    }

    result = await _call_create_agent(
        {
            "name": "Auth Helper",
            "task": "Register an account for me",
        },
        ctx_payload,
    )
    assert not result["success"]
    assert "PERMISSION_DENIED" in result["error"]
    assert spawner.call_count == 0


@pytest.mark.asyncio
async def test_create_agent_idor_gated_when_zero_principals() -> None:
    """Verify Root Coordinator cannot launch IDOR agent without authenticated principals."""
    coord = AgentCoordinator()
    root_id = "root_001"
    await coord.register(root_id, "Root Agent", None, role="coordinator")

    spawner = AsyncMock(return_value={"success": True, "agent_id": "idor_001"})
    ctx_payload = {
        "coordinator": coord,
        "agent_id": root_id,
        "spawn_child_agent": spawner,
    }

    # Attempt to spawn an IDOR agent while Principal Vault has 0 accounts
    result = await _call_create_agent(
        {
            "name": "IDOR Specialist",
            "task": "Test /api/v1/orders for IDOR and BOLA vulnerabilities",
            "skills": ["idor"],
        },
        ctx_payload,
    )
    assert not result["success"]
    assert "AUTHENTICATION_GATE_REQUIRED" in result["error"]
    assert "Phase 1.5" in result["error"]
    assert spawner.call_count == 0


@pytest.mark.asyncio
async def test_create_agent_idor_passes_when_principals_registered() -> None:
    """Verify Root Coordinator can spawn IDOR agent once authenticated principals are registered."""
    coord = AgentCoordinator()
    root_id = "root_001"
    await coord.register(root_id, "Root Agent", None, role="coordinator")

    spawner = AsyncMock(return_value={"success": True, "agent_id": "idor_001"})
    ctx_payload = {
        "coordinator": coord,
        "agent_id": root_id,
        "spawn_child_agent": spawner,
    }

    # Register an authenticated principal in vault (e.g. from Phase 1.5 autonomous signup)
    await _call_register(
        {
            "name": "user_a",
            "role": "member",
            "auth_headers": {"Authorization": "Bearer token123"},
        }
    )
    assert count_authenticated_principals() == 1
    assert has_authenticated_principals(min_count=1)

    result = await _call_create_agent(
        {
            "name": "IDOR Specialist",
            "task": "Test /api/v1/orders for IDOR and BOLA vulnerabilities",
            "skills": ["idor"],
        },
        ctx_payload,
    )
    assert result["success"]
    assert result["agent_id"] == "idor_001"
    assert spawner.call_count == 1


@pytest.mark.asyncio
async def test_create_agent_idor_passes_for_unauth_or_static_tasks() -> None:
    """Verify gate permits unauthenticated IDOR or static code review without credentials."""
    coord = AgentCoordinator()
    root_id = "root_001"
    await coord.register(root_id, "Root Agent", None, role="coordinator")

    spawner = AsyncMock(return_value={"success": True, "agent_id": "idor_static_001"})
    ctx_payload = {
        "coordinator": coord,
        "agent_id": root_id,
        "spawn_child_agent": spawner,
    }

    # Static code review task with 0 principals should be allowed
    res_static = await _call_create_agent(
        {
            "name": "IDOR Code Reviewer",
            "task": "Perform static code review on /workspace to detect missing auth middleware",
            "skills": ["idor"],
        },
        ctx_payload,
    )
    assert res_static["success"]

    # Explicit unauthenticated access test should be allowed
    res_unauth = await _call_create_agent(
        {
            "name": "IDOR Public Check",
            "task": "Test unauthenticated access to /api/public/orders to verify public visibility",
            "skills": ["idor"],
        },
        ctx_payload,
    )
    assert res_unauth["success"]


@pytest.mark.asyncio
async def test_count_authenticated_principals_scenarios() -> None:
    """Verify count_authenticated_principals handles direct and origin-scoped credentials."""
    assert count_authenticated_principals() == 0

    # 1. Direct auth headers
    await _call_register({
        "name": "user_a",
        "role": "member",
        "auth_headers": {"Authorization": "Bearer a"},
    })
    assert count_authenticated_principals() == 1

    # 2. Direct cookies
    await _call_register({
        "name": "user_b",
        "role": "member",
        "cookies": {"session": "cookie_b"},
    })
    assert count_authenticated_principals() == 2

    # 3. Direct username and password
    await _call_register({
        "name": "user_c",
        "role": "member",
        "username": "alice",
        "password": "secretpassword",
    })
    assert count_authenticated_principals() == 3

    # 4. Origin-scoped credentials
    await _call_register(
        {
            "name": "user_sub",
            "role": "member",
            "origin": "https://sub.target.com",
            "auth_headers": {"Authorization": "Bearer sub_token"},
        }
    )
    assert count_authenticated_principals() == 4
    assert count_authenticated_principals(origin="https://sub.target.com") == 4
    assert has_authenticated_principals(min_count=4)
