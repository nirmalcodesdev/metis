"""Tests for Root-controlled Hunt Clock injection into subagents."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock

import pytest
from agents.tool_context import ToolContext

from metis.core.agents import AgentCoordinator
from metis.core.hooks import LLM_TURN_KEY, ReportUsageHooks
from metis.tools.agents_graph.tools import create_agent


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


@pytest.mark.asyncio
async def test_subagent_does_not_receive_hunt_clock_by_default() -> None:
    """Verify that by default, subagents do not receive the hunt clock so they finish promptly."""
    coordinator = AgentCoordinator()
    coordinator.hunt_duration_seconds = 1800  # 30 minutes
    coordinator.start_time_iso = "2026-11-05T10:00:00+00:00"

    root_id = "root-001"
    await coordinator.register(root_id, "Root Agent", parent_id=None)

    child_id = "sub-001"
    spawner_mock = AsyncMock(return_value={"agent_id": child_id, "name": "Discovery Specialist"})

    root_ctx = {
        "agent_id": root_id,
        "coordinator": coordinator,
        "spawn_child_agent": spawner_mock,
    }

    # Root spawns subagent without specifying inject_hunt_clock (defaults to False)
    res = await _call_create_agent(
        {
            "name": "Discovery Specialist",
            "task": "Extract endpoints",
            "skills": ["asset_discovery"],
        },
        root_ctx,
    )
    assert res["agent_id"] == child_id
    assert spawner_mock.call_args.kwargs["inject_hunt_clock"] is False

    # Register child into coordinator with default inject_hunt_clock=False
    await coordinator.register(
        child_id,
        "Discovery Specialist",
        parent_id=root_id,
        task="Extract endpoints",
        inject_hunt_clock=False,
    )

    hook = ReportUsageHooks(model="test-model")

    # Turn 1 for subagent
    sub_ctx: dict[str, Any] = {
        "agent_id": child_id,
        "parent_id": root_id,
        "coordinator": coordinator,
        LLM_TURN_KEY: 1,
    }
    mock_run_ctx = ToolContext(
        context=sub_ctx, tool_name="test", tool_call_id="c1", tool_arguments="{}"
    )

    input_items: list[dict[str, Any]] = []
    hook._maybe_inject_hunt_clock(mock_run_ctx, input_items)

    # Subagent must NOT receive the hunt clock
    assert len(input_items) == 0


@pytest.mark.asyncio
async def test_subagent_receives_hunt_clock_when_explicitly_enabled() -> None:
    """Verify that if Root explicitly sets inject_hunt_clock=True, subagent receives it."""
    coordinator = AgentCoordinator()
    coordinator.hunt_duration_seconds = 1800
    coordinator.start_time_iso = "2026-11-05T10:00:00+00:00"

    root_id = "root-001"
    await coordinator.register(root_id, "Root Agent", parent_id=None)

    child_id = "coord-001"
    spawner_mock = AsyncMock(return_value={"agent_id": child_id, "name": "Domain Coordinator"})

    root_ctx = {
        "agent_id": root_id,
        "coordinator": coordinator,
        "spawn_child_agent": spawner_mock,
    }

    # Root explicitly enables inject_hunt_clock=True
    res = await _call_create_agent(
        {
            "name": "Domain Coordinator",
            "task": "Orchestrate auth domain testing",
            "skills": ["attack_chaining"],
            "role": "coordinator",
            "inject_hunt_clock": True,
        },
        root_ctx,
    )
    assert res["agent_id"] == child_id
    assert spawner_mock.call_args.kwargs["inject_hunt_clock"] is True

    # Register coordinator child
    await coordinator.register(
        child_id,
        "Domain Coordinator",
        parent_id=root_id,
        task="Orchestrate auth domain testing",
        inject_hunt_clock=True,
    )

    hook = ReportUsageHooks(model="test-model")

    # Turn 1 for coordinator child
    sub_ctx: dict[str, Any] = {
        "agent_id": child_id,
        "parent_id": root_id,
        "coordinator": coordinator,
        LLM_TURN_KEY: 1,
    }
    mock_run_ctx = ToolContext(
        context=sub_ctx, tool_name="test", tool_call_id="c1", tool_arguments="{}"
    )

    input_items: list[dict[str, Any]] = []
    hook._maybe_inject_hunt_clock(mock_run_ctx, input_items)

    # Coordinator subagent MUST receive the hunt clock because Root enabled it
    assert len(input_items) == 1
    assert "HUNT CLOCK" in input_items[0]["content"]


@pytest.mark.asyncio
async def test_root_agent_always_receives_hunt_clock() -> None:
    """Verify that Root Agent always receives the hunt clock to manage overall campaign duration."""
    coordinator = AgentCoordinator()
    coordinator.hunt_duration_seconds = 1800
    coordinator.start_time_iso = "2026-11-05T10:00:00+00:00"

    root_id = "root-001"
    await coordinator.register(root_id, "Root Agent", parent_id=None)

    hook = ReportUsageHooks(model="test-model")

    root_ctx: dict[str, Any] = {
        "agent_id": root_id,
        "coordinator": coordinator,
        LLM_TURN_KEY: 1,
    }
    mock_run_ctx = ToolContext(
        context=root_ctx, tool_name="test", tool_call_id="c1", tool_arguments="{}"
    )

    input_items: list[dict[str, Any]] = []
    hook._maybe_inject_hunt_clock(mock_run_ctx, input_items)

    # Root agent must always receive hunt clock
    assert len(input_items) == 1
    assert "HUNT CLOCK" in input_items[0]["content"]
