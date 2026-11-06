"""Tests for TUI target filtering and hunt clock duration visibility."""

from __future__ import annotations

import argparse

import pytest

from metis.config.settings import DEFAULT_MAX_TURNS
from metis.core.agents import AgentCoordinator
from metis.interface.tui.backend.controller import TuiController


def make_args(
    instruction: str | None = None,
    targets: list[str] | None = None,
) -> argparse.Namespace:
    targets_info = [
        {"original": t, "type": "url", "details": {"target_url": t}}
        for t in (targets or [])
    ]
    return argparse.Namespace(
        needs_setup=True,
        targets_info=targets_info,
        instruction=instruction,
        scan_mode="deep",
        max_budget_usd=None,
        max_turns=DEFAULT_MAX_TURNS,
        scope_mode="auto",
        diff_base=None,
        local_sources=[],
        diff_scope={"active": False},
        user_explicit_instruction=None,
        run_name="test-run",
        hunt_duration_seconds=None,
    )


@pytest.mark.asyncio
async def test_tui_controller_filters_out_of_scope_targets():
    raw_args = make_args(
        instruction="Scan https://allowed.com. Out of scope: https://forbidden.com",
        targets=["https://allowed.com", "https://forbidden.com"],
    )
    coord = AgentCoordinator()
    controller = TuiController(raw_args, coordinator=coord)

    # Initial targets have both
    assert "https://allowed.com" in controller.targets
    assert "https://forbidden.com" in controller.targets

    # Run scope resolution
    await controller.resolve_targets_with_scope()

    # Out of scope target must be removed from targets
    assert controller.targets == ["https://allowed.com"]
    assert "https://forbidden.com" in controller.out_of_scope_targets

    # Adding the out-of-scope target again is rejected
    res = await controller.handle("setup.add_target", {"target": "https://forbidden.com"})
    assert res.get("excluded") is True
    assert controller.targets == ["https://allowed.com"]


@pytest.mark.asyncio
async def test_tui_controller_snapshot_includes_hunt_clock():
    raw_args = make_args(instruction="hunt for 2 hours on https://target.com")
    coord = AgentCoordinator()
    coord.hunt_duration_seconds = 7200.0
    coord.scan_start_monotonic = 100.0

    controller = TuiController(raw_args, coordinator=coord)
    snapshot = controller.snapshot()

    assert "hunt_status" in snapshot
    hs = snapshot["hunt_status"]
    assert hs["has_duration"] is True
    assert hs["duration_seconds"] == 7200.0
    assert hs["remaining_seconds"] is not None
    assert "active_wave" in hs
    assert "wave_name" in hs
    assert "wave" in hs


@pytest.mark.asyncio
async def test_tui_controller_resolves_duration_from_prompt():
    raw_args = make_args(instruction="hunt for 90m on https://app.corp")
    coord = AgentCoordinator()
    controller = TuiController(raw_args, coordinator=coord)

    assert controller.hunt_duration_seconds == 5400.0
    snapshot = controller.snapshot()
    assert snapshot["hunt_status"]["has_duration"] is True
    assert snapshot["hunt_status"]["duration_seconds"] == 5400.0


@pytest.mark.asyncio
async def test_tui_controller_updates_hunt_duration_on_user_message():
    import asyncio
    raw_args = make_args(instruction="hi")
    coord = AgentCoordinator()
    await coord.register("root", "root", None)
    controller = TuiController(raw_args, coordinator=coord)
    controller.scan_loop = asyncio.get_running_loop()

    assert controller.hunt_duration_seconds is None
    assert coord.hunt_duration_seconds is None

    # Simulate user sending a second message with duration in chat
    payload = {"agent_id": "root", "message": "Hunt on https://example.com for 30 minutes"}
    await controller.handle("agent.send_message", payload)

    assert controller.hunt_duration_seconds == 1800.0
    assert coord.hunt_duration_seconds == 1800.0
    snapshot = controller.snapshot()
    assert snapshot["hunt_status"]["has_duration"] is True
    assert snapshot["hunt_status"]["duration_seconds"] == 1800.0


@pytest.mark.asyncio
async def test_configure_hunt_clock_tool():
    import json
    from agents.tool_context import ToolContext
    from metis.tools.agents_graph.tools import configure_hunt_clock

    coord = AgentCoordinator()
    raw_args = make_args(instruction="hello")
    controller = TuiController(raw_args, coordinator=coord)

    assert controller.hunt_duration_seconds is None

    # Invoke tool from Root Agent
    ctx_dict = {"agent_id": "root", "coordinator": coord}
    args_dict = {"duration_minutes": 45, "reason": "User requested 45 mins"}
    raw_args_str = json.dumps(args_dict)
    tc = ToolContext(
        tool_name="configure_hunt_clock",
        tool_call_id="call-1",
        tool_arguments=raw_args_str,
        context=ctx_dict,
    )
    res_str = await configure_hunt_clock.on_invoke_tool(tc, raw_args_str)
    res = json.loads(res_str)

    assert res["success"] is True
    assert res["duration_minutes"] == 45.0
    assert res["duration_seconds"] == 2700.0
    assert coord.hunt_duration_seconds == 2700.0
    assert controller.hunt_duration_seconds == 2700.0

    snapshot = controller.snapshot()
    assert snapshot["hunt_status"]["has_duration"] is True
    assert snapshot["hunt_status"]["duration_seconds"] == 2700.0
