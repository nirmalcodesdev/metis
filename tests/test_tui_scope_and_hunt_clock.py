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
