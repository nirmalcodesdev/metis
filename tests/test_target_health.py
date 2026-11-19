"""Unit tests for centralized TargetHealthMonitor and coordinator outage hold."""

from __future__ import annotations

import asyncio

import pytest

from metis.core.agents import AgentCoordinator
from metis.core.health import HealthState, TargetHealthMonitor, normalize_origin


def test_normalize_origin() -> None:
    assert normalize_origin("http://Example.COM:8080/api/v1?x=1") == "http://example.com:8080"
    assert normalize_origin("https://target.local/login") == "https://target.local"
    assert normalize_origin("") == ""


@pytest.mark.asyncio
async def test_health_monitor_distinguishes_waf_from_unresponsive() -> None:
    monitor = TargetHealthMonitor(failure_threshold=3, waf_threshold=2)
    origin = "http://localhost:9090"

    # WAF 403/429 responses should transition to WAF_BLOCKED, not UNRESPONSIVE.
    state, newly = await monitor.record_failure(origin, status_code=403)
    assert state == HealthState.HEALTHY
    assert newly is False

    state, newly = await monitor.record_failure(origin, status_code=429)
    assert state == HealthState.WAF_BLOCKED
    assert newly is False
    assert monitor.is_target_responsive(origin) is True

    # Transport failures (status_code=0) should transition to UNRESPONSIVE at threshold.
    for expected in (HealthState.DEGRADED, HealthState.DEGRADED):
        state, newly = await monitor.record_failure(origin, status_code=0, error="timeout")
        assert state == expected
        assert newly is False

    state, newly = await monitor.record_failure(origin, status_code=0, error="timeout")
    assert state == HealthState.UNRESPONSIVE
    assert newly is True
    assert monitor.is_target_responsive(origin) is False

    # Subsequent failure while already UNRESPONSIVE must not re-fire newly_unresponsive.
    state, newly = await monitor.record_failure(origin, status_code=0, error="timeout")
    assert state == HealthState.UNRESPONSIVE
    assert newly is False

    # Valid HTTP response resets health back to HEALTHY.
    state = await monitor.record_success(origin, status_code=200)
    assert state == HealthState.HEALTHY
    assert monitor.is_target_responsive(origin) is True


@pytest.mark.asyncio
async def test_coordinator_target_outage_hold_and_resume() -> None:
    coord = AgentCoordinator()
    coord.parent_of["root"] = None
    coord.metadata["root"] = {"role": "orchestrator"}
    coord.parent_of["coord1"] = "root"
    coord.metadata["coord1"] = {"role": "coordinator"}
    coord.parent_of["solver1"] = "coord1"
    coord.metadata["solver1"] = {"role": "solver", "task": "Test http://127.0.0.1:1/api"}
    coord.statuses["solver1"] = "running"
    coord.parent_of["solver2"] = "coord1"
    coord.metadata["solver2"] = {"role": "solver", "task": "Test http://127.0.0.1:2/admin"}
    coord.statuses["solver2"] = "running"

    await coord.trigger_target_outage_pause(
        "http://127.0.0.1:1",
        probe_interval=0.05,
        recovery_window=0.1,
    )
    try:
        assert coord.target_outage_paused is True
        assert coord.is_target_outage_paused_for("root") is False
        assert coord.is_target_outage_paused_for("coord1") is False
        assert coord.is_target_outage_paused_for("solver1") is True
        assert coord.is_target_outage_paused_for("solver2") is False

        waiter = asyncio.create_task(coord.wait_for_target_outage_resume("solver1"))
        await asyncio.sleep(0.02)
        assert not waiter.done()

        await coord.resume_target_outage("http://127.0.0.1:1")
        await asyncio.wait_for(waiter, timeout=1.0)
        assert coord.target_outage_paused is False
    finally:
        coord.mark_shutting_down()
