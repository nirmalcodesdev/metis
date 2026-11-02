"""Comprehensive tests for Elite Autonomous Pentesting Architecture.

Validates:
1. Time-based Hunt Engine pacing and wave transitions.
2. Mandatory finish_scan gates and TIME_GATE_ACTIVE enforcement.
3. 3-Tier agent hierarchy (Root -> Coordinator -> Leaf) and depth-2 capping.
4. Clean-slate Leaf Worker briefing without context pollution.
5. Reactive Attack Chaining engine and newly added mature-target exploit recipes.
6. Shallow exit rejection for leaf workers when hunt time remains.
"""

from __future__ import annotations

import json
import time
from typing import Any
from unittest.mock import AsyncMock

import pytest
from agents.tool_context import ToolContext

from metis.core.agents import AgentCoordinator
from metis.core.inputs import (
    build_leaf_worker_brief,
    child_initial_input,
    extract_duration_from_instructions,
)
from metis.tools.agents_graph.tools import agent_finish, create_agent
from metis.tools.finish.tool import _do_finish
from metis.tools.primitives.tools import (
    clear_primitives,
    record_primitive,
)


def _tctx(
    tool_name: str,
    args: dict[str, Any],
    ctx_dict: dict[str, Any] | None = None,
) -> ToolContext[Any]:
    return ToolContext(
        context=ctx_dict or {},
        tool_name=tool_name,
        tool_call_id=f"call-{tool_name}",
        tool_arguments=json.dumps(args),
    )


@pytest.fixture(autouse=True)
def _clean_primitives() -> None:
    clear_primitives()
    yield
    clear_primitives()


# =========================================================================
# 1. Natural Language & CLI Duration Parsing
# =========================================================================

def test_extract_duration_from_instructions() -> None:
    assert extract_duration_from_instructions("Please hunt for 2 hours on this app") == 7200.0
    assert extract_duration_from_instructions("run scan for 90m and find bugs") == 5400.0
    assert extract_duration_from_instructions("duration: 45m") == 2700.0
    assert extract_duration_from_instructions("standard test") is None


# =========================================================================
# 2. Time-Based Hunt Engine & Wave Computation
# =========================================================================

def test_coordinator_hunt_time_status_waves() -> None:
    coordinator = AgentCoordinator()
    coordinator.hunt_duration_seconds = 3600.0  # 1 hour
    coordinator.scan_start_monotonic = 1000.0

    # Simulate Wave 1 (10% elapsed: 360s)
    status_w1 = coordinator.get_hunt_time_status(now_mono=1360.0)
    assert status_w1["has_duration"] is True
    assert status_w1["active_wave"] == 1
    assert "Surface & Architecture Discovery" in status_w1["wave_name"]
    assert status_w1["is_time_gate_active"] is True

    # Simulate Wave 3 (50% elapsed: 1800s)
    status_w3 = coordinator.get_hunt_time_status(now_mono=2800.0)
    assert status_w3["active_wave"] == 3
    assert "Parallel Leaf Worker Assault" in status_w3["wave_name"]
    assert status_w3["is_time_gate_active"] is True

    # Simulate Wave 5 (90% elapsed: 3240s -> time gate lifts for reporting)
    status_w5 = coordinator.get_hunt_time_status(now_mono=4240.0)
    assert status_w5["active_wave"] == 5
    assert "Verification, Negative Space Reconcile & Reporting" in status_w5["wave_name"]
    assert status_w5["is_time_gate_active"] is False


# =========================================================================
# 3. Finish Tool Hardening & Time Gate
# =========================================================================

def test_finish_scan_blocks_when_time_gate_active() -> None:
    time_status = {
        "has_duration": True,
        "hunt_duration_seconds": 7200.0,
        "elapsed_seconds": 1200.0,
        "remaining_seconds": 6000.0,
        "elapsed_pct": 0.166,
        "active_wave": 2,
        "wave_name": "Auth & Threat Model Grounding",
        "is_time_gate_active": True,
    }

    result = _do_finish(
        parent_id=None,
        executive_summary="Summary",
        methodology="Methodology",
        technical_analysis="Analysis",
        recommendations="Recommendations",
        agent_graph={},
        force=True,  # Operator force cannot bypass time gate
        is_budget_stopped=False,
        hunt_time_status=time_status,
    )
    assert result["success"] is False
    assert result["scan_completed"] is False
    assert "TIME_GATE_ACTIVE" in result["error"]
    assert "Wave 2" in result["error"]


# =========================================================================
# 4. 3-Tier Hierarchy (Root -> Coordinator -> Leaf) and Depth Cap
# =========================================================================

@pytest.mark.asyncio
async def test_hierarchical_spawning_and_depth_capping() -> None:
    coord = AgentCoordinator()
    root_id = "root_001"
    coord_id = "coord_api_001"
    leaf_id = "leaf_endpoint_001"

    # Register root (depth 0) and domain coordinator (depth 1)
    await coord.register(root_id, "Root Coordinator", parent_id=None, role="coordinator")
    await coord.register(coord_id, "API Domain Coordinator", parent_id=root_id, role="coordinator")

    assert coord.depth_of(root_id) == 0
    assert coord.depth_of(coord_id) == 1

    # Tier-1 Coordinator spawning Tier-2 Leaf Worker
    spawner = AsyncMock(return_value={"success": True, "agent_id": leaf_id})
    ctx_coordinator = {
        "coordinator": coord,
        "agent_id": coord_id,
        "parent_id": root_id,
        "role": "coordinator",
        "spawn_child_agent": spawner,
    }

    spawn_args = {"name": "Orders Leaf Worker", "task": "Fuzz /api/orders"}
    raw_spawn = await create_agent.on_invoke_tool(
        _tctx("create_agent", spawn_args, ctx_coordinator),
        json.dumps(spawn_args),
    )
    res_spawn = json.loads(raw_spawn)
    assert res_spawn["success"] is True
    assert spawner.call_count == 1

    # Register Leaf Worker (depth 2)
    await coord.register(leaf_id, "Orders Leaf Worker", parent_id=coord_id, role="solver")
    assert coord.depth_of(leaf_id) == 2

    # Leaf Worker attempting to spawn child agent must be rejected with MAX_DEPTH_REACHED
    ctx_leaf = {
        "coordinator": coord,
        "agent_id": leaf_id,
        "parent_id": coord_id,
        "role": "solver",
        "spawn_child_agent": spawner,
    }
    raw_leaf_spawn = await create_agent.on_invoke_tool(
        _tctx("create_agent", {"name": "Sub-leaf", "task": "impossible spawn"}, ctx_leaf),
        json.dumps({"name": "Sub-leaf", "task": "impossible spawn"}),
    )
    res_leaf_spawn = json.loads(raw_leaf_spawn)
    assert res_leaf_spawn["success"] is False
    assert "MAX_DEPTH_REACHED" in res_leaf_spawn["error"]


# =========================================================================
# 5. Clean-Slate Briefing Generation
# =========================================================================

def test_clean_slate_briefing_generation() -> None:
    brief = build_leaf_worker_brief(
        task="Fuzz /api/v1/billing/invoices for IDOR and Mass Assignment",
        name="Billing Invoices Worker",
        endpoint_surface="/api/v1/billing/invoices",
        http_method="POST",
        sample_request_ids=["req_001", "req_002"],
    )

    assert "LEAF WORKER BRIEFING: Billing Invoices Worker" in brief
    assert "/api/v1/billing/invoices" in brief
    assert "POST" in brief
    assert "req_001, req_002" in brief

    # Test initial input without parent history injects the clean briefing
    initial_input = child_initial_input(
        name="Billing Worker",
        child_id="child_123",
        parent_id="coord_456",
        task="Deep test endpoint",
        parent_history=[],
    )
    content = initial_input[0]["content"]
    assert "LEAF WORKER BRIEFING: Billing Worker" in content
    assert "Inherited context from parent" not in content


# =========================================================================
# 6. Reactive Attack Chaining with New Recipes
# =========================================================================

@pytest.mark.asyncio
async def test_reactive_attack_chaining_and_new_recipes() -> None:
    # 1. Record CSPT sink -> verify automatic chain synthesis
    cspt_raw = await record_primitive.on_invoke_tool(
        _tctx("record_primitive", {
            "primitive_type": "cspt_sink",
            "value": "fetch('/api/v1/export?format=' + format)",
            "source_surface": "GET /dashboard/export",
            "description": "Client-Side Path Traversal via format query param",
        }),
        json.dumps({
            "primitive_type": "cspt_sink",
            "value": "fetch('/api/v1/export?format=' + format)",
            "source_surface": "GET /dashboard/export",
            "description": "Client-Side Path Traversal via format query param",
        }),
    )
    cspt_res = json.loads(cspt_raw)
    assert cspt_res["success"] is True
    # Newly added automatic synthesis check
    assert "synthesized_chains" in cspt_res
    chain_types = [c["chain_type"] for c in cspt_res["synthesized_chains"]]
    assert "cspt_to_csrf_bypass" in chain_types
    assert "cspt_to_web_cache_deception" in chain_types

    # 2. Record Semantic Parser Differential
    diff_raw = await record_primitive.on_invoke_tool(
        _tctx("record_primitive", {
            "primitive_type": "semantic_parser_differential",
            "value": "/%2e%2e/admin/users",
            "source_surface": "POST /api/v1/gateway",
            "description": "Nginx/Tomcat path normalization disparity",
        }),
        json.dumps({
            "primitive_type": "semantic_parser_differential",
            "value": "/%2e%2e/admin/users",
            "source_surface": "POST /api/v1/gateway",
            "description": "Nginx/Tomcat path normalization disparity",
        }),
    )
    diff_res = json.loads(diff_raw)
    assert diff_res["success"] is True
    diff_chain_types = [c["chain_type"] for c in diff_res["synthesized_chains"]]
    assert "parser_differential_to_acl_bypass" in diff_chain_types


# =========================================================================
# 7. Shallow Exit Rejection When Time Gate Is Active
# =========================================================================

@pytest.mark.asyncio
async def test_shallow_exit_rejected_during_active_hunt() -> None:
    coord = AgentCoordinator()
    coord.hunt_duration_seconds = 3600.0  # Active hunt
    coord.scan_start_monotonic = time.monotonic()

    # Subagent attempts to exit immediately (Wave 1: active time gate)
    await coord.register("root", "Root", None, role="coordinator")
    await coord.register("leaf_1", "Lazy Worker", "root", role="solver")

    ctx_payload = {
        "coordinator": coord,
        "agent_id": "leaf_1",
        "parent_id": "root",
        "task": "Test endpoint",
    }

    raw = await agent_finish.on_invoke_tool(
        _tctx("agent_finish", {"result_summary": "Looked at endpoint, all good."}, ctx_payload),
        json.dumps({"result_summary": "Looked at endpoint, all good."}),
    )
    res = json.loads(raw)
    assert res["success"] is False
    assert "SHALLOW_EXIT_REJECTED" in res["error"]
