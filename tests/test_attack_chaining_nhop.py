"""Tests for N-Hop State Graph Attack Chaining Engine and execute_attack_chain runner."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock, patch

import pytest
from agents.tool_context import ToolContext

from metis.tools.finish.tool import _check_unchained_primitives
from metis.tools.primitives.tools import (
    _synthesize_chains_internal,
    add_primitive,
    clear_primitives,
    execute_attack_chain,
    execute_attack_chain_internal,
    hydrate_primitives_from_disk,
)


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def _reset_primitives(tmp_path: Path) -> Any:
    clear_primitives()
    hydrate_primitives_from_disk(tmp_path)
    yield
    clear_primitives()


def _tctx(tool_name: str, args: dict[str, Any]) -> ToolContext[Any]:
    raw = json.dumps(args)
    return ToolContext(
        context={},
        tool_name=tool_name,
        tool_call_id=f"call-{tool_name}",
        tool_arguments=raw,
    )


@pytest.mark.asyncio
async def test_nhop_graph_discovers_3_hop_chain() -> None:
    # Hop 1: LFI reading secret
    p1 = add_primitive(
        primitive_type="file_read_primitive",
        value="/proc/self/environ -> SECRET_KEY=supersecret",
        source_surface="https://api.target.com/download?file=..",
        description="Path traversal reading server environment",
    )
    # Hop 2: JWT signing
    p2 = add_primitive(
        primitive_type="jwt_authentication_bypass",
        value="Algorithm None / Weak key signing",
        source_surface="https://api.target.com/api/auth/jwt",
        description="JWT endpoint forgeable with recovered secret",
    )
    # Hop 3: BFLA route
    p3 = add_primitive(
        primitive_type="bfla_endpoint",
        value="/api/admin/system/restart",
        source_surface="https://api.target.com/api/admin/system/restart",
        description="Administrative restart endpoint without authz guard",
    )

    chains = _synthesize_chains_internal()
    assert len(chains) >= 1

    # The open-world planner (§3.1) inserts the hop-library step the old DFS
    # could not: file read → (lfi_read_signing_keys) → forge admin token → BFLA.
    full_plan = [
        c
        for c in chains
        if c.get("hop_count") == 4
        and set(c.get("primitives_involved", []))
        == {p1["primitive_id"], p2["primitive_id"], p3["primitive_id"]}
    ]
    assert len(full_plan) >= 1
    chain = full_plan[0]
    assert chain["chain_type"] == "objective_plan"
    assert chain["objective_id"] == "account_takeover"
    assert chain["target_severity"] == "critical"
    assert [h["hop_id"] for h in chain["agent_hops"]] == ["lfi_read_signing_keys"]

    # Verify templates (one per primitive step; the library hop is an agent hop)
    templates = chain.get("bound_request_templates", [])
    assert len(templates) == 3
    assert templates[0]["method"] == "GET"
    assert "recovered_secret" in templates[0]["extract_variables"]
    assert templates[1]["method"] == "POST"
    assert "auth_token" in templates[1]["extract_variables"]
    assert templates[2]["method"] == "POST"
    assert "Authorization" in templates[2]["headers"]


@pytest.mark.asyncio
async def test_nhop_graph_discovers_cors_shadow_bfla_chain() -> None:
    # Hop 1: CORS leaking UUID
    p1 = add_primitive(
        primitive_type="cors_reflection",
        value="Access-Control-Allow-Origin: * with ACAC: true",
        source_surface="https://api.target.com/api/v1/users/search",
        description="Origin reflection leaking victim UUID",
    )
    # Hop 2: Shadow API
    p2 = add_primitive(
        primitive_type="shadow_api_endpoint",
        value="/api/v0/users/{id}/impersonate",
        source_surface="https://api.target.com/api/v0/users/{id}/impersonate",
        description="Deprecated impersonation route without modern rate-limits",
    )
    # Hop 3: BFLA Admin Export
    p3 = add_primitive(
        primitive_type="bfla_endpoint",
        value="/api/v1/admin/export_all",
        source_surface="https://api.target.com/api/v1/admin/export_all",
        description="Tenant data export endpoint",
    )

    chains = _synthesize_chains_internal()
    # Shortest backward plan: the CORS reflection already leaks the victim UUID
    # that unlocks the BFLA route — the shadow route is not needed for this goal.
    plan = [
        c
        for c in chains
        if c.get("hop_count") == 2
        and set(c.get("primitives_involved", []))
        == {p1["primitive_id"], p3["primitive_id"]}
    ]
    assert len(plan) >= 1
    chain = plan[0]
    templates = chain.get("bound_request_templates", [])
    assert len(templates) == 2
    assert "users/search" in templates[0]["endpoint"]
    assert "admin/export_all" in templates[1]["endpoint"]


@pytest.mark.asyncio
async def test_execute_attack_chain_dry_run() -> None:
    add_primitive(
        primitive_type="open_redirect",
        value="https://target.com/login?redirect=https://evil.com",
        source_surface="https://target.com/login?redirect=",
        description="Unvalidated open redirect",
    )
    add_primitive(
        primitive_type="ssrf_sink",
        value="https://target.com/webhook?url=",
        source_surface="https://target.com/webhook?url=",
        description="SSRF endpoint with domain prefix check",
    )

    chains = _synthesize_chains_internal()
    assert len(chains) >= 1
    target_chain = chains[0]
    cid = target_chain["chain_id"]

    dry_run_res = await execute_attack_chain_internal(
        chain_id=cid,
        dry_run=True,
        override_variables={"target_base_url": "https://target.com"},
    )
    assert dry_run_res["success"] is True
    assert dry_run_res["dry_run"] is True
    assert dry_run_res["chain_id"] == cid
    # Total planned steps: replayable templates + hop-library agent hops.
    assert (
        len(dry_run_res["resolved_steps"]) + len(dry_run_res.get("agent_hops", []))
    ) >= 2


@pytest.mark.asyncio
async def test_execute_attack_chain_live_simulation() -> None:
    add_primitive(
        primitive_type="leaked_uuid",
        value="usr-12345678-1234-1234-1234-123456789abc",
        source_surface="https://api.target.com/api/users/public",
        description="Endpoint leaks victim user ID",
    )
    add_primitive(
        primitive_type="bfla_endpoint",
        value="/api/admin/users/{id}/promote",
        source_surface="https://api.target.com/api/admin/users/{id}/promote",
        description="Admin promote endpoint missing authz check",
    )

    chains = _synthesize_chains_internal()
    chain = chains[0]
    cid = chain["chain_id"]

    # Mock HTTP response
    mock_resp1 = AsyncMock()
    mock_resp1.status_code = 200
    mock_resp1.text = '{"user_id": "usr-12345678-1234-1234-1234-123456789abc"}'
    mock_resp1.headers = {"Content-Type": "application/json"}
    mock_resp1.json = lambda: {"user_id": "usr-12345678-1234-1234-1234-123456789abc"}

    mock_resp2 = AsyncMock()
    mock_resp2.status_code = 200
    mock_resp2.text = '{"status": "promoted", "role": "admin"}'
    mock_resp2.headers = {"Content-Type": "application/json"}
    mock_resp2.json = lambda: {"status": "promoted", "role": "admin"}

    with patch("httpx.AsyncClient.request", side_effect=[mock_resp1, mock_resp2]):
        exec_res = await execute_attack_chain_internal(
            chain_id=cid,
            dry_run=False,
            override_variables={"auth_token": "test-token-123"},
            approve_write=True,
        )
        assert exec_res["success"] is True
        assert exec_res["status"] == "VERIFIED"
        assert exec_res["steps_executed"] == 2
        assert "Reproduction Proof-of-Concept" in exec_res["poc_markdown"]


@pytest.mark.asyncio
async def test_execute_attack_chain_tool_invocation() -> None:
    add_primitive(
        primitive_type="open_redirect",
        value="https://target.com/login?redirect=https://evil.com",
        source_surface="https://target.com/login?redirect=",
        description="Unvalidated open redirect",
    )
    chains = _synthesize_chains_internal()
    assert len(chains) >= 1
    cid = chains[0]["chain_id"]

    args = {"chain_id": cid, "dry_run": True}
    tctx = _tctx("execute_attack_chain", args)
    raw = await execute_attack_chain.on_invoke_tool(tctx, json.dumps(args))
    res = json.loads(raw)
    assert res["success"] is True
    assert res["dry_run"] is True


@pytest.mark.asyncio
async def test_execute_attack_chain_not_found() -> None:
    res = await execute_attack_chain_internal(chain_id="non-existent-chain-999")
    assert res["success"] is False
    assert "not found" in res["error"].lower()


def test_finish_scan_gates_on_unsynthesized_primitives() -> None:
    # Add combinable primitives: open redirect + ssrf sink
    add_primitive(
        primitive_type="open_redirect",
        value="https://target.com/redirect?to=https://evil.com",
        source_surface="https://target.com/redirect",
        description="Unvalidated open redirect parameter",
    )
    add_primitive(
        primitive_type="ssrf_sink",
        value="https://target.com/proxy?url=",
        source_surface="https://target.com/proxy",
        description="Restricted SSRF sink with domain allowlist",
    )
    # Check finish gate: should block with UNSYNTHESIZED_ATTACK_CHAINS
    gate = _check_unchained_primitives(force=False)
    assert gate is not None
    assert "UNSYNTHESIZED_ATTACK_CHAINS" in gate
    assert "synthesize_attack_chains" in gate
