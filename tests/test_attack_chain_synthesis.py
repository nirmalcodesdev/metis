"""Tests for XBOW-style Attack Chaining Synthesis Engine and Primitive Provenance."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from metis.tools.primitives.tools import (
    clear_primitives,
    hydrate_primitives_from_disk,
    link_primitive_to_vulnerability,
    list_primitives,
    record_primitive,
    synthesize_attack_chains,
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


async def _call_record(
    primitive_type: str,
    value: str,
    source_surface: str,
    description: str,
) -> dict[str, Any]:
    args = {
        "primitive_type": primitive_type,
        "value": value,
        "source_surface": source_surface,
        "description": description,
    }
    tctx = _tctx("record_primitive", args)
    raw = await record_primitive.on_invoke_tool(tctx, json.dumps(args))
    return json.loads(raw) if isinstance(raw, str) else raw


async def _call_list(
    primitive_type: str | None = None,
    surface_filter: str | None = None,
) -> dict[str, Any]:
    args: dict[str, Any] = {}
    if primitive_type:
        args["primitive_type"] = primitive_type
    if surface_filter:
        args["surface_filter"] = surface_filter
    tctx = _tctx("list_primitives", args)
    raw = await list_primitives.on_invoke_tool(tctx, json.dumps(args))
    return json.loads(raw) if isinstance(raw, str) else raw


async def _call_synthesize(focus_primitive_id: str | None = None) -> dict[str, Any]:
    args: dict[str, Any] = {}
    if focus_primitive_id:
        args["focus_primitive_id"] = focus_primitive_id
    tctx = _tctx("synthesize_attack_chains", args)
    raw = await synthesize_attack_chains.on_invoke_tool(tctx, json.dumps(args))
    return json.loads(raw) if isinstance(raw, str) else raw


async def _call_link(primitive_id: str, vuln_id: str, role: str = "component") -> dict[str, Any]:
    args = {
        "primitive_id": primitive_id,
        "vulnerability_id": vuln_id,
        "role": role,
    }
    tctx = _tctx("link_primitive_to_vulnerability", args)
    raw = await link_primitive_to_vulnerability.on_invoke_tool(tctx, json.dumps(args))
    return json.loads(raw) if isinstance(raw, str) else raw


@pytest.mark.asyncio
async def test_record_and_list_primitives() -> None:
    rec = await _call_record(
        primitive_type="open_redirect",
        value="https://target.local/redirect?url=",
        source_surface="GET /redirect",
        description="Arbitrary 302 redirect via url parameter",
    )
    assert rec["success"] is True
    pid = rec["primitive_id"]

    listed = await _call_list()
    assert listed["success"] is True
    assert listed["total_count"] == 1
    assert listed["primitives"][0]["id"] == pid


@pytest.mark.asyncio
async def test_synthesize_open_redirect_and_ssrf_chain() -> None:
    red = await _call_record(
        primitive_type="open_redirect",
        value="https://target.local/redirect?url=",
        source_surface="GET /redirect",
        description="Redirect parameter reflection",
    )
    ssrf = await _call_record(
        primitive_type="ssrf_sink",
        value="url=...",
        source_surface="POST /api/fetch_preview",
        description="SSRF endpoint with domain allowlist",
    )

    synth = await _call_synthesize()
    assert synth["success"] is True
    assert synth["total_chains_synthesized"] >= 2

    chain_types = [c["chain_type"] for c in synth["chains"]]
    assert "open_redirect_to_ssrf_bypass" in chain_types
    assert "open_redirect_to_oauth_token_theft" in chain_types

    ssrf_chain = next(
        c for c in synth["chains"] if c["chain_type"] == "open_redirect_to_ssrf_bypass"
    )
    assert ssrf_chain["target_severity"] == "critical"
    assert red["primitive_id"] in ssrf_chain["primitives_involved"]
    assert ssrf["primitive_id"] in ssrf_chain["primitives_involved"]
    assert "169.254.169.254" in " ".join(ssrf_chain["execution_steps"])


@pytest.mark.asyncio
async def test_synthesize_leaked_uuid_to_idor_chain() -> None:
    uuid_rec = await _call_record(
        primitive_type="leaked_uuid",
        value="c4a7e2b1-8d3f-4e9a-b2c5-7f1a9e8d3b2a",
        source_surface="GET /api/public/directory",
        description="Public directory reveals tenant UUIDs",
    )

    synth = await _call_synthesize()
    assert synth["success"] is True

    idor_chain = next(
        c for c in synth["chains"] if c["chain_type"] == "leaked_uuid_to_idor_exploitation"
    )
    assert idor_chain["target_severity"] == "high"
    assert uuid_rec["primitive_id"] in idor_chain["primitives_involved"]
    assert "c4a7e2b1-8d3f-4e9a-b2c5-7f1a9e8d3b2a" in " ".join(idor_chain["execution_steps"])


@pytest.mark.asyncio
async def test_synthesize_lfi_to_rce_chain() -> None:
    fil_rec = await _call_record(
        primitive_type="file_read_primitive",
        value="../../",
        source_surface="GET /download?file=",
        description="Path traversal reading arbitrary system files",
    )

    synth = await _call_synthesize()
    assert synth["success"] is True

    lfi_chain = next(
        c for c in synth["chains"] if c["chain_type"] == "lfi_to_secret_recovery_and_rce"
    )
    assert lfi_chain["target_severity"] == "critical"
    assert fil_rec["primitive_id"] in lfi_chain["primitives_involved"]
    assert "SECRET_KEY" in " ".join(lfi_chain["execution_steps"])


@pytest.mark.asyncio
async def test_synthesize_focus_primitive_id() -> None:
    p1 = await _call_record(
        primitive_type="leaked_secret",
        value="super_secret_jwt_key_123",
        source_surface="GET /.env.bak",
        description="Leaked signing secret",
    )
    await _call_record(
        primitive_type="mass_assignment_field",
        value="is_admin",
        source_surface="POST /api/register",
        description="Admin role field in registration schema",
    )

    synth = await _call_synthesize(focus_primitive_id=p1["primitive_id"])
    assert synth["success"] is True
    assert synth["total_primitives_analyzed"] == 1
    assert all(p1["primitive_id"] in c["primitives_involved"] for c in synth["chains"])


@pytest.mark.asyncio
async def test_link_primitive_to_vulnerability() -> None:
    p = await _call_record(
        primitive_type="open_redirect",
        value="https://target.local/out?dest=",
        source_surface="GET /out",
        description="Open redirect",
    )
    link_res = await _call_link(p["primitive_id"], "vuln-0001", "allowlist_bypass")
    assert link_res["success"] is True
    assert link_res["link"]["primitive_id"] == p["primitive_id"]
    assert link_res["link"]["vulnerability_id"] == "vuln-0001"
    assert link_res["link"]["role"] == "allowlist_bypass"


@pytest.mark.asyncio
async def test_link_nonexistent_primitive_fails() -> None:
    link_res = await _call_link("prim-nonexistent", "vuln-0001")
    assert link_res["success"] is False
    assert "does not exist" in link_res["error"]


@pytest.mark.asyncio
async def test_skill_defined_primitives_record_and_synthesize_chains() -> None:
    # 1. Test lfi_readable_file from path_traversal_lfi_rfi skill
    lfi = await _call_record(
        primitive_type="lfi_readable_file",
        value="/etc/passwd",
        source_surface="GET /api/file?path=",
        description="Arbitrary file read",
    )
    assert lfi["success"] is True

    # 2. Test bfla_endpoint and leaked_token
    bfla = await _call_record(
        primitive_type="bfla_endpoint",
        value="/api/admin/roles",
        source_surface="GET /api/admin/roles",
        description="Privileged admin endpoint reachable",
    )
    assert bfla["success"] is True

    tok = await _call_record(
        primitive_type="leaked_token",
        value="eyJhbGciOiJIUzI1NiIsIn...",
        source_surface="GET /app.js",
        description="Low-privilege JWT token",
    )
    assert tok["success"] is True

    # 3. Test race_condition and shadow_api_endpoint
    rc = await _call_record(
        primitive_type="race_condition",
        value="POST /api/coupons/apply",
        source_surface="POST /api/coupons/apply",
        description="Coupon application endpoint susceptible to race",
    )
    assert rc["success"] is True

    sh = await _call_record(
        primitive_type="shadow_api_endpoint",
        value="/v1/users",
        source_surface="GET /v1/users",
        description="Unauthenticated legacy API",
    )
    assert sh["success"] is True

    # 4. Synthesize attack chains across all of them
    synth = await _call_synthesize()
    assert synth["success"] is True
    chain_types = {c["chain_type"] for c in synth["chains"]}

    assert "lfi_to_secret_recovery_and_rce" in chain_types
    assert "bfla_to_privilege_escalation" in chain_types
    assert "race_condition_concurrency_attack" in chain_types
    assert "shadow_api_regression_exploitation" in chain_types
