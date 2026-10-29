"""Unit tests for browser profile isolation, principal protection, and disposable clone tools."""

from __future__ import annotations

import json
from typing import Any

import pytest
from agents.tool_context import ToolContext

from metis.agents.factory import build_metis_agent
from metis.tools.principals.tools import (
    clear_principals,
    clone_principal,
    delete_principal,
    get_isolated_browser_profile,
    get_principal_record,
    list_principals,
    register_principal,
    remove_principal,
)


def _tctx(
    tool_name: str,
    args: dict[str, Any],
    context: dict[str, Any] | None = None,
) -> ToolContext[Any]:
    return ToolContext(
        context=context or {},
        tool_name=tool_name,
        tool_call_id=f"call-test-{tool_name}",
        tool_arguments=json.dumps(args),
    )


@pytest.fixture(autouse=True)
def _reset_principals_store() -> None:
    clear_principals()
    yield
    clear_principals()


@pytest.mark.asyncio
async def test_default_protection_for_primary_principals() -> None:
    ctx_a = _tctx("register_principal", {"name": "user_a", "role": "member"})
    res_a_raw = await register_principal.on_invoke_tool(
        ctx_a,
        json.dumps({"name": "user_a", "role": "member", "cookies": {"session": "tok_a"}}),
    )
    res_a = json.loads(res_a_raw)
    assert res_a["success"] is True
    assert res_a["principal"]["is_protected"] is True
    assert res_a["principal"]["is_disposable"] is False

    ctx_b = _tctx("register_principal", {"name": "user_b", "role": "member"})
    res_b_raw = await register_principal.on_invoke_tool(
        ctx_b,
        json.dumps({"name": "user_b", "role": "member", "cookies": {"session": "tok_b"}}),
    )
    res_b = json.loads(res_b_raw)
    assert res_b["success"] is True
    assert res_b["principal"]["is_protected"] is True

    # Custom principal is not protected by default
    ctx_c = _tctx("register_principal", {"name": "visitor_c", "role": "guest"})
    res_c_raw = await register_principal.on_invoke_tool(
        ctx_c,
        json.dumps({"name": "visitor_c", "role": "guest"}),
    )
    res_c = json.loads(res_c_raw)
    assert res_c["success"] is True
    assert res_c["principal"]["is_protected"] is False


@pytest.mark.asyncio
async def test_delete_principal_guards_protected_accounts() -> None:
    # Register protected principal user_a
    ctx_reg = _tctx("register_principal", {"name": "user_a", "role": "admin"})
    await register_principal.on_invoke_tool(
        ctx_reg,
        json.dumps({"name": "user_a", "role": "admin"}),
    )

    # Deletion without force must fail
    ctx_del = _tctx("delete_principal", {"name": "user_a", "force": False})
    fail_res_raw = await delete_principal.on_invoke_tool(
        ctx_del,
        json.dumps({"name": "user_a", "force": False}),
    )
    fail_res = json.loads(fail_res_raw)
    assert fail_res["success"] is False
    assert "marked as protected" in fail_res["error"]
    assert get_principal_record("user_a") is not None

    # Deletion with force=True succeeds
    ctx_del_force = _tctx("delete_principal", {"name": "user_a", "force": True})
    succ_res_raw = await delete_principal.on_invoke_tool(
        ctx_del_force,
        json.dumps({"name": "user_a", "force": True}),
    )
    succ_res = json.loads(succ_res_raw)
    assert succ_res["success"] is True
    assert get_principal_record("user_a") is None


@pytest.mark.asyncio
async def test_clone_principal_for_destructive_testing() -> None:
    # Register primary account user_a with origin-scoped session
    ctx_reg = _tctx("register_principal", {"name": "user_a", "role": "member"})
    await register_principal.on_invoke_tool(
        ctx_reg,
        json.dumps({
            "name": "user_a",
            "role": "member",
            "auth_headers": {"Authorization": "Bearer primary_secret_123"},
            "cookies": {"sessionid": "sess_primary"},
            "origin": "https://auth.target.com",
            "owned_canaries": ["org_uuid_456"],
        }),
    )

    # Clone for destructive testing (e.g. testing logout or token revocation)
    ctx_clone = _tctx(
        "clone_principal",
        {"source_name": "user_a", "new_name": "user_a_logout_probe"},
    )
    clone_res_raw = await clone_principal.on_invoke_tool(
        ctx_clone,
        json.dumps({
            "source_name": "user_a",
            "new_name": "user_a_logout_probe",
            "notes": "Testing session revocation on /api/logout",
        }),
    )
    clone_res = json.loads(clone_res_raw)
    assert clone_res["success"] is True
    assert clone_res["cloned_from"] == "user_a"
    assert clone_res["new_principal"] == "user_a_logout_probe"
    assert clone_res["is_disposable"] is True
    assert clone_res["is_protected"] is False

    # Verify cloned record holds identical tokens but disposable flags
    clone_rec = get_principal_record("user_a_logout_probe")
    assert clone_rec is not None
    assert clone_rec["auth_headers"]["Authorization"] == "Bearer primary_secret_123"
    assert clone_rec["cookies"]["sessionid"] == "sess_primary"
    assert clone_rec["is_disposable"] is True
    assert clone_rec["is_protected"] is False
    assert "auth.target.com" in clone_rec["sessions_by_origin"]

    # Since it is disposable, removing it without force succeeds
    del_res = remove_principal("user_a_logout_probe", force=False)
    assert del_res["success"] is True

    # Primary user_a is completely untouched
    orig_rec = get_principal_record("user_a")
    assert orig_rec is not None
    assert orig_rec["is_protected"] is True


@pytest.mark.asyncio
async def test_get_isolated_browser_profile() -> None:
    ctx = _tctx("get_isolated_browser_profile", {"agent_name": "auth_specialist"})
    raw = await get_isolated_browser_profile.on_invoke_tool(
        ctx,
        json.dumps({"agent_name": "Auth Specialist", "purpose": "registration"}),
    )
    res = json.loads(raw)
    assert res["success"] is True
    assert res["session_name"] == "auth_specialist-registration"
    assert res["user_data_dir"] == "/workspace/.metis_browser_profiles/auth_specialist-registration"
    assert (
        "agent-browser --session auth_specialist-registration "
        "--user-data-dir=/workspace/.metis_browser_profiles/auth_specialist-registration"
    ) in res["recommended_command_prefix"]


@pytest.mark.asyncio
async def test_list_principals_reports_protection_and_disposable_flags() -> None:
    # Register user_a (protected) and user_temp (disposable)
    ctx_a = _tctx("register_principal", {"name": "user_a", "role": "admin"})
    await register_principal.on_invoke_tool(
        ctx_a,
        json.dumps({"name": "user_a", "role": "admin"}),
    )

    ctx_tmp = _tctx(
        "register_principal",
        {"name": "user_temp", "role": "guest", "is_disposable": True},
    )
    await register_principal.on_invoke_tool(
        ctx_tmp,
        json.dumps({"name": "user_temp", "role": "guest", "is_disposable": True}),
    )

    ctx_list = _tctx("list_principals", {})
    list_raw = await list_principals.on_invoke_tool(ctx_list, json.dumps({}))
    list_res = json.loads(list_raw)

    p_map = {p["name"]: p for p in list_res["principals"]}
    assert p_map["user_a"]["is_protected"] is True
    assert p_map["user_a"]["is_disposable"] is False
    assert p_map["user_temp"]["is_protected"] is False
    assert p_map["user_temp"]["is_disposable"] is True


def test_agent_factory_includes_isolation_tools() -> None:
    agent = build_metis_agent(name="Auth Specialist", is_root=False, role="discovery")
    tool_names = {t.name for t in agent.tools}
    assert "clone_principal" in tool_names
    assert "delete_principal" in tool_names
    assert "get_isolated_browser_profile" in tool_names
    assert "register_principal" in tool_names
    assert "list_principals" in tool_names
