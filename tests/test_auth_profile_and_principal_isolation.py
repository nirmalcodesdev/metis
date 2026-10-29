"""Unit tests for browser profile isolation, principal protection, and disposable clone tools."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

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
    reauthenticate_principal,
    record_login_playbook,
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
    assert "record_login_playbook" in tool_names
    assert "reauthenticate_principal" in tool_names


@pytest.mark.asyncio
async def test_record_login_playbook() -> None:
    # 1. Recording on non-existent principal fails
    ctx_missing = _tctx("record_login_playbook", {"name": "ghost_user", "login_url": "http://test/login"})
    res_missing_raw = await record_login_playbook.on_invoke_tool(
        ctx_missing,
        json.dumps({"name": "ghost_user", "login_url": "http://test/login"}),
    )
    res_missing = json.loads(res_missing_raw)
    assert res_missing["success"] is False
    assert "not registered" in res_missing["error"]

    # 2. Register user_a and record login playbook
    ctx_reg = _tctx("register_principal", {"name": "user_a", "role": "admin"})
    await register_principal.on_invoke_tool(
        ctx_reg,
        json.dumps({
            "name": "user_a",
            "role": "admin",
            "username": "admin@target.com",
            "password": "SecretPassword123",
        }),
    )

    ctx_playbook = _tctx(
        "record_login_playbook",
        {
            "name": "user_a",
            "login_url": "https://app.target.com/api/v1/login",
            "method": "POST",
            "headers": {"Accept": "application/json"},
            "body_template": {"email": "{username}", "pass": "{password}", "otp": "{totp}"},
            "token_path": "auth.access_token",
            "cookie_names": ["session_id", "csrf_token"],
        },
    )
    res_playbook_raw = await record_login_playbook.on_invoke_tool(
        ctx_playbook,
        json.dumps({
            "name": "user_a",
            "login_url": "https://app.target.com/api/v1/login",
            "method": "POST",
            "headers": {"Accept": "application/json"},
            "body_template": {"email": "{username}", "pass": "{password}", "otp": "{totp}"},
            "token_path": "auth.access_token",
            "cookie_names": ["session_id", "csrf_token"],
        }),
    )
    res_playbook = json.loads(res_playbook_raw)
    assert res_playbook["success"] is True
    assert res_playbook["principal"] == "user_a"
    assert res_playbook["playbook"]["login_url"] == "https://app.target.com/api/v1/login"
    assert res_playbook["playbook"]["token_path"] == "auth.access_token"  # noqa: S105

    # Verify vault record has playbook attached
    rec = get_principal_record("user_a")
    assert rec is not None
    assert rec["login_playbook"]["method"] == "POST"
    assert rec["login_playbook"]["cookie_names"] == ["session_id", "csrf_token"]


@pytest.mark.asyncio
async def test_reauthenticate_principal_no_playbook() -> None:
    # Register user_b without playbook
    ctx_reg = _tctx("register_principal", {"name": "user_b", "role": "member"})
    await register_principal.on_invoke_tool(
        ctx_reg,
        json.dumps({"name": "user_b", "role": "member"}),
    )

    # Calling reauthenticate_principal must signal requires_auth_agent: True
    ctx_reauth = _tctx("reauthenticate_principal", {"principal_name": "user_b"})
    res_raw = await reauthenticate_principal.on_invoke_tool(
        ctx_reauth,
        json.dumps({"principal_name": "user_b"}),
    )
    res = json.loads(res_raw)
    assert res["success"] is False
    assert res["requires_auth_agent"] is True
    assert "Dedicated Auth Agent" in res["error"]


@pytest.mark.asyncio
async def test_reauthenticate_principal_success_and_grace_window() -> None:
    # Register user_a with credentials and login playbook
    ctx_reg = _tctx("register_principal", {"name": "user_a", "role": "admin"})
    await register_principal.on_invoke_tool(
        ctx_reg,
        json.dumps({
            "name": "user_a",
            "role": "admin",
            "username": "user_a@target.com",
            "password": "Password123!",
            "totp_secret": "JBSWY3DPEHPK3PXP",
        }),
    )

    ctx_playbook = _tctx(
        "record_login_playbook",
        {
            "name": "user_a",
            "login_url": "https://app.target.com/api/auth/login",
            "method": "POST",
            "body_template": {"username": "{username}", "password": "{password}", "totp": "{totp}"},
            "token_path": "access_token",
        },
    )
    await record_login_playbook.on_invoke_tool(
        ctx_playbook,
        json.dumps({
            "name": "user_a",
            "login_url": "https://app.target.com/api/auth/login",
            "method": "POST",
            "body_template": {"username": "{username}", "password": "{password}", "totp": "{totp}"},
            "token_path": "access_token",
        }),
    )

    client = MagicMock()
    mock_send_raw = AsyncMock(return_value={
        "status": "DONE",
        "response_raw": (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            b"Set-Cookie: app_cookie=fresh_cookie_999; Path=/; HttpOnly\r\n"
            b"\r\n"
            b'{"access_token": "eyJhbGciOiJIUzI1NiJ9.fresh_token"}'
        ),
    })

    with patch("metis.tools.proxy.caido_api.replay_send_raw", side_effect=mock_send_raw):
        # First call: executes replay and refreshes principal
        ctx_reauth = _tctx(
            "reauthenticate_principal",
            {"principal_name": "user_a"},
            context={"caido_client": client},
        )
        raw1 = await reauthenticate_principal.on_invoke_tool(
            ctx_reauth,
            json.dumps({"principal_name": "user_a"}),
        )
        res1 = json.loads(raw1)
        assert res1["success"] is True
        assert res1["refreshed"] is True
        assert res1["status_code"] == 200
        assert res1["cookies"]["app_cookie"] == "fresh_cookie_999"
        assert "fresh_token" in res1["auth_headers"]["Authorization"]
        assert mock_send_raw.call_count == 1

        # Check principal in vault is updated
        rec_updated = get_principal_record("user_a")
        assert rec_updated is not None
        assert rec_updated["cookies"]["app_cookie"] == "fresh_cookie_999"
        assert "fresh_token" in rec_updated["auth_headers"]["Authorization"]

        # Second call immediately after: 15-second grace window activates (no redundant replay)
        raw2 = await reauthenticate_principal.on_invoke_tool(
            ctx_reauth,
            json.dumps({"principal_name": "user_a"}),
        )
        res2 = json.loads(raw2)
        assert res2["success"] is True
        assert res2.get("already_refreshed") is True
        assert "recently refreshed by a concurrent agent" in res2["message"]
        # caido replay was NOT called again!
        assert mock_send_raw.call_count == 1

        # Third call with force_refresh=True: bypasses grace window and executes replay
        raw3 = await reauthenticate_principal.on_invoke_tool(
            ctx_reauth,
            json.dumps({"principal_name": "user_a", "force_refresh": True}),
        )
        res3 = json.loads(raw3)
        assert res3["success"] is True
        assert res3.get("refreshed") is True
        assert mock_send_raw.call_count == 2


@pytest.mark.asyncio
async def test_reauthenticate_principal_failure_signals_auth_agent() -> None:
    # Register user_a with playbook
    ctx_reg = _tctx("register_principal", {"name": "user_a", "role": "admin"})
    await register_principal.on_invoke_tool(
        ctx_reg,
        json.dumps({
            "name": "user_a",
            "role": "admin",
            "username": "admin",
            "password": "changed_pass",
        }),
    )
    ctx_playbook = _tctx("record_login_playbook", {"name": "user_a", "login_url": "http://test/login"})
    await record_login_playbook.on_invoke_tool(
        ctx_playbook,
        json.dumps({"name": "user_a", "login_url": "http://test/login", "method": "POST"}),
    )

    client = MagicMock()
    # Server returns HTTP 401 Unauthorized (credentials or CSRF expired)
    mock_send_raw = AsyncMock(return_value={
        "status": "DONE",
        "response_raw": (
            b"HTTP/1.1 401 Unauthorized\r\n"
            b"Content-Type: application/json\r\n\r\n"
            b'{"error": "Invalid login"}'
        ),
    })

    with patch("metis.tools.proxy.caido_api.replay_send_raw", side_effect=mock_send_raw):
        ctx_reauth = _tctx(
            "reauthenticate_principal",
            {"principal_name": "user_a"},
            context={"caido_client": client},
        )
        raw = await reauthenticate_principal.on_invoke_tool(
            ctx_reauth,
            json.dumps({"principal_name": "user_a"}),
        )
        res = json.loads(raw)
        assert res["success"] is False
        assert res["status_code"] == 401
        assert res["requires_auth_agent"] is True
        assert "Dispatch the Dedicated Auth Agent" in res["error"]
