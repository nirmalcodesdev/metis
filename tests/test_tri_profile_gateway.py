"""Unit tests for the Interactive Tri-Profile Browser Gateway, Harvester, and Session Keep-Alive."""

from __future__ import annotations

import base64
import json
import sqlite3
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from agents.tool_context import ToolContext

from metis.runtime.session_manager import resolve_novnc_url
from metis.tools.principals.gateway import (
    HarvestedSession,
    KeepAliveRegistry,
    SessionKeepAliveManager,
    extract_jwt_claims_and_canaries,
    extract_profile_cookies_and_storage,
    generate_vnc_startup_script,
    harvest_session_from_dict,
    launch_interactive_vnc_gateway,
    parse_browser_storage_state,
    register_tri_profiles,
)
from metis.tools.principals.tools import (
    clear_principals,
    count_authenticated_principals,
    get_principal_record,
    has_authenticated_principals,
    launch_interactive_browser_gateway,
    register_tri_profile_sessions,
)


@pytest.fixture(autouse=True)
def _reset_principals_and_keepalive() -> Any:
    clear_principals()
    KeepAliveRegistry.set(None)
    yield
    clear_principals()
    KeepAliveRegistry.set(None)


def _make_dummy_jwt(claims: dict[str, Any]) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    payload = (
        base64.urlsafe_b64encode(json.dumps(claims).encode("utf-8")).decode().rstrip("=")
    )
    sig = "mock_signature_bytes_12345"
    return f"{header}.{payload}.{sig}"


def test_extract_jwt_claims_and_canaries_success() -> None:
    claims = {
        "sub": "user_1042",
        "email": "alice@corp.internal",
        "tenant_id": "tenant_abc",
        "role": "admin",
    }
    jwt_str = _make_dummy_jwt(claims)
    extracted_claims, canaries = extract_jwt_claims_and_canaries(f"Bearer {jwt_str}")

    assert extracted_claims["sub"] == "user_1042"
    assert extracted_claims["email"] == "alice@corp.internal"
    assert extracted_claims["tenant_id"] == "tenant_abc"
    assert "user_1042" in canaries
    assert "alice@corp.internal" in canaries
    assert "tenant_abc" in canaries


def test_extract_jwt_claims_and_canaries_invalid() -> None:
    claims, canaries = extract_jwt_claims_and_canaries("not.a.valid.jwt")
    assert claims == {}
    assert canaries == []


def test_parse_browser_storage_state() -> None:
    jwt_token = _make_dummy_jwt({"sub": "bob_99", "org_id": "org_sec_99"})
    mock_state = {
        "cookies": [
            {"name": "sessionid", "value": "sess_xyz_123", "domain": "example.com"},
            {"name": "remember_me", "value": "rem_token_456"},
        ],
        "origins": [
            {
                "origin": "https://example.com",
                "localStorage": [
                    {"name": "access_token", "value": jwt_token},
                    {"name": "theme", "value": "dark"},
                    {"name": "user_id", "value": "bob_99"},
                ],
            }
        ],
    }

    cookies, local_storage, canaries = parse_browser_storage_state(mock_state)

    assert cookies["sessionid"] == "sess_xyz_123"
    assert cookies["remember_me"] == "rem_token_456"
    assert local_storage["access_token"] == jwt_token
    assert local_storage["theme"] == "dark"
    assert "bob_99" in canaries
    assert "org_sec_99" in canaries


def test_harvest_session_from_dict() -> None:
    jwt_token = _make_dummy_jwt({"email": "admin@target.local", "tenant_id": "t_primary"})
    session = harvest_session_from_dict(
        name="user_a",
        role="owner",
        cookies={"auth_cookie": "secret_cookie_val", "csrf_token": "anti_csrf_123"},
        local_storage={"token": jwt_token},
        origin="https://target.local",
    )

    assert session.name == "user_a"
    assert session.role == "owner"
    assert session.cookies["auth_cookie"] == "secret_cookie_val"
    assert session.csrf_token == "anti_csrf_123"  # noqa: S105
    assert session.auth_headers["Authorization"] == f"Bearer {jwt_token}"
    assert session.tenant_id == "t_primary"
    assert session.username == "admin@target.local"
    assert "admin@target.local" in session.owned_canaries


def test_register_tri_profiles_and_auth_gate_pass() -> None:
    sess_a = HarvestedSession(
        name="user_a",
        role="owner",
        cookies={"session": "cookie_a"},
        auth_headers={"Authorization": "Bearer token_a"},
        owned_canaries=["id_101", "alice@example.com"],
        tenant_id="tenant_1",
    )
    sess_b = HarvestedSession(
        name="user_b",
        role="attacker",
        cookies={"session": "cookie_b"},
        auth_headers={"Authorization": "Bearer token_b"},
        owned_canaries=["id_202", "bob@example.com"],
        tenant_id="tenant_2",
    )

    result = register_tri_profiles(sess_a, sess_b, origin="https://app.example.com")
    assert result["success"] is True

    # 1. Verify User A
    rec_a = get_principal_record("user_a")
    assert rec_a is not None
    assert rec_a["role"] == "owner"
    assert rec_a["cookies"]["session"] == "cookie_a"
    assert "id_101" in rec_a["owned_canaries"]

    # 2. Verify User B
    rec_b = get_principal_record("user_b")
    assert rec_b is not None
    assert rec_b["role"] == "attacker"
    assert rec_b["cookies"]["session"] == "cookie_b"
    assert "id_202" in rec_b["owned_canaries"]

    # 3. Verify Unauthenticated baseline
    rec_unauth = get_principal_record("unauth")
    assert rec_unauth is not None
    assert rec_unauth["role"] == "anonymous"

    # 4. Verify Phase 1.5 Auth Gate condition
    assert count_authenticated_principals() >= 2
    assert has_authenticated_principals(min_count=2)


@pytest.mark.asyncio
async def test_register_tri_profile_sessions_tool() -> None:
    args = {
        "user_a_cookies": {"sess": "a1"},
        "user_a_auth_headers": {"Authorization": "Bearer tokA"},
        "user_a_canaries": ["canary_a"],
        "user_b_cookies": {"sess": "b2"},
        "user_b_auth_headers": {"Authorization": "Bearer tokB"},
        "user_b_canaries": ["canary_b"],
        "origin": "https://saas.app",
    }
    tctx: ToolContext[Any] = ToolContext(
        context={},
        tool_name="register_tri_profile_sessions",
        tool_call_id="call-tri-profile",
        tool_arguments=json.dumps(args),
    )
    raw_res = await register_tri_profile_sessions.on_invoke_tool(tctx, json.dumps(args))

    parsed = json.loads(raw_res)
    assert parsed["success"] is True
    assert parsed["principals"]["user_a"]["name"] == "user_a"
    assert parsed["principals"]["user_b"]["name"] == "user_b"
    assert parsed["principals"]["unauth"]["name"] == "unauth"


def test_generate_vnc_startup_script() -> None:
    script = generate_vnc_startup_script(
        target_url="https://app.target.com",
        login_url="https://app.target.com/login",
        novnc_port=6080,
    )
    assert "#!/bin/bash" in script
    assert 'NOVNC_PORT="6080"' in script
    assert "https://app.target.com/login" in script
    assert "user_a" in script
    assert "user_b" in script
    assert "--password-store=basic" in script
    assert "--ozone-platform=x11" in script
    assert "--test-type" in script
    assert "Singleton*" in script
    assert "xsetroot" in script


@pytest.mark.asyncio
async def test_session_keepalive_manager_lifecycle() -> None:
    mgr = SessionKeepAliveManager("https://test.local", interval_seconds=1)
    KeepAliveRegistry.set(mgr)

    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_resp = AsyncMock()
        mock_resp.status_code = 200
        mock_get.return_value = mock_resp

        mgr.start()
        assert mgr.is_running is True

        # Let the loop run briefly
        await mgr._ping_principal("user_a")

        mgr.stop()
        assert mgr.is_running is False


@pytest.mark.asyncio
async def test_launch_interactive_vnc_gateway() -> None:
    mock_session = AsyncMock()
    mock_exec_res = MagicMock()
    mock_exec_res.ok.return_value = True
    mock_session.exec.return_value = mock_exec_res

    mock_endpoint = AsyncMock()
    mock_endpoint.host = "127.0.0.1"
    mock_endpoint.port = 32800
    mock_endpoint.tls = False
    mock_session.resolve_exposed_port.return_value = mock_endpoint

    url = await launch_interactive_vnc_gateway(
        mock_session,
        target_url="https://crm.target.local",
        login_url="https://login.target.local",
    )

    assert "http://127.0.0.1:32800/vnc.html" in url and "autoconnect=true" in url
    assert mock_session.exec.called
    assert mock_session.resolve_exposed_port.called


@pytest.mark.asyncio
async def test_launch_interactive_browser_gateway_tool() -> None:
    mock_session = AsyncMock()
    mock_exec_res = MagicMock()
    mock_exec_res.ok.return_value = True
    mock_session.exec.return_value = mock_exec_res

    mock_endpoint = AsyncMock()
    mock_endpoint.host = "localhost"
    mock_endpoint.port = 6080
    mock_endpoint.tls = False
    mock_session.resolve_exposed_port.return_value = mock_endpoint

    args = {"target_url": "https://crm.target.local"}
    tctx: ToolContext[Any] = ToolContext(
        context={"sandbox_session": mock_session},
        tool_name="launch_interactive_browser_gateway",
        tool_call_id="call-vnc-gw",
        tool_arguments=json.dumps(args),
    )

    raw_res = await launch_interactive_browser_gateway.on_invoke_tool(tctx, json.dumps(args))
    parsed = json.loads(raw_res)
    assert parsed["success"] is True
    assert "http://localhost:6080/vnc.html" in parsed["vnc_url"]


@pytest.mark.asyncio
async def test_register_tri_profiles_activates_keepalive() -> None:
    sess_a = HarvestedSession(name="user_a", role="owner", cookies={"s": "1"})
    sess_b = HarvestedSession(name="user_b", role="attacker", cookies={"s": "2"})

    register_tri_profiles(sess_a, sess_b, origin="https://app.example.com")
    mgr = KeepAliveRegistry.get()
    assert mgr is not None
    assert mgr.target_origin == "https://app.example.com"
    assert mgr.is_running is True
    mgr.stop()

@pytest.mark.asyncio
async def test_resolve_novnc_url_normalizes_wildcard_host() -> None:
    mock_session = AsyncMock()
    mock_endpoint = AsyncMock()
    mock_endpoint.host = "0.0.0.0"
    mock_endpoint.port = 6080
    mock_endpoint.tls = False
    mock_session.resolve_exposed_port.return_value = mock_endpoint

    url = await resolve_novnc_url(mock_session)
    assert "http://127.0.0.1:6080/vnc.html" in url and "autoconnect=true" in url


def test_extract_profile_cookies_from_sqlite(tmp_path: Path) -> None:
    profile_dir = tmp_path / "user_a"
    network_dir = profile_dir / "Default" / "Network"
    network_dir.mkdir(parents=True)
    db_file = network_dir / "Cookies"

    conn = sqlite3.connect(db_file)
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT)")
    cursor.execute("INSERT INTO cookies VALUES ('example.com', 'session_id', 'sess_abc_123')")
    cursor.execute("INSERT INTO cookies VALUES ('example.com', 'tenant', 'org_789')")
    conn.commit()
    conn.close()

    cookies, _storage, _canaries = extract_profile_cookies_and_storage(profile_dir)
    assert cookies["session_id"] == "sess_abc_123"
    assert cookies["tenant"] == "org_789"

