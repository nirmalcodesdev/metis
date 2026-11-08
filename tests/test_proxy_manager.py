"""Tests for Dynamic Proxy Management (Webshare.io)."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import patch

import pytest
from agents.tool_context import ToolContext

from metis.config import load_settings, loader
from metis.config.settings import ProxySettings
from metis.tools.proxy_manager.engine import (
    ProxyManager,
    get_proxy_manager,
    reset_proxy_manager,
)
from metis.tools.proxy_manager.tools import manage_proxy


@pytest.fixture(autouse=True)
def _reset_state() -> Any:
    reset_proxy_manager()
    loader._cached = None
    yield
    reset_proxy_manager()
    loader._cached = None


def test_proxy_settings_defaults() -> None:
    settings = load_settings()
    assert hasattr(settings, "proxy")
    assert isinstance(settings.proxy, ProxySettings)
    assert settings.proxy.provider == "webshare"
    assert settings.proxy.server == "http://p.webshare.io:80"
    assert settings.proxy.rotate_on_ip_block is True


def test_proxy_settings_env_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("METIS_PROXY_ENABLED", "true")
    monkeypatch.setenv("METIS_PROXY_PROVIDER", "webshare")
    monkeypatch.setenv("METIS_PROXY_SERVER", "http://p.webshare.io:9999")
    monkeypatch.setenv("METIS_PROXY_USERNAME", "alice-rotate")
    monkeypatch.setenv("METIS_PROXY_PASSWORD", "secret123")
    monkeypatch.setenv("METIS_WEBSHARE_API_KEY", "ws_key_abc")
    monkeypatch.setenv("METIS_PROXY_RESIDENTIAL", "true")

    loader._cached = None
    settings = load_settings()
    assert settings.proxy.enabled is True
    assert settings.proxy.server == "http://p.webshare.io:9999"
    assert settings.proxy.username == "alice-rotate"
    assert settings.proxy.password == "secret123"  # noqa: S105
    assert settings.proxy.api_key == "ws_key_abc"
    assert settings.proxy.residential is True


def test_proxy_manager_effective_url_and_session_nonce(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("METIS_PROXY_ENABLED", "true")
    monkeypatch.setenv("METIS_PROXY_USERNAME", "testuser")
    monkeypatch.setenv("METIS_PROXY_PASSWORD", "testpass")
    monkeypatch.setenv("METIS_PROXY_SERVER", "http://p.webshare.io:80")

    loader._cached = None
    manager = ProxyManager()
    assert manager.enabled is True

    # 1. Datacenter gateway uses -rotate (p.webshare.io rejects -session- with 407)
    url_dc = manager.get_effective_proxy_url()
    assert url_dc is not None
    assert "p.webshare.io:80" in url_dc
    assert "testuser-rotate" in url_dc
    assert "testpass" in url_dc

    # Safe URL redacts password
    safe_url = manager.get_safe_proxy_url()
    assert safe_url is not None
    assert "testpass" not in safe_url
    assert "***" in safe_url

    # 2. Residential gateway supports sticky session nonces
    manager.residential = True
    url_res = manager.get_effective_proxy_url()
    assert url_res is not None
    assert "residential.webshare.io:80" in url_res
    assert f"testuser-session-{manager.current_session_nonce}" in url_res


def test_proxy_manager_rotate_and_toggle(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("METIS_PROXY_ENABLED", "false")
    monkeypatch.setenv("METIS_PROXY_USERNAME", "rotator")
    monkeypatch.setenv("METIS_PROXY_PASSWORD", "rotpass")

    loader._cached = None
    manager = ProxyManager()
    assert manager.enabled is False
    assert manager.get_effective_proxy_url() is None

    # Enable
    res_en = manager.enable()
    assert res_en["enabled"] is True
    assert manager.enabled is True

    # Disable
    res_dis = manager.disable()
    assert res_dis["enabled"] is False
    assert manager.enabled is False

    # Rotate enables and generates a fresh nonce
    mock_ret = {"success": True, "egress_ip": "1.2.3.4", "latency_ms": 120}
    with patch.object(manager, "test_connection", return_value=mock_ret):
        rot_res = manager.rotate()
        assert rot_res["success"] is True
        assert rot_res["action"] == "rotate"
        assert rot_res["new_ip"] == "1.2.3.4"
        assert manager.enabled is True
        assert rot_res["session_nonce"] == manager.current_session_nonce


@pytest.mark.asyncio
async def test_manage_proxy_tool_invocation() -> None:
    manager = get_proxy_manager()
    manager.enabled = True
    manager.username = "bot"
    manager.password = "pass"  # noqa: S105

    # 1. Action status
    args_status = {"action": "status"}
    tctx: ToolContext[Any] = ToolContext(
        context={},
        tool_name="manage_proxy",
        tool_call_id="call-proxy-status",
        tool_arguments=json.dumps(args_status),
    )
    raw_status = await manage_proxy.on_invoke_tool(tctx, json.dumps(args_status))
    status_data = json.loads(raw_status)
    assert status_data["enabled"] is True
    assert status_data["provider"] == "webshare"

    # 2. Action rotate with custom session_id
    args_rotate = {"action": "rotate", "session_id": "customnonce123"}
    mock_conn = {"success": True, "egress_ip": "99.88.77.66", "latency_ms": 95}
    with patch.object(manager, "test_connection", return_value=mock_conn):
        raw_rot = await manage_proxy.on_invoke_tool(tctx, json.dumps(args_rotate))
        rot_data = json.loads(raw_rot)
        assert rot_data["success"] is True
        assert rot_data["session_nonce"] == "customnonce123"
        assert rot_data["new_ip"] == "99.88.77.66"

    # 3. Action disable
    args_disable = {"action": "disable"}
    raw_dis = await manage_proxy.on_invoke_tool(tctx, json.dumps(args_disable))
    dis_data = json.loads(raw_dis)
    assert dis_data["enabled"] is False
