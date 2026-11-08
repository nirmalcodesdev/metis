"""Tests for Dynamic Proxy Management (Webshare.io) and Live-Attach In-Page CAPTCHA Solving."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch
from typing import Any

import pytest
from agents.tool_context import ToolContext

import metis.config.loader as loader
from metis.config import load_settings
from metis.config.settings import ProxySettings
from metis.tools.captcha.tools import (
    _format_ip_block_response,
    _format_playwright_proxy,
    _format_proxy_auth_error,
    _is_ip_block_error,
    _is_proxy_auth_error,
    _resolve_effective_proxy,
    solve_captcha,
)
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
    assert settings.proxy.password == "secret123"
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
    with patch.object(manager, "test_connection", return_value={"success": True, "egress_ip": "1.2.3.4", "latency_ms": 120}):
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
    manager.password = "pass"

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
    with patch.object(manager, "test_connection", return_value={"success": True, "egress_ip": "99.88.77.66", "latency_ms": 95}):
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


def test_ip_block_detection() -> None:
    # 1. Google audio query message
    exc1 = Exception("Too many tries for solving reCaptchaV2 using speech to text, take a break or change your ip.")
    assert _is_ip_block_error(exc1) is True

    # 2. Standard automated query detection
    exc2 = RuntimeError("Your computer or network may be sending automated queries.")
    assert _is_ip_block_error(exc2) is True

    # 3. General error is not an IP block
    exc3 = ValueError("Invalid selector on page")
    assert _is_ip_block_error(exc3) is False


@pytest.mark.asyncio
async def test_solve_captcha_ip_blocked_structured_response() -> None:
    class FakeIpBlock(Exception):
        pass

    with patch("metis.tools.captcha.tools._solve_recaptcha_v2_sync", side_effect=FakeIpBlock("take a break or change your ip")):
        args = {"target_url": "https://target.com/login", "captcha_type": "recaptcha_v2"}
        tctx: ToolContext[Any] = ToolContext(
            context={},
            tool_name="solve_captcha",
            tool_call_id="call-solve-blocked",
            tool_arguments=json.dumps(args),
        )
        res_raw = await solve_captcha.on_invoke_tool(tctx, json.dumps(args))
        res = json.loads(res_raw)
        assert res["success"] is False
        assert res["ip_blocked"] is True
        assert "suggested_action" in res
        assert "manage_proxy(action='rotate')" in res["suggested_action"]


@pytest.mark.asyncio
async def test_solve_captcha_live_attach_cdp_mode() -> None:
    mock_cdp_result = {
        "success": True,
        "captcha_type": "recaptcha_v2",
        "mode": "live_attach_cdp",
        "token": "live_token_abc_12345",
        "note": "Widget verified in-page",
    }

    with patch("metis.tools.captcha.tools._get_agent_browser_cdp_url", return_value="ws://127.0.0.1:9222/devtools/browser/abc"):
        with patch("metis.tools.captcha.tools._solve_via_cdp", return_value=mock_cdp_result) as mock_solver:
            args = {
                "target_url": "https://target.com/login",
                "captcha_type": "recaptcha_v2",
                "session_name": "user_a",
            }
            tctx: ToolContext[Any] = ToolContext(
                context={},
                tool_name="solve_captcha",
                tool_call_id="call-solve-cdp",
                tool_arguments=json.dumps(args),
            )
            res_raw = await solve_captcha.on_invoke_tool(tctx, json.dumps(args))
            res = json.loads(res_raw)
            assert res["success"] is True
            assert res["mode"] == "live_attach_cdp"
            assert res["token"] == "live_token_abc_12345"
            mock_solver.assert_awaited_once_with(
                cdp_url="ws://127.0.0.1:9222/devtools/browser/abc",
                target_url="https://target.com/login",
                captcha_type="recaptcha_v2",
                site_key="",
                action="",
            )


def test_format_playwright_proxy() -> None:
    # 1. Empty or None
    assert _format_playwright_proxy("") is None
    assert _format_playwright_proxy(None) is None

    # 2. Simple proxy without auth
    p1 = _format_playwright_proxy("http://127.0.0.1:8080")
    assert p1 == {"server": "http://127.0.0.1:8080"}

    # 3. Authenticated proxy with special characters in password
    p2 = _format_playwright_proxy("http://alice:p%40ssw0rd@p.webshare.io:80")
    assert p2 == {
        "server": "http://p.webshare.io:80",
        "username": "alice",
        "password": "p@ssw0rd",
    }


def test_proxy_auth_detection_and_formatting() -> None:
    # 1. Detection of 407 error strings
    exc1 = RuntimeError("Proxy authentication required (HTTP 407)")
    assert _is_proxy_auth_error(exc1) is True

    exc2 = Exception("HTTP 407 Proxy Authentication Required")
    assert _is_proxy_auth_error(exc2) is True

    exc3 = ValueError("Connection reset by peer")
    assert _is_proxy_auth_error(exc3) is False

    # 2. Formatting structured response
    resp_raw = _format_proxy_auth_error(exc1)
    resp = json.loads(resp_raw)
    assert resp["success"] is False
    assert resp["proxy_auth_error"] is True
    assert "407" in resp["error"]
    assert "recommendation" in resp


def test_resolve_effective_proxy_credential_injection(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("METIS_PROXY_ENABLED", "true")
    monkeypatch.setenv("METIS_PROXY_SERVER", "http://p.webshare.io:80")
    monkeypatch.setenv("METIS_PROXY_USERNAME", "ws_user")
    monkeypatch.setenv("METIS_PROXY_PASSWORD", "ws_pass")

    loader._cached = None
    reset_proxy_manager()

    # If explicit proxy matches configured proxy host without credentials, inject credentials
    resolved = _resolve_effective_proxy("http://p.webshare.io:80")
    assert resolved is not None
    assert "ws_user" in resolved
    assert "ws_pass" in resolved

    # If explicit proxy is from a different host, leave as-is
    foreign_proxy = "http://proxy.internal.corp:3128"
    assert _resolve_effective_proxy(foreign_proxy) == foreign_proxy


@pytest.mark.asyncio
async def test_solve_captcha_proxy_auth_407_response() -> None:
    # When both proxy and fallback fail, returns structured 407 error
    with patch(
        "metis.tools.captcha.tools._solve_recaptcha_v2_sync",
        side_effect=RuntimeError("Proxy authentication required (HTTP 407)"),
    ):
        args = {"target_url": "https://target.com/signup", "captcha_type": "recaptcha_v2"}
        tctx: ToolContext[Any] = ToolContext(
            context={},
            tool_name="solve_captcha",
            tool_call_id="call-solve-proxy-auth",
            tool_arguments=json.dumps(args),
        )
        res_raw = await solve_captcha.on_invoke_tool(tctx, json.dumps(args))
        res = json.loads(res_raw)
        assert res["success"] is False
        assert res["proxy_auth_error"] is True
        assert "407" in res["error"]
        assert "recommendation" in res


@pytest.mark.asyncio
async def test_solve_recaptcha_v3_http_enterprise_reload_path() -> None:
    from metis.tools.captcha.tools import _solve_recaptcha_v3_http

    enterprise_anchor = "https://www.google.com/recaptcha/enterprise/anchor?k=6LdEnterpriseKey123&co=https://target.com:443"

    mock_anchor_html = '<html><body><input id="recaptcha-token" value="enterprise_raw_token_xyz" /></body></html>'
    mock_reload_resp = '["rresp","enterprise_minted_final_token_999"]'

    requested_urls: list[str] = []

    class MockAsyncClient:
        def __init__(self, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> MockAsyncClient:
            return self

        async def __aexit__(self, *args: Any) -> None:
            pass

        async def get(self, url: str) -> Any:
            requested_urls.append(url)
            mock_resp = MagicMock()
            mock_resp.status_code = 200
            mock_resp.text = mock_anchor_html
            return mock_resp

        async def post(self, url: str, **kwargs: Any) -> Any:
            requested_urls.append(url)
            mock_resp = MagicMock()
            mock_resp.status_code = 200
            mock_resp.text = mock_reload_resp
            return mock_resp

    with patch("httpx.AsyncClient", MockAsyncClient):
        token = await _solve_recaptcha_v3_http(enterprise_anchor)
        assert token == "enterprise_minted_final_token_999"
        # Crucial check: verify reload went to /recaptcha/enterprise/reload, NOT /recaptcha/api2/reload
        assert any("/recaptcha/enterprise/reload" in u for u in requested_urls)


@pytest.mark.asyncio
async def test_solve_captcha_cdp_recaptcha_enterprise_in_page_mint() -> None:
    mock_cdp_result = {
        "success": True,
        "captcha_type": "recaptcha_enterprise",
        "mode": "live_attach_cdp",
        "token": "enterprise_in_page_token_abc",
        "action_used": "register",
        "site_key": "6Ld_ent_key_xyz",
        "attached_to_form": True,
        "note": "Token minted in-page via grecaptcha.enterprise with action='register'",
    }

    with patch("metis.tools.captcha.tools._get_agent_browser_cdp_url", return_value="ws://127.0.0.1:9222/devtools/browser/ent"):
        with patch("metis.tools.captcha.tools._solve_via_cdp", return_value=mock_cdp_result) as mock_solver:
            args = {
                "target_url": "https://target.com/signup",
                "captcha_type": "recaptcha_enterprise",
                "session_name": "user_a",
                "action": "register",
            }
            tctx: ToolContext[Any] = ToolContext(
                context={},
                tool_name="solve_captcha",
                tool_call_id="call-solve-ent-cdp",
                tool_arguments=json.dumps(args),
            )
            res_raw = await solve_captcha.on_invoke_tool(tctx, json.dumps(args))
            res = json.loads(res_raw)
            assert res["success"] is True
            assert res["captcha_type"] == "recaptcha_enterprise"
            assert res["action_used"] == "register"
            assert res["token"] == "enterprise_in_page_token_abc"
            mock_solver.assert_awaited_once_with(
                cdp_url="ws://127.0.0.1:9222/devtools/browser/ent",
                target_url="https://target.com/signup",
                captcha_type="recaptcha_enterprise",
                site_key="",
                action="register",
            )


@pytest.mark.asyncio
async def test_solve_captcha_proxy_fallback_to_direct_sandbox_egress() -> None:
    # When proxy is passed or enabled, but the proxy hop fails with 407,
    # solve_captcha automatically falls back to direct sandbox egress (proxy="")
    attempts: list[str] = []

    async def fake_solve_v3(anchor: str, proxy: str = "") -> str:
        attempts.append(proxy)
        if proxy:
            raise RuntimeError("Proxy authentication required (HTTP 407)")
        return "direct_sandbox_token_success"

    with patch("metis.tools.captcha.tools._solve_recaptcha_v3_http", side_effect=fake_solve_v3):
        args = {
            "target_url": "https://target.com/signup",
            "captcha_type": "recaptcha_v3",
            "site_key": "6LdTestKey",
            "proxy": "http://broken_user:bad_pass@p.webshare.io:80",
        }
        tctx: ToolContext[Any] = ToolContext(
            context={},
            tool_name="solve_captcha",
            tool_call_id="call-solve-fallback",
            tool_arguments=json.dumps(args),
        )
        res_raw = await solve_captcha.on_invoke_tool(tctx, json.dumps(args))
        res = json.loads(res_raw)
        assert res["success"] is True
        assert res["token"] == "direct_sandbox_token_success"
        assert res["proxy_used"] is False
        # Verified that it first tried proxy, then fell back to direct ("")
        assert len(attempts) == 2
        assert attempts[0] == "http://broken_user:bad_pass@p.webshare.io:80"
        assert attempts[1] == ""


def test_generate_bezier_curve() -> None:
    from metis.tools.captcha.tools import _generate_bezier_curve

    start = (100.0, 100.0)
    end = (400.0, 500.0)
    points = _generate_bezier_curve(start, end, steps=20)
    assert len(points) == 21
    assert points[0] == start
    assert points[-1] == end
    mid_point = points[10]
    assert 100.0 <= mid_point[0] <= 400.0
    assert 100.0 <= mid_point[1] <= 500.0


def test_transcribe_audio_bytes_mocked() -> None:
    from metis.tools.captcha.tools import _transcribe_audio_bytes

    mock_audio_bytes = b"fake_mp3_bytes_here"
    with patch("pydub.AudioSegment.from_file") as mock_from_file:
        mock_segment = MagicMock()
        mock_from_file.return_value = mock_segment
        with patch("speech_recognition.Recognizer") as mock_recognizer_cls:
            mock_rec = MagicMock()
            mock_rec.recognize_google.return_value = "seven four nine two"
            mock_recognizer_cls.return_value = mock_rec
            with patch("speech_recognition.AudioFile"):
                res = _transcribe_audio_bytes(mock_audio_bytes)
                assert res == "seven four nine two"


@pytest.mark.asyncio
async def test_solve_recaptcha_checkbox_silent_pass() -> None:
    from metis.tools.captcha.tools import _solve_recaptcha_checkbox

    mock_page = AsyncMock()
    mock_anchor_frame = MagicMock()
    mock_checkbox = AsyncMock()
    mock_checkbox.wait_for = AsyncMock()
    mock_checkbox.bounding_box = AsyncMock(return_value={"x": 50, "y": 50, "width": 28, "height": 28})
    mock_checkbox.get_attribute = AsyncMock(side_effect=["false", "true"])

    mock_anchor_frame.locator.return_value = mock_checkbox
    mock_frame_loc = MagicMock()
    mock_frame_loc.first = mock_anchor_frame
    mock_page.frame_locator = MagicMock(return_value=mock_frame_loc)

    with patch("metis.tools.captcha.tools._extract_recaptcha_token", new_callable=AsyncMock) as mock_extract:
        mock_extract.return_value = "silent_pass_token_xyz"
        with patch("metis.tools.captcha.tools._attach_token_to_form", new_callable=AsyncMock) as mock_attach:
            res = await _solve_recaptcha_checkbox(mock_page, is_enterprise=True)
            assert res["success"] is True
            assert res["silent_pass"] is True
            assert res["token"] == "silent_pass_token_xyz"
            assert res["captcha_type"] == "recaptcha_enterprise"
            mock_attach.assert_awaited_once_with(mock_page, "silent_pass_token_xyz")


@pytest.mark.asyncio
async def test_solve_recaptcha_checkbox_audio_pass() -> None:
    from metis.tools.captcha.tools import _solve_recaptcha_checkbox

    mock_page = AsyncMock()
    mock_anchor_frame = MagicMock()
    mock_checkbox = AsyncMock()
    mock_checkbox.wait_for = AsyncMock()
    mock_checkbox.bounding_box = AsyncMock(return_value={"x": 50, "y": 50, "width": 28, "height": 28})
    mock_checkbox.get_attribute = AsyncMock(return_value="false")
    mock_anchor_frame.locator.return_value = mock_checkbox

    mock_bframe = MagicMock()
    mock_audio_btn = AsyncMock()
    mock_audio_btn.wait_for = AsyncMock()
    mock_audio_btn.bounding_box = AsyncMock(return_value={"x": 100, "y": 100, "width": 30, "height": 30})

    mock_doscaptcha = AsyncMock()
    mock_doscaptcha.count = AsyncMock(return_value=0)

    mock_audio_source = AsyncMock()
    mock_audio_source.get_attribute = AsyncMock(return_value="https://google.com/recaptcha/api2/payload?p=123")

    mock_audio_input = AsyncMock()
    mock_verify_btn = AsyncMock()
    mock_verify_btn.bounding_box = AsyncMock(return_value={"x": 120, "y": 120, "width": 40, "height": 30})

    def bframe_locator_side_effect(sel: str) -> Any:
        if "#recaptcha-audio-button" in sel:
            return mock_audio_btn
        if "rc-doscaptcha" in sel:
            return mock_doscaptcha
        if "#audio-source" in sel:
            return mock_audio_source
        if "#audio-response" in sel:
            return mock_audio_input
        if "#recaptcha-verify-button" in sel:
            return mock_verify_btn
        return MagicMock()

    mock_bframe.locator = MagicMock(side_effect=bframe_locator_side_effect)

    def frame_locator_side_effect(sel: str) -> Any:
        mock_obj = MagicMock()
        if "anchor" in sel:
            mock_obj.first = mock_anchor_frame
        elif "bframe" in sel:
            mock_obj.first = mock_bframe
        return mock_obj

    mock_page.frame_locator = MagicMock(side_effect=frame_locator_side_effect)
    mock_page.evaluate = AsyncMock(return_value="ZmFrZV9hdWRpb19iYXNlNjQ=")

    with patch("metis.tools.captcha.tools._transcribe_audio_bytes", return_value="5 4 3 2 1"):
        with patch("metis.tools.captcha.tools._extract_recaptcha_token", new_callable=AsyncMock) as mock_extract:
            mock_extract.return_value = "audio_solved_token_777"
            with patch("metis.tools.captcha.tools._attach_token_to_form", new_callable=AsyncMock):
                res = await _solve_recaptcha_checkbox(mock_page, is_enterprise=True)
                assert res["success"] is True
                assert res["audio_solved"] is True
                assert res["token"] == "audio_solved_token_777"
                assert res["transcription"] == "5 4 3 2 1"
                mock_audio_input.fill.assert_awaited_once_with("5 4 3 2 1")


@pytest.mark.asyncio
async def test_solve_recaptcha_checkbox_doscaptcha_raises_and_triggers_ip_block() -> None:
    from metis.tools.captcha.tools import _solve_recaptcha_checkbox

    mock_page = AsyncMock()
    mock_anchor_frame = MagicMock()
    mock_checkbox = AsyncMock()
    mock_checkbox.wait_for = AsyncMock()
    mock_checkbox.bounding_box = AsyncMock(return_value={"x": 50, "y": 50, "width": 28, "height": 28})
    mock_checkbox.get_attribute = AsyncMock(return_value="false")
    mock_anchor_frame.locator.return_value = mock_checkbox

    mock_bframe = MagicMock()
    mock_audio_btn = AsyncMock()
    mock_audio_btn.wait_for = AsyncMock()
    mock_audio_btn.bounding_box = AsyncMock(return_value={"x": 100, "y": 100, "width": 30, "height": 30})

    mock_doscaptcha = AsyncMock()
    mock_doscaptcha.count = AsyncMock(return_value=1)

    def bframe_locator_side_effect(sel: str) -> Any:
        if "#recaptcha-audio-button" in sel:
            return mock_audio_btn
        if "rc-doscaptcha" in sel:
            return mock_doscaptcha
        return AsyncMock()

    mock_bframe.locator = MagicMock(side_effect=bframe_locator_side_effect)

    def frame_locator_side_effect(sel: str) -> Any:
        mock_obj = MagicMock()
        if "anchor" in sel:
            mock_obj.first = mock_anchor_frame
        elif "bframe" in sel:
            mock_obj.first = mock_bframe
        return mock_obj

    mock_page.frame_locator = MagicMock(side_effect=frame_locator_side_effect)

    with pytest.raises(RuntimeError, match="rc-doscaptcha"):
        await _solve_recaptcha_checkbox(mock_page, is_enterprise=True)


@pytest.mark.asyncio
async def test_solve_captcha_standalone_recaptcha_enterprise_checkbox() -> None:
    with patch("metis.tools.captcha.tools._solve_recaptcha_v2_sync", new_callable=AsyncMock) as mock_sync:
        mock_sync.return_value = "enterprise_checkbox_standalone_token"
        args = {
            "target_url": "https://target.com/signup",
            "captcha_type": "recaptcha_enterprise",
            "proxy": "http://test-proxy:8080",
        }
        tctx: ToolContext[Any] = ToolContext(
            context={},
            tool_name="solve_captcha",
            tool_call_id="call-solve-ent-checkbox",
            tool_arguments=json.dumps(args),
        )
        res_raw = await solve_captcha.on_invoke_tool(tctx, json.dumps(args))
        res = json.loads(res_raw)
        assert res["success"] is True
        assert res["token"] == "enterprise_checkbox_standalone_token"
        assert res["captcha_type"] == "recaptcha_enterprise"
        mock_sync.assert_awaited_once_with("https://target.com/signup", proxy="http://test-proxy:8080", is_enterprise=True)




