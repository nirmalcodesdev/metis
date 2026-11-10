"""Unit and integration tests for the anti-bot resilience subsystem."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING
from unittest.mock import AsyncMock, MagicMock

import pytest

from metis.tools.antibot.detection import detect_antibot_barrier
from metis.tools.antibot.harvester import (
    build_sandbox_harvest_script,
)
from metis.tools.antibot.storage import (
    clear_clearance,
    get_clearance,
    get_cli_flags,
    get_cookie_header,
    list_clearances,
    save_clearance,
    set_clearance_file_path,
)
from metis.tools.antibot.tools import (
    get_antibot_clearance_status,
    harvest_antibot_clearance,
)
from metis.tools.principals.gateway import generate_vnc_startup_script


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def _temp_clearance_file(tmp_path: Path):
    """Isolate clearance storage per test."""
    temp_file = tmp_path / "clearance.json"
    set_clearance_file_path(temp_file)
    yield temp_file
    set_clearance_file_path(None)


def test_detect_kasada_barrier():
    res = detect_antibot_barrier(
        status_code=429,
        headers={"x-kpsdk-ct": "payload123", "x-kpsdk-v": "2.0"},
        body="<script src='/ips.js'></script>",
    )
    assert res.detected is True
    assert res.provider == "kasada"
    assert res.challenge_type == "js_pow"
    assert res.recommended_action == "harvest_antibot_clearance"

    res2 = detect_antibot_barrier(
        status_code=200,
        cookies={"KP_UIDz": "kasada_uid_123"},
    )
    assert res2.detected is True
    assert res2.provider == "kasada"


def test_detect_cloudflare_turnstile():
    cf_body = (
        "<html><body>"
        "<script src='https://challenges.cloudflare.com/turnstile/v0/api.js'></script>"
        "</body></html>"
    )
    res = detect_antibot_barrier(
        status_code=403,
        headers={"cf-mitigated": "challenge", "cf-ray": "123456"},
        body=cf_body,
    )
    assert res.detected is True
    assert res.provider == "cloudflare"
    assert res.recommended_action == "harvest_antibot_clearance"


def test_detect_datadome():
    dd_body = (
        "<html><body>"
        "<script src='https://geo.captcha-delivery.com/captcha/captcha.js'></script>"
        "</body></html>"
    )
    res = detect_antibot_barrier(
        status_code=403,
        headers={"x-datadome": "protected"},
        body=dd_body,
    )
    assert res.detected is True
    assert res.provider == "datadome"
    assert res.recommended_action == "harvest_antibot_clearance"


def test_detect_akamai_bot_manager():
    akamai_body = (
        "<html><head><title>Access Denied</title></head>"
        "<body>Reference #18.1234 Access Denied</body></html>"
    )
    res = detect_antibot_barrier(
        status_code=403,
        headers={"x-akamai-transformed": "9 1000 0m1"},
        cookies={"_abck": "abck_val~-1~more"},
        body=akamai_body,
    )
    assert res.detected is True
    assert res.provider == "akamai"
    assert res.recommended_action == "harvest_antibot_clearance"


def test_detect_perimeterx_and_aws_waf():
    px_res = detect_antibot_barrier(
        status_code=403,
        cookies={"_px3": "px_token_123"},
        body="<script src='https://client.perimeterx.net/PX123/main.min.js'></script>",
    )
    assert px_res.detected is True
    assert px_res.provider == "perimeterx"

    waf_res = detect_antibot_barrier(
        status_code=405,
        headers={"x-amzn-waf-action": "challenge"},
        cookies={"aws-waf-token": "token_abc"},
    )
    assert waf_res.detected is True
    assert waf_res.provider == "aws_waf"


def test_detect_generic_empty_script_stub():
    stub_body = (
        "<html><head><script src='/app-guard.js'></script></head>"
        "<body>Loading verification...</body></html>"
    )
    res = detect_antibot_barrier(
        status_code=429,
        headers={"content-type": "text/html"},
        body=stub_body,
    )
    assert res.detected is True
    assert res.provider == "generic_stub"
    assert res.recommended_action == "harvest_antibot_clearance"

    app_body = (
        "<html><body><h1>Dashboard</h1>"
        "<nav><a href='/users'>Users</a><a href='/settings'>Settings</a>"
        "<a href='/logout'>Logout</a></nav><p>"
        + ("Application content " * 100)
        + "</p></body></html>"
    )
    clean_res = detect_antibot_barrier(
        status_code=200,
        headers={"content-type": "text/html"},
        body=app_body,
    )
    assert clean_res.detected is False
    assert clean_res.provider == "none"


def test_clearance_storage_lifecycle():
    domain = "api.target.com"
    cookies = {"KP_UIDz": "uid123", "x-kpsdk-ct": "token456"}
    ua = "Mozilla/5.0 Stealth/1.0"

    rec = save_clearance(
        domain=domain,
        cookies=cookies,
        user_agent=ua,
        provider="kasada",
        ttl_seconds=100,
    )
    assert rec["domain"] == "api.target.com"
    assert rec["provider"] == "kasada"

    fetched = get_clearance(domain)
    assert fetched is not None
    assert fetched["cookies"]["KP_UIDz"] == "uid123"

    save_clearance(
        domain="target.com",
        cookies={"root_cookie": "abc"},
        user_agent=ua,
        ttl_seconds=100,
    )
    parent_match = get_clearance("v2.auth.target.com")
    assert parent_match is not None
    assert parent_match["cookies"]["root_cookie"] == "abc"

    cookie_hdr = get_cookie_header(domain)
    assert "KP_UIDz=uid123" in cookie_hdr
    assert "x-kpsdk-ct=token456" in cookie_hdr

    cli_flags = get_cli_flags(domain)
    assert "-H" in cli_flags
    assert f"User-Agent: {ua}" in cli_flags
    assert any("Cookie:" in f for f in cli_flags)

    save_clearance(domain="expired.com", cookies={"c": "1"}, user_agent=ua, ttl_seconds=-10)
    assert get_clearance("expired.com") is None
    assert get_clearance("expired.com", allow_expired=True) is not None

    clear_clearance(domain)
    assert domain not in list_clearances()["domains"]
    assert get_clearance("target.com") is not None
    clear_clearance("target.com")
    assert get_clearance(domain) is None

    clear_clearance()
    assert list_clearances() == {"domains": {}}


def test_gateway_startup_script_flags():
    script = generate_vnc_startup_script(
        target_url="https://app.target.com",
        login_url="https://app.target.com/login",
        novnc_port=6080,
    )

    assert "--use-gl=angle" in script
    assert "--use-angle=swiftshader" in script
    assert "--enable-unsafe-swiftshader" in script
    assert "--ignore-gpu-blocklist" in script
    assert "--enable-webgl" in script
    assert "--disable-infobars" in script
    assert "--disable-setuid-sandbox" not in script
    assert "--disable-gpu\n" not in script
    assert "--no-proxy-server" in script

    assert "--proxy-bypass-list=" in script
    assert "challenges.cloudflare.com" in script
    assert "*.kasada.io" in script
    assert "client.datadome.co" in script
    assert "*.perimeterx.net" in script
    assert "*.akamaized.net" in script

    assert "--disable-software-rasterizer" not in script
    assert "--test-type" not in script
    assert "--in-process-gpu" not in script


def test_build_sandbox_harvest_script():
    script = build_sandbox_harvest_script(
        target_url="https://target.com/login",
        max_wait=10,
        session_name="test_sess",
    )
    assert 'target_url = "https://target.com/login"' in script
    assert 'session = "test_sess"' in script
    assert "agent-browser" in script
    assert "KP_UIDz" in script
    assert "cf_clearance" in script
    assert "datadome" in script
    assert "_abck" in script
    assert "WebGLRenderingContext" in script


@pytest.mark.asyncio
async def test_harvest_antibot_clearance_tool_cached():
    save_clearance(
        domain="app.target.com",
        cookies={"cf_clearance": "turnstile_clearance_abc"},
        user_agent="Mozilla/5.0 Test",
        provider="cloudflare",
    )

    ctx = MagicMock()
    ctx.context = {}

    res_str = await harvest_antibot_clearance.on_invoke_tool(
        ctx,
        json.dumps({"target_url": "https://app.target.com/dashboard", "force_refresh": False}),
    )
    data = json.loads(res_str)
    assert data["success"] is True
    assert data["cached"] is True
    assert data["provider"] == "cloudflare"
    assert data["cookies"]["cf_clearance"] == "turnstile_clearance_abc"
    assert "katana -u" in data["guidance"]


@pytest.mark.asyncio
async def test_harvest_antibot_clearance_tool_live_sandbox():
    mock_exec_res = MagicMock()
    mock_exec_res.ok.return_value = True
    mock_exec_res.stdout = json.dumps(
        {
            "success": True,
            "provider": "kasada",
            "cookies": {"KP_UIDz": "harvested_kasada_uid"},
            "user_agent": "Mozilla/5.0 Linux",
            "cleared": True,
        }
    ).encode("utf-8")

    mock_sandbox = MagicMock()
    mock_sandbox.exec = AsyncMock(return_value=mock_exec_res)

    ctx = MagicMock()
    ctx.context = {"sandbox_session": mock_sandbox}

    res_str = await harvest_antibot_clearance.on_invoke_tool(
        ctx,
        json.dumps({
            "target_url": "https://kasada-protected.com/api/v1/auth",
            "force_refresh": True,
        }),
    )
    data = json.loads(res_str)
    assert data["success"] is True
    assert data["cached"] is False
    assert data["provider"] == "kasada"
    assert data["cookies"]["KP_UIDz"] == "harvested_kasada_uid"

    status_str = await get_antibot_clearance_status.on_invoke_tool(
        ctx,
        json.dumps({"domain": "kasada-protected.com"}),
    )
    status_data = json.loads(status_str)
    assert status_data["cleared"] is True
    assert status_data["provider"] == "kasada"
    assert status_data["cookies"]["KP_UIDz"] == "harvested_kasada_uid"
