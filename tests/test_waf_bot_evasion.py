"""Tests for edge bot defense evasion, dynamic origin routing, and automated WAF recovery."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from agents.tool_context import ToolContext

from metis.runtime.caido_handle import SharedCaidoClient
from metis.tools.primitives.tools import clear_primitives
from metis.tools.principals.tools import clear_principals
from metis.tools.proxy.caido_api import (
    build_raw_request,
    clear_origin_clearance_registry,
    clear_origin_ip_registry,
    detect_waf_block,
    get_origin_clearance_cookies,
    get_target_origin_ip,
    register_origin_clearance_cookies,
    set_target_origin_ip,
)
from metis.tools.proxy.origin_discovery import (
    discover_origin_ip,
    harvest_browser_telemetry_cookies,
)
from metis.tools.proxy.tools import repeat_request


@pytest.fixture(autouse=True)
def _reset_evasion_stores():
    clear_primitives()
    clear_principals()
    clear_origin_ip_registry()
    clear_origin_clearance_registry()
    yield
    clear_primitives()
    clear_principals()
    clear_origin_ip_registry()
    clear_origin_clearance_registry()


def _tctx(
    tool_name: str,
    args: dict[str, Any],
    ctx_dict: dict[str, Any] | None = None,
) -> ToolContext[Any]:
    return ToolContext(
        context=ctx_dict or {},
        tool_name=tool_name,
        tool_call_id="call-waf-test-1",
        tool_arguments=json.dumps(args),
    )


def test_build_raw_request_default_and_explicit_origin():
    # 1. Without origin IP: socket host matches target, no SNI override needed
    conn, raw = build_raw_request(
        method="GET",
        url="https://app.lansweeper.com/graphql",
        headers={"Accept": "application/json"},
        body="",
    )
    assert conn.host == "app.lansweeper.com"
    assert conn.port == 443
    assert conn.is_tls is True
    assert conn.sni is None
    assert b"Host: app.lansweeper.com" in raw

    # 2. With explicit origin IP: socket connects to backend IP, SNI and Host preserved
    conn_origin, raw_origin = build_raw_request(
        method="GET",
        url="https://app.lansweeper.com/graphql",
        headers={"Accept": "application/json"},
        body="",
        origin_ip="198.51.100.42",
    )
    assert conn_origin.host == "198.51.100.42"
    assert conn_origin.port == 443
    assert conn_origin.is_tls is True
    assert conn_origin.sni == "app.lansweeper.com"
    assert b"Host: app.lansweeper.com" in raw_origin


def test_origin_ip_registry_and_subdomain_routing():
    set_target_origin_ip("target.com", "198.51.100.88")
    assert get_target_origin_ip("target.com") == "198.51.100.88"
    # Subdomains inherit parent domain origin IP
    assert get_target_origin_ip("api.target.com") == "198.51.100.88"
    assert get_target_origin_ip("auth.stage.target.com") == "198.51.100.88"
    assert get_target_origin_ip("other.org") is None

    # build_raw_request automatically routes to registered origin IP
    conn, raw = build_raw_request(
        method="POST",
        url="https://api.target.com/v1/auth",
        headers={"Content-Type": "application/json"},
        body='{"query": 1}',
    )
    assert conn.host == "198.51.100.88"
    assert conn.sni == "api.target.com"
    assert b"Host: api.target.com" in raw

    clear_origin_ip_registry()
    assert get_target_origin_ip("target.com") is None


def test_clearance_cookie_registry():
    cookies = {
        "_abck": "sample_abck_token~0~cleared",
        "bm_sz": "sample_bmsz_token",
        "cf_clearance": "sample_cf_clearance",
        "normal_cookie": "regular_value",
    }
    register_origin_clearance_cookies("target.com", cookies)

    stored = get_origin_clearance_cookies("target.com")
    assert stored["_abck"] == "sample_abck_token~0~cleared"
    assert stored["bm_sz"] == "sample_bmsz_token"
    assert stored["cf_clearance"] == "sample_cf_clearance"

    # Subdomains inherit parent domain clearance
    sub_stored = get_origin_clearance_cookies("api.target.com")
    assert "_abck" in sub_stored

    clear_origin_clearance_registry()
    assert get_origin_clearance_cookies("target.com") == {}


def test_enhanced_detect_waf_block():
    # Cloudflare managed challenge header
    cf_res = detect_waf_block(403, {"cf-mitigated": "challenge", "server": "cloudflare"})
    assert cf_res is not None
    assert cf_res["waf_provider"] == "Cloudflare WAF / Bot Management"
    assert "Turnstile" in cf_res["reason"]

    # Cloudflare Turnstile in body
    cf_body_res = detect_waf_block(
        403,
        {"server": "cloudflare", "cf-ray": "12345"},
        "<body>Just a moment... Please verify you are human via Turnstile</body>",
    )
    assert cf_body_res is not None
    assert cf_body_res["waf_provider"] == "Cloudflare WAF / Bot Management"

    # Akamai with ak_bmsc in Set-Cookie
    akamai_res = detect_waf_block(
        403,
        {"set-cookie": "ak_bmsc=abc; path=/", "server": "AkamaiGHost"},
        "Access Denied",
    )
    assert akamai_res is not None
    assert "Akamai" in akamai_res["waf_provider"]

    # DataDome
    dd_res = detect_waf_block(
        403,
        {"x-datadome": "protected"},
        "Please solve the captcha at geo.captcha-delivery.com",
    )
    assert dd_res is not None
    assert dd_res["waf_provider"] == "DataDome Bot Protection"


@pytest.mark.asyncio
async def test_discover_origin_ip_dynamically_activates_routing():
    baseline_data = {
        "reachable": True,
        "url": "https://protected-target.com/",
        "status_code": 200,
        "title": "Corporate Secure App",
        "headers": {"server": "AkamaiGHost"},
        "content_length": 4000,
        "body_snippet": "<html><title>Corporate Secure App</title>...",
        "cdn_name": "akamai",
        "cdn_indicators": ["Header server: AkamaiGHost"],
    }
    candidate_probe_match = {
        "ip": "198.51.100.99",
        "scheme": "https",
        "url": "https://198.51.100.99/",
        "status_code": 200,
        "title": "Corporate Secure App",
        "content_length": 4000,
        "headers": {"server": "nginx/1.22.0"},
        "cdn_name": None,
        "matched_title": True,
        "cdn_bypassed": True,
        "is_hosting_default": False,
        "confidence": "high",
        "is_confirmed_origin": True,
    }

    with (
        patch("metis.tools.proxy.origin_discovery._fetch_baseline", return_value=baseline_data),
        patch("metis.tools.proxy.origin_discovery._resolve_ips", return_value=["23.0.0.1"]),
        patch(
            "metis.tools.proxy.origin_discovery._fetch_crtsh_subdomains",
            return_value=["origin.protected-target.com"],
        ),
        patch(
            "metis.tools.proxy.origin_discovery._probe_candidate_ip",
            return_value=candidate_probe_match,
        ),
    ):
        args = {
            "target_domain": "https://protected-target.com",
            "candidate_ips": ["198.51.100.99"],
        }
        raw_res = await discover_origin_ip.on_invoke_tool(
            _tctx("discover_origin_ip", args),
            json.dumps(args),
        )
        result = json.loads(raw_res)

        assert result["success"] is True
        assert result["dynamic_routing_active"] is True
        assert result["routed_origin_ip"] == "198.51.100.99"
        # Confirm Caido origin routing table is dynamically populated
        assert get_target_origin_ip("protected-target.com") == "198.51.100.99"


@pytest.mark.asyncio
async def test_harvest_browser_telemetry_registers_clearance_cookies():
    mock_sandbox = MagicMock()
    mock_exec_res = MagicMock()
    mock_exec_res.ok.return_value = True
    payload = {
        "ok": True,
        "cookies": [
            {"name": "_abck", "value": "ak_sensor_payload~0~verified"},
            {"name": "bm_sz", "value": "bmsz_sample"},
        ],
        "verified": True,
    }
    mock_exec_res.stdout = json.dumps(payload).encode("utf-8")
    mock_sandbox.exec = AsyncMock(return_value=mock_exec_res)
    ctx_dict = {"sandbox_session": mock_sandbox}

    args = {"target_url": "https://akamai-site.com/login"}
    raw_res = await harvest_browser_telemetry_cookies.on_invoke_tool(
        _tctx("harvest_browser_telemetry_cookies", args, ctx_dict),
        json.dumps(args),
    )
    result = json.loads(raw_res)

    assert result["success"] is True
    assert result["is_abck_valid"] is True
    clearance = get_origin_clearance_cookies("akamai-site.com")
    assert clearance["_abck"] == "ak_sensor_payload~0~verified"
    assert clearance["bm_sz"] == "bmsz_sample"


@pytest.mark.asyncio
async def test_repeat_request_automated_waf_recovery():
    # Pre-register clearance cookies in Caido registry
    register_origin_clearance_cookies(
        "protected-api.com",
        {"_abck": "valid_token~0~", "bm_sz": "valid_bmsz"},
    )

    mock_client = MagicMock()
    mock_orig_req = MagicMock()
    mock_orig_req.request.raw = (
        b"GET /data HTTP/1.1\r\nHost: protected-api.com\r\nAccept: */*\r\n\r\n"
    )
    mock_orig_req.request.host = "protected-api.com"
    mock_orig_req.request.is_tls = True
    mock_orig_req.response.raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"

    # First replay triggers Akamai 403 block
    blocked_resp = {
        "status": "DONE",
        "session_id": "sess-1",
        "request_id": "req-1",
        "elapsed_ms": 50,
        "response_raw": (
            b"HTTP/1.1 403 Forbidden\r\n"
            b"Server: AkamaiGHost\r\n"
            b"Content-Length: 35\r\n\r\n"
            b"Reference #18.12345 Access Denied"
        ),
    }

    # Second replay (with injected clearance cookies) succeeds with 200 OK
    recovered_resp = {
        "status": "DONE",
        "session_id": "sess-2",
        "request_id": "req-2",
        "elapsed_ms": 60,
        "response_raw": b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\nSecret API Data",
    }

    with (
        patch("metis.tools.proxy.tools._ctx_caido", return_value=SharedCaidoClient(mock_client)),
        patch("metis.tools.proxy.caido_api.get_request_with_client", return_value=mock_orig_req),
        patch(
            "metis.tools.proxy.caido_api.replay_send_raw",
            side_effect=[blocked_resp, recovered_resp],
        ) as mock_replay,
    ):
        args = {"request_id": "req-1", "modifications": {"params": {"id": "100"}}}
        raw_res = await repeat_request.on_invoke_tool(
            _tctx("repeat_request", args),
            json.dumps(args),
        )
        res = json.loads(raw_res)

        assert res["success"] is True
        assert res["response"]["status_code"] == 200
        assert mock_replay.call_count == 2
        diff = res.get("diff_from_baseline") or {}
        assert diff.get("waf_recovered") is True
        assert "_abck" in diff.get("recovered_with_telemetry_cookies", [])
