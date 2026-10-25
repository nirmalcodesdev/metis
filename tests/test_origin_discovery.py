"""Tests for origin IP discovery, browser telemetry harvesting, and CLI bypass flags."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from agents.tool_context import ToolContext

from metis.core.inputs import build_root_task
from metis.interface.cli_args import (
    parse_cli_cookies,
    parse_cli_headers,
)
from metis.tools.primitives.tools import (
    clear_primitives,
    get_primitives_snapshot,
)
from metis.tools.principals.tools import (
    clear_principals,
    get_principal_record,
)
from metis.tools.proxy.origin_discovery import (
    _clean_domain,
    _detect_cdn_markers,
    _extract_title,
    discover_origin_ip,
    harvest_browser_telemetry_cookies,
)


@pytest.fixture(autouse=True)
def _reset_stores():
    clear_primitives()
    clear_principals()
    yield
    clear_primitives()
    clear_principals()


def _tctx(
    tool_name: str,
    args: dict[str, Any],
    ctx_dict: dict[str, Any] | None = None,
) -> ToolContext[Any]:
    return ToolContext(
        context=ctx_dict or {},
        tool_name=tool_name,
        tool_call_id="call-test-1",
        tool_arguments=json.dumps(args),
    )


def test_parse_cli_headers():
    assert parse_cli_headers(None) == {}
    assert parse_cli_headers([]) == {}

    headers = [
        "X-Akamai-Bypass: secret123",
        "Authorization: Bearer my-token",
        "X-Custom-Header: value-with:colons",
    ]
    parsed = parse_cli_headers(headers)
    assert parsed == {
        "X-Akamai-Bypass": "secret123",
        "Authorization": "Bearer my-token",
        "X-Custom-Header": "value-with:colons",
    }

    with pytest.raises(ValueError, match="invalid header format"):
        parse_cli_headers(["MalformedHeaderNoColon"])

    with pytest.raises(ValueError, match="empty header name"):
        parse_cli_headers([": only-value"])


def test_parse_cli_cookies():
    assert parse_cli_cookies(None) == {}
    assert parse_cli_cookies([]) == {}

    cookies = [
        "_abck=token123~0~",
        "bm_sz=bmsz123; sessionid=xyz",
        "csrftoken=abc=",
    ]
    parsed = parse_cli_cookies(cookies)
    assert parsed == {
        "_abck": "token123~0~",
        "bm_sz": "bmsz123",
        "sessionid": "xyz",
        "csrftoken": "abc=",
    }

    with pytest.raises(ValueError, match="invalid cookie format"):
        parse_cli_cookies(["MalformedCookieNoEqual"])

    with pytest.raises(ValueError, match="empty cookie name"):
        parse_cli_cookies(["=only-value"])


def test_clean_domain():
    assert _clean_domain("https://example.com/api/v1") == "example.com"
    assert _clean_domain("http://sub.domain.org:8080/path?query=1") == "sub.domain.org"
    assert _clean_domain("TARGET.COM") == "target.com"
    assert _clean_domain("  api.test.com/  ") == "api.test.com"
    assert _clean_domain("") == ""


def test_extract_title():
    html = "<html><head><title>My Enterprise Portal</title></head><body>Hello</body></html>"
    assert _extract_title(html) == "My Enterprise Portal"

    html_newlines = "<title>\n  Internal Login\n</title>"
    assert _extract_title(html_newlines) == "Internal Login"

    assert _extract_title("<body>No title here</body>") == ""


def test_detect_cdn_markers():
    # Akamai header
    cdn, indicators = _detect_cdn_markers({"server": "AkamaiGHost"})
    assert cdn == "akamai"
    assert any("AkamaiGHost" in ind for ind in indicators)

    # Cloudflare header
    cdn, indicators = _detect_cdn_markers({"cf-ray": "12345678-SJC"})
    assert cdn == "cloudflare"

    # Akamai CNAME
    cdn, indicators = _detect_cdn_markers({}, cnames=["example.com.edgekey.net"])
    assert cdn == "akamai"

    # Akamai error body
    cdn, indicators = _detect_cdn_markers({}, body="Reference #18.abcd Access Denied")
    assert cdn == "akamai"

    # Clean origin without CDN markers
    cdn, indicators = _detect_cdn_markers({"server": "Apache/2.4.41"})
    assert cdn is None
    assert indicators == []


def test_build_root_task_with_origin_and_bypass():
    scan_config = {
        "targets": [{"type": "web_application", "details": {"target_url": "https://target.com"}}],
        "origin_ip": "198.51.100.25",
        "custom_headers": {"X-Bypass": "secret"},
        "custom_cookies": {"_abck": "valid~0~"},
    }
    task = build_root_task(scan_config)
    assert "Direct Origin IP: 198.51.100.25" in task
    assert "https://198.51.100.25/" in task
    assert "Pre-seeded Authentication & Bypass Tokens" in task
    assert "X-Bypass" in task
    assert "_abck" in task


@pytest.mark.asyncio
async def test_discover_origin_ip_match():
    baseline_data = {
        "reachable": True,
        "url": "https://target.com/",
        "status_code": 200,
        "title": "Corporate Secure Portal",
        "headers": {"server": "AkamaiGHost", "x-akamai-transformed": "9"},
        "content_length": 5000,
        "body_snippet": "<html><title>Corporate Secure Portal</title>...",
        "cdn_name": "akamai",
        "cdn_indicators": ["Header server: AkamaiGHost"],
    }

    candidate_probe_match = {
        "ip": "198.51.100.42",
        "scheme": "https",
        "url": "https://198.51.100.42/",
        "status_code": 200,
        "title": "Corporate Secure Portal",
        "content_length": 4980,
        "headers": {"server": "nginx/1.18.0"},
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
            return_value=["origin.target.com"],
        ),
        patch(
            "metis.tools.proxy.origin_discovery._probe_candidate_ip",
            return_value=candidate_probe_match,
        ),
    ):
        args = {
            "target_domain": "https://target.com",
            "candidate_ips": ["198.51.100.42"],
        }
        raw_res = await discover_origin_ip.on_invoke_tool(
            _tctx("discover_origin_ip", args),
            json.dumps(args),
        )
        result = json.loads(raw_res)

        assert result["success"] is True
        assert result["target_domain"] == "target.com"
        assert result["confirmed_origin_count"] == 1
        assert result["confirmed_origins"][0]["ip"] == "198.51.100.42"
        expected_curl = "curl -k -H 'Host: target.com' https://198.51.100.42/"
        assert expected_curl in result["bypass_curl_command"]
        assert "--origin-ip 198.51.100.42" in result["bypass_metis_command"]

        # Verify primitive was automatically recorded
        primitives = get_primitives_snapshot()
        assert len(primitives) == 1
        prim = next(iter(primitives.values()))
        assert prim["primitive_type"] == "origin_ip_discovered"
        assert prim["value"] == "198.51.100.42"


@pytest.mark.asyncio
async def test_harvest_browser_telemetry_cookies_sandbox_success():
    mock_sandbox = MagicMock()
    mock_exec_res = MagicMock()
    mock_exec_res.ok.return_value = True
    payload = {
        "ok": True,
        "cookies": [
            {"name": "_abck", "value": "telemetry_hash~0~challenge_cleared"},
            {"name": "bm_sz", "value": "bmsz_sample_token"},
            {"name": "session", "value": "normal_session"},
        ],
    }
    mock_exec_res.stdout = json.dumps(payload).encode("utf-8")
    mock_sandbox.exec = AsyncMock(return_value=mock_exec_res)
    ctx_dict = {"sandbox_session": mock_sandbox}

    args = {
        "target_url": "https://target.com/login",
        "principal_name": "akamai_test_session",
    }
    raw_res = await harvest_browser_telemetry_cookies.on_invoke_tool(
        _tctx("harvest_browser_telemetry_cookies", args, ctx_dict),
        json.dumps(args),
    )
    result = json.loads(raw_res)

    assert result["success"] is True
    assert result["is_abck_valid"] is True
    assert result["principal_registered"] is True
    assert "_abck" in result["telemetry_cookies"]
    assert "bm_sz" in result["telemetry_cookies"]

    # Verify PrincipalVault has the registered principal
    rec = get_principal_record("akamai_test_session")
    assert rec is not None
    assert rec["cookies"]["_abck"] == "telemetry_hash~0~challenge_cleared"
    assert rec["cookies"]["bm_sz"] == "bmsz_sample_token"


@pytest.mark.asyncio
async def test_harvest_browser_telemetry_cookies_pending_abck():
    mock_sandbox = MagicMock()
    mock_exec_res = MagicMock()
    mock_exec_res.ok.return_value = True
    payload = {
        "ok": True,
        "cookies": [
            {"name": "_abck", "value": "unsolved_token~-1~pending"},
        ],
    }
    mock_exec_res.stdout = json.dumps(payload).encode("utf-8")
    mock_sandbox.exec = AsyncMock(return_value=mock_exec_res)
    ctx_dict = {"sandbox_session": mock_sandbox}

    args = {
        "target_url": "https://target.com/",
    }
    raw_res = await harvest_browser_telemetry_cookies.on_invoke_tool(
        _tctx("harvest_browser_telemetry_cookies", args, ctx_dict),
        json.dumps(args),
    )
    result = json.loads(raw_res)

    assert result["success"] is True
    assert result["is_abck_valid"] is False
    assert "pending (~-1~)" in result["guidance"]
