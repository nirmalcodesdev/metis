"""Tests for Critical Vulnerability Detection Fixes in Metis.

Verifies:
1. Time-based blind SQLi and Command Injection detection via latency differentials.
2. Active JWT signature attacks (alg: none, kid traversal, weak secrets) via audit_jwt_attacks.
3. Multi-Factor Authentication (MFA) step-skipping and rate-limiting audit via audit_mfa_flow.
4. Polyglot executable file upload detection in audit_renderer_and_upload_sinks.
"""

from __future__ import annotations

import asyncio
import base64
import json
import secrets
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from metis.tools.ato.tools import (
    _b64url_decode_json,
    _b64url_encode_json,
    _sign_jwt_hs256,
    audit_jwt_attacks,
    audit_mfa_flow,
)
from metis.tools.primitives.tools import clear_primitives, get_primitives_snapshot
from metis.tools.proxy.rce_sspp import audit_renderer_and_upload_sinks
from metis.tools.proxy.tools import (
    _detect_time_based_blind_injection,
    _extract_fuzz_anomalies,
)


def _parse_jwt_from_raw_request(raw: bytes) -> tuple[dict[str, Any], dict[str, Any]]:
    text = raw.decode("utf-8", errors="replace")
    for line in text.split("\r\n"):
        if line.lower().startswith("authorization:"):
            parts = line.split()
            if len(parts) >= 2:
                token = parts[-1]
                tok_parts = token.split(".")
                if len(tok_parts) >= 2:
                    return _b64url_decode_json(tok_parts[0]) or {}, _b64url_decode_json(tok_parts[1]) or {}
    return {}, {}


async def _mock_caido_call(c: Any, fn: Any) -> Any:
    res = fn(c)
    if asyncio.iscoroutine(res):
        return await res
    return res


def _tctx(tool_name: str, args: dict[str, Any]) -> Any:
    wrapper = MagicMock()
    wrapper.context = {
        "agent_id": "test_agent_critical",
        "tool_call_arguments": {tool_name: args},
    }
    return wrapper


# ---------------------------------------------------------------------------
# 1. Time-Based Blind Injection Detection Tests
# ---------------------------------------------------------------------------

def test_detect_time_based_blind_sqli_differential() -> None:
    """Verifies that a 5-second sleep probe with >=3750ms latency is flagged as time_based_sqli."""
    probe_results = [
        # Normal baseline probes with low latency
        {
            "probe": {"vulnerability": "sqli", "payload": "'"},
            "elapsed_ms": 120,
            "status_code": 200,
        },
        {
            "probe": {"vulnerability": "sqli", "payload": "1' AND '1'='1"},
            "elapsed_ms": 140,
            "status_code": 200,
        },
        # Postgres time-based sleep probe with 5050ms latency
        {
            "probe": {
                "vulnerability": "sqli",
                "payload": "1' AND (SELECT 1 FROM (SELECT(PG_SLEEP(5)))a)--",
                "delay_seconds": 5,
            },
            "elapsed_ms": 5050,
            "request_id": "req-time-sqli-01",
            "status_code": 200,
        },
    ]

    anomalies = _detect_time_based_blind_injection(probe_results, base_elapsed_ms=130, request_id="base-01")
    assert len(anomalies) == 1
    anom = anomalies[0]
    assert anom["vulnerability_class"] == "time_based_sqli"
    assert anom["confidence"] == "high"
    assert "PG_SLEEP(5)" in anom["payload"]
    assert anom["elapsed_ms"] == 5050
    assert "Time-based blind SQLI confirmed" in anom["indicator"]


def test_detect_time_based_blind_cmd_injection() -> None:
    """Verifies that a sleep 5 command injection probe with high latency is flagged."""
    probe_results = [
        {"probe": {"vulnerability": "cmd_injection", "payload": ";echo canary;"}, "elapsed_ms": 80},
        {
            "probe": {
                "vulnerability": "cmd_injection",
                "payload": ";sleep 5;",
                "delay_seconds": 5,
            },
            "elapsed_ms": 5120,
            "request_id": "req-time-cmd-01",
            "status_code": 200,
        },
    ]

    anomalies = _detect_time_based_blind_injection(probe_results, base_elapsed_ms=80, request_id="base-02")
    assert len(anomalies) == 1
    anom = anomalies[0]
    assert anom["vulnerability_class"] == "time_based_cmd_injection"
    assert anom["confidence"] == "high"
    assert anom["elapsed_ms"] == 5120


def test_time_based_blind_ignores_false_alarms() -> None:
    """If network is slow for all probes or probe didn't delay, do not flag false positives."""
    probe_results = [
        {"probe": {"vulnerability": "sqli", "payload": "'"}, "elapsed_ms": 4000},
        {
            "probe": {
                "vulnerability": "sqli",
                "payload": "1' AND SLEEP(5)-- -",
                "delay_seconds": 5,
            },
            # Elapsed is 4100ms, but baseline is 4000ms (difference is only 100ms, not 2500ms)
            "elapsed_ms": 4100,
            "request_id": "req-slow-net",
        },
    ]

    anomalies = _detect_time_based_blind_injection(probe_results, base_elapsed_ms=4000, request_id="base-03")
    assert len(anomalies) == 0


# ---------------------------------------------------------------------------
# 2. Active JWT Signature Attack (audit_jwt_attacks) Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_audit_jwt_attacks_detects_alg_none_bypass(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verifies that audit_jwt_attacks catches an accepted alg:none token and flags a critical primitive."""
    clear_primitives()

    # Craft test original token
    header = {"alg": "RS256", "typ": "JWT"}
    payload = {"sub": "user_123", "role": "member", "email": "test@example.com"}
    original_jwt = f"{_b64url_encode_json(header)}.{_b64url_encode_json(payload)}.fakesignature123"

    mock_client = MagicMock()
    mock_orig = MagicMock()
    mock_orig.request.raw = (
        f"GET /api/v1/admin/dashboard HTTP/1.1\r\n"
        f"Host: app.target.com\r\n"
        f"Authorization: Bearer {original_jwt}\r\n\r\n"
    ).encode("utf-8")
    mock_orig.response.raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"role\":\"member\"}"

    async def mock_get_request(client: Any, req_id: str, part: str = "request") -> Any:
        return mock_orig

    # Simulate server accepting alg:none token with admin role
    async def mock_replay_send_raw(client: Any, raw: bytes, connection: Any = None) -> dict[str, Any]:
        hdr, _ = _parse_jwt_from_raw_request(raw)
        if str(hdr.get("alg", "")).lower() == "none":
            resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"welcome\":\"Admin Portal\",\"role\":\"admin\"}"
        else:
            resp = b"HTTP/1.1 401 Unauthorized\r\n\r\nInvalid signature"
        return {"request_id": "probe-jwt-01", "response_raw": resp}

    monkeypatch.setattr("metis.tools.ato.tools._ctx_client", AsyncMock(return_value=mock_client))
    monkeypatch.setattr("metis.tools.ato.tools._caido_call", _mock_caido_call)
    monkeypatch.setattr("metis.tools.proxy.caido_api.get_request_with_client", mock_get_request)
    monkeypatch.setattr("metis.tools.proxy.caido_api.replay_send_raw", mock_replay_send_raw)

    args = {"request_id": "req-jwt-baseline", "target_role": "admin"}
    res_str = await audit_jwt_attacks.on_invoke_tool(_tctx("audit_jwt_attacks", args), json.dumps(args))
    data = json.loads(res_str)

    assert data["success"] is True
    assert data["is_vulnerable"] is True
    assert data["vulnerable_count"] >= 1
    first_finding = data["findings"][0]
    assert first_finding["type"] == "jwt_signature_bypass"
    assert first_finding["severity"] == "critical"

    # Check primitive recorded
    prims = get_primitives_snapshot()
    matching = [p for p in prims.values() if p.get("primitive_type") == "jwt_authentication_bypass"]
    assert len(matching) >= 1
    assert "status 200" in matching[0]["value"]


@pytest.mark.asyncio
async def test_audit_jwt_attacks_detects_kid_traversal(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verifies that audit_jwt_attacks flags KID header traversal with empty HMAC secret."""
    clear_primitives()

    header = {"alg": "HS256", "typ": "JWT", "kid": "key_2026"}
    payload = {"sub": "user_456", "role": "user"}
    original_jwt = _sign_jwt_hs256(header, payload, "supersecretkey")

    mock_client = MagicMock()
    mock_orig = MagicMock()
    mock_orig.request.raw = (
        f"GET /api/v1/user/settings HTTP/1.1\r\n"
        f"Host: app.target.com\r\n"
        f"Authorization: Bearer {original_jwt}\r\n\r\n"
    ).encode("utf-8")
    mock_orig.response.raw = b"HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}"

    async def mock_get_request(client: Any, req_id: str, part: str = "request") -> Any:
        return mock_orig

    async def mock_replay_send_raw(client: Any, raw: bytes, connection: Any = None) -> dict[str, Any]:
        hdr, _ = _parse_jwt_from_raw_request(raw)
        if "/dev/null" in str(hdr.get("kid", "")):
            resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"access\":\"granted\",\"admin\":true}"
        else:
            resp = b"HTTP/1.1 401 Unauthorized\r\n\r\nBad key"
        return {"request_id": "probe-jwt-kid", "response_raw": resp}

    monkeypatch.setattr("metis.tools.ato.tools._ctx_client", AsyncMock(return_value=mock_client))
    monkeypatch.setattr("metis.tools.ato.tools._caido_call", _mock_caido_call)
    monkeypatch.setattr("metis.tools.proxy.caido_api.get_request_with_client", mock_get_request)
    monkeypatch.setattr("metis.tools.proxy.caido_api.replay_send_raw", mock_replay_send_raw)

    args = {"request_id": "req-jwt-kid-base"}
    res_str = await audit_jwt_attacks.on_invoke_tool(_tctx("audit_jwt_attacks", args), json.dumps(args))
    data = json.loads(res_str)

    assert data["success"] is True
    assert data["is_vulnerable"] is True
    kid_findings = [f for f in data["findings"] if "kid" in f["strategy"]]
    assert len(kid_findings) >= 1


# ---------------------------------------------------------------------------
# 3. Multi-Factor Authentication (audit_mfa_flow) Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_audit_mfa_flow_detects_step_skipping(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verifies that audit_mfa_flow catches when pre-MFA partial session tokens access protected endpoints."""
    clear_primitives()

    mock_client = MagicMock()
    mock_orig = MagicMock()
    # Login response that returned a partial session cookie while requiring MFA
    mock_orig.request.raw = b"POST /api/v1/auth/login HTTP/1.1\r\nHost: app.target.com\r\n\r\n{\"user\":\"admin\"}"
    mock_orig.response.raw = (
        b"HTTP/1.1 200 OK\r\n"
        b"Set-Cookie: partial_sess=token_abc123; Path=/; HttpOnly\r\n\r\n"
        b"{\"status\":\"mfa_required\",\"mfa_type\":\"totp\"}"
    )

    async def mock_get_request(client: Any, req_id: str, part: str = "request") -> Any:
        return mock_orig

    # Protected endpoint accepting partial session cookie directly without completing MFA
    async def mock_replay_send_raw(client: Any, raw: bytes, connection: Any = None) -> dict[str, Any]:
        req_text = raw.decode("utf-8", errors="replace")
        if "partial_sess=token_abc123" in req_text:
            resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"user_id\":\"usr_999\",\"balance\":50000}"
        else:
            resp = b"HTTP/1.1 401 Unauthorized\r\n\r\nLogin required"
        return {"request_id": "probe-mfa-step", "response_raw": resp}

    monkeypatch.setattr("metis.tools.ato.tools._ctx_client", AsyncMock(return_value=mock_client))
    monkeypatch.setattr("metis.tools.ato.tools._caido_call", _mock_caido_call)
    monkeypatch.setattr("metis.tools.proxy.caido_api.get_request_with_client", mock_get_request)
    monkeypatch.setattr("metis.tools.proxy.caido_api.replay_send_raw", mock_replay_send_raw)

    args = {
        "pre_mfa_request_id": "req-pre-mfa",
        "protected_endpoint_url": "https://app.target.com/api/v1/user/account",
    }
    res_str = await audit_mfa_flow.on_invoke_tool(_tctx("audit_mfa_flow", args), json.dumps(args))
    data = json.loads(res_str)

    assert data["success"] is True
    assert data["is_vulnerable"] is True
    assert len(data["findings"]) == 1
    finding = data["findings"][0]
    assert finding["type"] == "mfa_step_skipping_bypass"
    assert finding["severity"] == "critical"

    # Check primitive recorded
    prims = get_primitives_snapshot()
    matching = [p for p in prims.values() if p.get("primitive_type") == "mfa_bypass"]
    assert len(matching) == 1
    assert "https://app.target.com/api/v1/user/account" in matching[0]["value"]


@pytest.mark.asyncio
async def test_audit_mfa_flow_detects_rate_limit_absence(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verifies that audit_mfa_flow detects absence of rate limiting when sending 15 rapid invalid codes."""
    clear_primitives()

    mock_client = MagicMock()
    mock_pre = MagicMock()
    mock_pre.request.raw = b"POST /login HTTP/1.1\r\nHost: target.com\r\n\r\n"
    mock_pre.response.raw = b"HTTP/1.1 200 OK\r\n\r\n{\"mfa\":true}"

    mock_verify = MagicMock()
    mock_verify.request.raw = (
        b"POST /api/v1/auth/mfa/verify HTTP/1.1\r\nHost: target.com\r\nContent-Type: application/json\r\n\r\n"
        b"{\"code\":\"123456\"}"
    )

    async def mock_get_request(client: Any, req_id: str, part: str = "request") -> Any:
        if req_id == "req-verify":
            return mock_verify
        return mock_pre

    # Server returns 401 for all 15 attempts, never returning 429
    async def mock_replay_send_raw(client: Any, raw: bytes, connection: Any = None) -> dict[str, Any]:
        req_text = raw.decode("utf-8", errors="replace")
        if "GET" in req_text:
            resp = b"HTTP/1.1 403 Forbidden\r\n\r\nMFA Required"
        else:
            resp = b"HTTP/1.1 401 Unauthorized\r\n\r\n{\"error\":\"Invalid code\"}"
        return {"request_id": f"probe-code-{secrets.token_hex(2)}", "response_raw": resp}

    monkeypatch.setattr("metis.tools.ato.tools._ctx_client", AsyncMock(return_value=mock_client))
    monkeypatch.setattr("metis.tools.ato.tools._caido_call", _mock_caido_call)
    monkeypatch.setattr("metis.tools.proxy.caido_api.get_request_with_client", mock_get_request)
    monkeypatch.setattr("metis.tools.proxy.caido_api.replay_send_raw", mock_replay_send_raw)

    args = {
        "pre_mfa_request_id": "req-pre",
        "protected_endpoint_url": "https://target.com/dashboard",
        "verify_request_id": "req-verify",
    }
    res_str = await audit_mfa_flow.on_invoke_tool(_tctx("audit_mfa_flow", args), json.dumps(args))
    data = json.loads(res_str)

    assert data["success"] is True
    assert data["is_vulnerable"] is True
    rl_findings = [f for f in data["findings"] if f["type"] == "mfa_rate_limit_absence"]
    assert len(rl_findings) == 1
    assert rl_findings[0]["attempts_tested"] == 15


# ---------------------------------------------------------------------------
# 4. Polyglot File Upload Detection Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_audit_renderer_and_upload_sinks_detects_polyglot_upload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verifies that audit_renderer_and_upload_sinks flags executable extension acceptance."""
    clear_primitives()

    mock_client = MagicMock()
    mock_orig = MagicMock()
    mock_orig.request.raw = (
        b"POST /api/v1/profile/avatar HTTP/1.1\r\n"
        b"Host: app.target.com\r\n"
        b"Content-Type: multipart/form-data; boundary=----Boundary123\r\n\r\n"
        b"------Boundary123\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"photo.jpg\"\r\n\r\n"
        b"dummy\r\n------Boundary123--\r\n"
    )
    mock_orig.response.raw = b"HTTP/1.1 200 OK\r\n\r\n{\"uploaded\":true}"

    async def mock_get_request(client: Any, req_id: str, part: str = "request") -> Any:
        return mock_orig

    # Respond 200 OK with uploaded path to .phtml
    async def mock_replay_send_raw(client: Any, raw: bytes, connection: Any = None) -> dict[str, Any]:
        req_text = raw.decode("utf-8", errors="replace")
        if "metis_test.phtml" in req_text:
            resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"url\":\"/uploads/metis_test.phtml\"}"
        else:
            resp = b"HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}"
        return {"request_id": "probe-upload-phtml", "response_raw": resp}

    monkeypatch.setattr("metis.tools.proxy.rce_sspp._ctx_client", AsyncMock(return_value=mock_client))
    monkeypatch.setattr("metis.tools.proxy.rce_sspp._caido_call", _mock_caido_call)
    monkeypatch.setattr("metis.tools.proxy.caido_api.get_request_with_client", mock_get_request)
    monkeypatch.setattr("metis.tools.proxy.caido_api.replay_send_raw", mock_replay_send_raw)

    args = {"request_id": "req-upload-base", "parameter_name": "avatar"}
    res_str = await audit_renderer_and_upload_sinks.on_invoke_tool(
        _tctx("audit_renderer_and_upload_sinks", args), json.dumps(args)
    )
    data = json.loads(res_str)

    assert data["success"] is True
    assert data["is_vulnerable"] is True
    upload_findings = [f for f in data["findings"] if f["type"] == "executable_extension_upload_accepted"]
    assert len(upload_findings) == 1
    assert upload_findings[0]["severity"] == "high"

    # Check primitive recorded
    prims = get_primitives_snapshot()
    matching = [p for p in prims.values() if p.get("primitive_type") == "unrestricted_file_upload"]
    assert len(matching) == 1
