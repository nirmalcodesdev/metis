"""Unit tests for autonomous JWT and authentication bypass testing tools."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from agents.tool_context import ToolContext

from metis.tools.primitives.tools import clear_primitives, get_primitives_snapshot
from metis.tools.proxy.auth_bypass import (
    test_auth_bypass,
)
from metis.tools.proxy.bypass_403 import _generate_header_mutations, _generate_path_mutations
from metis.tools.proxy.jwt_tools import (
    _b64url_decode,
    _b64url_encode,
    _build_tampered_jwts,
    _extract_jwt_from_headers,
    _parse_jwt,
    test_jwt_vulnerabilities,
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


def test_b64url_roundtrip() -> None:
    data = b"Hello, Metis Security Auditor! 12345"
    encoded = _b64url_encode(data)
    assert "=" not in encoded
    decoded = _b64url_decode(encoded)
    assert decoded == data


def test_extract_jwt_from_headers() -> None:
    # 1. Bearer header
    sample_tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.abc"
    jwt_str, loc, ck = _extract_jwt_from_headers({"Authorization": f"Bearer {sample_tok}"})
    assert jwt_str == sample_tok
    assert loc == "bearer_header"
    assert ck is None

    # 2. Cookie header
    jwt_str, loc, ck = _extract_jwt_from_headers({"Cookie": f"other=123; session={sample_tok}"})
    assert jwt_str == sample_tok
    assert loc == "cookie"
    assert ck == "session"

    # 3. None found
    jwt_str, loc, ck = _extract_jwt_from_headers({"User-Agent": "curl/7.68.0"})
    assert jwt_str is None


def test_parse_and_tamper_jwt() -> None:
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"sub": "user_123", "role": "member"}
    h_b64 = _b64url_encode(json.dumps(header))
    p_b64 = _b64url_encode(json.dumps(payload))
    sample_jwt = f"{h_b64}.{p_b64}.sample_signature"

    parsed = _parse_jwt(sample_jwt)
    assert parsed is not None
    assert parsed[0]["alg"] == "HS256"
    assert parsed[1]["sub"] == "user_123"

    # Generate tampered suite
    variants = _build_tampered_jwts(sample_jwt, custom_claims={"role": "admin"})
    variant_names = [v["name"] for v in variants]

    assert "alg_none_empty_sig" in variant_names
    assert "signature_verification_dropped" in variant_names
    assert "empty_secret_hmac_sha256" in variant_names
    assert "kid_path_traversal_dev_null" in variant_names
    assert "expiration_dropped" in variant_names


def test_403_bypass_mutations_augmented() -> None:
    header_muts = _generate_header_mutations("/api/admin/users")
    header_names = [m["name"] for m in header_muts]
    assert "nextjs_middleware_subrequest_single" in header_names
    assert "nextjs_middleware_subrequest_chain" in header_names
    assert "nextjs_invoke_path" in header_names
    assert "hop_by_hop_connection_smuggle" in header_names

    path_muts = _generate_path_mutations("/api/admin/users")
    path_names = [m["name"] for m in path_muts]
    assert "null_byte_suffix" in path_names
    assert "spring_matrix_traversal" in path_names
    assert "double_encoded_dot_traversal" in path_names
    assert "overlong_utf8_slash" in path_names


@pytest.mark.asyncio
async def test_jwt_vulnerabilities_detects_alg_none() -> None:
    clear_primitives()
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"sub": "user_a", "role": "member"}
    sample_jwt = f"{_b64url_encode(json.dumps(header))}.{_b64url_encode(json.dumps(payload))}.sig"

    raw_req = (
        b"GET /api/v1/profile HTTP/1.1\r\n"
        b"Host: target.com\r\n"
        b"Authorization: Bearer " + sample_jwt.encode() + b"\r\n\r\n"
    )
    mock_request_data = MagicMock()
    mock_request_data.request.raw = raw_req
    mock_request_data.request.host = "target.com"
    mock_request_data.request.port = 443
    mock_request_data.request.is_tls = True

    async def mock_replay(_client: Any, *, raw: bytes, connection: Any) -> dict[str, Any]:
        _ = connection
        raw_str = raw.decode("utf-8", errors="replace")
        if "Authorization" not in raw_str:
            return {
                "request_id": "rep_unauth",
                "response_raw": (
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\n\r\nUnauthorized"
                ),
            }
        if sample_jwt in raw_str:
            return {
                "request_id": "rep_baseline",
                "response_raw": (
                    b"HTTP/1.1 200 OK\r\nContent-Length: 27\r\n\r\n"
                    b'{"user":"user_a","role":"member"}'
                ),
            }
        for line in raw_str.split("\r\n"):
            if line.lower().startswith("authorization: bearer "):
                tok = line.split(" ", 2)[2].strip()
                parsed_tok = _parse_jwt(tok)
                if parsed_tok:
                    p_hdr, _, _ = parsed_tok
                    if str(p_hdr.get("alg")).lower() == "none":
                        return {
                            "request_id": "rep_alg_none_success",
                            "response_raw": (
                                b"HTTP/1.1 200 OK\r\nContent-Length: 26\r\n\r\n"
                                b'{"user":"admin","role":"admin"}'
                            ),
                        }
        return {
            "request_id": "rep_blocked",
            "response_raw": b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\n\r\nUnauthorized",
        }

    mock_client = MagicMock()
    ctx = _tctx("test_jwt_vulnerabilities", {"request_id": "req-123"})

    with (
        patch("metis.tools.proxy.jwt_tools._ctx_client", return_value=mock_client),
        patch(
            "metis.tools.proxy.caido_api.get_request_with_client",
            return_value=mock_request_data,
        ),
        patch("metis.tools.proxy.caido_api.replay_send_raw", side_effect=mock_replay),
    ):
        raw_res = await test_jwt_vulnerabilities.on_invoke_tool(
            ctx,
            json.dumps({"request_id": "req-123"}),
        )
        res = json.loads(raw_res)

    assert res["success"] is True
    assert res["is_vulnerable"] is True
    assert res["successful_bypasses_count"] > 0
    categories = [b["category"] for b in res["successful_bypasses"]]
    assert "alg_none" in categories

    prims = list(get_primitives_snapshot().values())
    assert any(
        p["primitive_type"] == "leaked_token" and "JWT forgery" in p["description"]
        for p in prims
    )


@pytest.mark.asyncio
async def test_auth_bypass_detects_nextjs_middleware_flaw() -> None:
    clear_primitives()
    raw_req = (
        b"GET /admin/settings HTTP/1.1\r\n"
        b"Host: nextjs-app.com\r\n"
        b"Cookie: session=valid_admin_session\r\n\r\n"
    )
    mock_request_data = MagicMock()
    mock_request_data.request.raw = raw_req
    mock_request_data.request.host = "nextjs-app.com"
    mock_request_data.request.port = 443
    mock_request_data.request.is_tls = True

    async def mock_replay(_client: Any, *, raw: bytes, connection: Any) -> dict[str, Any]:
        _ = connection
        raw_str = raw.decode("utf-8", errors="replace")
        if "x-middleware-subrequest: 1" in raw_str:
            return {
                "request_id": "rep_nextjs_success",
                "response_raw": (
                    b"HTTP/1.1 200 OK\r\nContent-Length: 30\r\n\r\n<h1>Admin Secret Portal</h1>"
                ),
            }
        if "Cookie: session=valid_admin_session" in raw_str:
            return {
                "request_id": "rep_baseline",
                "response_raw": (
                    b"HTTP/1.1 200 OK\r\nContent-Length: 30\r\n\r\n<h1>Admin Secret Portal</h1>"
                ),
            }
        return {
            "request_id": "rep_blocked",
            "response_raw": b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\n\r\nUnauthorized",
        }

    mock_client = MagicMock()
    ctx = _tctx("test_auth_bypass", {"request_id": "req-nextjs"})

    with (
        patch("metis.tools.proxy.auth_bypass._ctx_client", return_value=mock_client),
        patch(
            "metis.tools.proxy.caido_api.get_request_with_client",
            return_value=mock_request_data,
        ),
        patch("metis.tools.proxy.caido_api.replay_send_raw", side_effect=mock_replay),
    ):
        raw_res = await test_auth_bypass.on_invoke_tool(
            ctx,
            json.dumps({"request_id": "req-nextjs"}),
        )
        res = json.loads(raw_res)

    assert res["success"] is True
    assert res["is_vulnerable"] is True
    categories = [b["category"] for b in res["successful_bypasses"]]
    assert "nextjs_middleware_bypass" in categories

    prims = list(get_primitives_snapshot().values())
    assert any(
        p["primitive_type"] == "acl_path_bypass" and "nextjs" in p["description"].lower()
        for p in prims
    )


@pytest.mark.asyncio
async def test_auth_bypass_detects_missing_auth_cwe_306() -> None:
    clear_primitives()
    raw_req = (
        b"GET /api/v1/private/invoices HTTP/1.1\r\n"
        b"Host: api.target.com\r\n"
        b"Authorization: Bearer valid_key\r\n\r\n"
    )
    mock_request_data = MagicMock()
    mock_request_data.request.raw = raw_req
    mock_request_data.request.host = "api.target.com"
    mock_request_data.request.port = 443
    mock_request_data.request.is_tls = True

    async def mock_replay(_client: Any, *, raw: bytes, connection: Any) -> dict[str, Any]:
        _ = (connection, raw)
        # Server returns 200 OK with invoices even without auth!
        return {
            "request_id": "rep_invoice",
            "response_raw": (
                b'HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\n[{"invoice_id":1001,"amt":500}]'
            ),
        }

    mock_client = MagicMock()
    ctx = _tctx("test_auth_bypass", {"request_id": "req-inv"})

    with (
        patch("metis.tools.proxy.auth_bypass._ctx_client", return_value=mock_client),
        patch(
            "metis.tools.proxy.caido_api.get_request_with_client",
            return_value=mock_request_data,
        ),
        patch("metis.tools.proxy.caido_api.replay_send_raw", side_effect=mock_replay),
    ):
        raw_res = await test_auth_bypass.on_invoke_tool(
            ctx,
            json.dumps({"request_id": "req-inv"}),
        )
        res = json.loads(raw_res)

    assert res["success"] is True
    assert res["is_vulnerable"] is True
    assert res["cwe"] == "CWE-306"
    assert res["verdict"] == "vulnerable_missing_authentication"

    prims = list(get_primitives_snapshot().values())
    assert any(
        p["primitive_type"] == "acl_path_bypass" and "CWE-306" in p["description"]
        for p in prims
    )
