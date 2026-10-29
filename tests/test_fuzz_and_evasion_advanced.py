"""Advanced tests for proxy parameter fuzzing, WAF evasion mutations, and attack chaining."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

import pytest
from agents.tool_context import ToolContext

from metis.tools.primitives.tools import (
    clear_primitives,
    hydrate_primitives_from_disk,
    record_primitive,
    synthesize_attack_chains,
)
from metis.tools.proxy.caido_api import detect_runtime_anomalies
from metis.tools.proxy.evasion import generate_variants
from metis.tools.proxy.tools import fuzz_parameter


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def _reset_primitives_store(tmp_path: Path) -> Any:
    clear_primitives()
    hydrate_primitives_from_disk(tmp_path)
    yield
    clear_primitives()


def _tctx(tool_name: str, args: dict[str, Any]) -> ToolContext[Any]:
    raw = json.dumps(args)
    return ToolContext(
        context={},
        tool_name=tool_name,
        tool_call_id=f"call-{tool_name}-1",
        tool_arguments=raw,
    )


# ---------------------------------------------------------------------------
# 1. WAF Evasion Mutations
# ---------------------------------------------------------------------------


def test_evasion_path_traversal_variants():
    base = "../../etc/passwd"
    variants = generate_variants(base, vulnerability_type="path_traversal")
    assert len(variants) >= 4
    payloads = [v["payload"] for v in variants]
    # Semicolon matrix path traversal (Tomcat/Spring)
    assert any("..;/" in p for p in payloads)
    # Double URL encoding
    assert any("%252e%252e%252f" in p.lower() for p in payloads)
    # Mixed single URL encoding
    assert any("%2e%2e/" in p.lower() for p in payloads)
    # URL encoded slashes
    assert any("..%252f" in p.lower() for p in payloads)


def test_evasion_ssrf_variants():
    base = "http://127.0.0.1:8080/admin"
    variants = generate_variants(base, vulnerability_type="ssrf")
    assert len(variants) >= 5
    payloads = [v["payload"] for v in variants]
    # 0.0.0.0 loopback bypass
    assert any("0.0.0.0" in p for p in payloads)
    # Short decimal IP 127.1
    assert any("127.1" in p for p in payloads)
    # IPv6 localhost [::1]
    assert any("[::1]" in p for p in payloads)
    # Userinfo parser differential
    assert any("@127.0.0.1" in p for p in payloads)
    # Decimal or hex representations
    assert any("2130706433" in p or "0x7f" in p.lower() for p in payloads)


def test_evasion_ssti_variants():
    base = "{{''.__class__}}"
    variants = generate_variants(base, vulnerability_type="ssti")
    assert len(variants) >= 4
    payloads = [v["payload"] for v in variants]
    # Alternate syntax forms
    assert any("${" in p for p in payloads)
    assert any("<%=" in p for p in payloads)
    # Jinja2 attribute and filter bracket variants
    assert any("['__class__']" in p for p in payloads)
    assert any("|attr('__class__')" in p for p in payloads)
    assert any("'__'+'class__'" in p for p in payloads)


def test_evasion_nosql_variants():
    base = "admin"
    variants = generate_variants(base, vulnerability_type="nosql")
    assert len(variants) >= 4
    payloads = [v["payload"] for v in variants]
    # MongoDB operator objects
    assert any('"$ne"' in p for p in payloads)
    assert any('"$gt"' in p for p in payloads)
    # PHP/Express bracket syntax
    assert any("[$ne]=admin" in p for p in payloads)
    # JS expression tautology
    assert any("$where" in p for p in payloads)


# ---------------------------------------------------------------------------
# 2. Runtime Anomaly Detection Buffer Expansion
# ---------------------------------------------------------------------------


def test_detect_runtime_anomalies_buffer_expansion():
    # Construct a 35 KB body with 30,000 bytes of padding followed by an error
    padding = "A" * 30000
    db_error_body = padding + "psycopg2.errors.SyntaxError: syntax error at or near 'SELECT'"

    anom = detect_runtime_anomalies(status_code=500, headers={}, body=db_error_body)
    assert anom is not None
    assert len(anom["database_syntax_errors"]) >= 1
    assert anom["database_syntax_errors"][0]["engine"] == "PostgreSQL"
    assert "psycopg2.errors." in anom["database_syntax_errors"][0]["snippet"]

    # Construct a 35 KB body with padding followed by Java Spring stack trace
    spring_body = (
        padding
        + "Whitelabel Error Page\norg.springframework.web.util.NestedServletException: failed"
    )
    st_anom = detect_runtime_anomalies(status_code=500, headers={}, body=spring_body)
    assert st_anom is not None
    assert len(st_anom["stack_traces"]) >= 1
    assert st_anom["stack_traces"][0]["framework"] == "Java/Spring"


# ---------------------------------------------------------------------------
# 3. Primitive Attack Chaining Targets Value vs Source Surface
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_attack_chain_synthesis_targets_value_not_source_surface():
    # 1. BFLA primitive where value is the route and source is the discovery request
    args_bfla = {
        "primitive_type": "bfla_endpoint",
        "value": "/api/v1/admin/billing/export",
        "source_surface": "GET /api/v1/users/me",
        "description": "Administrative export route discovered in documentation",
    }
    raw_bfla = await record_primitive.on_invoke_tool(
        _tctx("record_primitive", args_bfla), json.dumps(args_bfla)
    )
    bfla_res = json.loads(raw_bfla)
    assert bfla_res["success"] is True

    # 2. Add compromised credential
    args_cred = {
        "primitive_type": "compromised_credential",
        "value": "user_low_priv:Password123!",
        "source_surface": "POST /api/login",
        "description": "Standard tenant credential",
    }
    await record_primitive.on_invoke_tool(
        _tctx("record_primitive", args_cred), json.dumps(args_cred)
    )

    # 3. Shadow API primitive where value is route and source_surface is JS bundle
    args_shadow = {
        "primitive_type": "shadow_api_endpoint",
        "value": "/api/v1/internal/users/bulk-delete",
        "source_surface": "GET /static/chunks/app-main.js",
        "description": "Discovered legacy internal route in minified JS bundle",
    }
    await record_primitive.on_invoke_tool(
        _tctx("record_primitive", args_shadow), json.dumps(args_shadow)
    )

    # 4. Race condition primitive
    args_race = {
        "primitive_type": "race_condition",
        "value": "/api/checkout/apply-promo",
        "source_surface": "POST /api/checkout",
        "description": "Promo redemption endpoint vulnerable to concurrent requests",
    }
    await record_primitive.on_invoke_tool(
        _tctx("record_primitive", args_race), json.dumps(args_race)
    )

    # Synthesize chains
    synth_raw = await synthesize_attack_chains.on_invoke_tool(
        _tctx("synthesize_attack_chains", {}), "{}"
    )
    synth = json.loads(synth_raw)
    assert synth["success"] is True

    # Verify BFLA chain targets '/api/v1/admin/billing/export'
    bfla_chain = next(
        c for c in synth["chains"] if c["chain_type"] == "bfla_to_privilege_escalation"
    )
    assert "/api/v1/admin/billing/export" in " ".join(bfla_chain["execution_steps"])

    # Verify Shadow API chain targets '/api/v1/internal/users/bulk-delete', NOT 'app-main.js'
    shadow_chain = next(
        c for c in synth["chains"] if c["chain_type"] == "shadow_api_regression_exploitation"
    )
    assert "/api/v1/internal/users/bulk-delete" in shadow_chain["title"]
    assert "/api/v1/internal/users/bulk-delete" in " ".join(shadow_chain["execution_steps"])
    assert "app-main.js" not in shadow_chain["title"]

    # Verify Race condition chain targets '/api/checkout/apply-promo'
    race_chain = next(
        c for c in synth["chains"]
        if c["chain_type"] == "race_condition_concurrency_attack"
    )
    assert "/api/checkout/apply-promo" in race_chain["title"]
    assert "/api/checkout/apply-promo" in " ".join(race_chain["execution_steps"])


# ---------------------------------------------------------------------------
# 4. Fuzz Parameter Suite (SSRF, Redirect, and NoSQL Object Injections)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_fuzz_parameter_ssrf_and_redirect_anomalies():
    mock_client = MagicMock()
    mock_orig = MagicMock()
    mock_orig.request.raw = (
        b"GET /fetch?url=https://example.com HTTP/1.1\r\n"
        b"Host: target.com\r\n\r\n"
    )
    mock_orig.request.host = "target.com"
    mock_orig.request.is_tls = True
    mock_orig.response.raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"

    async def _mock_replay(*_args: Any, **kwargs: Any) -> dict[str, Any]:
        raw: bytes = kwargs.get("raw") or (_args[1] if len(_args) > 1 else b"")
        raw_str = raw.decode("utf-8", errors="replace")
        if "169.254.169.254" in raw_str:
            resp_body = b"ami-id: ami-0123456789abcdef0\ninstance-type: t3.medium"
            return {
                "status": "DONE",
                "session_id": "sess-ssrf",
                "request_id": "req-ssrf-hit",
                "response_raw": b"HTTP/1.1 200 OK\r\nContent-Length: 55\r\n\r\n" + resp_body,
            }
        if "metis-oast-canary.example.com" in raw_str:
            return {
                "status": "DONE",
                "session_id": "sess-redir",
                "request_id": "req-redir-hit",
                "response_raw": (
                    b"HTTP/1.1 302 Found\r\n"
                    b"Location: https://metis-oast-canary.example.com\r\n"
                    b"Content-Length: 0\r\n\r\n"
                ),
            }
        return {
            "status": "DONE",
            "session_id": "sess-default",
            "request_id": "req-default",
            "response_raw": b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
        }

    with (
        patch("metis.tools.proxy.tools._ctx_client", return_value=mock_client),
        patch("metis.tools.proxy.caido_api.get_request_with_client", return_value=mock_orig),
        patch("metis.tools.proxy.caido_api.replay_send_raw", side_effect=_mock_replay),
    ):
        # 1. SSRF Fuzzing
        args_ssrf = {
            "request_id": "req-1",
            "parameter_name": "url",
            "parameter_location": "query",
            "vulnerability_classes": ["ssrf"],
        }
        res_raw = await fuzz_parameter.on_invoke_tool(
            _tctx("fuzz_parameter", args_ssrf), json.dumps(args_ssrf)
        )
        res = json.loads(res_raw)
        assert res["success"] is True
        anomalies = res["anomalies_detected"]
        assert len(anomalies) >= 1
        ssrf_anom = next(a for a in anomalies if a["vulnerability_class"] == "ssrf")
        assert ssrf_anom["confidence"] in ("high", "critical")
        assert "metadata" in ssrf_anom["indicator"].lower()

        # 2. Open Redirect Fuzzing
        args_redir = {
            "request_id": "req-1",
            "parameter_name": "url",
            "parameter_location": "query",
            "vulnerability_classes": ["open_redirect"],
        }
        res_raw_redir = await fuzz_parameter.on_invoke_tool(
            _tctx("fuzz_parameter", args_redir), json.dumps(args_redir)
        )
        res_redir = json.loads(res_raw_redir)
        assert res_redir["success"] is True
        redir_anom = next(
            a
            for a in res_redir["anomalies_detected"]
            if a["vulnerability_class"] == "open_redirect"
        )
        assert redir_anom["confidence"] == "high"
        assert "Open redirect confirmed" in redir_anom["indicator"]


@pytest.mark.asyncio
async def test_fuzz_parameter_nosql_json_object_injection():
    mock_client = MagicMock()
    mock_orig = MagicMock()
    # Baseline JSON request with 401 Unauthorized
    mock_orig.request.raw = (
        b"POST /api/login HTTP/1.1\r\n"
        b"Host: target.com\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 30\r\n\r\n"
        b'{"user": "guest", "pass": "x"}'
    )
    mock_orig.request.host = "target.com"
    mock_orig.request.is_tls = True
    mock_orig.response.raw = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\n\r\nUnauthorized"

    recorded_bodies: list[str] = []

    async def _mock_replay(*_args: Any, **kwargs: Any) -> dict[str, Any]:
        raw: bytes = kwargs.get("raw") or (_args[1] if len(_args) > 1 else b"")
        raw_str = raw.decode("utf-8", errors="replace")
        body = raw_str.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in raw_str else ""
        recorded_bodies.append(body)

        if '{"$ne":' in body or '"$ne"' in body:
            # Operator injection succeeded in bypassing auth
            return {
                "status": "DONE",
                "session_id": "sess-nosql",
                "request_id": "req-nosql-hit",
                "response_raw": (
                    b"HTTP/1.1 200 OK\r\nContent-Length: 84\r\n\r\n"
                    b'{"status": "authenticated", "token": "jwt_admin_token_xyz_987654321", '
                    b'"role": "admin"}'
                ),
            }
        return {
            "status": "DONE",
            "session_id": "sess-default",
            "request_id": "req-default",
            "response_raw": b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\n\r\nUnauthorized",
        }

    with (
        patch("metis.tools.proxy.tools._ctx_client", return_value=mock_client),
        patch("metis.tools.proxy.caido_api.get_request_with_client", return_value=mock_orig),
        patch("metis.tools.proxy.caido_api.replay_send_raw", side_effect=_mock_replay),
    ):
        args_nosql = {
            "request_id": "req-login",
            "parameter_name": "user",
            "parameter_location": "json",
            "vulnerability_classes": ["nosql"],
        }
        res_raw = await fuzz_parameter.on_invoke_tool(
            _tctx("fuzz_parameter", args_nosql), json.dumps(args_nosql)
        )
        res = json.loads(res_raw)
        assert res["success"] is True

        # Verify JSON object injection: body contains actual JSON object, not escaped string
        ne_bodies = [b for b in recorded_bodies if "$ne" in b]
        assert len(ne_bodies) >= 1
        parsed_body = json.loads(ne_bodies[0])
        # Crucial check: user is a dict {"$ne": ...}, NOT a string '{"$ne": ...}'
        assert isinstance(parsed_body["user"], dict)

        # Verify NoSQL anomaly was detected
        anomalies = res["anomalies_detected"]
        assert len(anomalies) >= 1
        nosql_anom = next(a for a in anomalies if a["vulnerability_class"] == "nosql")
        assert nosql_anom["confidence"] in ("high", "medium")
        assert "Operator injection" in nosql_anom["indicator"]
