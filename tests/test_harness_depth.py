"""Tests for high-impact vulnerability harness tools, error oracles, and access matrix."""

from __future__ import annotations

import json
import urllib.parse
from dataclasses import dataclass
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from metis.tools.principals.tools import (
    add_principal,
    clear_principals,
)
from metis.tools.proxy.caido_api import (
    compute_response_diff,
    detect_runtime_anomalies,
)
from metis.tools.proxy.tools import (
    discover_api_surface,
)
from metis.tools.validators.tools import (
    verify_boolean_differential,
    verify_canary_or_math,
)


# ---------------------------------------------------------------------------
# 1. Runtime Diagnostic & Error Pattern Oracle Tests
# ---------------------------------------------------------------------------


def test_detect_runtime_anomalies_postgres_syntax_error() -> None:
    body = (
        '{"error": "psycopg2.errors.SyntaxError: syntax error at or near \\"\'\\" '
        'LINE 1: SELECT * FROM users WHERE id = \'\'"}'
    )
    result = detect_runtime_anomalies(
        status_code=500,
        headers={"content-type": "application/json"},
        body=body,
    )
    assert result is not None
    assert len(result["database_syntax_errors"]) >= 1
    assert result["database_syntax_errors"][0]["engine"] == "PostgreSQL"
    assert "psycopg2.errors" in result["database_syntax_errors"][0]["snippet"].lower()


def test_detect_runtime_anomalies_mysql_and_sqlite() -> None:
    body_mysql = "<b>Warning</b>: mysqli_query(): You have an error in your SQL syntax near '1=1'"
    res_mysql = detect_runtime_anomalies(status_code=200, headers={}, body=body_mysql)
    assert res_mysql is not None
    assert any(e["engine"] == "MySQL/MariaDB" for e in res_mysql["database_syntax_errors"])

    body_sqlite = "sqlite3.OperationalError: unrecognized token: \"'\" near 'foo': syntax error"
    res_sqlite = detect_runtime_anomalies(status_code=500, headers={}, body=body_sqlite)
    assert res_sqlite is not None
    assert any(e["engine"] == "SQLite" for e in res_sqlite["database_syntax_errors"])


def test_detect_runtime_anomalies_mssql_and_oracle() -> None:
    body_mssql = "Unclosed quotation mark before the character string 'admin'."
    res_mssql = detect_runtime_anomalies(status_code=500, headers={}, body=body_mssql)
    assert res_mssql is not None
    assert any(e["engine"] == "Microsoft SQL Server" for e in res_mssql["database_syntax_errors"])

    body_ora = "ORA-00933: SQL command not properly ended at line 1"
    res_ora = detect_runtime_anomalies(status_code=500, headers={}, body=body_ora)
    assert res_ora is not None
    assert any(e["engine"] == "Oracle" for e in res_ora["database_syntax_errors"])


def test_detect_runtime_anomalies_stack_traces_and_paths() -> None:
    body_django = (
        'Traceback (most recent call last):\n'
        '  File "/var/www/app/views.py", line 42, in get_user\n'
        "django.core.exceptions.FieldError: Unknown field"
    )
    res_django = detect_runtime_anomalies(status_code=500, headers={}, body=body_django)
    assert res_django is not None
    assert any(s["framework"] == "Python/Django" for s in res_django["stack_traces"])
    assert any("/var/www/app/views.py" in p for p in res_django["internal_path_leaks"])

    body_spring = (
        '<div class="whitelabel-error">Whitelabel Error Page</div>\n'
        "org.springframework.web.util.NestedServletException: Handler dispatch failed"
    )
    res_spring = detect_runtime_anomalies(status_code=500, headers={}, body=body_spring)
    assert res_spring is not None
    assert any(s["framework"] == "Java/Spring" for s in res_spring["stack_traces"])


def test_detect_runtime_anomalies_benign_returns_none() -> None:
    body = '{"status": "ok", "items": [{"id": 1, "name": "widget"}]}'
    result = detect_runtime_anomalies(status_code=200, headers={}, body=body)
    assert result is None


def test_compute_response_diff_includes_runtime_anomalies() -> None:
    base = {"status_code": 200, "headers": {}, "body": '{"count": 0}'}
    replay = {
        "status_code": 500,
        "headers": {},
        "body": "MongoError: BSONTypeError: can't convert from BSON type in /app/db.js",
    }
    diff = compute_response_diff(base, replay, {})
    assert "runtime_anomalies" in diff
    assert len(diff["runtime_anomalies"]["database_syntax_errors"]) >= 1
    assert diff["runtime_anomalies"]["database_syntax_errors"][0]["engine"] == "MongoDB / NoSQL"


# ---------------------------------------------------------------------------

@dataclass
class _MockReq:
    raw: bytes
    is_tls: bool = False


@dataclass
class _MockResp:
    raw: bytes
    roundtrip_time: float = 25.0


@dataclass
class _MockHistoryItem:
    request: _MockReq
    response: _MockResp

# 4. Caido Request ID Resolution in Deterministic Validators
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_verify_boolean_differential_with_request_ids(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = MagicMock()

    async def _mock_get(_c: Any, rid: str, part: str = "response") -> Any:
        _ = part
        if rid in {"base_1", "true_1"}:
            body = b'HTTP/1.1 200 OK\r\n\r\n{"count": 5, "items": ["a","b","c"]}'
        else:
            body = b'HTTP/1.1 200 OK\r\n\r\n{"id": "error_id", "error": "record_not_found"}'
        return _MockHistoryItem(request=_MockReq(raw=b""), response=_MockResp(raw=body))

    monkeypatch.setattr("metis.tools.proxy.caido_api.get_request_with_client", _mock_get)

    ctx = MagicMock()
    ctx.context = {"caido_client": client}

    res_json = await verify_boolean_differential.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "baseline_request_id": "base_1",
                "true_request_id": "true_1",
                "false_request_id": "false_1",
            }
        ),
    )
    res = json.loads(res_json)
    assert res["success"] is True
    assert res["is_verified"] is True
    assert res["verdict"] == "verified_boolean_differential"


@pytest.mark.asyncio
async def test_verify_canary_or_math_with_request_ids(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = MagicMock()

    async def _mock_get(_c: Any, rid: str, part: str = "response") -> Any:
        _ = part
        if rid == "base_id":
            body = b"HTTP/1.1 200 OK\r\n\r\nBenign query"
        else:
            body = b"HTTP/1.1 200 OK\r\n\r\nResult: 6776 found"
        return _MockHistoryItem(request=_MockReq(raw=b""), response=_MockResp(raw=body))

    monkeypatch.setattr("metis.tools.proxy.caido_api.get_request_with_client", _mock_get)

    ctx = MagicMock()
    ctx.context = {"caido_client": client}

    res_json = await verify_canary_or_math.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "probe_request_id": "probe_id",
                "baseline_request_id": "base_id",
                "operand_a": 77,
                "operand_b": 88,
            }
        ),
    )
    res = json.loads(res_json)
    assert res["success"] is True
    assert res["is_verified"] is True
    assert res["verdict"] == "verified_math_evaluation"


# ---------------------------------------------------------------------------
# 5. Advanced Attack Surface Discovery & Auditing Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_discover_api_surface_extracts_and_categorizes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = MagicMock()

    @dataclass
    class _MockNodeReq:
        id: str
        host: str
        port: int
        path: str
        is_tls: bool
        method: str = "GET"

    @dataclass
    class _MockNode:
        request: _MockNodeReq

    @dataclass
    class _MockEdge:
        node: _MockNode

    @dataclass
    class _MockConn:
        edges: list[_MockEdge]

    edge1 = _MockEdge(
        node=_MockNode(
            request=_MockNodeReq(
                id="req_js_1",
                host="app.example.com",
                port=443,
                path="/static/js/main.chunk.js",
                is_tls=True,
            )
        )
    )
    edge2 = _MockEdge(
        node=_MockNode(
            request=_MockNodeReq(
                id="req_js_2",
                host="app.example.com",
                port=443,
                path="/static/js/admin.chunk.js",
                is_tls=True,
            )
        )
    )

    async def _mock_list_requests(*_args: Any, **_kwargs: Any) -> Any:
        return _MockConn(edges=[edge1, edge2])

    async def _mock_get_request(_c: Any, rid: str, part: str = "response") -> Any:
        _ = part
        if rid == "req_js_1":
            body = (
                b"HTTP/1.1 200 OK\r\n\r\n"
                b"function fetchUsers() { return fetch('/api/v1/users'); }\n"
                b"function deleteUser(id) { return fetch('/api/v1/users/' + id + '/delete'); }\n"
                b"const query = `query GetUsersList { users { id email } }`;\n"
                b"const secret = \"api_key = 'abcdef1234567890abcdef1234567890'\";\n"
                b"const id = new URLSearchParams(window.location.search).get('user_id');"
            )
        else:
            body = (
                b"HTTP/1.1 200 OK\r\n\r\n"
                b"function exportTenant() { return fetch('/api/v1/tenant/export'); }\n"
                b"const mutation = `mutation UpdateUserRole($id: ID!) { updateRole { ok } }`;"
            )
        return _MockHistoryItem(request=_MockReq(raw=b""), response=_MockResp(raw=body))

    monkeypatch.setattr(
        "metis.tools.proxy.caido_api.list_requests_with_client", _mock_list_requests
    )
    monkeypatch.setattr(
        "metis.tools.proxy.caido_api.get_request_with_client", _mock_get_request
    )

    ctx = MagicMock()
    ctx.context = {"caido_client": client}

    res_json = await discover_api_surface.on_invoke_tool(ctx, json.dumps({}))
    res = json.loads(res_json)

    assert res["success"] is True
    assert res["total_js_files_scanned"] == 2
    assert res["total_endpoints_discovered"] >= 2
    assert any("users" in ep.lower() for ep in res["high_impact_endpoints"])
    assert any("export" in ep.lower() for ep in res["export_and_file_candidates"])
    assert "GetUsersList" in res["graphql_operations"]
    assert "UpdateUserRole" in res["graphql_operations"]
    assert "user_id" in res["sensitive_parameters"]
    assert len(res["potential_secrets"]) >= 1


