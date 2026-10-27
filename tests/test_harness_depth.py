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
    audit_access_matrix,
    clear_principals,
)
from metis.tools.proxy.caido_api import (
    compute_response_diff,
    detect_runtime_anomalies,
)
from metis.tools.proxy.tools import (
    audit_graphql_surface,
    audit_ssrf_boundary,
    discover_api_surface,
    fuzz_parameter,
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
# 2. Automated Parameter Fuzzer (fuzz_parameter) Tests
# ---------------------------------------------------------------------------


@dataclass
class _MockReq:
    raw: bytes
    is_tls: bool = False


@dataclass
class _MockResp:
    raw: bytes
    roundtrip_time: float = 45.0


@dataclass
class _MockHistoryItem:
    request: _MockReq
    response: _MockResp


def _make_mock_caido_client(probe_responses: dict[str, bytes] | None = None) -> Any:
    client = MagicMock()
    responses = probe_responses or {}

    base_raw = b"GET /api/search?q=test HTTP/1.1\r\nHost: example.com\r\n\r\n"
    base_resp = b'HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{"results": []}'

    async def _mock_get(_rid: str, *_args: Any, **_kwargs: Any) -> Any:
        return _MockHistoryItem(
            request=_MockReq(raw=base_raw),
            response=_MockResp(raw=base_resp, roundtrip_time=35.0),
        )

    client.request.get = AsyncMock(side_effect=_mock_get)

    async def _mock_replay_send(_session_id: Any, _opts: Any) -> Any:
        entry = MagicMock()
        entry.request.id = "rep_req_99"
        return MagicMock(entry=entry)

    client.replay.sessions.create = AsyncMock(return_value=MagicMock(id="sess_1"))
    client.replay.send = AsyncMock(side_effect=_mock_replay_send)

    async def _mock_replay_send_raw(_c: Any, *, raw: bytes, connection: Any) -> dict[str, Any]:
        _ = connection
        raw_str = raw.decode("utf-8", errors="replace")
        unquoted_str = urllib.parse.unquote_plus(raw_str)
        matched_resp = base_resp
        for p, resp in responses.items():
            if p in raw_str or p in unquoted_str:
                matched_resp = resp
                break

        return {
            "status": "DONE",
            "session_id": "sess_1",
            "request_id": "rep_req_99",
            "elapsed_ms": 40,
            "response_raw": matched_resp,
        }

    return client, _mock_replay_send_raw


@pytest.mark.asyncio
async def test_fuzz_parameter_detects_sqli_and_ssti(monkeypatch: pytest.MonkeyPatch) -> None:
    probe_resps = {
        "'": b"HTTP/1.1 500 Error\r\n\r\npsycopg2.errors.SyntaxError: syntax error at or near '",
        "{{77*88}}": b"HTTP/1.1 200 OK\r\n\r\nHello 6776 user!",
    }
    client, mock_send_raw = _make_mock_caido_client(probe_resps)
    monkeypatch.setattr("metis.tools.proxy.caido_api.replay_send_raw", mock_send_raw)

    ctx = MagicMock()
    ctx.context = {"caido_client": client}

    raw_json = await fuzz_parameter.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "request_id": "req_123",
                "parameter_name": "q",
                "parameter_location": "query",
                "vulnerability_classes": ["sqli", "ssti"],
            }
        ),
    )
    res = json.loads(raw_json)
    assert res["success"] is True
    anomalies = res["anomalies_detected"]
    assert len(anomalies) >= 2

    vuln_classes = {a["vulnerability_class"] for a in anomalies}
    assert "sqli" in vuln_classes
    assert "ssti" in vuln_classes

    ssti_anom = next(a for a in anomalies if a["vulnerability_class"] == "ssti")
    assert "6776" in ssti_anom["indicator"]


@pytest.mark.asyncio
async def test_fuzz_parameter_detects_rce_and_lfi(monkeypatch: pytest.MonkeyPatch) -> None:
    probe_resps = {
        ";echo metis_probe_8472;": b"HTTP/1.1 200 OK\r\n\r\nOutput: metis_probe_8472 executed",
        "/etc/passwd": b"HTTP/1.1 200 OK\r\n\r\nroot:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:",
    }
    client, mock_send_raw = _make_mock_caido_client(probe_resps)
    monkeypatch.setattr("metis.tools.proxy.caido_api.replay_send_raw", mock_send_raw)

    ctx = MagicMock()
    ctx.context = {"caido_client": client}

    raw_json = await fuzz_parameter.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "request_id": "req_123",
                "parameter_name": "target",
                "parameter_location": "query",
                "vulnerability_classes": ["cmd_injection", "lfi"],
            }
        ),
    )
    res = json.loads(raw_json)
    assert res["success"] is True
    anomalies = res["anomalies_detected"]
    assert len(anomalies) >= 2

    rce_anom = next(a for a in anomalies if a["vulnerability_class"] == "rce")
    assert rce_anom["confidence"] == "critical"

    lfi_anom = next(a for a in anomalies if a["vulnerability_class"] == "path_traversal_lfi_rfi")
    assert lfi_anom["confidence"] == "critical"
    assert "/etc/passwd" in lfi_anom["indicator"]


# ---------------------------------------------------------------------------
# 3. Multi-Principal Matrix Access Auditing (audit_access_matrix) Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_audit_access_matrix_detects_bola_and_enforced(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clear_principals()
    add_principal(
        name="user_b",
        role="member",
        auth_headers={"Authorization": "Bearer token_b"},
        owned_canaries=["CANARY_SECRET_DATA_B"],
    )
    add_principal(
        name="user_a",
        role="member",
        auth_headers={"Authorization": "Bearer token_a"},
        owned_canaries=["CANARY_SECRET_DATA_A"],
    )

    req1_raw = b"GET /api/v1/tenant/export HTTP/1.1\r\nHost: example.com\r\n\r\n"
    req2_raw = b"GET /api/v1/admin/settings HTTP/1.1\r\nHost: example.com\r\n\r\n"

    client = MagicMock()

    async def _mock_get_req(_c: Any, rid: str, part: str = "request") -> Any:
        _ = part
        raw = req1_raw if rid == "req_bola" else req2_raw
        return _MockHistoryItem(request=_MockReq(raw=raw), response=_MockResp(raw=b""))

    monkeypatch.setattr("metis.tools.proxy.caido_api.get_request_with_client", _mock_get_req)

    async def _mock_replay(_c: Any, *, raw: bytes, connection: Any) -> dict[str, Any]:
        _ = connection
        raw_str = raw.decode("utf-8", errors="replace")
        if "export" in raw_str:
            if "Bearer token_b" in raw_str or "Bearer token_a" in raw_str:
                resp = b'HTTP/1.1 200 OK\r\n\r\n{"export": "CANARY_SECRET_DATA_B"}'
            else:
                resp = b'HTTP/1.1 401 Unauthorized\r\n\r\n{"error": "login_required"}'
        elif "Bearer token_b" in raw_str:
            resp = b'HTTP/1.1 200 OK\r\n\r\n{"settings": "ok"}'
        elif "Bearer token_a" in raw_str:
            resp = b'HTTP/1.1 403 Forbidden\r\n\r\n{"error": "access_denied"}'
        else:
            resp = b'HTTP/1.1 401 Unauthorized\r\n\r\n{"error": "login_required"}'

        return {
            "status": "DONE",
            "session_id": "sess_1",
            "request_id": f"rep_{len(raw)}",
            "elapsed_ms": 25,
            "response_raw": resp,
        }

    monkeypatch.setattr("metis.tools.proxy.caido_api.replay_send_raw", _mock_replay)

    ctx = MagicMock()
    ctx.context = {"caido_client": client}

    raw_json = await audit_access_matrix.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "request_ids": ["req_bola", "req_enforced"],
                "owner_principal": "user_b",
                "attacker_principal": "user_a",
                "include_unauth": True,
            }
        ),
    )
    res = json.loads(raw_json)
    assert res["success"] is True
    assert res["total_audited"] == 2
    assert len(res["vulnerable_endpoints"]) == 1
    assert res["vulnerable_endpoints"][0]["request_id"] == "req_bola"
    assert "CANARY_SECRET_DATA_B" in res["vulnerable_endpoints"][0]["leaked_canaries"]

    assert len(res["enforced_endpoints"]) == 1
    assert res["enforced_endpoints"][0]["request_id"] == "req_enforced"
    assert "1 vulnerable" in res["summary"]


@pytest.mark.asyncio
async def test_audit_access_matrix_classifies_silent_enforcement_and_public(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clear_principals()
    add_principal(
        name="owner",
        role="member",
        auth_headers={"Authorization": "Bearer token_owner"},
        owned_canaries=["SECRET_OWNER_DATA"],
    )
    add_principal(
        name="attacker",
        role="member",
        auth_headers={"Authorization": "Bearer token_attacker"},
        owned_canaries=["SECRET_ATTACKER_DATA"],
    )

    client = MagicMock()

    async def _mock_get_req(_c: Any, rid: str, part: str = "request") -> Any:
        _ = part
        raw = f"GET /api/{rid} HTTP/1.1\r\nHost: example.com\r\n\r\n".encode()
        return _MockHistoryItem(request=_MockReq(raw=raw), response=_MockResp(raw=b""))

    monkeypatch.setattr("metis.tools.proxy.caido_api.get_request_with_client", _mock_get_req)

    async def _mock_replay(_c: Any, *, raw: bytes, connection: Any) -> dict[str, Any]:
        _ = connection
        raw_str = raw.decode("utf-8", errors="replace")
        if "req_public" in raw_str:
            resp = b'HTTP/1.1 200 OK\r\n\r\n{"public_info": "hello"}'
        elif "req_silent" in raw_str:
            if "Bearer token_owner" in raw_str:
                resp = b'HTTP/1.1 200 OK\r\n\r\n{"items": ["item1", "item2"]}'
            else:
                resp = b'HTTP/1.1 200 OK\r\n\r\n{"items": []}'
        elif "Bearer token_owner" in raw_str:  # req_no_leak
            resp = b'HTTP/1.1 200 OK\r\n\r\n{"data": "SECRET_OWNER_DATA"}'
        else:
            resp = b'HTTP/1.1 200 OK\r\n\r\n{"data": "different_record_no_canary"}'

        return {
            "status": "DONE",
            "session_id": "sess_1",
            "request_id": f"rep_{len(raw)}",
            "elapsed_ms": 15,
            "response_raw": resp,
        }

    monkeypatch.setattr("metis.tools.proxy.caido_api.replay_send_raw", _mock_replay)

    ctx = MagicMock()
    ctx.context = {"caido_client": client}

    raw_json = await audit_access_matrix.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "request_ids": ["req_public", "req_silent", "req_no_leak"],
                "owner_principal": "owner",
                "attacker_principal": "attacker",
                "include_unauth": True,
            }
        ),
    )
    res = json.loads(raw_json)
    assert res["success"] is True
    assert res["total_audited"] == 3
    assert len(res["vulnerable_endpoints"]) == 0
    assert len(res["public_endpoints"]) == 1
    assert res["public_endpoints"][0]["request_id"] == "req_public"
    assert len(res["enforced_endpoints"]) == 2
    enforced_ids = {e["request_id"] for e in res["enforced_endpoints"]}
    assert enforced_ids == {"req_silent", "req_no_leak"}
    assert len(res["inconclusive_endpoints"]) == 0


@pytest.mark.asyncio
async def test_audit_access_matrix_isolates_transport_error_and_completes_batch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clear_principals()
    add_principal(
        name="user_b",
        role="member",
        auth_headers={"Authorization": "Bearer token_b"},
        owned_canaries=["VICTIM_CANARY_123"],
    )
    add_principal(
        name="user_a",
        role="member",
        auth_headers={"Authorization": "Bearer token_a"},
        owned_canaries=["ATTACKER_CANARY_999"],
    )

    req_ok_raw = b"GET /api/v1/profile HTTP/1.1\r\nHost: example.com\r\n\r\n"
    req_bad_raw = b"GET /api/v1/unroutable HTTP/1.1\r\nHost: deadhost.local\r\n\r\n"

    client = MagicMock()

    async def _mock_get_req(_c: Any, rid: str, part: str = "request") -> Any:
        _ = part
        raw = req_bad_raw if rid == "34290_broken" else req_ok_raw
        return _MockHistoryItem(request=_MockReq(raw=raw), response=_MockResp(raw=b""))

    monkeypatch.setattr("metis.tools.proxy.caido_api.get_request_with_client", _mock_get_req)

    async def _mock_replay(_c: Any, *, raw: bytes, connection: Any) -> dict[str, Any]:
        _ = connection
        raw_str = raw.decode("utf-8", errors="replace")
        if "deadhost.local" in raw_str:
            raise ConnectionResetError("[Errno 10054] Connection reset by peer")
        if "Authorization" not in raw_str:
            resp = b'HTTP/1.1 401 Unauthorized\r\n\r\n{"error": "auth_required"}'
        else:
            resp = b'HTTP/1.1 200 OK\r\n\r\n{"data": "VICTIM_CANARY_123"}'
        return {
            "status": "DONE",
            "session_id": "sess_ok",
            "request_id": "rep_ok",
            "elapsed_ms": 10,
            "response_raw": resp,
        }

    monkeypatch.setattr("metis.tools.proxy.caido_api.replay_send_raw", _mock_replay)

    ctx = MagicMock()
    ctx.context = {"caido_client": client}

    raw_json = await audit_access_matrix.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "request_ids": ["34290_broken", "34227_valid"],
                "owner_principal": "user_b",
                "attacker_principal": "user_a",
                "include_unauth": True,
            }
        ),
    )
    res = json.loads(raw_json)
    assert res["success"] is True
    assert res["total_audited"] == 2
    assert len(res["failed_endpoints"]) == 1
    assert res["failed_endpoints"][0]["request_id"] == "34290_broken"
    assert res["failed_endpoints"][0]["verdict"] == "transport_error"

    assert len(res["vulnerable_endpoints"]) == 1
    assert res["vulnerable_endpoints"][0]["request_id"] == "34227_valid"
    assert "1 failed with transport/network errors" in res["summary"]


# ---------------------------------------------------------------------------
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


@pytest.mark.asyncio
async def test_audit_graphql_surface_introspection_unbound_and_aliases(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = MagicMock()

    async def _mock_replay(_c: Any, raw: bytes, connection: Any) -> dict[str, Any]:
        _ = connection
        raw_str = raw.decode("utf-8", errors="replace")
        if "__schema_leak_probe" in raw_str:
            resp_body = json.dumps(
                {
                    "errors": [
                        {
                            "message": (
                                'Cannot query field "__schema_leak_probe_metis" on type "Query". '
                                'Did you mean "__schema"?'
                            )
                        }
                    ]
                }
            )
        elif "__schema" in raw_str:
            resp_body = json.dumps(
                {
                    "data": {
                        "__schema": {
                            "queryType": {"name": "Query"},
                            "mutationType": {"name": "Mutation"},
                            "types": [
                                {"name": "User", "kind": "OBJECT"},
                                {"name": "Site", "kind": "OBJECT"},
                            ],
                        }
                    }
                }
            )
        elif "me {" in raw_str:
            resp_body = json.dumps(
                {
                    "data": {
                        "me": {
                            "id": "usr_999",
                            "email": "victim@example.com",
                            "role": "admin",
                        }
                    }
                }
            )
        elif "users {" in raw_str:
            resp_body = json.dumps({"errors": [{"message": "SITE_FORBIDDEN"}]})
        elif "TestAliasMultiplex" in raw_str:
            resp_body = json.dumps(
                {
                    "data": {
                        "a1": "Query",
                        "a2": "Query",
                        "a3": "Query",
                        "a4": "Query",
                        "a5": "Query",
                        "a6": "Query",
                        "a7": "Query",
                        "a8": "Query",
                        "a9": "Query",
                        "a10": "Query",
                    }
                }
            )
        elif "Batch1" in raw_str:
            resp_body = json.dumps(
                [{"data": {"__typename": "Query"}}, {"data": {"__typename": "Query"}}]
            )
        else:
            resp_body = json.dumps({"errors": [{"message": "unknown field"}]})

        raw_resp = (
            f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{resp_body}".encode()
        )
        return {"request_id": "gql_req_1", "session_id": "sess_1", "response_raw": raw_resp}

    monkeypatch.setattr("metis.tools.proxy.caido_api.replay_send_raw", _mock_replay)

    ctx = MagicMock()
    ctx.context = {"caido_client": client}

    res_json = await audit_graphql_surface.on_invoke_tool(
        ctx,
        json.dumps({"endpoint_url": "https://app.example.com/graphql"}),
    )
    res = json.loads(res_json)

    assert res["success"] is True
    assert res["introspection_enabled"] is True
    assert res["total_schema_types"] == 2
    assert res["field_suggestions_enabled"] is True
    assert res["alias_multiplexing_supported"] is True
    assert res["array_batching_supported"] is True
    assert any(
        r["field"] == "me" and r["status"] == "data_returned"
        for r in res["accessible_unbound_roots"]
    )
    assert any(g["field"] == "users" for g in res["gated_root_fields_detected"])
    assert any(f["severity"] == "high" for f in res["findings_indicators"])


@pytest.mark.asyncio
async def test_audit_ssrf_boundary_direct_and_redirect_following(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = MagicMock()

    base_raw = (
        b"POST /api/v1/webhooks HTTP/1.1\r\n"
        b"Host: target.com\r\n"
        b"Content-Type: application/json\r\n\r\n"
        b'{"webhook_url": "https://example.com/callback"}'
    )
    base_resp = b"HTTP/1.1 200 OK\r\n\r\nOK"

    async def _mock_get(_c: Any, _rid: str, part: str = "request") -> Any:
        _ = part
        return _MockHistoryItem(
            request=_MockReq(raw=base_raw), response=_MockResp(raw=base_resp)
        )

    monkeypatch.setattr("metis.tools.proxy.caido_api.get_request_with_client", _mock_get)

    async def _mock_replay(_c: Any, raw: bytes, connection: Any) -> dict[str, Any]:
        _ = connection
        raw_str = raw.decode("utf-8", errors="replace")
        if "127.0.0.1/" in raw_str:
            raw_resp = b"HTTP/1.1 400 Bad Request\r\n\r\nInvalid private IP address"
        elif "2130706433/" in raw_str:
            raw_resp = b"HTTP/1.1 200 OK\r\n\r\nWebhook created successfully"
        else:
            raw_resp = b"HTTP/1.1 200 OK\r\n\r\nOK"
        return {"request_id": "ssrf_rep_1", "session_id": "sess_1", "response_raw": raw_resp}

    monkeypatch.setattr("metis.tools.proxy.caido_api.replay_send_raw", _mock_replay)

    async def _mock_probe_oob(
        _direct: Any, _redir: Any, _replay_fn: Any
    ) -> tuple[bool, bool, str | None]:
        return True, True, "python-requests/2.31.0"

    monkeypatch.setattr("metis.tools.proxy.tools._probe_oob_callbacks", _mock_probe_oob)

    ctx = MagicMock()
    ctx.context = {"caido_client": client}

    res_json = await audit_ssrf_boundary.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "request_id": "req_hook",
                "url_parameter_name": "webhook_url",
                "parameter_location": "json",
            }
        ),
    )
    res = json.loads(res_json)

    assert res["success"] is True
    assert res["direct_callback_received"] is True
    assert res["redirect_followed"] is True
    assert res["filter_bypass_detected"] is True
    assert res["client_user_agent"] == "python-requests/2.31.0"
    assert any(f["severity"] == "critical" for f in res["findings_indicators"])
