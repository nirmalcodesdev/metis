"""Tests for Entity Relationship Graph (ERG) and Semantic Mutation tools."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from metis.tools.primitives.tools import clear_primitives, get_primitives_snapshot
from metis.tools.principals.erg import (
    add_entity,
    clear_erg,
    list_principal_entities,
    map_entity_relationship,
    record_principal_entity,
    substitute_omni_zone_ids,
)
from metis.tools.principals.tools import (
    add_principal,
    clear_principals,
    get_principal_record,
    replay_across_principals,
)
from metis.tools.proxy.semantic_mutations import (
    test_http_parameter_pollution,
    test_json_schema_tampering,
    test_mass_assignment,
)


@dataclass
class _MockReq:
    raw: bytes | None
    is_tls: bool = False


@dataclass
class _MockResp:
    raw: bytes | None
    roundtrip_time: float = 25.0


@dataclass
class _MockHistoryItem:
    request: _MockReq
    response: _MockResp


def _make_mock_caido_client(
    base_raw_req: bytes,
    base_raw_resp: bytes,
    probe_responses: dict[str, bytes] | None = None,
) -> Any:
    client = MagicMock()
    responses = probe_responses or {}

    async def _mock_get(_rid: str, *_args: Any, **_kwargs: Any) -> Any:
        return _MockHistoryItem(
            request=_MockReq(raw=base_raw_req),
            response=_MockResp(raw=base_raw_resp, roundtrip_time=25.0),
        )

    client.request.get = AsyncMock(side_effect=_mock_get)

    async def _mock_replay_send_raw(_c: Any, *, raw: bytes, connection: Any) -> dict[str, Any]:
        _ = connection
        raw_str = raw.decode("utf-8", errors="replace")
        matched_resp = base_raw_resp
        for needle, resp in responses.items():
            if needle in raw_str:
                matched_resp = resp
                break

        return {
            "status": "DONE",
            "session_id": "sess_mock",
            "request_id": "rep_req_mock",
            "elapsed_ms": 30,
            "response_raw": matched_resp,
        }

    patch("metis.tools.proxy.caido_api.replay_send_raw", side_effect=_mock_replay_send_raw).start()
    return client


# ---------------------------------------------------------------------------
# ERG Core Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_erg_add_and_list_entities() -> None:
    clear_erg()
    clear_principals()
    ctx = MagicMock()

    res = add_entity("user_b", "invoice", "inv-101", {"amount": 500})
    assert res["success"] is True
    assert res["entity"]["id"] == "inv-101"
    assert res["entity"]["principal"] == "user_b"
    assert res["entity"]["entity_type"] == "invoice"

    add_entity("user_b", "workspace", "ws-202")
    add_entity("user_a", "invoice", "inv-999")

    # List all
    all_raw = await list_principal_entities.on_invoke_tool(ctx, json.dumps({}))
    all_data = json.loads(all_raw)
    assert all_data["total_count"] == 3

    # Filter by principal
    ub_raw = await list_principal_entities.on_invoke_tool(
        ctx, json.dumps({"principal_name": "user_b"})
    )
    ub_data = json.loads(ub_raw)
    assert ub_data["total_count"] == 2
    assert {e["id"] for e in ub_data["entities"]} == {"inv-101", "ws-202"}

    # Filter by entity type
    inv_raw = await list_principal_entities.on_invoke_tool(
        ctx, json.dumps({"entity_type": "invoice"})
    )
    inv_data = json.loads(inv_raw)
    assert inv_data["total_count"] == 2
    assert {e["id"] for e in inv_data["entities"]} == {"inv-101", "inv-999"}


@pytest.mark.asyncio
async def test_erg_canary_auto_registration() -> None:
    clear_erg()
    clear_principals()
    ctx = MagicMock()

    add_principal(
        name="user_b",
        role="user",
        auth_headers={"authorization": "Bearer token_b"},
    )
    prec_before = get_principal_record("user_b")
    assert prec_before is not None
    assert prec_before.get("owned_canaries") == []

    # Record entity via function tool
    rec_raw = await record_principal_entity.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "principal_name": "user_b",
                "entity_type": "project",
                "entity_id": "proj-alpha-77",
            }
        ),
    )
    rec_data = json.loads(rec_raw)
    assert rec_data["success"] is True

    prec_after = get_principal_record("user_b")
    assert prec_after is not None
    assert "proj-alpha-77" in (prec_after.get("owned_canaries") or [])


@pytest.mark.asyncio
async def test_erg_map_entity_relationship() -> None:
    clear_erg()
    ctx = MagicMock()

    add_entity("user_b", "organization", "org-1")
    add_entity("user_b", "project", "proj-1")

    res_raw = await map_entity_relationship.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "parent_type": "organization",
                "parent_id": "org-1",
                "relation": "owns",
                "child_type": "project",
                "child_id": "proj-1",
            }
        ),
    )
    res_data = json.loads(res_raw)
    assert res_data["success"] is True
    assert res_data["relationship"]["relation"] == "owns"
    assert res_data["relationship"]["parent_id"] == "org-1"
    assert res_data["relationship"]["child_id"] == "proj-1"


def test_erg_omni_zone_substitution() -> None:
    clear_erg()
    clear_principals()

    # User B (Source/Owner)
    add_entity("user_b", "workspace", "ws-tenant-b")
    add_entity("user_b", "invoice", "inv-4455")

    # User A (Target/Attacker)
    add_entity("user_a", "workspace", "ws-tenant-a")
    add_entity("user_a", "invoice", "inv-1122")

    url = "https://api.example.com/v1/workspaces/ws-tenant-b/invoices/inv-4455?ws=ws-tenant-b"
    headers = {
        "x-workspace-id": "ws-tenant-b",
        "content-type": "application/json",
    }
    body = json.dumps({"target_invoice": "inv-4455", "meta": {"ws": "ws-tenant-b"}})

    new_url, new_headers, new_body, subs = substitute_omni_zone_ids(
        url=url,
        headers=headers,
        body=body,
        source_principal="user_b",
        target_principal="user_a",
    )

    assert len(subs) >= 4
    # Zone 1 (Path)
    assert "/workspaces/ws-tenant-a/invoices/inv-1122" in new_url
    # Zone 2 (Query)
    assert "ws=ws-tenant-a" in new_url
    # Zone 3 (Headers)
    assert new_headers["x-workspace-id"] == "ws-tenant-a"
    # Zone 4 (Body)
    parsed_body = json.loads(new_body)
    assert parsed_body["target_invoice"] == "inv-1122"
    assert parsed_body["meta"]["ws"] == "ws-tenant-a"


@pytest.mark.asyncio
async def test_clear_principals_clears_erg() -> None:
    clear_erg()
    clear_principals()
    ctx = MagicMock()

    add_entity("user_b", "doc", "doc-123")
    list_raw = await list_principal_entities.on_invoke_tool(ctx, json.dumps({}))
    assert json.loads(list_raw)["total_count"] == 1

    clear_principals()
    list_after = await list_principal_entities.on_invoke_tool(ctx, json.dumps({}))
    assert json.loads(list_after)["total_count"] == 0


# ---------------------------------------------------------------------------
# Semantic Mutations & Parameter Tampering Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_mass_assignment_detection() -> None:
    clear_primitives()

    base_raw_req = (
        b"POST /api/users/profile HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 26\r\n"
        b"\r\n"
        b'{"username": "test_user"}'
    )
    base_raw_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 42\r\n"
        b"\r\n"
        b'{"success": true, "username": "test_user"}'
    )
    # Replay where isAdmin was accepted and reflected
    priv_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 59\r\n"
        b"\r\n"
        b'{"success": true, "username": "test_user", "isAdmin": true}'
    )

    client = _make_mock_caido_client(
        base_raw_req=base_raw_req,
        base_raw_resp=base_raw_resp,
        probe_responses={"isAdmin": priv_resp},
    )

    ctx = MagicMock()
    ctx.context = {"caido_client": client}

    res_raw = await test_mass_assignment.on_invoke_tool(
        ctx,
        json.dumps({"request_id": "req-1"}),
    )
    res_data = json.loads(res_raw)
    assert res_data["success"] is True
    assert res_data["is_vulnerable"] is True
    assert len(res_data["reflected_fields"]) >= 1

    # Check primitive was synthesized
    prims = get_primitives_snapshot()
    assert any(p["primitive_type"] == "mass_assignment_field" for p in prims.values())


@pytest.mark.asyncio
async def test_json_schema_tampering_execution() -> None:
    base_raw_req = (
        b"POST /api/orders/checkout HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 35\r\n"
        b"\r\n"
        b'{"order_id": "ORD-1", "qty": 10}'
    )
    base_raw_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 25\r\n"
        b"\r\n"
        b'{"status": "processed"}'
    )
    # Mutation response on array wrapping
    anomaly_resp = (
        b"HTTP/1.1 500 Internal Server Error\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 60\r\n"
        b"\r\n"
        b'{"error": "TypeError: Cannot read property length of array"}'
    )

    client = _make_mock_caido_client(
        base_raw_req=base_raw_req,
        base_raw_resp=base_raw_resp,
        probe_responses={"array_wrap": anomaly_resp, '["ORD-1"]': anomaly_resp},
    )

    ctx = MagicMock()
    ctx.context = {"caido_client": client}

    res_raw = await test_json_schema_tampering.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "request_id": "req-2",
                "target_parameter": "order_id",
                "mutation_type": "array_wrap",
            }
        ),
    )
    res_data = json.loads(res_raw)
    assert res_data["success"] is True
    assert res_data["mutation_type"] == "array_wrap"
    assert res_data["target_parameter"] == "order_id"


@pytest.mark.asyncio
async def test_http_parameter_pollution_execution() -> None:
    base_raw_req = (
        b"GET /api/account/transfer?from=acc_1&amount=50 HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"\r\n"
    )
    base_raw_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 20\r\n"
        b"\r\n"
        b'{"transfer": "ok"}'
    )
    diff_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 35\r\n"
        b"\r\n"
        b'{"transfer": "ok", "polluted": 1}'
    )

    client = _make_mock_caido_client(
        base_raw_req=base_raw_req,
        base_raw_resp=base_raw_resp,
        probe_responses={"amount=99999": diff_resp},
    )

    ctx = MagicMock()
    ctx.context = {"caido_client": client}

    res_raw = await test_http_parameter_pollution.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "request_id": "req-3",
                "parameter_name": "amount",
                "polluted_value": "99999",
            }
        ),
    )
    res_data = json.loads(res_raw)
    assert res_data["success"] is True
    assert res_data["parameter_name"] == "amount"


@pytest.mark.asyncio
async def test_replay_across_principals_with_substitute_entities() -> None:
    clear_erg()
    clear_principals()

    add_principal(
        name="owner_user",
        role="owner",
        auth_headers={"authorization": "Bearer token_owner"},
        cookies={"session": "sess_owner"},
    )
    add_principal(
        name="attacker_user",
        role="tester",
        auth_headers={"authorization": "Bearer token_attacker"},
        cookies={"session": "sess_attacker"},
    )

    add_entity("owner_user", "document", "doc-secret-888")
    add_entity("attacker_user", "document", "doc-attacker-111")

    base_raw_req = (
        b"GET /api/docs/doc-secret-888 HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Authorization: Bearer token_owner\r\n"
        b"\r\n"
    )
    base_raw_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 38\r\n"
        b"\r\n"
        b'{"doc_id": "doc-secret-888", "data": 1}'
    )

    # When attacker requests with substitute_entities=True, it accesses /api/docs/doc-attacker-111
    attacker_sub_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 40\r\n"
        b"\r\n"
        b'{"doc_id": "doc-attacker-111", "data": 2}'
    )

    client = _make_mock_caido_client(
        base_raw_req=base_raw_req,
        base_raw_resp=base_raw_resp,
        probe_responses={"doc-attacker-111": attacker_sub_resp},
    )

    ctx = MagicMock()
    ctx.context = {"caido_client": client}

    res_raw = await replay_across_principals.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "request_id": "req-docs-1",
                "owner_principal": "owner_user",
                "attacker_principal": "attacker_user",
                "include_unauth": False,
                "substitute_entities": True,
            }
        ),
    )
    res_data = json.loads(res_raw)
    assert res_data["success"] is True
    assert res_data["owner_principal"] == "owner_user"
    assert res_data["attacker_principal"] == "attacker_user"
