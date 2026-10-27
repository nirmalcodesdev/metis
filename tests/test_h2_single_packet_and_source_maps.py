"""Unit tests for HTTP/2 Single-Packet Attack and SPA Source Map Harvester."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any
from unittest.mock import MagicMock

import pytest

from metis.tools.primitives.tools import clear_primitives, get_primitives_snapshot
from metis.tools.proxy.source_maps import (
    _scan_routes_and_secrets,
    extract_sourcemap_url_from_js,
    harvest_source_maps,
    parse_sourcemap_json,
)
from metis.tools.race.h2_single_packet import (
    FLAG_END_STREAM,
    FRAME_DATA,
    decode_status_from_hpack,
    encode_hpack_int,
    encode_hpack_str,
    encode_request_headers,
    execute_h2_single_packet_burst,
    pack_h2_frame,
    unpack_h2_frame,
)
from metis.tools.race.tools import send_race_burst


@dataclass
class _MockReq:
    raw: bytes | None
    is_tls: bool = True


@dataclass
class _MockResp:
    raw: bytes | None
    roundtrip_time: float = 20.0


@dataclass
class _MockHistoryItem:
    request: _MockReq
    response: _MockResp


# ---------------------------------------------------------------------------
# HTTP/2 Wire Framing & HPACK Tests
# ---------------------------------------------------------------------------


def test_h2_frame_pack_and_unpack() -> None:
    payload = b"test_payload_123"
    raw = pack_h2_frame(FRAME_DATA, FLAG_END_STREAM, 7, payload)
    assert len(raw) == 9 + len(payload)

    length, f_type, flags, sid, parsed_payload = unpack_h2_frame(raw)
    assert length == len(payload)
    assert f_type == FRAME_DATA
    assert flags == FLAG_END_STREAM
    assert sid == 7
    assert parsed_payload == payload


def test_h2_hpack_encoding() -> None:
    # 1. Integer encoding
    int_bytes = encode_hpack_int(10, 5, 0x00)
    assert int_bytes == b"\n"

    # Large integer requiring multi-byte
    large_int = encode_hpack_int(1337, 7, 0x00)
    assert len(large_int) >= 2

    # 2. String encoding
    str_bytes = encode_hpack_str("authorization")
    assert str_bytes[0] == len("authorization")
    assert b"authorization" in str_bytes


def test_h2_request_headers_encoding() -> None:
    encoded = encode_request_headers(
        method="POST",
        path="/api/v1/transfer",
        scheme="https",
        authority="api.target.com",
        headers={"content-type": "application/json", "x-custom-token": "secret123"},
    )
    # Check pseudo headers and custom headers are present
    assert len(encoded) > 20
    assert b"/api/v1/transfer" in encoded
    assert b"api.target.com" in encoded
    assert b"application/json" in encoded


def test_h2_status_decoding() -> None:
    # Static table indexed 200 is 0x88 (0x80 | 8)
    assert decode_status_from_hpack(bytes([0x88])) == 200
    # Static table indexed 404 is 0x8D (0x80 | 13)
    assert decode_status_from_hpack(bytes([0x8D])) == 404
    # Static table indexed 500 is 0x8E (0x80 | 14)
    assert decode_status_from_hpack(bytes([0x8E])) == 500


@pytest.mark.asyncio
async def test_h2_burst_non_https_rejection() -> None:
    res = await execute_h2_single_packet_burst(url="http://insecure.example.com/api")
    assert res["success"] is False
    assert res["supported"] is False
    assert "HTTPS" in res["error"]


@pytest.mark.asyncio
async def test_send_race_burst_with_protocol_option(monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = MagicMock()
    ctx.context = {}

    async def _mock_burst(**kwargs: Any) -> dict[str, Any]:
        return {
            "success": True,
            "url": kwargs.get("url"),
            "concurrency": kwargs.get("concurrency"),
            "completed_requests": kwargs.get("concurrency"),
            "protocol": kwargs.get("protocol"),
            "status_histogram": {"200": kwargs.get("concurrency")},
            "race_window_hit": False,
        }

    monkeypatch.setattr("metis.tools.race.tools.execute_race_burst", _mock_burst)

    res_raw = await send_race_burst.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "url": "https://example.com/api/redeem",
                "concurrency": 5,
                "protocol": "h2",
                "timeout_seconds": 1.0,
            }
        ),
    )
    res_data = json.loads(res_raw)
    assert res_data["success"] is True
    assert res_data["completed_requests"] == 5
    assert res_data["protocol"] == "h2"


# ---------------------------------------------------------------------------
# SPA Source Map Harvester Tests
# ---------------------------------------------------------------------------


def test_extract_sourcemap_url_from_js() -> None:
    # 1. Trailing line comment
    js_trailing = "console.log('hello');\n//# sourceMappingURL=app.min.js.map"
    assert extract_sourcemap_url_from_js(js_trailing, "https://target.com/assets/app.min.js") == (
        "https://target.com/assets/app.min.js.map"
    )

    # 2. Block comment
    js_block = "/*# sourceMappingURL=bundle.js.map */"
    assert extract_sourcemap_url_from_js(js_block, "https://target.com/bundle.js") == (
        "https://target.com/bundle.js.map"
    )

    # 3. Data URI
    data_uri = "//# sourceMappingURL=data:application/json;base64,eyJ2ZXJzaW9uIjozfQ=="
    assert extract_sourcemap_url_from_js(data_uri) == (
        "data:application/json;base64,eyJ2ZXJzaW9uIjozfQ=="
    )

    # 4. Fallback when comment missing
    assert extract_sourcemap_url_from_js("var a = 1;", "https://target.com/chunk.js") == (
        "https://target.com/chunk.js.map"
    )


def test_parse_sourcemap_json() -> None:
    valid_map = json.dumps({
        "version": 3,
        "file": "bundle.min.js",
        "sources": ["src/api.ts", "src/admin.ts"],
        "mappings": "AAAA;",
    })
    parsed = parse_sourcemap_json(valid_map)
    assert parsed is not None
    assert parsed["version"] == 3
    assert len(parsed["sources"]) == 2

    # Invalid JSON
    assert parse_sourcemap_json("not json") is None
    # Invalid version
    assert parse_sourcemap_json(json.dumps({"version": 2})) is None


def test_scan_routes_and_secrets() -> None:
    sources = [
        "src/api/users.ts",
        "src/pages/admin/dashboard.tsx",
        "src/config/secrets.ts",
    ]
    sources_content = [
        "export const getUsers = () => fetch('/api/v1/users');",
        "const deleteUser = (id: string) => axios.delete(`/admin/users/${id}`);",
        'export const STRIPE_KEY = "sk_live_123456789012345678901234";',
    ]

    routes, admin_routes, secrets = _scan_routes_and_secrets(sources, sources_content)

    assert "/api/v1/users" in routes
    assert any("/admin" in r for r in admin_routes)
    assert len(secrets) >= 1
    assert secrets[0]["type"] == "Stripe API Key"


@pytest.mark.asyncio
async def test_harvest_source_maps_direct_json() -> None:
    clear_primitives()
    ctx = MagicMock()
    ctx.context = {}

    sample_map = {
        "version": 3,
        "sources": ["src/components/AdminPanel.tsx", "src/api/billing.ts"],
        "sourcesContent": [
            "const url = '/api/v2/admin/billing/invoices';",
            "export const awsKey = 'AKIAIOSFODNN7EXAMPLE';",
        ],
    }

    res_raw = await harvest_source_maps.on_invoke_tool(
        ctx,
        json.dumps({"raw_source_map": json.dumps(sample_map)}),
    )
    res_data = json.loads(res_raw)
    assert res_data["success"] is True
    assert res_data["total_sources"] == 2
    assert res_data["has_sources_content"] is True
    assert "/api/v2/admin/billing/invoices" in res_data["routes_discovered"]
    assert any(s["type"] == "AWS Access Key" for s in res_data["secrets_detected"])

    # Check shadow API primitive was created
    prims = get_primitives_snapshot()
    assert any(p["primitive_type"] == "shadow_api_endpoint" for p in prims.values())
