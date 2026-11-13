"""Unit tests for the Next-Gen JS Bundle & Surface Discovery Engine."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from agents.tool_context import ToolContext

from metis.tools.proxy import caido_api, source_maps
from metis.tools.proxy.tools import (
    _extract_nextjs_chunk_files,
    _scan_js_endpoint_details,
    _scan_js_secrets,
    discover_api_surface,
    extract_endpoints_from_js,
)


def test_scan_js_endpoint_details_axios_and_fetch() -> None:
    code = """
    function updateWorkspace(wsId, payload) {
        axios.post('/api/v1/workspaces/' + wsId + '/members', {
            role: "admin",
            user_id: payload.userId,
            email: "target@corp.internal"
        });
    }

    function removeUser(userId) {
        axios.delete('/api/v1/users/' + userId);
    }

    function createInvoice() {
        fetch('/api/v2/billing/invoices', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ amount: 500, currency: 'USD', coupon_code: 'FREE' })
        });
    }

    const staticPath = "/admin/internal/system_health";
    """
    details = _scan_js_endpoint_details(code, base_url="https://app.target.com")

    # Verify axios.post
    post_ws = next((d for d in details if "/members" in d["endpoint"]), None)
    assert post_ws is not None
    assert post_ws["method"] == "POST"
    assert "role" in post_ws["params"] or "user_id" in post_ws["params"]

    # Verify axios.delete
    del_user = next((d for d in details if "/users/" in d["endpoint"]), None)
    assert del_user is not None
    assert del_user["method"] == "DELETE"

    # Verify fetch POST
    fetch_post = next((d for d in details if "/billing/invoices" in d["endpoint"]), None)
    assert fetch_post is not None
    assert fetch_post["method"] == "POST"
    assert "amount" in fetch_post["params"] or "coupon_code" in fetch_post["params"]

    # Verify static path defaulted with inferred method
    admin_ep = next((d for d in details if "/admin/internal/system_health" in d["endpoint"]), None)
    assert admin_ep is not None
    assert admin_ep["method"] == "GET"


def test_scan_js_provider_secrets() -> None:
    jwt_sample = (
        "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "e30.t-IDcSemACt8x4iTMCda8Yhe3iZaWbvV5XKSTbuAn0M"
    )
    bundle = f"""
    const config = {{
        googleKey: "AIzaSyD-1234567890abcdefghijklmnopqrstu",
        awsAccess: "AKIAIOSFODNN7EXAMPLE",
        stripeLive: "sk_live_51A2B3C4D5E6F7G8H9I0J1K2L3M4N5O",
        githubToken: "ghp_1234567890abcdefghijklmnopqrstuvwxyzAB",
        slackHook: "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
        firebase: "https://my-test-project.firebaseio.com",
        jwtBearer: "{jwt_sample}",
        dummy: "undefined",
        placeholder: "placeholder_token_value"
    }};
    """
    secrets = _scan_js_secrets(bundle)
    types_found = {s["type"] for s in secrets}

    assert "google_api_key" in types_found
    assert "aws_access_key" in types_found
    assert "stripe_key" in types_found
    assert "github_token" in types_found
    assert "slack_webhook" in types_found
    assert "firebase_db" in types_found
    assert "bearer_jwt" in types_found
    assert "undefined" not in types_found
    assert "placeholder" not in types_found


def test_extract_nextjs_chunk_files() -> None:
    manifest_code = """
    self.__BUILD_MANIFEST = {
        __rewrites: { beforeFiles: [], afterFiles: [], fallback: [] },
        "/": ["static/chunks/pages/index-1111.js"],
        "/login": ["static/chunks/pages/login-2222.js"],
        "/admin/users": ["static/chunks/pages/admin/users-3333.js", "static/chunks/123-abc.js"],
        "/billing/invoices": ["static/chunks/pages/billing/invoices-4444.js"],
        "/internal/metrics": ["static/chunks/pages/internal/metrics-5555.js"],
        sortedPages: ["/", "/login", "/admin/users", "/billing/invoices", "/internal/metrics"]
    };
    """
    chunks = _extract_nextjs_chunk_files(manifest_code, base_url="https://app.example.com")
    assert any("admin/users-3333.js" in c for c in chunks)
    assert any("internal/metrics-5555.js" in c for c in chunks)
    # Homepage index chunk shouldn't be in the sensitive priority set
    assert not any("index-1111.js" in c for c in chunks)


@pytest.mark.asyncio
async def test_extract_endpoints_from_js_with_details() -> None:
    js_code = """
    function deleteTenant(tenantId) {
        axios.delete('/api/v1/tenants/' + tenantId);
    }
    const adminPath = "/admin/internal/audit_log";
    const googleKey = "AIzaSyD-1234567890abcdefghijklmnopqrstu";
    """
    tctx: ToolContext[Any] = ToolContext(
        context={},
        tool_name="extract_endpoints_from_js",
        tool_call_id="call-extract-js",
        tool_arguments=json.dumps({"js_content": js_code}),
    )
    res_str = await extract_endpoints_from_js.on_invoke_tool(
        tctx, json.dumps({"js_content": js_code, "base_url": "https://corp.test"})
    )
    data = json.loads(res_str)

    assert data["success"] is True
    assert "endpoint_details" in data
    assert any(d["method"] == "DELETE" for d in data["endpoint_details"])
    assert any(s["type"] == "google_api_key" for s in data["potential_secrets"])


@pytest.mark.asyncio
async def test_discover_api_surface_proactive_and_maps() -> None:
    mock_client = AsyncMock()

    # Mock edge returning a JS chunk
    mock_edge = MagicMock()
    mock_req = MagicMock()
    mock_req.id = "req_101"
    mock_req.host = "app.test"
    mock_req.is_tls = True
    mock_req.port = 443
    mock_req.path = "/_next/static/chunks/main-123.js"
    mock_edge.node.request = mock_req

    mock_conn = MagicMock()
    mock_conn.edges = [mock_edge]

    # Mock response with Next.js build manifest containing an unvisited admin chunk
    js_body = """
    self.__BUILD_MANIFEST = {
        "/admin/dashboard": ["static/chunks/pages/admin/dashboard-999.js"]
    };
    function getAdmin() {
        axios.get('/api/admin/overview');
    }
    """
    raw_http = (
        f"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n{js_body}".encode()
    )
    mock_resp = MagicMock()
    mock_resp.response.raw = raw_http

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            caido_api,
            "list_requests_with_client",
            AsyncMock(return_value=mock_conn),
        )
        mp.setattr(
            caido_api,
            "get_request_with_client",
            AsyncMock(return_value=mock_resp),
        )

        # Mock proactive chunk/map fetcher (source_maps._fetch_remote_content
        # returns a (content, headers) tuple).
        async def mock_fetch_url(_client: Any, url: str) -> tuple[str, dict[str, str]]:
            if "dashboard-999.js" in url:
                return "axios.post('/api/admin/export_all_users', { format: 'csv' });", {}
            return "", {}

        mp.setattr(source_maps, "_fetch_remote_content", mock_fetch_url)

        tctx: ToolContext[Any] = ToolContext(
            context={"caido_client": mock_client},
            tool_name="discover_api_surface",
            tool_call_id="call-discover-js",
            tool_arguments=json.dumps({"base_url": "https://app.test"}),
        )

        res_str = await discover_api_surface.on_invoke_tool(
            tctx, json.dumps({"base_url": "https://app.test", "max_js_files": 5})
        )
        data = json.loads(res_str)

        assert data["success"] is True
        assert data["total_js_files_scanned"] >= 1
        # Check that the proactive chunk's endpoint was discovered!
        found_export = any(
            "/api/admin/export_all_users" in d.get("endpoint", "")
            for d in data.get("endpoint_details", [])
        )
        assert found_export is True
        assert data["proactive_chunks_fetched"] >= 1
