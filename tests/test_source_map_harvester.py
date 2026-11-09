"""Unit and integration tests for SPA source map and JS endpoint harvesting."""

from __future__ import annotations

import base64
import json
from unittest.mock import MagicMock, patch

import pytest

from metis.tools.primitives.tools import clear_primitives, get_primitives_snapshot
from metis.tools.proxy.source_maps import (
    _extract_script_urls_from_html,
    extract_sourcemap_url_from_js,
    harvest_source_maps,
)
from metis.tools.proxy.tools import extract_endpoints_from_js


def test_extract_sourcemap_url_variants():
    # 1. Standard trailing comment
    js_trailing = "console.log('test');\n//# sourceMappingURL=app.bundle.js.map"
    assert (
        extract_sourcemap_url_from_js(js_trailing, "https://target.com/assets/app.js")
        == "https://target.com/assets/app.bundle.js.map"
    )

    # 2. Block comment syntax
    js_block = "console.log('test');\n/*# sourceMappingURL=bundle.map */"
    assert (
        extract_sourcemap_url_from_js(js_block, "https://target.com/app.js")
        == "https://target.com/bundle.map"
    )

    # 3. Base64 data URI
    data_uri = "data:application/json;base64,eyJ2ZXJzaW9uIjozfQ=="
    js_inline = f"console.log('hi');\n//# sourceMappingURL={data_uri}"
    assert extract_sourcemap_url_from_js(js_inline) == data_uri

    # 4. Fallback .map
    assert (
        extract_sourcemap_url_from_js("console.log('no map');", "https://target.com/app.js")
        == "https://target.com/app.js.map"
    )


def test_extract_script_urls_from_html():
    html = """
    <!DOCTYPE html>
    <html>
      <head>
        <script src="/static/js/main.1234.js"></script>
        <script src="https://cdn.target.com/assets/vendor.js?v=2"></script>
      </head>
      <body>
        <script>
          self.__BUILD_MANIFEST = {
            chunks: ["/_next/static/chunks/pages/dashboard.5678.js"]
          };
        </script>
      </body>
    </html>
    """
    found = _extract_script_urls_from_html(html, "https://target.com/login")
    assert "https://target.com/static/js/main.1234.js" in found
    assert "https://cdn.target.com/assets/vendor.js?v=2" in found
    assert "https://target.com/_next/static/chunks/pages/dashboard.5678.js" in found


@pytest.mark.asyncio
async def test_harvest_source_maps_from_script_with_relative_map():
    clear_primitives()
    ctx = MagicMock()
    ctx.context = {}

    js_code = """
    function init() { console.log("SPA ready"); }
    //# sourceMappingURL=chunks/main.chunk.js.map
    """

    sample_map = {
        "version": 3,
        "sources": ["src/routes/admin/Users.tsx", "src/services/api.ts"],
        "sourcesContent": [
            "export const adminRoute = '/api/v1/internal/admin/users';",
            "export const stripeKey = 'sk_live_123456789012345678901234';",
        ],
    }

    async def mock_fetch_content(_client, url):
        if url == "https://app.target.com/static/main.js":
            return js_code, {"content-type": "application/javascript"}
        if url == "https://app.target.com/static/chunks/main.chunk.js.map":
            return json.dumps(sample_map), {"content-type": "application/json"}
        return None, {}

    patch_target = "metis.tools.proxy.source_maps._fetch_remote_content"
    with patch(patch_target, side_effect=mock_fetch_content):
        res_raw = await harvest_source_maps.on_invoke_tool(
            ctx,
            json.dumps({"script_url": "https://app.target.com/static/main.js"}),
        )
        data = json.loads(res_raw)
        assert data["success"] is True
        assert data["source_map_url"] == "https://app.target.com/static/chunks/main.chunk.js.map"
        assert "/api/v1/internal/admin/users" in data["admin_routes"]
        assert any(s["type"] == "Stripe API Key" for s in data["secrets_detected"])

        prims = get_primitives_snapshot()
        assert any(p["primitive_type"] == "shadow_api_endpoint" for p in prims.values())


@pytest.mark.asyncio
async def test_harvest_source_maps_from_html_page_discovery():
    clear_primitives()
    ctx = MagicMock()
    ctx.context = {}

    html_page = """
    <html>
      <head>
        <script src="/bundle.js"></script>
      </head>
      <body><h1>App</h1></body>
    </html>
    """

    js_code = "console.log('hi');\n//# sourceMappingURL=bundle.js.map"
    sample_map = {
        "version": 3,
        "sources": ["src/api/secretAdmin.ts"],
        "sourcesContent": ["const u = '/api/internal/secrets';"],
    }

    async def mock_fetch_content(_client, url):
        if url == "https://app.target.com/":
            return html_page, {"content-type": "text/html"}
        if url == "https://app.target.com/bundle.js":
            return js_code, {"content-type": "application/javascript"}
        if url == "https://app.target.com/bundle.js.map":
            return json.dumps(sample_map), {"content-type": "application/json"}
        return None, {}

    patch_target = "metis.tools.proxy.source_maps._fetch_remote_content"
    with patch(patch_target, side_effect=mock_fetch_content):
        res_raw = await harvest_source_maps.on_invoke_tool(
            ctx,
            json.dumps({"target_url": "https://app.target.com/"}),
        )
        data = json.loads(res_raw)
        assert data["success"] is True
        assert data["total_sources"] == 1
        assert "/api/internal/secrets" in data["admin_routes"]


@pytest.mark.asyncio
async def test_harvest_source_maps_inline_base64():
    clear_primitives()
    ctx = MagicMock()
    ctx.context = {}

    sample_map = {
        "version": 3,
        "sources": ["src/auth.ts"],
        "sourcesContent": ["const path = '/api/v1/auth/exchange';"],
    }
    b64_map = base64.b64encode(json.dumps(sample_map).encode("utf-8")).decode("utf-8")
    js_code = f"console.log('inline');\n//# sourceMappingURL=data:application/json;base64,{b64_map}"

    async def mock_fetch_content(_client, url):
        if url == "https://app.target.com/inline.js":
            return js_code, {"content-type": "application/javascript"}
        return None, {}

    patch_target = "metis.tools.proxy.source_maps._fetch_remote_content"
    with patch(patch_target, side_effect=mock_fetch_content):
        res_raw = await harvest_source_maps.on_invoke_tool(
            ctx,
            json.dumps({"script_url": "https://app.target.com/inline.js"}),
        )
        data = json.loads(res_raw)
        assert data["success"] is True
        assert "/api/v1/auth/exchange" in data["routes_discovered"]


@pytest.mark.asyncio
async def test_extract_endpoints_from_js_with_script_url():
    clear_primitives()
    ctx = MagicMock()
    ctx.context = {}

    js_code = """
    const apiRoute = "/api/v2/payments/checkout";
    fetch("/api/v2/users/me");
    """

    async def mock_fetch_content(_client, url):
        if url == "https://app.target.com/app.js":
            return js_code, {"content-type": "application/javascript"}
        return None, {}

    patch_target = "metis.tools.proxy.source_maps._fetch_remote_content"
    with patch(patch_target, side_effect=mock_fetch_content):
        res_raw = await extract_endpoints_from_js.on_invoke_tool(
            ctx,
            json.dumps({"script_url": "https://app.target.com/app.js"}),
        )
        data = json.loads(res_raw)
        assert data["success"] is True
        assert any("/api/v2/payments/checkout" in ep for ep in data["endpoints"])
        assert any("/api/v2/users/me" in ep for ep in data["endpoints"])
