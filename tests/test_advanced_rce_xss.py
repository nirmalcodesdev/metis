"""Tests for JavaScript recon, DOM sink scanning, postMessage auditing, and source map harvesting.

Covers:
- JavaScript DOM XSS sink scanning and DOM source correlation
- Insecure postMessage handler auditing (missing origin validation, loose regexes)
- Source map client vulnerability harvesting
- Endpoint and sink extraction from JS bundles
"""

from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest

from metis.tools.proxy.source_maps import harvest_source_maps
from metis.tools.proxy.tools import (
    _scan_dom_xss_sinks,
    _scan_postmessage_handlers,
    extract_endpoints_from_js,
)


def test_scan_dom_xss_sinks_correlates_sources() -> None:
    sample_js = """
    function handleSearch() {
        const query = new URLSearchParams(location.search).get("q");
        document.getElementById("output").innerHTML = query;
    }
    function navigate() {
        location.href = location.hash.substring(1);
    }
    function staticRender() {
        document.getElementById("status").innerHTML = "Ready";
    }
    """
    sinks = _scan_dom_xss_sinks(sample_js)
    assert len(sinks) >= 2

    critical_sinks = [s for s in sinks if s["severity"] == "critical"]
    assert len(critical_sinks) >= 1
    assert any(
        "location.search" in s["sources_detected"] or "location.hash" in s["sources_detected"]
        for s in critical_sinks
    )


def test_scan_postmessage_handlers_detects_insecure_patterns() -> None:
    sample_js = """
    window.addEventListener("message", (event) => {
        eval(event.data.payload);
    });

    window.addEventListener("message", function(e) {
        if (e.origin.indexOf("example.com") !== -1) {
            document.getElementById("content").innerHTML = e.data;
        }
    });

    window.addEventListener("message", (e) => {
        if (e.origin === "https://trusted.example.com") {
            console.log("Verified", e.data);
        }
    });
    """
    handlers = _scan_postmessage_handlers(sample_js)
    assert len(handlers) >= 2

    missing_origin = next(
        (h for h in handlers if h["issue"] == "missing_origin_validation"),
        None,
    )
    assert missing_origin is not None
    assert missing_origin["severity"] == "critical"
    assert missing_origin["has_execution_sink"] is True

    loose_origin = next(
        (h for h in handlers if h["issue"] == "loose_origin_validation"),
        None,
    )
    assert loose_origin is not None
    # A loose origin check that reaches an execution sink is critical;
    # without a sink it is high.
    expected = "critical" if loose_origin["has_execution_sink"] else "high"
    assert loose_origin["severity"] == expected


@pytest.mark.asyncio
async def test_extract_endpoints_from_js_surfaces_dom_and_postmessage() -> None:
    sample_js = """
    const api = "/api/v1/checkout";
    window.addEventListener("message", (ev) => {
        document.body.innerHTML = ev.data;
    });
    const sink = eval(location.hash);
    """
    ctx = MagicMock()
    ctx.context = {}

    res_raw = await extract_endpoints_from_js.on_invoke_tool(
        ctx,
        json.dumps({"js_content": sample_js}),
    )
    data = json.loads(res_raw)
    assert data["success"] is True
    assert "/api/v1/checkout" in data["endpoints"]
    assert len(data["dom_xss_sinks"]) >= 1
    assert len(data["postmessage_handlers"]) >= 1
    assert data["postmessage_handlers"][0]["issue"] == "missing_origin_validation"


@pytest.mark.asyncio
async def test_harvest_source_maps_includes_client_vulnerabilities() -> None:
    sample_map = {
        "version": 3,
        "sources": ["src/components/Modal.tsx", "src/utils/messaging.ts"],
        "sourcesContent": [
            "export const render = () => { element.innerHTML = location.search; };",
            "window.addEventListener('message', (e) => { eval(e.data); });",
        ],
    }
    ctx = MagicMock()
    ctx.context = {}

    res_raw = await harvest_source_maps.on_invoke_tool(
        ctx,
        json.dumps({"raw_source_map": json.dumps(sample_map)}),
    )
    data = json.loads(res_raw)
    assert data["success"] is True
    assert data["dom_xss_sinks_count"] >= 1
    assert data["dom_xss_sinks"][0]["file"] == "src/components/Modal.tsx"
    assert data["postmessage_handlers_count"] >= 1
    assert data["postmessage_handlers"][0]["file"] == "src/utils/messaging.ts"
