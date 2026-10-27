"""Tests for Out-of-the-Box RCE and XSS discovery capabilities.

Covers:
- Arithmetic subshell evaluation verification (deterministic math oracle)
- CLI argument and flag injection detection
- Client-side Prototype Pollution (CSPP) detection
- Context-aware XSS reflection and attribute breakout detection
- JavaScript DOM XSS sink scanning and DOM source correlation
- Insecure postMessage handler auditing (missing origin validation, loose regexes)
- Source map client vulnerability harvesting
- WAF evasion mutation extensions for RCE and XSS
"""

from __future__ import annotations

import json
import urllib.parse
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from metis.tools.proxy.evasion import generate_variants
from metis.tools.proxy.source_maps import harvest_source_maps
from metis.tools.proxy.tools import (
    _scan_dom_xss_sinks,
    _scan_postmessage_handlers,
    extract_endpoints_from_js,
    fuzz_parameter,
)


class _MockReq:
    def __init__(self, raw: bytes | None = None, req_id: str = "req_1") -> None:
        self.raw = raw
        self.id = req_id
        self.host = "app.test"
        self.is_tls = False
        self.port = 80
        self.path = "/api/test"


class _MockResp:
    def __init__(self, raw: bytes | None = None, roundtrip_time: float = 20.0) -> None:
        self.raw = raw
        self.roundtrip_time = roundtrip_time


class _MockHistoryItem:
    def __init__(self, request: Any, response: Any = None) -> None:
        self.request = request
        self.response = response


def _make_mock_caido_client(probe_responses: dict[str, bytes] | None = None) -> Any:
    client = MagicMock()
    responses = probe_responses or {}

    base_raw = b"GET /api/test?input=test HTTP/1.1\r\nHost: app.test\r\n\r\n"
    base_resp = b'HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{"status": "ok"}'

    async def _mock_get(_rid: str, *_args: Any, **_kwargs: Any) -> Any:
        return _MockHistoryItem(
            request=_MockReq(raw=base_raw),
            response=_MockResp(raw=base_resp, roundtrip_time=25.0),
        )

    client.request.get = AsyncMock(side_effect=_mock_get)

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
            "session_id": "sess_out_of_box",
            "request_id": "rep_req_out_of_box",
            "elapsed_ms": 30,
            "response_raw": matched_resp,
        }

    return client, _mock_replay_send_raw


@pytest.mark.asyncio
async def test_fuzz_parameter_detects_subshell_arithmetic_rce(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe_resps = {
        "7919*8191": b"HTTP/1.1 200 OK\r\n\r\nCalculated result: 64864529 in output stream",
    }
    client, mock_send_raw = _make_mock_caido_client(probe_resps)
    monkeypatch.setattr("metis.tools.proxy.caido_api.replay_send_raw", mock_send_raw)

    ctx = MagicMock()
    ctx.context = {"caido_client": client}

    raw_json = await fuzz_parameter.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "request_id": "req_math_rce",
                "parameter_name": "calc",
                "parameter_location": "query",
                "vulnerability_classes": ["cmd_injection"],
            }
        ),
    )
    res = json.loads(raw_json)
    assert res["success"] is True
    anomalies = res["anomalies_detected"]
    rce_anom = next((a for a in anomalies if a["vulnerability_class"] == "rce"), None)
    assert rce_anom is not None
    assert rce_anom["confidence"] == "critical"
    assert "64864529" in rce_anom["indicator"]


@pytest.mark.asyncio
async def test_fuzz_parameter_detects_cli_argument_injection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe_resps = {
        "--help": (
            b"HTTP/1.1 200 OK\r\n\r\nUsage: git-archive [options]\n"
            b"Options:\n  --format <fmt>  Archive format\n"
        ),
    }
    client, mock_send_raw = _make_mock_caido_client(probe_resps)
    monkeypatch.setattr("metis.tools.proxy.caido_api.replay_send_raw", mock_send_raw)

    ctx = MagicMock()
    ctx.context = {"caido_client": client}

    raw_json = await fuzz_parameter.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "request_id": "req_cli_inject",
                "parameter_name": "format",
                "parameter_location": "query",
                "vulnerability_classes": ["argument_injection"],
            }
        ),
    )
    res = json.loads(raw_json)
    assert res["success"] is True
    anomalies = res["anomalies_detected"]
    arg_anom = next(
        (a for a in anomalies if a["vulnerability_class"] == "argument_injection"),
        None,
    )
    assert arg_anom is not None
    assert arg_anom["confidence"] == "high"
    assert "CLI argument injection confirmed" in arg_anom["indicator"]


@pytest.mark.asyncio
async def test_fuzz_parameter_detects_prototype_pollution_and_attribute_breakout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe_resps = {
        "__proto__": b'HTTP/1.1 200 OK\r\n\r\n{"metis_polluted": "metis_pp_val", "active": true}',
        "autofocus onfocus": (
            b'HTTP/1.1 200 OK\r\n\r\n<input name="test" value="" '
            b'autofocus onfocus=metis_xss_probe x="" />'
        ),
    }
    client, mock_send_raw = _make_mock_caido_client(probe_resps)
    monkeypatch.setattr("metis.tools.proxy.caido_api.replay_send_raw", mock_send_raw)

    ctx = MagicMock()
    ctx.context = {"caido_client": client}

    raw_json = await fuzz_parameter.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "request_id": "req_xss_pp",
                "parameter_name": "search",
                "parameter_location": "query",
                "vulnerability_classes": ["xss", "prototype_pollution"],
            }
        ),
    )
    res = json.loads(raw_json)
    assert res["success"] is True
    anomalies = res["anomalies_detected"]

    pp_anom = next(
        (a for a in anomalies if a["vulnerability_class"] == "prototype_pollution"),
        None,
    )
    assert pp_anom is not None
    assert "metis_polluted" in pp_anom["indicator"]

    xss_anom = next((a for a in anomalies if a["vulnerability_class"] == "xss"), None)
    assert xss_anom is not None
    assert "metis_xss_probe" in xss_anom["indicator"]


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
    assert loose_origin["severity"] == "high"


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


def test_generate_waf_evasion_variants_out_of_box_techniques() -> None:
    rce_variants = generate_variants(
        payload="cat /etc/passwd",
        vulnerability_type="rce",
    )
    rce_techs = [v["technique"] for v in rce_variants]
    assert "arithmetic_subshell" in rce_techs
    assert "cli_argument_flag" in rce_techs
    assert "newline_delimiter" in rce_techs

    xss_variants = generate_variants(
        payload="<script>alert(1)</script>",
        vulnerability_type="xss",
    )
    xss_techs = [v["technique"] for v in xss_variants]
    assert "attribute_breakout_autofocus" in xss_techs
    assert "template_literal_expression" in xss_techs
    assert "prototype_pollution_probe" in xss_techs
    assert "mxss_namespace_confusion" in xss_techs
