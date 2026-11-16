"""Unit tests for the 2026 XSS discovery, tracing, context analysis, and chaining upgrades."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest

from metis.recon.preflight import index_workspace
from metis.skills import RELATED_SKILLS_MAP
from metis.tools.browser_tracer import (
    PRE_NAV_INIT_SCRIPT,
    analyze_csp_header,
    build_postmessage_probe_payloads,
)
from metis.tools.callbacks.tools import (
    _hits,
    clear_callbacks_state,
    get_recorded_hits,
    register_callback_route,
)
from metis.tools.primitives.tools import (
    _synthesize_chains_internal,
    add_primitive,
    clear_primitives,
)
from metis.tools.proxy.caido_api import compute_response_diff
from metis.tools.proxy.source_maps import _persist_unpacked_sources_to_workspace
from metis.tools.proxy.tools import (
    _scan_dom_xss_sinks,
    _scan_postmessage_handlers,
    group_endpoints_into_workflow_clusters,
)


if TYPE_CHECKING:
    from pathlib import Path


def test_browser_tracer_init_script_and_csp_analyzer() -> None:
    assert "Element.prototype" in PRE_NAV_INIT_SCRIPT
    assert "insertAdjacentHTML" in PRE_NAV_INIT_SCRIPT
    assert "securitypolicyviolation" in PRE_NAV_INIT_SCRIPT
    assert "__metis_dispatch_traced_postmessage" in PRE_NAV_INIT_SCRIPT

    empty_csp = analyze_csp_header("")
    assert empty_csp["present"] is False
    assert "no_csp_header" in empty_csp["weaknesses"]

    strict_nonce_csp = analyze_csp_header(
        "default-src 'self'; script-src 'nonce-abc123' 'strict-dynamic' "
        "https://cdn.jsdelivr.net 'unsafe-eval'"
    )
    assert strict_nonce_csp["present"] is True
    assert "missing_base_uri" in strict_nonce_csp["weaknesses"]
    assert "strict_dynamic_gadget_surface" in strict_nonce_csp["weaknesses"]
    assert "unsafe_eval_present" in strict_nonce_csp["weaknesses"]
    assert "wildcard_or_cdn_allowlist" in strict_nonce_csp["weaknesses"]

    pm_payloads = build_postmessage_probe_payloads(
        ["data.widget.html", "data.cmd"], canary="metis9z"
    )
    assert any(isinstance(p, dict) and p.get("widget", {}).get("html") for p in pm_payloads)


def test_scan_dom_xss_sinks_modern_frameworks_and_cspt() -> None:
    js_bundle = """
    // noise vendor sinks
    function noop() { el.innerHTML = ""; }
    function loadImg(x) { img.src = "/static/logo.png"; }

    // real modern app sinks
    function ProfileCard({ bio }) {
        return React.createElement("div", { dangerouslySetInnerHTML: { __html: bio } });
    }
    const q = new URLSearchParams(location.search).get("view");
    el.insertAdjacentHTML("beforeend", q);
    window.location.replace(nextUrl);
    fetch(`/api/v1/reports/${itemId}`).then(r => r.json());
    const safeHtml = sanitizer.bypassSecurityTrustHtml(userBio);
    const tpl = `<div v-html="commentHtml"></div>`;
    """
    sinks = _scan_dom_xss_sinks(js_bundle)
    sink_types = {s["sink_type"] for s in sinks}

    assert "react_dangerously_set_html" in sink_types
    assert "insert_adjacent_html" in sink_types
    assert "location_navigation" in sink_types
    assert "cspt_fetch_interpolation" in sink_types
    assert "angular_bypass_security" in sink_types
    assert "vue_v_html" in sink_types
    assert not any(
        s.get("sink_type") == "inner_outer_html" and '""' in s.get("snippet", "")
        for s in sinks
    )
    severities = [s["severity"] for s in sinks]
    assert severities[0] == "critical"


def test_scan_postmessage_handlers_nested_braces_destructured_and_named() -> None:
    js_bundle = """
    // Nested brace with missing origin check (crossOrigin keyword must NOT cause false safety!)
    window.addEventListener("message", async (ev) => {
        if (!ev.data) { return; }
        const crossOriginFlag = true;
        document.getElementById("out").innerHTML = ev.data.html;
    });

    // Destructured params with weak endsWith origin check
    window.addEventListener("message", ({ data, origin }) => {
        if (!origin.endsWith("target.com")) { return; }
        eval(data.cmd);
    });

    // Named listener reference
    window.addEventListener("message", widgetRouter.onMessage);

    // BroadcastChannel
    const bc = new BroadcastChannel("auth_sync");
    """
    handlers = _scan_postmessage_handlers(js_bundle)
    issues = {h["issue"] for h in handlers}

    assert "missing_origin_validation" in issues
    assert "loose_origin_validation" in issues
    assert "named_postmessage_listener" in issues
    assert "broadcast_channel_surface" in issues

    missing_ev = [h for h in handlers if h["issue"] == "missing_origin_validation"]
    assert any(h["has_execution_sink"] and h["severity"] == "critical" for h in missing_ev)


def test_workflow_cluster_scoring_client_dom_surface() -> None:
    clusters = group_endpoints_into_workflow_clusters(
        endpoints=["/api/v1/users/profile"],
        dom_sinks=[{"sink_type": "cspt_fetch_interpolation", "severity": "critical"}],
        pm_handlers=[{"issue": "missing_origin_validation", "severity": "critical"}],
    )
    pm_cluster = next(
        c for c in clusters if c["workflow_cluster"] == "client_dom_cspt_postmessage_workflow"
    )
    assert pm_cluster["priority_score"] >= 16
    assert "cspt_fetch_interpolation" in pm_cluster["sample_endpoints"]


def test_persist_unpacked_sources_to_workspace_prevents_traversal(tmp_path: Path) -> None:
    sources = [
        "webpack:///node_modules/lodash/index.js",
        "webpack:///./src/pages/admin.tsx",
        "../../outside_secret.txt",
    ]
    contents = [
        "vendor code",
        "export function Admin() { return <div />; }",
        "should stay contained",
    ]
    with patch.dict(os.environ, {"METIS_SOURCEMAP_DIR": str(tmp_path)}):
        out_dir, count = _persist_unpacked_sources_to_workspace(
            "https://app.example.com/static/main.js.map",
            sources,
            contents,
        )

    assert out_dir is not None
    assert count == 2
    assert (tmp_path / "app.example.com" / "src" / "pages" / "admin.tsx").exists()
    assert not (tmp_path.parent / "outside_secret.txt").exists()
    assert (tmp_path / "app.example.com" / "outside_secret.txt").exists()


def test_compute_response_diff_reflection_context_classification() -> None:
    baseline = {
        "status_code": 200,
        "length": 100,
        "headers": {"Content-Type": "text/html"},
        "body": "<html><body>Hello guest</body></html>",
    }
    replay_attr = {
        "status_code": 200,
        "length": 150,
        "headers": {"Content-Type": "text/html"},
        "body": '<html><body><a href="metis" onclick="x()">Hi</a></body></html>',
    }
    diff_attr = compute_response_diff(
        baseline,
        replay_attr,
        modifications={"params": {"next": 'metis"'}},
    )
    assert diff_attr is not None
    assert diff_attr["reflection_contexts"]
    ctx_entry = diff_attr["reflection_contexts"][0]
    assert ctx_entry["context"] == "url_attribute"
    assert '"' in ctx_entry["surviving_special_chars"]

    replay_json_block = {
        "status_code": 200,
        "length": 150,
        "headers": {"Content-Type": "text/html"},
        "body": (
            '<html><script id="__NEXT_DATA__" type="application/json">'
            '{"q":"metis7x"}</script></html>'
        ),
    }
    diff_json = compute_response_diff(
        baseline,
        replay_json_block,
        modifications={"params": {"q": "metis7x"}},
    )
    assert diff_json is not None
    assert diff_json["reflection_contexts"][0]["context"] == "script_json_or_config_block"


def test_synthesize_xss_and_client_chains() -> None:
    clear_primitives()
    try:
        add_primitive(
            "cspt_sink",
            "fetch(`/api/docs/${id}`)",
            "https://app.target.com/docs",
            "CSPT path",
        )
        add_primitive(
            "file_upload_sink",
            "/api/upload",
            "https://app.target.com/upload",
            "Avatar upload",
        )
        add_primitive(
            "prototype_pollution",
            "__proto__[src]",
            "https://app.target.com/search",
            "CSPP query",
        )
        add_primitive(
            "xss_sink",
            "<div dangerouslySetInnerHTML>",
            "https://sub.target.com/widget",
            "XSS",
        )
        add_primitive(
            "cache_poisoning",
            "X-Forwarded-Host",
            "https://sub.target.com/widget",
            "Unkeyed header",
        )
        add_primitive(
            "cors_reflection",
            "ACA-Origin: *.target.com",
            "https://api.target.com/me",
            "Wildcard CORS",
        )

        chains = _synthesize_chains_internal()
        chain_types = {c["chain_type"] for c in chains}

        assert "cspt_to_dom_xss" in chain_types
        assert "prototype_pollution_to_dom_xss" in chain_types
        assert "cache_poisoning_to_stored_xss" in chain_types
        assert "sibling_xss_to_cross_origin_bypass" in chain_types
        assert "file_upload_to_stored_xss" in chain_types
    finally:
        clear_primitives()


def test_preflight_indexes_client_and_template_xss_sinks(tmp_path: Path) -> None:
    src = tmp_path / "Widget.tsx"
    src.write_text(
        "export function Widget({ body }: { body: string }) {\n"
        "  return <div dangerouslySetInnerHTML={{ __html: body }} />;\n"
        "}\n",
        encoding="utf-8",
    )
    index = index_workspace(str(tmp_path))
    assert any(
        s.category == "xss_and_client_dom_sink" and s.cwe == "CWE-79"
        for s in index.sinks
    )


@pytest.mark.asyncio
async def test_callback_injection_ledger_and_telemetry() -> None:
    clear_callbacks_state()
    corr_val = "bxss-tok-01"
    try:
        res = await register_callback_route(
            path="/bxss",
            correlation_token=corr_val,
            transport="local",
            injection_point="POST /api/support/tickets -> body.subject",
            request_id="req-999",
        )
        assert "blind_xss_telemetry" in res
        assert "location.origin" in res["blind_xss_telemetry"]["telemetry_fetch_expression"]
        assert (
            res["injection_metadata"]["injection_point"]
            == "POST /api/support/tickets -> body.subject"
        )

        _hits.append({"path": "/bxss", "query": f"token={corr_val}&origin=https://admin.target.com"})
        hits = get_recorded_hits(token_filter=corr_val, poll_remote=False)
        assert len(hits) == 1
        assert hits[0]["injection_metadata"]["request_id"] == "req-999"
    finally:
        clear_callbacks_state()


def test_related_skills_map_includes_prototype_pollution() -> None:
    assert "prototype_pollution" in RELATED_SKILLS_MAP["xss"]
    assert "browser_security" in RELATED_SKILLS_MAP["xss"]
