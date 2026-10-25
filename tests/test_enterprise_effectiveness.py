"""Tests for enterprise program effectiveness capabilities.

Covers:
1. WAF & bot defense classification and differential proxy reporting.
2. Client-side JS route, parameter, and secret extraction.
3. Dynamic anti-CSRF token and tenant correlation across principals.
4. Semantic JSON AST key sorting and volatile token masking for differential oracles.
5. Stateful multi-step business workflow recording and attack chain synthesis.
6. Standalone executable Python PoC reproduction script generation.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext


if TYPE_CHECKING:
    from pathlib import Path

from metis.report.writer import (
    generate_standalone_poc_script,
    write_vulnerabilities,
)
from metis.tools.primitives.tools import (
    clear_primitives,
    hydrate_primitives_from_disk,
    list_workflow_states,
    record_workflow_state,
    synthesize_attack_chains,
)
from metis.tools.principals.tools import (
    _substitute_principal_tokens,
    clear_principals,
    get_principal_record,
    register_principal,
)
from metis.tools.proxy.caido_api import (
    apply_modifications,
    compute_response_diff,
    detect_waf_block,
)
from metis.tools.proxy.tools import (
    _format_replay_tool_result,
    extract_endpoints_from_js,
    generate_waf_evasion_variants,
)
from metis.tools.validators.tools import (
    evaluate_boolean_differential,
    normalize_dynamic_response,
)


def _tctx(tool_name: str, args: dict[str, Any]) -> ToolContext[Any]:
    raw = json.dumps(args)
    return ToolContext(
        context={},
        tool_name=tool_name,
        tool_call_id=f"call-{tool_name}",
        tool_arguments=raw,
    )


async def _invoke(tool: Any, args: dict[str, Any]) -> dict[str, Any]:
    tctx = _tctx(tool.name, args)
    raw = await tool.on_invoke_tool(tctx, json.dumps(args))
    return json.loads(raw)


# =========================================================================
# 1. WAF & Bot Defense Detection
# =========================================================================


def test_detect_waf_block_cloudflare() -> None:
    headers = {"Server": "cloudflare", "CF-RAY": "8a1b2c3d4e5f-DFW"}
    body = (
        "<html><title>Attention Required! | Cloudflare</title>"
        "<body>Error code: 1020</body></html>"
    )
    res = detect_waf_block(403, headers, body)
    assert res is not None
    assert res["blocked_by_waf"] is True
    assert "Cloudflare" in res["waf_provider"]
    assert "evasion_advisory" in res


def test_detect_waf_block_aws_waf() -> None:
    headers = {"x-amzn-errortype": "ForbiddenException"}
    body = "{" + '"message": "Request blocked by AWS WAF"}'
    res = detect_waf_block(403, headers, body)
    assert res is not None
    assert res["blocked_by_waf"] is True
    assert "AWS WAF" in res["waf_provider"]


def test_detect_waf_block_akamai() -> None:
    headers = {"Server": "AkamaiGHost"}
    body = "<html><body>Access Denied. Reference &#32;&#35;18.a1b2c3d4</body></html>"
    res = detect_waf_block(403, headers, body)
    assert res is not None
    assert res["blocked_by_waf"] is True
    assert "Akamai" in res["waf_provider"]


def test_detect_waf_block_clean_response() -> None:
    headers = {"Server": "nginx", "Content-Type": "application/json"}
    body = json.dumps({"error": "Unauthorized user profile access"})
    res = detect_waf_block(403, headers, body)
    assert res is None


def test_compute_response_diff_attaches_waf() -> None:
    base = {"status_code": 200, "length": 100, "body": "OK"}
    rep = {
        "status_code": 403,
        "length": 500,
        "headers": {"cf-ray": "12345"},
        "body": "Attention Required! | Cloudflare error code: 1020",
    }
    diff = compute_response_diff(base, rep, {})
    assert diff is not None
    assert "waf_detection" in diff
    assert diff["waf_detection"]["blocked_by_waf"] is True


def test_format_replay_tool_result_surfaces_waf() -> None:
    replay = {
        "status": "DONE",
        "session_id": "sess-1",
        "request_id": "req-1",
        "elapsed_ms": 120,
        "response_raw": (
            b"HTTP/1.1 403 Forbidden\r\n"
            b"CF-RAY: 12345\r\n\r\n"
            b"Attention Required! | Cloudflare error code: 1020"
        ),
        "diff_from_baseline": {
            "waf_detection": {
                "blocked_by_waf": True,
                "waf_provider": "Cloudflare",
                "evasion_advisory": "Test bypass",
            }
        },
    }
    formatted = json.loads(_format_replay_tool_result(replay))
    assert formatted["blocked_by_waf"] is True
    assert "waf_detection" in formatted


@pytest.mark.asyncio
async def test_generate_waf_evasion_variants_sqli() -> None:
    payload = "' UNION SELECT username, password FROM users--"
    res = await _invoke(
        generate_waf_evasion_variants,
        {"payload": payload, "vulnerability_type": "sqli"},
    )
    assert res["success"] is True
    assert res["total_variants"] >= 4
    techs = [v["technique"] for v in res["variants"]]
    assert "comment_slicing" in techs
    assert "double_url_encoding" in techs
    assert "line_break_whitespace" in techs


@pytest.mark.asyncio
async def test_generate_waf_evasion_variants_rce() -> None:
    payload = "cat /etc/passwd"
    res = await _invoke(
        generate_waf_evasion_variants,
        {"payload": payload, "vulnerability_type": "rce"},
    )
    assert res["success"] is True
    techs = [v["technique"] for v in res["variants"]]
    assert "ifs_space_replacement" in techs
    assert "brace_expansion" in techs
    assert "base64_pipeline" in techs


@pytest.mark.asyncio
async def test_generate_waf_evasion_variants_ssrf() -> None:
    payload = "http://169.254.169.254/latest/meta-data/"
    res = await _invoke(
        generate_waf_evasion_variants,
        {"payload": payload, "vulnerability_type": "ssrf"},
    )
    assert res["success"] is True
    techs = [v["technique"] for v in res["variants"]]
    assert "decimal_ip" in techs
    assert "hex_ip" in techs
    assert "dns_rebinding_wildcard" in techs
    dec_variant = next(v for v in res["variants"] if v["technique"] == "decimal_ip")
    assert "2852039166" in dec_variant["payload"]


@pytest.mark.asyncio
async def test_generate_waf_evasion_variants_xss() -> None:
    payload = "<script>alert(1)</script>"
    res = await _invoke(
        generate_waf_evasion_variants,
        {"payload": payload, "vulnerability_type": "xss"},
    )
    assert res["success"] is True
    techs = [v["technique"] for v in res["variants"]]
    assert "svg_event_handler" in techs
    assert "unicode_escaped_tag" in techs


def test_apply_modifications_transmute_zone_json() -> None:
    components = {
        "method": "GET",
        "url_path": "/api/users?user=admin&role=auditor",
        "headers": {"Host": "target.test"},
        "body": "",
    }
    mods = {"transmute_zone": "json"}
    modified = apply_modifications(
        components,
        mods,
        full_url="https://target.test/api/users?user=admin&role=auditor",
    )
    assert modified["method"] == "POST"
    assert modified["url"] == "https://target.test/api/users"
    assert "application/json" in modified["headers"]["Content-Type"]
    parsed = json.loads(modified["body"])
    assert parsed["user"] == "admin"
    assert parsed["role"] == "auditor"


def test_apply_modifications_transmute_zone_multipart() -> None:
    components = {
        "method": "GET",
        "url_path": "/search?q=test_query",
        "headers": {"Host": "target.test"},
        "body": "",
    }
    mods = {"transmute_zone": "multipart"}
    modified = apply_modifications(
        components,
        mods,
        full_url="https://target.test/search?q=test_query",
    )
    assert modified["method"] == "POST"
    assert modified["url"] == "https://target.test/search"
    assert "multipart/form-data; boundary=" in modified["headers"]["Content-Type"]
    assert 'name="q"' in modified["body"]
    assert "test_query" in modified["body"]


# =========================================================================
# 2. Client-Side JS Route & Secret Extraction
# =========================================================================


@pytest.mark.asyncio
async def test_extract_endpoints_from_js_direct() -> None:
    js_code = """
    function getProfile(userId) {
        return fetch('/api/v2/users/' + userId, {
            method: 'GET',
            headers: {'Authorization': 'Bearer ' + token}
        });
    }
    const adminUrl = "/admin/internal/metrics";
    const apiKey = "sk_live_1234567890abcdef123456";
    const url = new URLSearchParams(window.location.search);
    const tenant = url.get("tenant_id");
    const role = params.get("account_type");
    """
    res = await _invoke(
        extract_endpoints_from_js,
        {"js_content": js_code, "base_url": "https://app.test"},
    )
    assert res["success"] is True
    assert any("/api/v2/users" in ep for ep in res["endpoints"])
    assert any("/admin/internal/metrics" in ep for ep in res["endpoints"])
    assert "tenant_id" in res["parameters"]
    assert "account_type" in res["parameters"]
    assert len(res["potential_secrets"]) > 0


# =========================================================================
# 3. Dynamic Anti-CSRF & Tenant Token Correlation
# =========================================================================


@pytest.mark.asyncio
async def test_register_principal_with_csrf() -> None:
    clear_principals()
    res = await _invoke(
        register_principal,
        {
            "name": "attacker_bob",
            "role": "member",
            "tenant_id": "tenant-bob-123",
            "csrf_token": "csrf-token-secret-bob",
        },
    )
    assert res["success"] is True
    rec = get_principal_record("attacker_bob")
    assert rec is not None
    assert rec["csrf_token"] == "csrf-token-secret-bob"  # noqa: S105
    assert rec["tenant_id"] == "tenant-bob-123"


def test_substitute_principal_tokens() -> None:
    source_rec = {"name": "alice", "tenant_id": "tenant-alice", "csrf_token": "csrf-alice"}
    target_rec = {"name": "bob", "tenant_id": "tenant-bob", "csrf_token": "csrf-bob-updated"}

    headers = {
        "Content-Type": "application/json",
        "X-CSRF-Token": "csrf-alice",
        "X-Tenant-ID": "tenant-alice",
    }
    body = json.dumps({"action": "transfer", "amount": 100, "csrf_token": "csrf-alice"})

    new_hdrs, new_body = _substitute_principal_tokens(headers, body, source_rec, target_rec)
    assert new_hdrs["X-CSRF-Token"] == "csrf-bob-updated"
    assert new_hdrs["X-Tenant-ID"] == "tenant-bob"

    assert new_body is not None
    parsed = json.loads(new_body)
    assert parsed["csrf_token"] == "csrf-bob-updated"  # noqa: S105
    assert parsed["amount"] == 100


# =========================================================================
# 4. Semantic Noise Masking for Differential Oracles
# =========================================================================


def test_normalize_dynamic_response_json() -> None:
    json_1 = json.dumps(
        {
            "user": "alice",
            "csrf_token": "abc123nonce",
            "timestamp": 1729000000,
            "trace_id": "trace-uuid-1111",
            "items": [1, 2],
        }
    )
    json_2 = json.dumps(
        {
            "trace_id": "trace-uuid-9999",
            "items": [1, 2],
            "csrf_token": "xyz987nonce",
            "user": "alice",
            "timestamp": 1729009999,
        }
    )
    norm_1 = normalize_dynamic_response(json_1)
    norm_2 = normalize_dynamic_response(json_2)
    assert norm_1 == norm_2


def test_normalize_dynamic_response_html_nonces() -> None:
    html_1 = (
        '<script nonce="randomNonce123">console.log(1);</script>'
        '<input name="csrf_token" value="t1">'
    )
    html_2 = (
        '<script nonce="differentNonce999">console.log(1);</script>'
        '<input name="csrf_token" value="t2">'
    )
    norm_1 = normalize_dynamic_response(html_1)
    norm_2 = normalize_dynamic_response(html_2)
    assert norm_1 == norm_2


def test_evaluate_boolean_differential_with_dynamic_json() -> None:
    base = json.dumps({"status": "ok", "nonce": "n1", "ts": 100, "data": "same"})
    true_resp = json.dumps({"status": "ok", "nonce": "n2", "ts": 200, "data": "same"})
    false_resp = json.dumps({"status": "error", "nonce": "n3", "ts": 300, "data": "different"})

    res = evaluate_boolean_differential(
        baseline_status=200,
        baseline_body=base,
        true_status=200,
        true_body=true_resp,
        false_status=404,
        false_body=false_resp,
    )
    assert res["is_verified"] is True
    assert res["verdict"] == "verified_boolean_differential"


# =========================================================================
# 5. Stateful Workflow State Recording & Permutation Chains
# =========================================================================


@pytest.mark.asyncio
async def test_workflow_state_recording_and_synthesis(tmp_path: Path) -> None:
    hydrate_primitives_from_disk(tmp_path)
    clear_primitives()

    rec1 = await _invoke(
        record_workflow_state,
        {
            "workflow_name": "checkout_flow",
            "step_index": 1,
            "step_name": "select_items",
            "endpoint": "/api/cart/checkout",
            "method": "POST",
            "required_params": {"items": ["id-1"]},
        },
    )
    assert rec1["success"] is True

    rec2 = await _invoke(
        record_workflow_state,
        {
            "workflow_name": "checkout_flow",
            "step_index": 2,
            "step_name": "payment_verification",
            "endpoint": "/api/cart/pay",
            "method": "POST",
            "required_params": {"payment_token": "tok_123"},
        },
    )
    assert rec2["success"] is True

    rec3 = await _invoke(
        record_workflow_state,
        {
            "workflow_name": "checkout_flow",
            "step_index": 3,
            "step_name": "order_fulfillment",
            "endpoint": "/api/cart/fulfill",
            "method": "POST",
            "required_params": {"order_id": "ord_999"},
        },
    )
    assert rec3["success"] is True

    states = await _invoke(list_workflow_states, {"workflow_name": "checkout_flow"})
    assert len(states["checkout_flow"]) == 3

    chains_res = await _invoke(synthesize_attack_chains, {})
    assert chains_res["success"] is True
    chain_types = [c["chain_type"] for c in chains_res["chains"]]
    assert "workflow_step_skipping_bypass" in chain_types
    assert "workflow_post_validation_tampering" in chain_types


# =========================================================================
# 6. Standalone Executable PoC Reproduction Script Generation
# =========================================================================


def test_generate_standalone_poc_script() -> None:
    report = {
        "id": "vuln-0042",
        "title": "BOLA / IDOR in Patient Record Export",
        "severity": "high",
        "target": "https://api.healthcare.test",
        "endpoint": "/v1/patients/98234/export",
        "method": "GET",
    }
    script = generate_standalone_poc_script(report)
    assert "vuln-0042" in script
    assert "https://api.healthcare.test" in script
    assert "/v1/patients/98234/export" in script
    assert "import requests" in script
    assert "def main()" in script


def test_write_vulnerabilities_creates_poc_file(tmp_path: Path) -> None:
    report = {
        "id": "vuln-0099",
        "title": "Critical SSRF to Cloud Metadata",
        "severity": "critical",
        "timestamp": "2026-10-25T11:00:00Z",
        "target": "https://test.example.com",
        "endpoint": "/api/webhook/test",
        "method": "POST",
        "poc_script_code": (
            "import requests\n"
            "r = requests.post('https://test.example.com/api/webhook/test', "
            "json={'url': 'http://169.254.169.254/'})\n"
            "print(r.status_code)"
        ),
    }
    saved_ids: set[str] = set()
    count = write_vulnerabilities(tmp_path, [report], saved_ids)
    assert count == 1
    assert "vuln-0099" in saved_ids

    md_path = tmp_path / "vulnerabilities" / "vuln-0099.md"
    poc_path = tmp_path / "pocs" / "vuln-0099_poc.py"

    assert md_path.exists()
    assert poc_path.exists()

    poc_content = poc_path.read_text(encoding="utf-8")
    assert "vuln-0099" in poc_content
    assert "http://169.254.169.254/" in poc_content
