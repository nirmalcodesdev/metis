import base64
import json
from typing import Any

import pytest
from agents.tool_context import ToolContext

from metis.agents.factory import _BASE_TOOLS
from metis.tools.ato.tools import (
    _b64url_encode_json,
    build_oauth_mutations,
    generate_cors_origin_probes,
    inspect_jwt_and_oidc_claims,
)
from metis.tools.callbacks import tools as cb_tools
from metis.tools.finish.tool import (
    _is_target_covered_or_ruled_out,
    _matches_target_class,
    _sweep_late_oob_callbacks,
)
from metis.tools.hypotheses.tools import (
    clear_hypotheses,
    create_hypothesis,
    update_hypothesis,
)
from metis.tools.principals.erg import (
    add_entity,
    build_encoded_id_variants,
    clear_erg,
    extract_entities_from_payload,
    get_cross_principal_fk_candidates,
    get_entities_for_principal,
    is_container_entity_type,
    normalize_entity_type,
    substitute_omni_zone_ids,
)
from metis.tools.principals.tools import (
    _apply_principal_session_update,
    _extract_tokens_and_cookies_from_response,
    _principals_storage,
    _seed_workflow_traffic_internal,
    analyze_differential_responses,
    classify_waf_or_session_expiry,
    clear_principals,
    get_principal_record,
)
from metis.tools.proxy import caido_api
from metis.tools.proxy.caido_api import (
    extract_json_leaf_paths,
    set_nested_json_value,
)
from metis.tools.proxy.rce_sspp import (
    build_sspp_probes,
)
from metis.tools.proxy.tools import group_endpoints_into_workflow_clusters
from metis.tools.xss.tools import (
    analyze_html_reflection_context,
    extract_js_sinks_and_schemas,
)


def test_all_xbow_upgrade_tools_registered_in_factory() -> None:
    expected_tool_names = {
        "harvest_erg_from_traffic",
        "test_relational_idor",
        "audit_oauth_sso_flow",
        "audit_password_reset_flow",
        "audit_cors_surface",
        "trace_dom_xss_sinks",
        "audit_stored_and_blind_xss",
        "audit_sspp_surface",
        "audit_renderer_and_upload_sinks",
        "audit_business_logic_invariants",
    }
    tool_map = {getattr(t, "name", getattr(t, "__name__", None)): t for t in _BASE_TOOLS}
    for expected_name in expected_tool_names:
        assert expected_name in tool_map, f"Missing tool in _BASE_TOOLS: {expected_name}"


def test_erg_normalization_and_container_classification() -> None:
    assert normalize_entity_type("workspace_id") == "workspace"
    assert normalize_entity_type("tenantId") == "tenant"
    assert normalize_entity_type("order_uuid") == "order"
    assert is_container_entity_type("organization") is True
    assert is_container_entity_type("workspace") is True
    assert is_container_entity_type("order") is False
    assert is_container_entity_type("invoice") is False


def test_build_encoded_id_variants() -> None:
    variants = dict(build_encoded_id_variants("user", "42"))
    assert "raw" in variants
    assert variants["raw"] == "42"
    expected_relay = base64.b64encode(b"User:42").decode("ascii")
    expected_gid = base64.b64encode(b"gid://app/User/42").decode("ascii")
    assert any(expected_relay in val for val in variants.values())
    assert any(expected_gid in val for val in variants.values())


def test_substitute_omni_zone_ids_modes() -> None:
    add_entity("owner_user", "organization", "org_999")
    add_entity("owner_user", "invoice", "inv_123")
    add_entity("attacker_user", "organization", "org_001")
    add_entity("attacker_user", "invoice", "inv_888")

    url = "https://app.victim.com/api/invoices/inv_123?org_id=org_999"
    headers = {"X-Tenant-ID": "org_999"}
    body = json.dumps({"organization_id": "org_999", "invoice_id": "inv_123"})

    u_all, h_all, b_all, _ = substitute_omni_zone_ids(
        url, headers, body, "owner_user", "attacker_user", mode="all"
    )
    assert "inv_888" in u_all
    assert "org_001" in u_all
    assert h_all["X-Tenant-ID"] == "org_001"
    assert "inv_888" in (b_all or "")
    assert "org_001" in (b_all or "")

    u_cont, h_cont, b_cont, _ = substitute_omni_zone_ids(
        url, headers, body, "owner_user", "attacker_user", mode="container_only"
    )
    assert "inv_123" in u_cont
    assert "org_001" in u_cont
    assert h_cont["X-Tenant-ID"] == "org_001"
    assert "inv_123" in (b_cont or "")
    assert "org_001" in (b_cont or "")

    u_leaf, h_leaf, _, _ = substitute_omni_zone_ids(
        url, headers, body, "owner_user", "attacker_user", mode="leaf_only"
    )
    assert "inv_888" in u_leaf
    assert "org_999" in u_leaf
    assert h_leaf["X-Tenant-ID"] == "org_999"


def test_extract_entities_from_payload() -> None:
    url = "https://api.target.com/api/workspaces/ws_alpha/documents/doc_999"
    body = json.dumps({
        "account_id": "1002",
        "email": "victim@target.com",
        "items": [{"product_id": "prod_1", "name": "Item 1"}],
    })
    entities, canaries = extract_entities_from_payload(url, body)
    entity_types = {e["entity_type"]: e["entity_id"] for e in entities}
    assert entity_types.get("workspace") == "ws_alpha"
    assert entity_types.get("document") == "doc_999"
    assert "victim@target.com" in canaries


def test_caido_nested_json_paths() -> None:
    data = {"user": {"profile": {"roles": ["viewer", "guest"]}}, "tenant": "t1"}
    paths = extract_json_leaf_paths(data)
    assert "user.profile.roles[0]" in paths
    assert "tenant" in paths

    set_nested_json_value(data, "user.profile.roles[0]", "admin")
    assert data["user"]["profile"]["roles"][0] == "admin"


def test_build_oauth_mutations() -> None:
    auth_url = (
        "https://auth.victim.com/oauth/authorize?"
        "client_id=123&redirect_uri=https://app.victim.com/callback&state=xyz"
    )
    mutations = build_oauth_mutations(auth_url, canary_domain="evil.attacker.com")
    assert len(mutations) > 0
    uris = [m["url"] for m in mutations]
    assert any("evil.attacker.com" in u for u in uris)


def test_generate_cors_origin_probes() -> None:
    probes = dict(generate_cors_origin_probes("https://api.victim.com"))
    assert "null_origin" in probes
    assert probes["null_origin"] == "null"
    assert "arbitrary_origin" in probes
    assert probes["arbitrary_origin"] == "https://metis-cors-canary.com"
    assert "prefix_domain_bypass" in probes


def test_analyze_html_reflection_context() -> None:
    probe = "XSS_PROBE_123"
    html_attr = f'<input value="{probe}" name="search">'
    res_attr = analyze_html_reflection_context(html_attr, probe)
    assert len(res_attr) > 0
    assert res_attr[0]["context"] == "double_quoted_attribute"

    html_script = f'<script>var search = "{probe}";</script>'
    res_script = analyze_html_reflection_context(html_script, probe)
    assert len(res_script) > 0
    assert res_script[0]["context"] == "inline_script"


def test_build_sspp_probes() -> None:
    base = {"username": "alice"}
    probes = build_sspp_probes(base)
    assert len(probes) >= 4
    assert any("__proto__" in p["vector"] for p in probes)
    assert any("constructor.prototype" in p["vector"] for p in probes)


def test_phase1_state_mutating_write_bola_and_nested_fk() -> None:
    # 1. DELETE endpoint returning 204 No Content without canary reflection + post-mutation 404
    del_res = analyze_differential_responses(
        owner_status=200,
        owner_body='{"id":"doc_999","secret":"owner_canary"}',
        attacker_status=204,
        attacker_body="",
        unauth_status=401,
        unauth_body='{"error":"unauthorized"}',
        owner_canaries=["owner_canary"],
        method="DELETE",
        target_has_owner_id=True,
        post_mutation_owner_status=404,
        post_mutation_owner_body='{"error":"not_found"}',
    )
    assert del_res["is_vulnerable"] is True
    assert del_res["verdict"] == "vulnerable_state_mutation_idor"

    # 2. PUT endpoint returning {"updated": true} on owner-scoped ID while unauth is 403
    put_res = analyze_differential_responses(
        owner_status=200,
        owner_body='{"updated":true}',
        attacker_status=200,
        attacker_body='{"updated":true}',
        unauth_status=403,
        unauth_body='{"error":"forbidden"}',
        owner_canaries=["owner_private_email@victim.com"],
        method="PUT",
        target_has_owner_id=True,
    )
    assert put_res["is_vulnerable"] is True
    assert put_res["verdict"] == "vulnerable_state_mutation_idor"

    # 3. POST returning {"status": "ok"} without owner ID -> suspect_write_bola_verify_state
    post_res = analyze_differential_responses(
        owner_status=200,
        owner_body='{"status":"ok"}',
        attacker_status=200,
        attacker_body='{"status":"ok"}',
        unauth_status=401,
        unauth_body="",
        owner_canaries=["owner_private_email@victim.com"],
        method="POST",
        target_has_owner_id=False,
    )
    assert post_res["is_vulnerable"] is False
    assert post_res["verdict"] == "suspect_write_bola_verify_state"

    # 4. Nested foreign-key candidate injection across canonical ERG types
    clear_erg()
    add_entity("victim_b", "invoice", "inv_victim_777")
    add_entity("victim_b", "document", "doc_victim_888")
    nested_payload = json.dumps(
        {
            "title": "Attacker Export",
            "billing": {"invoice_id": "inv_attacker_111"},
            "attachments": [{"document_id": "doc_attacker_222"}],
        }
    )
    mutated_body, fk_subs = get_cross_principal_fk_candidates(
        "victim_b",
        nested_payload,
        foreign_key_fields=["extra_template_id"],
    )
    assert mutated_body is not None
    parsed_mut = json.loads(mutated_body)
    assert parsed_mut["billing"]["invoice_id"] == "inv_victim_777"
    assert parsed_mut["attachments"][0]["document_id"] == "doc_victim_888"
    assert parsed_mut["extra_template_id"] in ("inv_victim_777", "doc_victim_888")
    assert len(fk_subs) == 3


def test_phase2_js_sink_and_postmessage_schema_extractor() -> None:
    sample_js = """
    window.addEventListener('message', function(event) {
        if (event.data.action === 'renderPreview' || event.data.type === 'loadWidget') {
            const target = event.data.redirectUrl;
            document.getElementById('pane').innerHTML = event.data.htmlContent;
        }
    });
    const docId = urlParams.get('docId');
    fetch(`/api/v2/documents/${docId}/content`);
    """
    extracted = extract_js_sinks_and_schemas([sample_js])
    assert "action" in extracted["postmessage_keys"]
    assert "redirectUrl" in extracted["postmessage_keys"]
    assert "htmlContent" in extracted["postmessage_keys"]
    assert "renderPreview" in extracted["postmessage_types"]
    assert "loadWidget" in extracted["postmessage_types"]
    assert "docId" in extracted["query_params"]
    assert any("/api/v2/documents/${docId}/content" in t for t in extracted["cspt_templates"])
    assert any("innerHTML" in s for s in extracted["dom_sinks"])


def test_phase3_jwt_oidc_claim_inspection_and_oauth_mutations() -> None:
    hdr = _b64url_encode_json({"alg": "RS256", "kid": "key-1", "jku": "https://idp.victim.com/jwks.json"})
    payload = _b64url_encode_json(
        {
            "sub": "user_123",
            "email": "victim@company.com",
            "email_verified": False,
            "role": "member",
        }
    )
    fake_jwt = f"{hdr}.{payload}.sig123"
    analysis = inspect_jwt_and_oidc_claims({"Authorization": f"Bearer {fake_jwt}"})
    assert len(analysis) == 1
    risks = analysis[0]["risk_indicators"]
    assert "oidc_unverified_email_claim_collision" in risks
    assert "jwt_external_key_header_jku" in risks
    assert "jwt_kid_header_present" in risks
    assert any(r.startswith("jwt_privilege_claims:") for r in risks)
    assert analysis[0]["alg_none_probe_token"].endswith(".")

    auth_url = (
        "https://auth.victim.com/oauth/authorize?"
        "client_id=123&redirect_uri=https://app.victim.com/callback&state=xyz"
    )
    mutations = build_oauth_mutations(auth_url)
    strategies = {m["strategy"] for m in mutations}
    assert "state_tamper_fixation" in strategies
    assert "scope_privilege_escalation" in strategies


@pytest.mark.asyncio
async def test_phase4_and_5_hypothesis_gates_and_finish_matching() -> None:
    clear_hypotheses()

    def _tctx(tool_name: str, args: dict[str, Any]) -> ToolContext[Any]:
        raw = json.dumps(args)
        return ToolContext(
            context={},
            tool_name=tool_name,
            tool_call_id="call-hyp",
            tool_arguments=raw,
        )

    c_args = {
        "title": "Cross-tenant invoice modification via PUT",
        "surface": "PUT /api/v1/invoices/{id}",
        "cwe": "CWE-639",
        "falsification_test": "Replay PUT across user_a and user_b",
        "priority_score": 90,
    }
    created = json.loads(
        await create_hypothesis.on_invoke_tool(
            _tctx("create_hypothesis", c_args), json.dumps(c_args)
        )
    )
    hyp_id = created["hypothesis_id"]
    assert _matches_target_class(created["hypothesis"], "idor") is True

    # 1. Roadblock (400 Bad Request / missing CSRF) cannot rule out a hypothesis
    rb_args = {
        "hypothesis_id": hyp_id,
        "status": "ruled_out",
        "evidence": "Server returned 400 Bad Request due to missing CSRF header",
    }
    rb_res = json.loads(
        await update_hypothesis.on_invoke_tool(
            _tctx("update_hypothesis", rb_args), json.dumps(rb_args)
        )
    )
    assert rb_res["success"] is False
    assert "ROADBLOCK_NOT_RULED_OUT" in rb_res["error"]

    # 2. Lazy canned tool rule-out without exchange ID or file:line is rejected
    lazy_args = {
        "hypothesis_id": hyp_id,
        "status": "ruled_out",
        "evidence": "audit_access_matrix returned 403 access control enforced",
    }
    lazy_res = json.loads(
        await update_hypothesis.on_invoke_tool(
            _tctx("update_hypothesis", lazy_args), json.dumps(lazy_args)
        )
    )
    assert lazy_res["success"] is False
    assert "LAZY_RULE_OUT_REJECTED" in lazy_res["error"]

    # 3. Valid rule-out with exchange ID + control explanation succeeds and satisfies finish check
    valid_args = {
        "hypothesis_id": hyp_id,
        "status": "ruled_out",
        "evidence": "Ownership check in middleware rejected cross-tenant PUT with HTTP 403",
        "http_exchange_ids": ["req-403-proof"],
    }
    valid_res = json.loads(
        await update_hypothesis.on_invoke_tool(
            _tctx("update_hypothesis", valid_args), json.dumps(valid_args)
        )
    )
    assert valid_res["success"] is True
    assert _is_target_covered_or_ruled_out("idor") is True


def test_phase7_waf_challenge_and_session_expiry_watchdog() -> None:
    """Verify WAF 403 blocks are never classified as 'enforced' and expired JWTs are flagged."""
    # 1. Cloudflare 403 challenge on attacker probe -> 'waf_challenged', NOT 'enforced'
    cf_res = analyze_differential_responses(
        owner_status=200,
        owner_body='{"id": "doc_99", "secret": "owner_secret_data"}',
        attacker_status=403,
        attacker_body="<html><title>Just a moment...</title>__cf_chl_opt</html>",
        attacker_headers={"cf-mitigated": "challenge", "server": "cloudflare"},
        owner_canaries=["owner_secret_data"],
        method="GET",
    )
    assert cf_res["verdict"] == "waf_challenged"
    assert cf_res["waf_provider"] == "Cloudflare"
    assert cf_res["is_vulnerable"] is False

    # 2. Akamai 403 block page -> 'waf_challenged'
    ak_diag = classify_waf_or_session_expiry(
        403,
        {"Server": "AkamaiGHost"},
        "Access Denied. Reference #18.2d34.170000",
    )
    assert ak_diag["is_waf_challenge"] is True
    assert ak_diag["waf_provider"] == "Akamai"

    # 3. Expired owner JWT -> 'stale_owner_session'
    stale_owner = analyze_differential_responses(
        owner_status=401,
        owner_body='{"error": "jwt expired"}',
        attacker_status=403,
        attacker_body='{"error": "Forbidden"}',
        method="GET",
    )
    assert stale_owner["verdict"] == "stale_owner_session"

    # 4. Expired attacker JWT -> 'stale_attacker_session' (not 'enforced')
    stale_att = analyze_differential_responses(
        owner_status=200,
        owner_body='{"id": "doc_99"}',
        attacker_status=401,
        attacker_body='{"error": "token_expired", "message": "Access token expired"}',
        method="GET",
    )
    assert stale_att["verdict"] == "stale_attacker_session"

    # 5. Session refresh extraction & persistence
    clear_principals()
    _principals_storage["user_b"] = {
        "name": "user_b",
        "auth_headers": {"Authorization": "Bearer old_expired_token"},
        "cookies": {"sid": "old_cookie"},
        "sessions_by_origin": {},
    }
    nh, nc = _extract_tokens_and_cookies_from_response(
        {"Set-Cookie": "sid=fresh_cookie_val; Path=/; HttpOnly"},
        '{"data": {"access_token": "eyJhbGciOiJIUzI1NiJ9.fresh_jwt_token_value"}}',
    )
    assert nh["Authorization"].startswith("Bearer eyJhbGci")
    assert nc["sid"] == "fresh_cookie_val"
    updated_rec = _apply_principal_session_update(
        "user_b", nh, nc, "https://api.example.com/v1/login"
    )
    assert updated_rec is not None
    stored = get_principal_record("user_b")
    assert stored is not None
    assert stored["auth_headers"]["Authorization"] == nh["Authorization"]
    assert stored["cookies"]["sid"] == "fresh_cookie_val"


@pytest.mark.asyncio
async def test_phase6_autonomous_workflow_seeder(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify autonomous workflow seeder populates read/write request IDs and ERG entities."""
    clear_principals()
    clear_erg()
    owner_rec = {
        "name": "user_b",
        "auth_headers": {"Authorization": "Bearer owner_tok"},
        "cookies": {},
        "owned_canaries": [],
    }
    _principals_storage["user_b"] = owner_rec

    seq = {"n": 100}

    async def _fake_list_requests(_client: Any, first: int = 40) -> Any:
        _ = first
        return None

    async def _fake_replay_send_raw(_client: Any, raw: bytes, connection: Any) -> dict[str, Any]:
        _ = connection
        seq["n"] += 1
        req_str = raw.decode("utf-8", errors="replace")
        rid = f"seed-req-{seq['n']}"
        if req_str.startswith("POST "):
            resp_body = '{"id": "proj_778899", "name": "seeded-project"}'
            raw_resp = (
                f"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(resp_body)}\r\n\r\n{resp_body}"
            ).encode()
        else:
            resp_body = '{"id": "proj_778899", "email": "user_b@example.com"}'
            raw_resp = (
                f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(resp_body)}\r\n\r\n{resp_body}"
            ).encode()
        return {"request_id": rid, "response_raw": raw_resp}

    monkeypatch.setattr(caido_api, "list_requests_with_client", _fake_list_requests)
    monkeypatch.setattr(caido_api, "replay_send_raw", _fake_replay_send_raw)

    res = await _seed_workflow_traffic_internal(
        object(),
        owner_rec=owner_rec,
        attacker_rec=None,
        base_url="https://app.example.com",
        endpoint_paths=["/api/v1/projects/{id}", "/api/v1/users/me"],
        seed_mutations=True,
        max_endpoints=5,
    )
    assert res["success"] is True
    assert len(res["seeded_read_request_ids"]) >= 2
    assert len(res["seeded_write_request_ids"]) >= 1
    owner_ents = get_entities_for_principal("user_b")
    assert any(e["id"] == "proj_778899" for e in owner_ents)


def test_phase8_business_workflow_clustering() -> None:
    """Verify sprawling JS endpoints are grouped and ranked into business workflow clusters."""
    endpoints = [
        "https://app.example.com/api/v1/organizations/{org_id}/members/invite",
        "https://app.example.com/api/v1/organizations/{org_id}/roles/grant",
        "https://app.example.com/api/v1/auth/oauth/callback",
        "https://app.example.com/api/v1/billing/invoices/{id}/pay",
        "https://app.example.com/api/v1/webhooks/test-delivery",
        "https://app.example.com/api/v1/reports/export-pdf",
    ]
    clusters = group_endpoints_into_workflow_clusters(
        endpoints=endpoints,
        graphql_ops=["mutation InviteOrganizationMember", "mutation ApplyBillingCoupon"],
        dom_sinks=[{"sink": "innerHTML", "snippet": "el.innerHTML = data"}],
        pm_handlers=[{"issue": "missing_origin_validation", "snippet": "window.addEventListener"}],
    )
    cluster_names = [c["workflow_cluster"] for c in clusters]
    assert "tenant_org_rbac_workflow" in cluster_names
    assert "billing_financial_workflow" in cluster_names
    assert "identity_auth_oauth_workflow" in cluster_names
    assert "async_ssrf_webhook_export_workflow" in cluster_names
    assert "client_dom_cspt_postmessage_workflow" in cluster_names
    # Highest mutation density cluster should be ranked first
    assert clusters[0]["priority_score"] >= clusters[-1]["priority_score"]


def test_phase9_pre_finish_late_oast_callback_sweep() -> None:
    """Verify unreported delayed OAST callback hits block finish_scan until reported."""
    cb_tools.clear_callbacks_state()
    cb_tools._routes["/oob-pdf"] = {
        "path": "/oob-pdf",
        "correlation_token": "tok_async_pdf_9911",
        "transport": "local",
    }
    cb_tools._hits.append(
        {
            "id": "hit_1",
            "path": "/oob-pdf",
            "query": "token=tok_async_pdf_9911",
            "remote_address": "10.20.30.40",
            "timestamp": "2026-11-01T15:00:00Z",
        }
    )

    class _DummyReportState:
        def __init__(self, reports: dict[str, dict[str, Any]]) -> None:
            self.vulnerability_reports = reports

    # 1. No vulnerability report cites 'tok_async_pdf_9911' or '/oob-pdf' -> flagged as unreported!
    sweep_unreported = _sweep_late_oob_callbacks(_DummyReportState({}))
    assert sweep_unreported["has_unreported_oob_hits"] is True
    assert len(sweep_unreported["unreported_hits"]) == 1

    # 2. Once filed in a vulnerability report citing the token/path, sweep passes cleanly!
    sweep_reported = _sweep_late_oob_callbacks(
        _DummyReportState(
            {
                "vuln-1": {
                    "title": "Second-Order SSRF in Async PDF Generator",
                    "poc": "Triggered callback to /oob-pdf?token=tok_async_pdf_9911",
                }
            }
        )
    )
    assert sweep_reported["has_unreported_oob_hits"] is False
    cb_tools.clear_callbacks_state()


