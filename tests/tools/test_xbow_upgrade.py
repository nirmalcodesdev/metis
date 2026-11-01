import base64
import json

from metis.agents.factory import _BASE_TOOLS
from metis.tools.ato.tools import (
    build_oauth_mutations,
    generate_cors_origin_probes,
)
from metis.tools.principals.erg import (
    add_entity,
    build_encoded_id_variants,
    extract_entities_from_payload,
    is_container_entity_type,
    normalize_entity_type,
    substitute_omni_zone_ids,
)
from metis.tools.proxy.caido_api import (
    extract_json_leaf_paths,
    set_nested_json_value,
)
from metis.tools.proxy.rce_sspp import (
    build_sspp_probes,
)
from metis.tools.xss.tools import (
    analyze_html_reflection_context,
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
