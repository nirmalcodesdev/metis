"""Open-world chain engine tests (METIS_MASTER_PLAN §3.1-3.5).

Covers: capability lattice closure, open-world kind recording, bindings and
redaction, the note-vs-bound rule, backward planning classifications,
provenance replay, hop failure classification with replan guidance, write-hop
approval, and the state-checked finish gate.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock, patch

import pytest

from metis.tools.finish.tool import _check_unchained_primitives
from metis.tools.primitives.lattice import (
    get_lattice,
    plan_to_objective,
    reset_lattice_cache,
)
from metis.tools.primitives.tools import (
    _build_bound_templates_for_primitives,
    _classify_hop_failure,
    _fill_redacted_headers,
    _held_capabilities,
    _normalize_binding,
    add_primitive,
    clear_primitives,
    execute_attack_chain_internal,
    hydrate_primitives_from_disk,
)


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def _reset_state(tmp_path: Path) -> Any:
    clear_primitives()
    hydrate_primitives_from_disk(tmp_path)
    reset_lattice_cache()
    yield
    clear_primitives()
    reset_lattice_cache()


# --------------------------------------------------------------------- lattice


def test_lattice_closure_and_aliases() -> None:
    lattice = get_lattice()
    # Legacy alias resolves to the canonical namespaced capability.
    assert lattice.canonical("cap:ssrf_internal") == "net:ssrf:internal"
    # exec:rce implies file read/write and a shell (the plan's own example).
    expanded = lattice.expand(["exec:rce"])
    assert {"exec:rce", "file:read", "file:write", "shell:any", "exec:command"} <= set(expanded)
    # cloud:metadata -> cloud:iam:temp (plan example).
    assert "cloud:iam:temp" in lattice.expand(["cloud:metadata"])


def test_kind_catalog_has_legacy_and_open_kinds() -> None:
    lattice = get_lattice()
    for legacy in ("leaked_uuid", "ssrf_sink", "rce_sink", "bfla_endpoint", "other"):
        assert lattice.kind_spec(legacy) is not None
    # The discovery kinds where failed chains stopped (§3.1).
    for new in ("vault_endpoint", "redis_endpoint", "idor_object_access", "topology_intel"):
        assert lattice.kind_spec(new) is not None
    # Intel kinds never produce capabilities.
    assert lattice.kind_spec("topology_intel").produces == frozenset()


# ------------------------------------------------------------ record open-world


def test_unknown_kind_recorded_open_world() -> None:
    result = add_primitive(
        primitive_type="cache_key_confusion",
        value="X-Original-URL: /admin",
        source_surface="https://t.com/",
        description="Uncatalogued primitive kind with a declared effect",
        produces=["cache:poisoned"],
    )
    assert result["success"] is True
    record = result["primitive"]
    assert record["in_catalog"] is False
    assert "cache:poisoned" in record["capabilities_produced"]


def test_intel_primitive_yields_no_capability() -> None:
    result = add_primitive(
        primitive_type="topology_intel",
        value="Redis at 10.0.2.15:6379 reported empty",
        source_surface="internal",
        description="Negative result — intel, not a capability",
        intel=True,
    )
    assert result["success"] is True
    assert result["primitive"]["capabilities_produced"] == []
    assert result["primitive"]["intel"] is True


# ------------------------------------------------------------------- bindings


def test_binding_redacts_sensitive_headers_at_rest() -> None:
    binding = _normalize_binding(
        {
            "method": "GET",
            "url": "https://t.com/admin",
            "headers": {"Authorization": "Bearer super-secret", "X-Trace": "ok"},
            "auth_principal": "user_a",
        },
        auth_principal=None,
    )
    assert binding is not None
    assert binding["headers"]["Authorization"] == "<redacted:user_a>"
    assert binding["headers"]["X-Trace"] == "ok"
    assert binding["auth_principal"] == "user_a"


def test_redacted_headers_refilled_from_principal_session() -> None:
    from metis.tools.principals import tools as principals_tools

    with principals_tools._principals_lock:
        principals_tools._principals_storage["user_a"] = {
            "auth_headers": {"Authorization": "Bearer live-session"},
        }

    filled, missing = _fill_redacted_headers({"Authorization": "<redacted:user_a>"})
    assert missing is None
    assert filled["Authorization"] == "Bearer live-session"

    filled2, missing2 = _fill_redacted_headers({"Authorization": "<redacted:user_b>"})
    assert missing2 == "user_b"
    assert filled2["Authorization"] == "<redacted:user_b>"


def test_executable_primitive_without_binding_is_a_note() -> None:
    result = add_primitive(
        primitive_type="rce_sink",
        value="template injection",
        source_surface="https://t.com/export",
        description="Claimed RCE with no exchange recorded",
    )
    assert result["primitive"]["binding_status"] == "note"
    # A note's capabilities are claims: they must not count as held.
    held = _held_capabilities([result["primitive"]])
    assert "exec:rce" not in held


def test_bound_primitive_capabilities_count_as_held() -> None:
    result = add_primitive(
        primitive_type="file_read_primitive",
        value="..%2f..%2fetc/passwd",
        source_surface="https://t.com/download",
        description="LFI proven with an exchange",
        binding=json.dumps(
            {"method": "GET", "url": "https://t.com/download?file=..%2fetc%2fpasswd"}
        ),
        oracle=json.dumps({"contains": ["root:x:"]}),
    )
    assert result["primitive"]["binding_status"] == "bound"
    held = _held_capabilities([result["primitive"]])
    assert "file:read" in held


def test_material_primitive_value_is_evidence_even_without_binding() -> None:
    result = add_primitive(
        primitive_type="leaked_uuid",
        value="usr-1234",
        source_surface="https://t.com/api/users",
        description="UUID leaked in a public listing",
    )
    assert result["primitive"]["binding_status"] == "material"
    held = _held_capabilities([result["primitive"]])
    assert "identity:user_uuid" in held


# ------------------------------------------------------------- backward plans


def test_backward_plan_reachable_with_hop_library() -> None:
    lattice = get_lattice()
    primitives = [
        {
            "id": "p1",
            "primitive_type": "rce_sink",
            "binding_status": "bound",
            "capabilities_produced": ["exec:rce"],
            "source_surface": "https://t.com/export",
        },
    ]
    # secret store read from RCE: file read -> signing key -> forge -> cred:any
    result = plan_to_objective(
        _held_capabilities(primitives),
        lattice.objective("secret_store_read").requires,
        primitives,
        objective_id="secret_store_read",
    )
    assert result.status == "reachable"
    assert len(result.plan) >= 1
    assert all(step.via in {"hop", "primitive"} for step in result.plan)


def test_backward_plan_surface_gap_names_the_producer() -> None:
    lattice = get_lattice()
    result = plan_to_objective([], lattice.objective("account_takeover").requires, [])
    assert result.status == "surface_gap"
    detail = result.gap_detail
    assert "impact:account_takeover" in detail["producers_blocked"]
    assert (
        "bfla_endpoint" in detail["producers_blocked"]["impact:account_takeover"]["producer_kinds"]
    )


def test_backward_plan_hop_library_gap_for_unknown_capability() -> None:
    result = plan_to_objective([], ["warp:drive"], [])
    assert result.status == "hop_library_gap"
    assert "warp:drive" in result.gap_detail["capabilities_with_no_producer"]


def test_provenance_replay_prepends_unbound_evidence_sources() -> None:
    uuid_prim = add_primitive(
        primitive_type="leaked_uuid",
        value="usr-abc",
        source_surface="https://t.com/api/users/public",
        description="Victim UUID leaked publicly",
    )
    bfla = add_primitive(
        primitive_type="bfla_endpoint",
        value="/api/admin/users/{id}/promote",
        source_surface="https://t.com/api/admin/users/{id}/promote",
        description="Admin promotion without authz",
    )
    lattice = get_lattice()
    non_intel = [uuid_prim["primitive"], bfla["primitive"]]
    result = plan_to_objective(
        _held_capabilities(non_intel),
        lattice.objective("account_takeover").requires,
        non_intel,
        objective_id="account_takeover",
    )
    assert result.status == "reachable"
    # The leaked-uuid exchange is replayed before the chain uses its capability.
    assert uuid_prim["primitive_id"] in result.provenance
    templates = _build_bound_templates_for_primitives(
        [by_id for by_id in non_intel if by_id["id"] == uuid_prim["primitive_id"]],
        "objective_plan",
    )
    assert templates[0]["binding_quality"] == "synthetic"


# ----------------------------------------------------------------- execution


def _mk_chain(
    primitives: list[dict[str, Any]], *, objective_id: str | None = None
) -> dict[str, Any]:
    from metis.tools.primitives.lattice import PlanResult, PlanStep
    from metis.tools.primitives.tools import _objective_chain_candidate

    plan_steps = tuple(
        PlanStep(
            via="primitive",
            capabilities_produced=frozenset({"cap:test"}),
            detail={
                "primitive_id": p["id"],
                "primitive_kind": p["primitive_type"],
                "surface": p["source_surface"],
                "binding_status": p.get("binding_status", "note"),
                "action": "test action",
            },
        )
        for p in primitives
    )
    result = PlanResult(
        status="reachable",
        objective_id=objective_id or "custom",
        requires=frozenset({"cap:test"}),
        plan=plan_steps,
    )
    lattice = get_lattice()
    return _objective_chain_candidate(
        result,
        {p["id"]: p for p in primitives},
        lattice,
    )


def _store_chain(chain: dict[str, Any]) -> dict[str, Any]:
    from metis.tools.primitives import tools as prim_tools

    with prim_tools._primitives_lock:
        prim_tools._synthesized_chains_storage[chain["chain_id"]] = chain
    return chain


@pytest.mark.asyncio
async def test_chain_replays_real_binding_not_fiction() -> None:
    prim = add_primitive(
        primitive_type="ssrf_sink",
        value="https://t.com/fetch?url=",
        source_surface="https://t.com/fetch?url=",
        description="SSRF with a bound exchange",
        binding=json.dumps(
            {
                "method": "GET",
                "url": "https://t.com/fetch?url=http://169.254.169.254/latest/meta-data/",
                "headers": {"X-Forwarded-For": "10.0.0.9"},
            }
        ),
        oracle=json.dumps({"contains": ["ami-id"]}),
    )
    chain = _mk_chain([prim["primitive"]])
    _store_chain(chain)
    assert chain["bound_request_templates"][0]["binding_quality"] == "real"
    assert chain["binding_quality"] == "real"

    mock_resp = AsyncMock()
    mock_resp.status_code = 200
    mock_resp.text = "ami-id: ami-0123\ninstance-id: i-9"
    mock_resp.headers = {}
    with patch("httpx.AsyncClient.request", side_effect=[mock_resp]) as mocked:
        res = await execute_attack_chain_internal(chain["chain_id"])
    assert res["success"] is True
    assert res["status"] == "VERIFIED"
    # The replayed request is the bound exchange — same URL, same headers.
    assert mocked.call_args.kwargs["url"].endswith("latest/meta-data/")
    assert mocked.call_args.kwargs["headers"]["X-Forwarded-For"] == "10.0.0.9"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "body", "expected"),
    [
        (403, "Forbidden", "auth_rejected"),
        (403, "Request blocked by cloudflare", "blocked_filter"),
        (404, "nope", "not_found"),
        (400, "bad request", "not_found"),
        (200, "unrelated body", "oracle_failed"),
    ],
)
async def test_hop_failure_classification_and_replan(status: int, body: str, expected: str) -> None:
    assert _classify_hop_failure(status, body, None) == expected

    prim = add_primitive(
        primitive_type="ssrf_sink",
        value="https://t.com/fetch?url=",
        source_surface="https://t.com/fetch?url=",
        description="SSRF sink",
        binding=json.dumps({"method": "GET", "url": "https://t.com/fetch?url=x"}),
        oracle=json.dumps({"contains": ["ami-id"]}),
    )
    chain = _mk_chain([prim["primitive"]])
    _store_chain(chain)

    mock_resp = AsyncMock()
    mock_resp.status_code = status
    mock_resp.text = body
    mock_resp.headers = {}
    with patch("httpx.AsyncClient.request", side_effect=[mock_resp]):
        res = await execute_attack_chain_internal(chain["chain_id"])
    assert res["success"] is False
    assert res["failure_classification"] == expected
    assert res["failure_replan"]
    assert isinstance(res["failure_replan"], str)


@pytest.mark.asyncio
async def test_connection_error_classified_unreachable() -> None:
    prim = add_primitive(
        primitive_type="ssrf_sink",
        value="https://t.com/fetch?url=",
        source_surface="https://t.com/fetch?url=",
        description="SSRF sink",
        binding=json.dumps({"method": "GET", "url": "https://10.255.255.1/fetch"}),
        oracle=json.dumps({"contains": ["ami-id"]}),
    )
    chain = _mk_chain([prim["primitive"]])
    _store_chain(chain)
    with patch(
        "httpx.AsyncClient.request",
        side_effect=httpx_connect_error(),
    ):
        res = await execute_attack_chain_internal(chain["chain_id"])
    assert res["success"] is False
    assert res["failure_classification"] == "unreachable"


def httpx_connect_error() -> Exception:
    import httpx

    return httpx.ConnectError("connection refused")


@pytest.mark.asyncio
async def test_write_hops_proposed_not_executed_without_approval() -> None:
    prim = add_primitive(
        primitive_type="bfla_endpoint",
        value="/api/admin/users/{id}/promote",
        source_surface="https://t.com/api/admin/users/{id}/promote",
        description="Admin promotion — a write mutation",
        binding=json.dumps(
            {
                "method": "POST",
                "url": "https://t.com/api/admin/users/x/promote",
                "body": {"role": "admin"},
            }
        ),
        oracle=json.dumps({"contains": ["promoted"]}),
    )
    chain = _mk_chain([prim["primitive"]], objective_id="account_takeover")
    _store_chain(chain)

    res = await execute_attack_chain_internal(chain["chain_id"])
    assert res["success"] is False
    assert res["status"] == "write_approval_required"
    assert res["proposed_write_steps"]

    mock_resp = AsyncMock()
    mock_resp.status_code = 200
    mock_resp.text = '{"status": "promoted"}'
    mock_resp.headers = {}
    with patch("httpx.AsyncClient.request", side_effect=[mock_resp]):
        approved = await execute_attack_chain_internal(chain["chain_id"], approve_write=True)
    assert approved["success"] is True
    assert approved["objectives_met"] == ["account_takeover"]


# ------------------------------------------------------------- finish gate


def test_finish_gate_blocks_on_open_reachable_objective() -> None:
    add_primitive(
        primitive_type="file_read_primitive",
        value="..%2fetc%2fpasswd",
        source_surface="https://t.com/download",
        description="LFI proven",
        binding=json.dumps(
            {"method": "GET", "url": "https://t.com/download?file=..%2fetc%2fpasswd"}
        ),
        oracle=json.dumps({"contains": ["root:x:"]}),
    )
    gate = _check_unchained_primitives(force=False)
    assert gate is not None
    # Either unexecuted chains or an open reachable objective blocks.
    assert "UNSYNTHESIZED_ATTACK_CHAINS" in gate or "OBJECTIVE_OPEN" in gate


def test_finish_gate_closing_beats_opening_at_70pct() -> None:
    add_primitive(
        primitive_type="file_read_primitive",
        value="..%2fetc%2fpasswd",
        source_surface="https://t.com/download",
        description="LFI proven",
        binding=json.dumps(
            {"method": "GET", "url": "https://t.com/download?file=..%2fetc%2fpasswd"}
        ),
        oracle=json.dumps({"contains": ["root:x:"]}),
    )
    gate = _check_unchained_primitives(
        force=False,
        hunt_time_status={"elapsed_pct": 0.75, "is_time_gate_active": True},
    )
    assert gate is not None
    if "OBJECTIVE_OPEN" in gate:
        assert "closing beats opening" in gate


def test_finish_gate_quiet_when_objectives_met() -> None:
    from metis.tools.primitives import tools as prim_tools

    add_primitive(
        primitive_type="file_read_primitive",
        value="..%2fetc%2fpasswd",
        source_surface="https://t.com/download",
        description="LFI proven",
        binding=json.dumps(
            {"method": "GET", "url": "https://t.com/download?file=..%2fetc%2fpasswd"}
        ),
        oracle=json.dumps({"contains": ["root:x:"]}),
    )
    with prim_tools._primitives_lock:
        prim_tools._objectives_met_storage.update(
            {
                "admin_access",
                "account_takeover",
                "cross_tenant_read",
                "code_execution",
                "secret_store_read",
                "internal_network_pivot",
                "cloud_credential_theft",
                "auth_forgery",
                "stored_xss_admin_execution",
                "cross_origin_data_read",
                "workflow_invariant_bypass",
                "cache_persistence",
            }
        )
        # Mark every synthesized chain as executed so the chains gate is quiet.
        for cid in list(prim_tools._synthesized_chains_storage.keys()):
            prim_tools._chain_executions_storage[cid] = {"status": "VERIFIED"}
    gate = _check_unchained_primitives(force=False)
    assert gate is None
