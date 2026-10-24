"""Tests for XBOW-depth architectural improvements across Phases 1-6."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from metis.agents.factory import _BASE_TOOLS, build_metis_agent
from metis.core.agents import AgentCoordinator
from metis.core.hooks import ReportUsageHooks
from metis.core.inputs import build_root_task
from metis.report.coverage import _SKILL_PHRASINGS, skill_coverage_gaps
from metis.tools.callbacks.tools import (
    check_callback_hits,
    clear_callbacks_state,
    configure_callback_endpoint,
    hydrate_callbacks_from_disk,
    stop_callback_server,
)
from metis.tools.finish.tool import _coverage_summary
from metis.tools.hypotheses.tools import (
    clear_hypotheses,
    get_unresolved_hypotheses,
    hydrate_hypotheses_from_disk,
)
from metis.tools.load_skill.tool import load_skill
from metis.tools.primitives.tools import (
    clear_primitives,
    hydrate_primitives_from_disk,
    list_primitives,
    record_primitive,
)
from metis.tools.principals.tools import (
    _overlay_principal_headers,
    clear_principals,
    compute_totp,
    generate_totp_code,
    get_principal_record,
    hydrate_principals_from_disk,
    list_principals,
    register_principal,
    resolve_session_for_origin,
)
from metis.tools.proxy import caido_api
from metis.tools.race.tools import execute_race_burst, send_race_burst
from metis.tools.validators.tools import (
    evaluate_boolean_differential,
    evaluate_canary_or_math,
    evaluate_timing_differential,
    normalize_dynamic_response,
)


if TYPE_CHECKING:
    from pathlib import Path


def test_phase1_all_new_tools_wired_into_base_tools() -> None:
    tool_names = {tool.name for tool in _BASE_TOOLS}
    expected = {
        "create_hypothesis",
        "update_hypothesis",
        "list_hypotheses",
        "register_principal",
        "list_principals",
        "generate_totp_code",
        "evaluate_differential_access",
        "replay_across_principals",
        "record_primitive",
        "list_primitives",
        "verify_boolean_differential",
        "verify_timing_differential",
        "verify_canary_or_math",
        "send_race_burst",
        "configure_callback_endpoint",
        "check_callback_hits",
    }
    assert expected.issubset(tool_names)

    coordinator_agent = build_metis_agent(
        name="Root Coordinator",
        is_root=True,
        role="coordinator",
        instructions_override="test",
    )
    coord_tools = {t.name for t in coordinator_agent.tools}
    assert "replay_across_principals" not in coord_tools
    assert "send_race_burst" not in coord_tools
    assert "create_hypothesis" in coord_tools


@pytest.mark.asyncio
async def test_phase1_state_persistence_and_preflight_seeding(tmp_path: Path) -> None:
    clear_hypotheses()
    clear_principals()
    clear_primitives()

    hydrate_hypotheses_from_disk(tmp_path)
    hydrate_principals_from_disk(tmp_path)
    hydrate_primitives_from_disk(tmp_path)

    src_dir = tmp_path / "repo"
    src_dir.mkdir()
    (src_dir / "app.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n"
        "@app.route('/api/run')\ndef run_cmd(x):\n    return eval(x)\n",
        encoding="utf-8",
    )

    task = build_root_task(
        {
            "targets": [
                {
                    "type": "local_code",
                    "details": {"target_path": str(src_dir), "workspace_subdir": "repo"},
                }
            ]
        }
    )
    assert "app.py:5" in task
    assert "CWE-94" in task
    unresolved = get_unresolved_hypotheses()
    assert len(unresolved) >= 1
    assert (tmp_path / "hypotheses.json").is_file()

    summary = _coverage_summary({})
    assert "unresolved_hypotheses" in summary

    def _tctx(tool_name: str, args: dict[str, Any], ctx_dict: dict[str, Any]) -> ToolContext[Any]:
        raw = json.dumps(args)
        return ToolContext(
            context=ctx_dict,
            tool_name=tool_name,
            tool_call_id="call-1",
            tool_arguments=raw,
        )

    cdict = {"agent_id": "agent1"}
    reg_args = {
        "name": "alice",
        "role": "user",
        "headers": {"Authorization": "Bearer tok-a"},
        "cookies": {"sid": "s1"},
    }
    await register_principal.on_invoke_tool(
        _tctx("register_principal", reg_args, cdict),
        json.dumps(reg_args),
    )
    prim_args = {
        "primitive_type": "leaked_uuid",
        "source_surface": "GET /api/public/feed",
        "value": "b3d2ef00-1111-4222-8333-444455556666",
        "description": "Leaked owner UUID in public feed item",
    }
    await record_primitive.on_invoke_tool(
        _tctx("record_primitive", prim_args, cdict),
        json.dumps(prim_args),
    )
    assert (tmp_path / "principals.json").is_file()
    assert (tmp_path / "primitives.json").is_file()

    # Re-hydrate from disk after clearing in-memory state
    clear_hypotheses()
    clear_principals()
    clear_primitives()
    hydrate_hypotheses_from_disk(tmp_path)
    hydrate_principals_from_disk(tmp_path)
    hydrate_primitives_from_disk(tmp_path)

    assert len(get_unresolved_hypotheses()) >= 1
    prims_out = json.loads(
        await list_primitives.on_invoke_tool(_tctx("list_primitives", {}, cdict), "{}")
    )
    assert prims_out["total_count"] == 1
    assert prims_out["primitives"][0]["chain_suggestions"]


def test_phase1_stall_hook_reads_turn_input_fallback() -> None:
    hooks = ReportUsageHooks(model="gpt-5", max_budget_usd=10.0)

    class _DummyCtx:
        def __init__(self) -> None:
            self.context = {"agent_id": "a1"}
            self.turn_input = [{"name": "repeat_request", "arguments": '{"request_id":"1"}'}]

    dummy = _DummyCtx()
    for _ in range(3):
        hooks._record_tool_fingerprint(dummy, "repeat_request", '{"status":200}')  # type: ignore[arg-type]

    items: list[Any] = []
    hooks._maybe_warn_stall(dummy, items)  # type: ignore[arg-type]
    assert len(items) == 1
    assert "STALL WARNING" in items[0]["content"]


def test_phase2_caido_proxy_upgrades() -> None:
    raw_req = (
        "POST /api/transfer?flag=1 HTTP/1.1\r\n"
        "Host: bank.example.com\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "\r\n"
        "  leading_ws_preserved=1  "
    )
    parsed = caido_api.parse_raw_request(raw_req)
    assert parsed["body"] == "  leading_ws_preserved=1  "

    mods = {
        "method": "PUT",
        "params": {"role": ["user", "admin"]},
        "preserve_framing": True,
        "raw_headers": [("Transfer-Encoding", "chunked"), ("Transfer-Encoding", "identity")],
    }
    modified = caido_api.apply_modifications(
        parsed,
        mods,
        "https://bank.example.com/api/transfer?flag=1",
    )
    assert modified["method"] == "PUT"
    assert "role=user&role=admin" in modified["url"]

    _, raw_bytes = caido_api.build_raw_request(
        method=modified["method"],
        url=modified["url"],
        headers=modified["headers"],
        body=modified["body"],
        preserve_framing=modified["preserve_framing"],
        raw_headers=modified["raw_headers"],
    )
    raw_str = raw_bytes.decode("utf-8")
    assert raw_str.startswith("PUT /api/transfer?flag=1&role=user&role=admin HTTP/1.1\r\n")
    assert raw_str.count("Transfer-Encoding:") == 2

    raw_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Set-Cookie: a=1; Path=/\r\n"
        b"Set-Cookie: b=2; HttpOnly\r\n"
        b"Content-Type: text/html\r\n"
        b"\r\n"
        b"<html>Hello canary123</html>"
    )
    resp_parsed = caido_api.parse_raw_response(raw_resp)
    assert resp_parsed is not None
    assert len(resp_parsed["set_cookies"]) == 2

    baseline_parsed = caido_api.parse_raw_response(
        b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\n\r\n<html>Denied</html>"
    )
    diff = caido_api.compute_response_diff(
        baseline_parsed,
        resp_parsed,
        {"params": {"q": "canary123"}},
    )
    assert diff is not None
    assert diff["status_changed"] is True
    assert "canary123" in diff["reflected_modifications"]


def test_phase3_boolean_timing_and_canary_oracles() -> None:
    norm_a = normalize_dynamic_response(
        '{"req_id":"550e8400-e29b-41d4-a716-446655440000","ts":"2026-10-24T12:00:00Z","items":[1,2]}'
    )
    norm_b = normalize_dynamic_response(
        '{"req_id":"11111111-2222-4333-8444-555555555555","ts":"2026-10-24T12:00:05Z","items":[1,2]}'
    )
    assert norm_a == norm_b

    bool_res = evaluate_boolean_differential(
        baseline_status=200,
        baseline_body='{"id":"550e8400-e29b-41d4-a716-446655440000","items":["admin","bob","charlie","david","eve"],"total":5,"status":"found_matching_records"}',
        true_status=200,
        true_body='{"id":"11111111-2222-4333-8444-555555555555","items":["admin","bob","charlie","david","eve"],"total":5,"status":"found_matching_records"}',
        false_status=200,
        false_body='{"id":"33333333-4444-4555-8666-777777777777","error":"no_records"}',
    )
    assert bool_res["is_verified"] is True

    timing_res = evaluate_timing_differential(
        control_samples_ms=[15.0, 18.0, 16.5],
        injected_samples_ms=[4012.0, 4025.0, 4018.0],
        expected_delay_ms=4000.0,
    )
    assert timing_res["is_verified"] is True
    assert timing_res["metrics"]["z_score"] >= 3.0

    noisy_timing = evaluate_timing_differential(
        control_samples_ms=[50.0, 4100.0, 120.0],
        injected_samples_ms=[4000.0, 4050.0, 4100.0],
        expected_delay_ms=4000.0,
    )
    assert noisy_timing["is_verified"] is False

    math_res = evaluate_canary_or_math(
        baseline_body="Result: 91823*84729",
        probe_body=f"Result: {91823 * 84729}",
        operand_a=91823,
        operand_b=84729,
    )
    assert math_res["is_verified"] is True


@pytest.mark.asyncio
async def test_phase4_race_burst_and_callback_listener() -> None:
    clear_callbacks_state()
    await stop_callback_server()
    cfg_args = {
        "path": "/evil.dtd",
        "response_body": '<!ENTITY % file SYSTEM "file:///etc/hostname">',
        "content_type": "application/xml-dtd",
    }
    cfg_raw = await configure_callback_endpoint.on_invoke_tool(
        ToolContext(
            context={},
            tool_name="configure_callback_endpoint",
            tool_call_id="c1",
            tool_arguments=json.dumps(cfg_args),
        ),
        json.dumps(cfg_args),
    )
    cfg = json.loads(cfg_raw)
    assert cfg["success"] is True

    # Hit the local callback server via async race burst
    burst = await execute_race_burst(
        url=cfg["endpoint_url"],
        method="GET",
        concurrency=5,
        expected_max_successes=1,
    )
    assert burst["success"] is True
    assert burst["concurrency"] == 5
    assert burst["status_histogram"].get("200") == 5
    assert burst["race_window_hit"] is True

    hit_args = {"path_filter": "/evil.dtd"}
    hits_raw = await check_callback_hits.on_invoke_tool(
        ToolContext(
            context={},
            tool_name="check_callback_hits",
            tool_call_id="c2",
            tool_arguments=json.dumps(hit_args),
        ),
        json.dumps(hit_args),
    )
    hits = json.loads(hits_raw)
    assert hits["hit_count"] == 5
    assert hits["hits"][0]["path"] == "/evil.dtd"
    clear_callbacks_state()
    await stop_callback_server()


@pytest.mark.asyncio
async def test_phase5_load_skill_tracks_coverage_and_all_skills_mapped() -> None:
    assert "cors_misconfiguration" in _SKILL_PHRASINGS
    assert "ldap_xpath_injection" in _SKILL_PHRASINGS
    assert "crypto_timing_oracles" in _SKILL_PHRASINGS

    class _DummyCoord:
        def __init__(self) -> None:
            self.metadata: dict[str, dict[str, Any]] = {"a1": {"skills": []}}

    coord = _DummyCoord()
    skill_args = {"skills": ["cors_misconfiguration"]}
    tctx = ToolContext(
        context={"coordinator": coord, "agent_id": "a1"},
        tool_name="load_skill",
        tool_call_id="c3",
        tool_arguments=json.dumps(skill_args),
    )
    out = await load_skill.on_invoke_tool(tctx, json.dumps(skill_args))
    assert "CORS Misconfiguration" in out
    assert "cors_misconfiguration" in coord.metadata["a1"]["skills"]

    gaps = skill_coverage_gaps(
        [],
        [{"agent_id": "a1", "agent_name": "Scout", "skills": coord.metadata["a1"]["skills"]}],
    )
    assert any(g["risk_area"] == "cors misconfiguration" for g in gaps)


@pytest.mark.asyncio
async def test_subdomain_origin_scoped_principals_and_totp() -> None:
    clear_principals()

    def _tctx(tool_name: str, args: dict[str, Any]) -> ToolContext[Any]:
        raw = json.dumps(args)
        return ToolContext(
            context={},
            tool_name=tool_name,
            tool_call_id="call-sub",
            tool_arguments=raw,
        )

    # 1. Register user_a on main domain with credentials + TOTP secret
    main_args = {
        "name": "user_a",
        "role": "member",
        "origin": "https://app.example.com",
        "username": "alice@example.com",
        "totp_secret": "JBSWY3DPEHPK3PXP",
        "cookies": {"main_sid": "main-cookie-111"},
        "auth_headers": {"Authorization": "Bearer main-jwt"},
        "owned_canaries": ["canary-main-1"],
    }
    res1 = json.loads(
        await register_principal.on_invoke_tool(
            _tctx("register_principal", main_args),
            json.dumps(main_args),
        )
    )
    assert res1["success"] is True

    # 2. Register subdomain session for user_a without overwriting main domain or repeating role
    sub_args = {
        "name": "user_a",
        "origin": "https://sub.example.com",
        "cookies": {"sub_sid": "sub-cookie-222"},
        "auth_headers": {"Authorization": "Bearer sub-jwt"},
        "owned_canaries": ["canary-sub-2"],
    }
    res2 = json.loads(
        await register_principal.on_invoke_tool(
            _tctx("register_principal", sub_args),
            json.dumps(sub_args),
        )
    )
    assert res2["success"] is True
    rec = get_principal_record("user_a")
    assert rec is not None
    assert rec["role"] == "member"
    assert rec["username"] == "alice@example.com"
    assert set(rec["owned_canaries"]) == {"canary-main-1", "canary-sub-2"}

    # Verify origin resolution for main domain, exact subdomain, and nested subdomain
    main_sess = resolve_session_for_origin(rec, "https://app.example.com/api/profile")
    assert main_sess["matched_origin"] == "app.example.com"
    assert main_sess["cookies"] == {"main_sid": "main-cookie-111"}

    sub_sess = resolve_session_for_origin(rec, "https://sub.example.com/admin")
    assert sub_sess["matched_origin"] == "sub.example.com"
    assert sub_sess["cookies"] == {"sub_sid": "sub-cookie-222"}

    nested_sub_sess = resolve_session_for_origin(rec, "https://api.sub.example.com/v1/items")
    assert nested_sub_sess["matched_origin"] == "sub.example.com"
    assert nested_sub_sess["auth_headers"] == {"Authorization": "Bearer sub-jwt"}

    # Verify header overlay uses target_url to pick the subdomain session
    overlaid = _overlay_principal_headers(
        {"Host": "sub.example.com", "Cookie": "old=1"},
        rec,
        target_url="https://sub.example.com/dashboard",
    )
    assert overlaid["Authorization"] == "Bearer sub-jwt"
    assert overlaid["Cookie"] == "sub_sid=sub-cookie-222"

    # 3. Verify list_principals(origin=...) reports matched_origin and has_totp_secret
    list_args = {"origin": "https://sub.example.com"}
    listed = json.loads(
        await list_principals.on_invoke_tool(
            _tctx("list_principals", list_args),
            json.dumps(list_args),
        )
    )
    assert listed["success"] is True
    assert listed["principals"][0]["has_origin_session"] is True
    assert listed["principals"][0]["matched_origin"] == "sub.example.com"
    assert listed["principals"][0]["has_totp_secret"] is True

    # 4. Verify RFC 6238 TOTP generation via stored principal and via otpauth:// URI
    totp_args = {"principal_name": "user_a", "timestamp": 1700000000}
    totp_res = json.loads(
        await generate_totp_code.on_invoke_tool(
            _tctx("generate_totp_code", totp_args),
            json.dumps(totp_args),
        )
    )
    assert totp_res["success"] is True
    assert len(totp_res["code"]) == 6
    assert len(totp_res["next_code"]) == 6
    assert totp_res["code"] != totp_res["next_code"]

    uri_info = compute_totp(
        "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&digits=6&period=30",
        timestamp=1700000000,
    )
    assert uri_info["code"] == totp_res["code"]
    assert uri_info["next_code"] == totp_res["next_code"]


@pytest.mark.asyncio
async def test_runner_and_internal_wiring_integration(tmp_path: Path) -> None:
    clear_principals()
    clear_callbacks_state()
    await stop_callback_server()
    hydrate_principals_from_disk(tmp_path)
    hydrate_callbacks_from_disk(tmp_path)

    # 1. Verify AgentCoordinator persists role metadata for respawn_subagents
    coord = AgentCoordinator()
    coord.set_snapshot_path(tmp_path / "agents.json")
    await coord.register("root1", "Root Agent", parent_id=None, task="root", skills=[])
    await coord.register(
        "child1",
        "SQLi Validator",
        parent_id="root1",
        task="validate",
        skills=["sql_injection"],
        role="validation",
    )
    snap = json.loads((tmp_path / "agents.json").read_text(encoding="utf-8"))
    coord2 = AgentCoordinator()
    await coord2.restore(snap)
    assert coord2.metadata["child1"]["role"] == "validation"

    # 2. Verify _with_coerced_arguments populates _last_tool_args for ReportUsageHooks
    agent = build_metis_agent(
        name="TestValidator",
        is_root=False,
        role="validation",
        instructions_override="test",
    )
    reg_tool = next(t for t in agent.tools if t.name == "register_principal")
    shared_ctx: dict[str, Any] = {"agent_id": "child1"}
    reg_payload = {
        "name": "race_user",
        "role": "member",
        "origin": "http://127.0.0.1",
        "cookies": {"race_sid": "tok-race-999"},
    }
    tctx = ToolContext(
        context=shared_ctx,
        tool_name="register_principal",
        tool_call_id="c-reg",
        tool_arguments=json.dumps(reg_payload),
    )
    await reg_tool.on_invoke_tool(tctx, json.dumps(reg_payload))
    assert shared_ctx.get("_last_tool_args") == ("register_principal", json.dumps(reg_payload))

    # 3. Verify configure_callback_endpoint persists callbacks.json and exposes docker_gateway_url
    cb_args = {"path": "/race-target", "response_body": "RACE_OK"}
    cb_out = json.loads(
        await configure_callback_endpoint.on_invoke_tool(
            ToolContext(
                context=shared_ctx,
                tool_name="configure_callback_endpoint",
                tool_call_id="c-cb",
                tool_arguments=json.dumps(cb_args),
            ),
            json.dumps(cb_args),
        )
    )
    assert cb_out["success"] is True
    assert "host.docker.internal" in cb_out["docker_gateway_url"]
    assert (tmp_path / "callbacks.json").is_file()

    # 4. Verify send_race_burst overlays principal cookies and hits the callback endpoint
    race_args = {
        "url": cb_out["endpoint_url"],
        "method": "POST",
        "principal": "race_user",
        "concurrency": 4,
        "expected_max_successes": 1,
    }
    race_out = json.loads(
        await send_race_burst.on_invoke_tool(
            ToolContext(
                context=shared_ctx,
                tool_name="send_race_burst",
                tool_call_id="c-race",
                tool_arguments=json.dumps(race_args),
            ),
            json.dumps(race_args),
        )
    )
    assert race_out["success"] is True
    assert race_out["race_window_hit"] is True

    # Verify callback server recorded the principal's cookie header and persisted hits to disk
    clear_callbacks_state()
    hydrate_callbacks_from_disk(tmp_path)
    hits_out = json.loads(
        await check_callback_hits.on_invoke_tool(
            ToolContext(
                context=shared_ctx,
                tool_name="check_callback_hits",
                tool_call_id="c-hits",
                tool_arguments='{"path_filter": "/race-target"}',
            ),
            '{"path_filter": "/race-target"}',
        )
    )
    assert hits_out["hit_count"] == 4
    assert "race_sid=tok-race-999" in hits_out["hits"][0]["headers"].get("Cookie", "")

    await stop_callback_server()


