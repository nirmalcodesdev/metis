"""End-to-end tests covering Phases 1-5 Next-Level Metis improvements."""

from __future__ import annotations

import asyncio
import json
import struct
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import pytest
from agents import RunContextWrapper, function_tool
from agents.tool_context import ToolContext

from metis.agents.factory import _with_stall_guard
from metis.agents.prompt import render_system_prompt
from metis.core.hooks import ReportUsageHooks
from metis.core.inputs import build_leaf_worker_brief, child_initial_input
from metis.core.stall_detector import (
    StallTracker,
    get_global_stall_tracker,
    normalize_tool_action,
)
from metis.recon.preflight import format_preflight_summary, index_workspace
from metis.recon.surface import compute_surface_gaps
from metis.report.patch_verifier import verify_proposed_patches
from metis.tools.candidates import tools as candidates_tools
from metis.tools.candidates.tools import submit_vulnerability_candidate
from metis.tools.primitives.tools import add_primitive, clear_primitives
from metis.tools.principals.erg import add_entity, clear_erg
from metis.tools.principals.tools import add_principal, clear_principals
from metis.tools.race import h2_single_packet
from metis.tools.race.h2_single_packet import (
    FRAME_DATA,
    _stage_h2_streams,
    decode_hpack_huffman,
    decode_status_from_hpack,
    encode_hpack_huffman,
    execute_h2_single_packet_burst,
    pack_h2_frame,
)
from metis.tools.reporting.tool import _normalize_code_locations, _validate_code_locations
from metis.tools.validators.tools import evaluate_boolean_differential


if TYPE_CHECKING:
    from pathlib import Path


# ---------------------------------------------------------------------------
# Phase 1 & 5: Leaf worker hydration + non-interactive prompt/handoff gating
# ---------------------------------------------------------------------------


def test_build_leaf_worker_brief_hydrates_principals_erg_and_primitives() -> None:
    clear_principals()
    clear_erg()
    clear_primitives()
    try:
        add_principal(
            name="user_a",
            role="owner",
            auth_headers={"Authorization": "Bearer owner-tok"},
        )
        add_entity("user_a", "project", "proj-alpha-999")
        add_primitive(
            primitive_type="ssrf_sink",
            value="https://internal.example.local/hook",
            source_surface="POST /api/webhooks",
            description="Unvalidated callback destination",
        )

        brief = build_leaf_worker_brief(
            task="Test webhook SSRF and IDOR",
            name="webhook-worker",
            endpoint_surface="/api/webhooks",
            http_method="POST",
        )
        assert "user_a" in brief
        assert "proj-alpha-999" in brief
        assert "ssrf_sink" in brief
        assert "POST /api/webhooks" in brief
    finally:
        clear_primitives()
        clear_erg()
        clear_principals()


def test_non_interactive_prompts_and_child_handoffs_omit_wait_for_user() -> None:
    non_int = child_initial_input(
        name="child-1",
        child_id="child-1",
        parent_id="root",
        task="Audit /api/login",
        parent_history=[],
        interactive=False,
    )
    assert "wait_for_user" not in non_int[0]["content"]

    inter = child_initial_input(
        name="child-2",
        child_id="child-2",
        parent_id="root",
        task="Audit /api/login",
        parent_history=[],
        interactive=True,
    )
    assert "wait_for_user" in inter[0]["content"]

    for is_root in (True, False):
        rendered_headless = render_system_prompt(
            interactive=False,
            is_root=is_root,
            include_scope=False,
        )
        assert "wait_for_user" not in rendered_headless

        rendered_interactive = render_system_prompt(
            interactive=True,
            is_root=is_root,
            include_scope=False,
        )
        assert "wait_for_user" in rendered_interactive


# ---------------------------------------------------------------------------
# Phase 1: Stall detector canonicalization & single-count call_id dedup
# ---------------------------------------------------------------------------


def test_stall_detector_canonicalizes_json_str_vs_dict_and_exec_command() -> None:
    a1 = normalize_tool_action("repeat_request", {"url": "https://a.test", "x": 1, "y": 2})
    a2 = normalize_tool_action(
        "repeat_request",
        json.dumps({"y": 2, "x": 1, "url": "https://a.test"}),
    )
    assert a1 == a2

    c1 = normalize_tool_action("exec_command", {"command": "ls   -la   /tmp"})
    c2 = normalize_tool_action("exec_command", json.dumps({"cmd": "ls -la /tmp"}))
    assert c1 == c2


@pytest.mark.asyncio
async def test_stall_guard_and_hooks_deduplicate_per_call_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tracker = StallTracker()
    monkeypatch.setattr("metis.agents.factory.get_global_stall_tracker", lambda: tracker)
    monkeypatch.setattr("metis.core.hooks.get_global_stall_tracker", lambda: tracker)

    @function_tool
    async def repeat_request(request_id: str) -> str:
        return json.dumps({"status": 403, "body": f"Forbidden:{request_id}"})

    guarded = _with_stall_guard(repeat_request)

    ctx_dict: dict[str, Any] = {"agent_id": "agent-1", "coordinator": None}
    ctx = RunContextWrapper(ctx_dict)
    hooks = ReportUsageHooks(model="test-model")
    agent = SimpleNamespace(name="solver")

    # First 3 identical invocations should each increment count by exactly 1
    # even when both the wrapper AND hooks.on_tool_end fire.
    args_json = json.dumps({"request_id": "req-1"})
    for expected in (1, 2, 3):
        tctx = ToolContext.from_agent_context(
            ctx,
            tool_call_id=f"sdk-call-{expected}",
            tool_name="repeat_request",
            tool_arguments=args_json,
        )
        result = await guarded.on_invoke_tool(tctx, args_json)
        assert not result.startswith("TOOL_STALL_REJECTED")
        await hooks.on_tool_end(tctx, agent, guarded, result)
        assert len(tracker._agent_histories["agent-1"]) == 1
        assert tracker._agent_histories["agent-1"][0].count == expected

    # 4th identical call is blocked by the guard and hooks skips double-recording.
    tctx4 = ToolContext.from_agent_context(
        ctx,
        tool_call_id="sdk-call-4",
        tool_name="repeat_request",
        tool_arguments=args_json,
    )
    blocked = await guarded.on_invoke_tool(tctx4, args_json)
    assert blocked.startswith("TOOL_STALL_REJECTED")
    await hooks.on_tool_end(tctx4, agent, guarded, blocked)
    assert len(tracker._agent_histories["agent-1"]) == 1
    assert tracker._agent_histories["agent-1"][0].count == 3


def test_global_stall_tracker_clear_resets_state() -> None:
    tracker = get_global_stall_tracker()
    tracker.clear()
    tracker.record("tmp-agent", "repeat_request", {"id": "1"}, {"status": 404})
    assert "tmp-agent" in tracker._agent_histories
    tracker.clear()
    assert tracker._agent_histories == {}


# ---------------------------------------------------------------------------
# Phase 2: Patch verifier & rich candidate remediation + parent telemetry
# ---------------------------------------------------------------------------


def test_patch_verifier_validates_syntax_placeholders_and_aliases(tmp_path: Path) -> None:
    src = tmp_path / "app.py"
    src.write_text("def handle(x):\n    return x\n", encoding="utf-8")

    # Normalize aliases (`line`, `code_before`, `code_after`)
    normalized = _normalize_code_locations(
        [
            {
                "file": "app.py",
                "line": 2,
                "code_before": "    return x",
                "code_after": "    return int(x)",
            }
        ]
    )
    assert normalized is not None
    assert normalized[0]["start_line"] == 2
    assert normalized[0]["end_line"] == 2
    assert normalized[0]["fix_before"] == "    return x"
    assert normalized[0]["fix_after"] == "    return int(x)"
    assert _validate_code_locations(normalized, workspace_root=tmp_path) == []

    # Invalid Python syntax
    bad_py = _validate_code_locations(
        [
            {
                "file": "app.py",
                "start_line": 2,
                "end_line": 2,
                "fix_before": "    return x",
                "fix_after": "    return (x",
            }
        ],
        workspace_root=tmp_path,
    )
    assert any("PATCH_SYNTAX_ERROR" in err for err in bad_py)

    # Placeholder rejection
    placeholder_errors = verify_proposed_patches(
        [
            {
                "file": "app.py",
                "start_line": 2,
                "end_line": 2,
                "fix_after": "    # TODO: validate x",
            }
        ],
        tmp_path,
    )
    assert any("PATCH_PLACEHOLDER_ERROR" in err for err in placeholder_errors)

    # JSON structural check
    cfg = tmp_path / "config.json"
    cfg.write_text('{"auth": false}\n', encoding="utf-8")
    bad_json = verify_proposed_patches(
        [
            {
                "file": "config.json",
                "start_line": 1,
                "end_line": 1,
                "fix_before": '{"auth": false}',
                "fix_after": "{invalid_json",
            }
        ],
        tmp_path,
    )
    assert any("PATCH_SYNTAX_ERROR" in err for err in bad_json)


@pytest.mark.asyncio
async def test_submit_candidate_preserves_remediation_and_notifies_parent_coordinator(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    registry = type(candidates_tools.get_global_candidate_registry())()
    monkeypatch.setattr(candidates_tools, "get_global_candidate_registry", lambda: registry)

    async def _fake_existing(_ctx: Any, ids: list[str]) -> set[str]:
        return set(ids)

    monkeypatch.setattr("metis.tools.reporting.tool.existing_request_ids", _fake_existing)

    target_file = tmp_path / "orders.py"
    target_file.write_text("def get_order(oid):\n    return oid\n", encoding="utf-8")

    sent_messages: list[tuple[str, dict[str, Any]]] = []

    async def _fake_send(target_id: str, msg: dict[str, Any]) -> None:
        sent_messages.append((target_id, msg))

    coord = SimpleNamespace(
        parent_of={"root": None, "coord_idor": "root", "solver_1": "coord_idor"},
        names={"root": "Root", "coord_idor": "IDORCoord", "solver_1": "Solver1"},
        send=_fake_send,
    )
    ctx = RunContextWrapper(
        {
            "agent_id": "solver_1",
            "coordinator": coord,
            "workspace_root": str(tmp_path),
        }
    )

    payload = {
        "title": "Cross-tenant IDOR on /api/orders/{id}",
        "description": "Order retrieval lacks ownership enforcement.",
        "impact": "User B can read arbitrary orders belonging to User A.",
        "target": "https://example.test",
        "technical_analysis": "Handler fetches order by PK without checking owner_id.",
        "poc_description": "Replay User A order id with User B bearer token.",
        "poc_script_code": "curl -H 'Authorization: Bearer user_b' https://example.test/api/orders/10",
        "evidence": "HTTP 200 returned User A email and order total.",
        "assumptions": "Both accounts active.",
        "counterevidence": "Tested non-existent id 999999 -> HTTP 404; User A owns 10 -> HTTP 200.",
        "confidence": "high",
        "severity_change_conditions": "Downgrade if orders become public catalog items.",
        "cvss_breakdown": {
            "AV": "N",
            "AC": "L",
            "PR": "L",
            "UI": "N",
            "S": "U",
            "C": "H",
            "I": "N",
            "A": "N",
        },
        "finding_class": "idor_bola",
        "http_exchange_ids": ["101"],
        "code_locations": [
            {
                "file": "orders.py",
                "start_line": 2,
                "end_line": 2,
                "fix_before": "    return oid",
                "fix_after": "    return require_owner(oid)",
            }
        ],
        "remediation_steps": "Verify current_user.id == order.owner_id before returning.",
        "fix_verification": "Re-ran User B PoC with ownership filter -> HTTP 403.",
        "fix_pr_title": "fix(authz): enforce order ownership check in get_order",
        "fix_pr_body": "Adds owner check before returning order record.",
        "trace_summary": "GET /api/orders/{id} -> get_order(oid) -> SELECT * FROM orders",
    }

    payload_json = json.dumps(payload)
    tool_ctx = ToolContext.from_agent_context(
        ctx,
        tool_call_id="call-cand-1",
        tool_name="submit_vulnerability_candidate",
        tool_arguments=payload_json,
    )
    res = json.loads(await submit_vulnerability_candidate.on_invoke_tool(tool_ctx, payload_json))
    assert res["success"] is True, res

    stored = registry.get(res["candidate_id"])
    assert stored is not None
    stored_payload = stored["payload"]
    assert stored_payload["remediation_steps"].startswith("Verify current_user.id")
    assert stored_payload["fix_verification"].startswith("Re-ran User B PoC")
    assert stored_payload["fix_pr_title"] == (
        "fix(authz): enforce order ownership check in get_order"
    )
    assert stored_payload["trace_summary"].startswith("GET /api/orders/{id}")

    recipients = {to for to, _msg in sent_messages}
    assert "root" in recipients
    assert "coord_idor" in recipients


# ---------------------------------------------------------------------------
# Phase 3: Preflight indexer (router/class guard scopes, literal sinks, call chains)
# ---------------------------------------------------------------------------


def test_preflight_detects_router_guards_filters_literals_and_builds_call_chains(
    tmp_path: Path,
) -> None:
    (tmp_path / "guarded_api.py").write_text(
        """
from fastapi import APIRouter, Depends

router = APIRouter(dependencies=[Depends(require_auth)])

def fetch_order_row(cursor, oid):
    return cursor.execute(f"SELECT * FROM orders WHERE id={oid}")

def load_order(cursor, oid):
    cursor.execute("SELECT 1")
    return fetch_order_row(cursor, oid)

@router.get("/orders/{oid}")
def get_order_handler(oid: str, cursor=None):
    return load_order(cursor, oid)
""",
        encoding="utf-8",
    )

    (tmp_path / "public_api.py").write_text(
        """
@app.post("/public/search")
def public_search(query: str, cursor=None):
    return cursor.execute(f"SELECT * FROM items WHERE q={query}")
""",
        encoding="utf-8",
    )

    idx = index_workspace(tmp_path)

    orders_route = next(r for r in idx.routes if "/orders/{oid}" in r.path)
    assert orders_route.auth_guard_detected is True
    assert orders_route.guard_scope == "router"

    public_route = next(r for r in idx.routes if "/public/search" in r.path)
    assert public_route.auth_guard_detected is False
    assert public_route.guard_scope == "none"

    # Static literal `SELECT 1` must be filtered out; dynamic f-string sinks remain
    sink_snippets = [s.snippet for s in idx.sinks]
    assert not any("SELECT 1" in snip for snip in sink_snippets)

    order_sink = next(s for s in idx.sinks if "orders WHERE id" in s.snippet)
    assert order_sink.enclosing_function == "fetch_order_row"
    assert order_sink.is_tainted is True
    assert "load_order" in order_sink.call_chain or "get_order_handler" in order_sink.call_chain

    summary = format_preflight_summary(idx)
    assert "chain=" in summary


# ---------------------------------------------------------------------------
# Phase 4: HTTP/2 single-packet Huffman decode & last-byte holdback + diff + gaps
# ---------------------------------------------------------------------------


def test_hpack_huffman_status_decoding_and_miss_behavior() -> None:
    for status in ("200", "403", "429", "503"):
        encoded = encode_hpack_huffman(status)
        assert decode_hpack_huffman(encoded) == status

    # Build a literal without indexing (:status = Huffman-encoded "429"):
    # Name "4"=":status" literal -> 0x00, name_len=7, b":status", val_len=0x80|len(enc), enc
    name = b":status"
    huff_429 = encode_hpack_huffman("429")
    block_429 = bytes([0x00, len(name)]) + name + bytes([0x80 | len(huff_429)]) + huff_429
    assert decode_status_from_hpack(block_429) == 429

    # Missing or empty headers must return 0 (not 200)
    assert decode_status_from_hpack(b"") == 0
    header_without_status = bytes([0x00, 3]) + b"foo" + bytes([3]) + b"bar"
    assert decode_status_from_hpack(header_without_status) == 0


@pytest.mark.asyncio
async def test_h2_single_packet_stages_prefixes_before_final_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    written_chunks: list[bytes] = []

    class _FakeWriter:
        def write(self, data: bytes) -> None:
            written_chunks.append(data)

        async def drain(self) -> None:
            return None

        def close(self) -> None:
            return None

        def get_extra_info(self, name: str) -> Any:
            if name == "socket":
                sock = MagicMock()
                sock.selected_alpn_protocol.return_value = "h2"
                return sock
            return None

    class _FakeReader:
        def __init__(self, frames: bytes) -> None:
            self._buf = bytearray(frames)

        async def read(self, n: int) -> bytes:
            chunk = bytes(self._buf[:n])
            del self._buf[:n]
            return chunk

    # First verify _stage_h2_streams holds back exact last byte of body
    writer = _FakeWriter()
    held = await _stage_h2_streams(
        writer,  # type: ignore[arg-type]
        [1, 3],
        "POST",
        "/redeem",
        "example.test",
        {},
        b'{"code":"ABC"}',
    )
    assert held == {1: b"}", 3: b"}"}
    staged_bytes = b"".join(written_chunks)
    assert b'{"code":"ABC"' in staged_bytes
    assert b'{"code":"ABC"}' not in staged_bytes

    # Now verify full execute_h2_single_packet_burst flush order & Huffman status decode
    flush_events: list[bytes] = []

    class _BurstWriter(_FakeWriter):
        def write(self, data: bytes) -> None:
            flush_events.append(data)

    # Craft server SETTINGS + 2 stream HEADERS responses (Huffman 429 + indexed 200)
    huff_429 = encode_hpack_huffman("429")
    block_429 = bytes([0x00, 7]) + b":status" + bytes([0x80 | len(huff_429)]) + huff_429
    # Indexed representation for :status 200 is static index 8 -> 0x88
    block_200 = bytes([0x88])
    server_frames = (
        pack_h2_frame(0x4, 0, 0, b"")  # SETTINGS
        + pack_h2_frame(0x1, 0x4 | 0x1, 1, block_200)  # stream 1 END_HEADERS|END_STREAM
        + pack_h2_frame(0x1, 0x4 | 0x1, 3, block_429)  # stream 3 END_HEADERS|END_STREAM
    )

    async def _fake_open_connection(*_args: Any, **_kwargs: Any) -> tuple[Any, Any]:
        return _FakeReader(server_frames), _BurstWriter()

    monkeypatch.setattr(asyncio, "open_connection", _fake_open_connection)
    # Keep SSL context fast and mock-friendly
    monkeypatch.setattr(
        h2_single_packet.ssl,
        "create_default_context",
        lambda *_a, **_kw: MagicMock(),
    )

    res = await execute_h2_single_packet_burst(
        url="https://example.test/redeem",
        method="POST",
        body='{"code":"RACE"}',
        concurrency=2,
        expected_max_successes=1,
    )
    assert res["success"] is True
    assert sorted(r["status_code"] for r in res["sample_responses"]) == [200, 429]
    assert res["status_histogram"] == {"200": 1, "429": 1}

    # The release chunk immediately precedes the SETTINGS ACK triggered when reading server SETTINGS
    release_chunk = flush_events[-2]
    assert len(release_chunk) == (9 + 1) * 2
    hdr1 = release_chunk[:9]
    hdr3 = release_chunk[10:19]
    _, ftype1, flags1, sid1 = (
        int.from_bytes(hdr1[:3], "big"),
        hdr1[3],
        hdr1[4],
        struct.unpack("!I", hdr1[5:9])[0],
    )
    assert (ftype1, flags1, sid1) == (FRAME_DATA, 0x1, 1)
    assert (hdr3[3], hdr3[4], struct.unpack("!I", hdr3[5:9])[0]) == (FRAME_DATA, 0x1, 3)


def test_boolean_differential_detects_localized_divergence_in_large_template() -> None:
    header = "<html><body><header>" + ("X" * 350) + "</header><main>"
    footer = "</main><footer>" + ("Y" * 350) + "</footer></body></html>"
    baseline_body = header + "<div class='rows'><b>admin@corp.internal</b></div>" + footer
    true_body = header + "<div class='rows'><b>admin@corp.internal</b></div>" + footer
    false_body = header + "<div class='rows'></div>" + footer

    res = evaluate_boolean_differential(
        baseline_status=200,
        baseline_body=baseline_body,
        true_status=200,
        true_body=true_body,
        false_status=200,
        false_body=false_body,
    )
    assert res["is_verified"] is True
    assert res["verdict"] == "verified_boolean_differential"
    assert res["metrics"]["residual_similarity_true_vs_false"] < 0.7


def test_compute_surface_gaps_reconciles_covered_surfaces_and_method_prefixed_entries() -> None:
    spec = {
        "GET /api/users": {"method": "GET", "path": "/api/users"},
        "POST /api/transfer": {"method": "POST", "path": "/api/transfer"},
        "DELETE /api/users/{id}": {"method": "DELETE", "path": "/api/users/{id}"},
    }
    gaps = compute_surface_gaps(
        spec,
        crawled=["POST /api/transfer"],
        covered_surfaces=["GET /api/users", "/api/users/42"],
    )
    assert gaps["missing_count"] == 0
    assert gaps["missing"] == []
