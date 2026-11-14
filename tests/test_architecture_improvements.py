"""Tests for Metis v1.8 architecture improvements across Phases 1-5:

- Phase 1: Bounded & compacted parent context inheritance, role-scoped tool
  registration, and two-stage deterministic + top-K deduplication.
- Phase 2: Ground-truth workspace code_locations & fix_before validation, and
  differential HTTP exchange hygiene warnings for access-control CWEs.
- Phase 3: Deterministic pre-flight route/auth-guard/sink indexer and structured
  hypothesis ledger.
- Phase 4: Multi-principal session registry and differential BOLA/IDOR response
  analyzer (including public-resource and silent-filtering false-positive gates).
- Phase 5: Project-Naptime-style repetitive tool-call loop-stall detection in
  ReportUsageHooks.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import pytest

from metis.agents import factory
from metis.core.hooks import ReportUsageHooks
from metis.core.inputs import child_initial_input
from metis.recon.preflight import format_preflight_summary, index_workspace
from metis.report.dedupe import (
    _check_deterministic_duplicate,
    _select_top_k_candidates,
    check_duplicate,
)
from metis.tools.hypotheses.tools import (
    clear_hypotheses,
    create_hypothesis,
    list_hypotheses,
    update_hypothesis,
)
from metis.tools.principals.tools import (
    analyze_differential_responses,
    clear_principals,
    evaluate_differential_access,
    list_principals,
    register_principal,
)
from metis.tools.reporting.tool import (
    _report_hygiene_warnings,
    _validate_code_locations,
)


if TYPE_CHECKING:
    from pathlib import Path


# ---------------------------------------------------------------------------
# Phase 1: Context Compaction, Role-Scoped Tools & Two-Stage Deduplication
# ---------------------------------------------------------------------------


def test_child_initial_input_bounds_massive_parent_history() -> None:
    """When parent_history is huge, child_initial_input compacts it within budget."""
    huge_history = [
        {"role": "assistant", "content": f"turn {i}: " + ("X" * 3000)} for i in range(40)
    ]
    result = child_initial_input(
        name="IDOR Validator",
        child_id="c123",
        parent_id="root",
        task="Validate /api/invoices/{id}.",
        parent_history=huge_history,
        max_inherited_chars=6000,
    )
    assert len(result) == 1
    content = result[0]["content"]
    assert "Inherited context from parent" in content
    assert "Validate /api/invoices/{id}." in content
    # Total message content should stay tightly bounded around max_inherited_chars
    assert len(content) <= 6800
    assert "omitted_earlier_items" in content or "truncated" in content


def test_role_scoped_tool_filtering_enforces_separation_of_duties() -> None:
    """Coordinator and Discovery roles cannot directly invoke report-filing tools."""
    coord = factory.build_metis_agent(is_root=True, role="coordinator")
    coord_tools = {t.name for t in coord.tools}
    assert "create_vulnerability_report" not in coord_tools
    assert "create_dependency_report" not in coord_tools
    assert "repeat_request" not in coord_tools
    assert "create_agent" in coord_tools
    assert "finish_scan" in coord_tools
    # Coordinator also omits Shell capability
    assert len(coord.capabilities) == 1

    disc = factory.build_metis_agent(
        name="SQLi Discovery Agent",
        is_root=False,
        role="auto",
    )
    disc_tools = {t.name for t in disc.tools}
    assert "create_vulnerability_report" not in disc_tools
    assert "create_dependency_report" not in disc_tools
    assert "repeat_request" in disc_tools
    assert "agent_finish" in disc_tools

    val = factory.build_metis_agent(
        name="SQLi Validation Agent",
        is_root=False,
        role="auto",
    )
    val_tools = {t.name for t in val.tools}
    assert "create_vulnerability_report" in val_tools
    assert "repeat_request" in val_tools

    rep = factory.build_metis_agent(
        name="SQLi Reporting Agent",
        is_root=False,
        role="auto",
    )
    rep_tools = {t.name for t in rep.tools}
    assert "submit_vulnerability_candidate" in rep_tools
    assert "create_vulnerability_report" not in rep_tools
    assert "create_agent" not in rep_tools


@pytest.mark.asyncio
async def test_stage1_deterministic_dedupe_catches_overlapping_code_locations() -> None:
    existing = [
        {
            "id": "vuln-0001",
            "title": "SQL injection in user lookup",
            "cwe": "CWE-89",
            "code_locations": [{"file": "src/db/users.py", "start_line": 40, "end_line": 48}],
        }
    ]
    candidate = {
        "title": "Unsanitized SQL query in users.py",
        "cwe": "CWE-89",
        "code_locations": [{"file": "./src/db/users.py", "start_line": 44, "end_line": 52}],
    }
    verdict = await check_duplicate(candidate, existing)
    assert verdict["is_duplicate"] is True
    assert verdict["duplicate_id"] == "vuln-0001"
    assert verdict["confidence"] == 1.0
    assert "Deterministic match" in verdict["reason"]


def test_stage1_deterministic_dedupe_allows_distinct_lines_or_cwe() -> None:
    existing = [
        {
            "id": "vuln-0001",
            "title": "SQL injection in user lookup",
            "cwe": "CWE-89",
            "code_locations": [{"file": "src/db/users.py", "start_line": 40, "end_line": 48}],
        }
    ]
    non_overlapping = {
        "title": "Second SQLi in user archive",
        "cwe": "CWE-89",
        "code_locations": [{"file": "src/db/users.py", "start_line": 120, "end_line": 125}],
    }
    assert _check_deterministic_duplicate(non_overlapping, existing) is None


def test_stage2_top_k_candidate_selection_prioritizes_matching_cwe_and_endpoint() -> None:
    existing = [
        {
            "id": f"vuln-{i:04d}",
            "title": f"Generic finding {i}",
            "cwe": "CWE-79",
            "endpoint": f"/page/{i}",
            "target": "https://app.example.com",
        }
        for i in range(20)
    ]
    # Insert a highly relevant report at index 17
    existing[17] = {
        "id": "vuln-0017",
        "title": "BOLA on invoice export",
        "cwe": "CWE-639",
        "endpoint": "/api/v2/invoices/export",
        "target": "https://app.example.com",
    }
    candidate = {
        "title": "Cross-tenant invoice download",
        "cwe": "CWE-639",
        "endpoint": "/api/v2/invoices/export",
        "target": "https://app.example.com",
    }
    shortlisted = _select_top_k_candidates(candidate, existing, max_candidates=5)
    assert len(shortlisted) == 5
    assert shortlisted[0]["id"] == "vuln-0017"


# ---------------------------------------------------------------------------
# Phase 2: Deterministic Code Location & Access Control Exchange Verification
# ---------------------------------------------------------------------------


def test_validate_code_locations_verifies_workspace_file_and_fix_before(
    tmp_path: Path,
) -> None:
    src_file = tmp_path / "app" / "auth.py"
    src_file.parent.mkdir(parents=True)
    src_file.write_text(
        "def login(user, pwd):\n"
        "    query = f\"SELECT * FROM users WHERE u='{user}'\"\n"
        "    return db.execute(query)\n",
        encoding="utf-8",
    )

    # 1. Valid location & matching fix_before passes
    valid_locs = [
        {
            "file": "app/auth.py",
            "start_line": 2,
            "end_line": 2,
            "fix_before": "query = f\"SELECT * FROM users WHERE u='{user}'\"",
            "fix_after": 'query = "SELECT * FROM users WHERE u=?"',
        }
    ]
    assert _validate_code_locations(valid_locs, workspace_root=tmp_path) == []

    # 2. Mismatched fix_before fails deterministically
    bad_snippet_locs = [
        {
            "file": "app/auth.py",
            "start_line": 2,
            "end_line": 2,
            "fix_before": "os.system(user_input)",
            "fix_after": "subprocess.run([user_input])",
        }
    ]
    errs = _validate_code_locations(bad_snippet_locs, workspace_root=tmp_path)
    assert any("fix_before does not match" in e for e in errs)

    # 3. Out-of-bounds line range fails
    oob_locs = [{"file": "app/auth.py", "start_line": 50, "end_line": 55}]
    oob_errs = _validate_code_locations(oob_locs, workspace_root=tmp_path)
    assert any("exceeds file length" in e for e in oob_errs)

    # 4. Non-existent file in workspace fails
    missing_locs = [{"file": "app/ghost.py", "start_line": 1, "end_line": 2}]
    missing_errs = _validate_code_locations(missing_locs, workspace_root=tmp_path)
    assert any("does not exist in workspace" in e for e in missing_errs)


def test_hygiene_warning_flags_single_exchange_on_idor_cwe() -> None:
    warning = _report_hygiene_warnings(
        impact="User A read User B's private invoice.",
        poc_description="1. Fetch /api/invoices/42 as User B. 2. Replay as User A.",
        poc_script_code="curl -H 'Authorization: Bearer A' https://example.com/api/invoices/42",
        cwe="CWE-639",
        http_exchange_ids=["1042"],
    )
    assert warning is not None
    assert "only 1 HTTP exchange ID" in warning

    # Two exchanges (owner baseline + cross-account probe) produces no warning
    clean = _report_hygiene_warnings(
        impact="User A read User B's private invoice.",
        poc_description="1. Fetch /api/invoices/42 as User B. 2. Replay as User A.",
        poc_script_code="curl -H 'Authorization: Bearer A' https://example.com/api/invoices/42",
        cwe="CWE-639",
        http_exchange_ids=["1042", "1043"],
    )
    assert clean is None


# ---------------------------------------------------------------------------
# Phase 3: Pre-Flight Route/Sink Indexer & Hypothesis Ledger
# ---------------------------------------------------------------------------


def test_preflight_workspace_indexer_extracts_routes_sinks_and_hypotheses(
    tmp_path: Path,
) -> None:
    api_file = tmp_path / "routes.py"
    api_file.write_text(
        "from fastapi import APIRouter, Depends\n"
        "import subprocess\n\n"
        "router = APIRouter()\n\n"
        "@router.get('/api/invoices/{invoice_id}')\n"
        "def get_invoice(invoice_id: str, user=Depends(get_current_user)):\n"
        "    return {'id': invoice_id}\n\n"
        "@router.post('/api/admin/diag')\n"
        "def run_diag(host: str):\n"
        "    return subprocess.Popen(f'ping -c 1 {host}', shell=True)\n",
        encoding="utf-8",
    )

    idx = index_workspace(tmp_path)
    assert idx.scanned_files == 1
    assert len(idx.routes) == 2

    get_route = next(r for r in idx.routes if r.method == "GET")
    assert get_route.path == "/api/invoices/{invoice_id}"
    assert get_route.auth_guard_detected is True
    assert get_route.has_object_id_param is True

    post_route = next(r for r in idx.routes if r.method == "POST")
    assert post_route.path == "/api/admin/diag"
    assert post_route.auth_guard_detected is False

    assert len(idx.sinks) == 1
    assert idx.sinks[0].cwe == "CWE-78"
    assert idx.sinks[0].category == "command_execution"

    cwes = {h.cwe for h in idx.hypothesis_seeds}
    assert "CWE-78" in cwes
    assert "CWE-862" in cwes
    assert "CWE-639" in cwes

    summary = format_preflight_summary(idx)
    assert "/api/admin/diag" in summary
    assert "CWE-78" in summary


@pytest.mark.asyncio
async def test_hypothesis_ledger_lifecycle() -> None:
    clear_hypotheses()
    ctx: Any = MagicMock()

    raw_create = await create_hypothesis.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "title": "IDOR on GET /api/invoices/{id}",
                "surface": "GET /api/invoices/{id}",
                "cwe": "CWE-639",
                "falsification_test": "Replay owner invoice ID with second tenant session.",
                "priority_score": 85,
            }
        ),
    )
    created = json.loads(raw_create)
    assert created["success"] is True
    hid = created["hypothesis_id"]

    # Transitioning to confirmed without evidence is rejected
    raw_bad = await update_hypothesis.on_invoke_tool(
        ctx,
        json.dumps({"hypothesis_id": hid, "status": "confirmed"}),
    )
    assert json.loads(raw_bad)["success"] is False

    # Transitioning with evidence succeeds
    raw_ok = await update_hypothesis.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "hypothesis_id": hid,
                "status": "confirmed",
                "evidence": "Tenant A retrieved Tenant B invoice 1042 in exchange 55.",
                "http_exchange_ids": ["54", "55"],
            }
        ),
    )
    assert json.loads(raw_ok)["success"] is True

    raw_list = await list_hypotheses.on_invoke_tool(ctx, json.dumps({"status": "confirmed"}))
    listed = json.loads(raw_list)
    assert listed["total_count"] == 1
    assert listed["hypotheses"][0]["http_exchange_ids"] == ["54", "55"]
    clear_hypotheses()


# ---------------------------------------------------------------------------
# Phase 4: Multi-Principal Registry & Differential BOLA/IDOR Analyzer
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_differential_access_distinguishes_bola_from_false_positives() -> None:
    clear_principals()
    ctx: Any = MagicMock()

    await register_principal.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "name": "user_b",
                "role": "member",
                "tenant_id": "tenant_b",
                "owned_canaries": ["inv-998877", "secret-b@corp.example"],
            }
        ),
    )
    await register_principal.on_invoke_tool(
        ctx,
        json.dumps({"name": "user_a", "role": "member", "tenant_id": "tenant_a"}),
    )

    listed = json.loads(await list_principals.on_invoke_tool(ctx, "{}"))
    assert listed["total_count"] == 2

    # Case 1: True BOLA/IDOR (attacker gets 200 with owner's canary, unauth gets 401)
    res_vuln = json.loads(
        await evaluate_differential_access.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "owner_principal": "user_b",
                    "attacker_principal": "user_a",
                    "owner_status": 200,
                    "owner_body": '{"id":"inv-998877","email":"secret-b@corp.example"}',
                    "attacker_status": 200,
                    "attacker_body": '{"id":"inv-998877","email":"secret-b@corp.example"}',
                    "unauth_status": 401,
                    "unauth_body": '{"error":"unauthorized"}',
                }
            ),
        )
    )
    assert res_vuln["is_vulnerable"] is True
    assert res_vuln["verdict"] == "vulnerable_bola_idor"

    # Case 2: Silent filtering false positive (attacker gets 200 with empty list)
    res_silent = analyze_differential_responses(
        owner_status=200,
        owner_body='{"data":[{"id":"inv-998877"}]}',
        attacker_status=200,
        attacker_body='{"data":[]}',
        owner_canaries=["inv-998877"],
    )
    assert res_silent["is_vulnerable"] is False
    assert res_silent["verdict"] == "false_positive_silent_enforcement"

    # Case 3: Public resource false positive (unauth also gets 200 with same data)
    res_public = analyze_differential_responses(
        owner_status=200,
        owner_body='{"id":"inv-998877"}',
        attacker_status=200,
        attacker_body='{"id":"inv-998877"}',
        unauth_status=200,
        unauth_body='{"id":"inv-998877"}',
        owner_canaries=["inv-998877"],
    )
    assert res_public["is_vulnerable"] is False
    assert res_public["verdict"] == "false_positive_public_resource"
    clear_principals()


# ---------------------------------------------------------------------------
# Phase 5: Loop-Stall / Repetitive Tool-Call Detector in ReportUsageHooks
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_hooks_inject_stall_warning_after_three_identical_tool_calls() -> None:
    hooks = ReportUsageHooks(model="test-model")
    ctx: Any = MagicMock()
    ctx.context = {"agent_id": "agent-1", "parent_id": "root"}
    ctx.tool_arguments = '{"request_id": "1042"}'

    tool = MagicMock()
    tool.name = "view_request"

    # 3 identical calls trigger a pending stall warning
    for _ in range(3):
        await hooks.on_tool_end(ctx, MagicMock(), tool, '{"status": 404}')

    input_items: list[Any] = []
    await hooks.on_llm_start(ctx, MagicMock(), None, input_items)
    assert len(input_items) == 1
    assert "[STALL WARNING]" in input_items[0]["content"]
    assert "view_request" in input_items[0]["content"]
