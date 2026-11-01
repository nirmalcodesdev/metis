"""Tests for Mandatory High-Impact Target Mandate (IDOR, SQLi, XSS, RCE, SSRF, Auth)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from metis.core.agents import AgentCoordinator
from metis.report.state import ReportState, set_global_report_state
from metis.tools.coverage.tools import _record_impl, hydrate_coverage_from_disk
from metis.tools.finish.tool import (
    _matches_target_class,
    finish_scan,
)
from metis.tools.hypotheses.tools import (
    _hypotheses_lock,
    _hypotheses_storage,
    clear_hypotheses,
)


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def _reset_state(tmp_path: Path) -> Any:
    clear_hypotheses()
    hydrate_coverage_from_disk(tmp_path)
    state = ReportState("test-run")
    state._run_dir = tmp_path
    set_global_report_state(state)
    yield state
    set_global_report_state(None)
    clear_hypotheses()


def _tctx(
    coordinator: AgentCoordinator,
    agent_id: str = "root",
    parent_id: str | None = None,
) -> ToolContext[Any]:
    return ToolContext(
        context={"coordinator": coordinator, "agent_id": agent_id, "parent_id": parent_id},
        tool_name="finish_scan",
        tool_call_id="call-finish",
        tool_arguments="{}",
    )


async def _invoke_finish(
    coordinator: AgentCoordinator,
    *,
    force: bool = False,
    agent_id: str = "root",
    parent_id: str | None = None,
) -> dict[str, Any]:
    args: dict[str, Any] = {
        "executive_summary": "Executive overview of findings and security posture.",
        "methodology": "OWASP WSTG testing methodology applied.",
        "technical_analysis": "Detailed technical analysis of discovered attack surfaces.",
        "recommendations": "Immediate remediation steps for identified vulnerabilities.",
        "force": force,
    }
    ctx = _tctx(coordinator, agent_id=agent_id, parent_id=parent_id)
    raw = await finish_scan.on_invoke_tool(ctx, json.dumps(args))
    return json.loads(raw) if isinstance(raw, str) else raw


def test_matches_target_class_logic() -> None:
    # 1. IDOR / BOLA tests
    assert _matches_target_class({"cwe": "CWE-639"}, "idor")
    assert _matches_target_class({"cwe": "284"}, "idor")
    assert _matches_target_class({"cwe": "CWE-915"}, "idor")
    assert _matches_target_class({"title": "BOLA in /api/v1/orders/{id}"}, "idor")
    assert _matches_target_class({"description": "Privilege escalation via IDOR"}, "idor")
    assert _matches_target_class({"title": "Privilege escalation via mass assignment"}, "idor")
    assert not _matches_target_class({"title": "Missing Content-Security-Policy"}, "idor")

    # 2. SQLi tests
    assert _matches_target_class({"cwe": "CWE-89"}, "sqli")
    assert _matches_target_class({"title": "Blind SQL injection in sort parameter"}, "sqli")
    assert _matches_target_class(
        {"technical_analysis": "Union select database exfiltration"}, "sqli"
    )
    assert not _matches_target_class({"title": "Clickjacking protection missing"}, "sqli")

    # 3. XSS tests
    assert _matches_target_class({"cwe": "CWE-79"}, "xss")
    assert _matches_target_class({"title": "Reflected Cross-Site Scripting in search"}, "xss")
    assert _matches_target_class({"description": "DOM XSS via location.hash"}, "xss")
    assert not _matches_target_class({"title": "SQL Injection in login"}, "xss")

    # 4. RCE tests
    assert _matches_target_class({"cwe": "CWE-78"}, "rce")
    assert _matches_target_class({"cwe": "CWE-1336"}, "rce")
    assert _matches_target_class({"title": "Remote code execution via template injection"}, "rce")
    assert _matches_target_class({"technical_analysis": "OS command injection sink"}, "rce")
    assert not _matches_target_class({"title": "Clickjacking protection missing"}, "rce")

    # 5. SSRF tests
    assert _matches_target_class({"cwe": "CWE-918"}, "ssrf")
    assert _matches_target_class(
        {"title": "SSRF to cloud metadata service 169.254.169.254"}, "ssrf"
    )
    assert _matches_target_class({"description": "Server-side request forgery in webhook"}, "ssrf")
    assert not _matches_target_class({"title": "Cross-Site Request Forgery (CSRF)"}, "ssrf")

    # 6. Business Logic tests
    assert _matches_target_class({"cwe": "CWE-840"}, "business_logic")
    assert _matches_target_class({"cwe": "CWE-362"}, "business_logic")
    assert _matches_target_class(
        {"title": "Race condition in coupon redemption leading to double spending"},
        "business_logic",
    )
    assert _matches_target_class(
        {"description": "Workflow bypass via step skipping in checkout"}, "business_logic"
    )
    assert not _matches_target_class({"title": "Reflected XSS in search"}, "business_logic")

    # 7. Secrets and Exposed Assets tests
    assert _matches_target_class({"cwe": "CWE-200"}, "secrets_exposed_assets")
    assert _matches_target_class({"cwe": "CWE-552"}, "secrets_exposed_assets")
    assert _matches_target_class(
        {"title": "Exposed git repository directory at /.git/"}, "secrets_exposed_assets"
    )
    assert _matches_target_class(
        {"technical_analysis": "Hardcoded API key exposure in client bundle"},
        "secrets_exposed_assets",
    )
    assert not _matches_target_class({"title": "SQL Injection in query"}, "secrets_exposed_assets")

    # 8. Mass Assignment and API Over-exposure tests
    assert _matches_target_class({"cwe": "CWE-915"}, "mass_assignment_api_exposure")
    assert _matches_target_class({"cwe": "CWE-213"}, "mass_assignment_api_exposure")
    assert _matches_target_class(
        {"title": "Mass assignment on profile update granting admin role"},
        "mass_assignment_api_exposure",
    )
    assert _matches_target_class(
        {"description": "Excessive data exposure returning full customer PII and hashed password"},
        "mass_assignment_api_exposure",
    )
    assert not _matches_target_class(
        {"title": "Missing HSTS header"}, "mass_assignment_api_exposure"
    )

    # 9. Account Takeover and Authentication Flaws tests
    assert _matches_target_class({"cwe": "CWE-287"}, "account_takeover_auth")
    assert _matches_target_class({"cwe": "CWE-640"}, "account_takeover_auth")
    assert _matches_target_class({"cwe": "CWE-942"}, "account_takeover_auth")
    assert _matches_target_class(
        {"title": "OAuth open redirect leading to account takeover"},
        "account_takeover_auth",
    )
    assert _matches_target_class(
        {"description": "Password reset poisoning via Host header injection"},
        "account_takeover_auth",
    )
    assert _matches_target_class(
        {"title": "CORS arbitrary origin reflection with credentials"},
        "account_takeover_auth",
    )
    assert not _matches_target_class({"title": "SQL Injection in query"}, "account_takeover_auth")


@pytest.mark.asyncio
async def test_finish_scan_rejected_when_only_low_medium_info(
    _reset_state: ReportState,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "metis", parent_id=None)
    await coordinator.register("child", "recon-agent", parent_id="root")
    await coordinator.set_status("child", "completed")

    # Only Low, Medium, and Info findings present
    _reset_state.add_vulnerability_report(
        title="Missing X-Content-Type-Options Header",
        severity="info",
        target="https://target.local",
    )
    _reset_state.add_vulnerability_report(
        title="Weak TLS 1.0 Cipher Suites",
        severity="low",
        target="https://target.local",
    )
    _reset_state.add_vulnerability_report(
        title="Clickjacking Frame Options Missing",
        severity="medium",
        target="https://target.local",
    )

    result = await _invoke_finish(coordinator)

    assert result["success"] is False
    assert result["scan_completed"] is False
    assert "MANDATORY_TARGETS_INCOMPLETE" in result["error"]
    assert "IDOR/BOLA" in result["error"]
    assert "SQL Injection" in result["error"]
    assert "XSS" in result["error"]
    assert "RCE" in result["error"]
    assert "SSRF" in result["error"]
    assert "Business Logic Flaws" in result["error"]
    assert "Secrets and Exposed Assets" in result["error"]
    assert "Mass Assignment and API Over-exposure" in result["error"]
    assert "Account Takeover and Authentication Flaws" in result["error"]
    assert coordinator.statuses["root"] != "completed"


@pytest.mark.asyncio
async def test_finish_scan_passes_when_all_primary_targets_found(
    _reset_state: ReportState,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "metis", parent_id=None)
    await coordinator.register("child", "test-agent", parent_id="root")
    await coordinator.set_status("child", "completed")

    _reset_state.add_vulnerability_report(
        title="IDOR in customer billing records",
        severity="high",
        cwe="CWE-639",
        target="https://target.local/api/bills",
    )
    _reset_state.add_vulnerability_report(
        title="Blind SQL Injection in item query",
        severity="high",
        cwe="CWE-89",
        target="https://target.local/api/items",
    )
    _reset_state.add_vulnerability_report(
        title="Stored XSS in user bio",
        severity="high",
        cwe="CWE-79",
        target="https://target.local/profile",
    )
    _reset_state.add_vulnerability_report(
        title="OS Command Injection in pdf exporter",
        severity="critical",
        cwe="CWE-78",
        target="https://target.local/export",
    )
    _reset_state.add_vulnerability_report(
        title="SSRF to IMDS metadata service",
        severity="critical",
        cwe="CWE-918",
        target="https://target.local/preview",
    )
    _reset_state.add_vulnerability_report(
        title="Double spending via race condition in payment checkout",
        severity="high",
        cwe="CWE-362",
        target="https://target.local/checkout",
    )
    _reset_state.add_vulnerability_report(
        title="Exposed .git repository directory leaking source code and secrets",
        severity="high",
        cwe="CWE-552",
        target="https://target.local/.git/",
    )
    _reset_state.add_vulnerability_report(
        title="Mass assignment privilege escalation to role admin",
        severity="high",
        cwe="CWE-915",
        target="https://target.local/api/users",
    )
    _reset_state.add_vulnerability_report(
        title="Account takeover via OAuth redirect_uri validation bypass",
        severity="high",
        cwe="CWE-601",
        target="https://target.local/oauth/authorize",
    )

    result = await _invoke_finish(coordinator)

    assert result["success"] is True
    assert result["scan_completed"] is True
    assert coordinator.statuses["root"] == "completed"


@pytest.mark.asyncio
async def test_finish_scan_passes_when_missing_targets_are_ruled_out_or_covered(
    _reset_state: ReportState,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "metis", parent_id=None)
    await coordinator.register("child", "test-agent", parent_id="root")
    await coordinator.set_status("child", "completed")

    # Only a low/medium finding
    _reset_state.add_vulnerability_report(
        title="Missing Rate Limiting on Login",
        severity="medium",
        target="https://target.local/login",
    )

    # 1. IDOR ruled out via hypothesis
    with _hypotheses_lock:
        _hypotheses_storage["hyp-idor-1"] = {
            "id": "hyp-idor-1",
            "title": "IDOR in order lookup",
            "surface": "GET /api/orders/{id}",
            "cwe": "CWE-639",
            "status": "ruled_out",
        }
        _hypotheses_storage["hyp-sqli-1"] = {
            "id": "hyp-sqli-1",
            "title": "SQL Injection in search parameter",
            "surface": "GET /api/search?q=",
            "cwe": "CWE-89",
            "status": "ruled_out",
        }
        _hypotheses_storage["hyp-biz-1"] = {
            "id": "hyp-biz-1",
            "title": "Race condition in coupon application",
            "surface": "POST /api/coupon/apply",
            "cwe": "CWE-362",
            "status": "ruled_out",
        }

    # 2. XSS ruled out via coverage
    _record_impl(
        surface="GET /search?q=",
        risk_area="Cross-Site Scripting (XSS)",
        outcome="no_issue_found",
        evidence="Contextual HTML entity encoding strictly enforced; verified with fuzzing.",
        agent_id="child",
        agent_name="test-agent",
    )

    # 3. RCE ruled out via coverage
    _record_impl(
        surface="POST /tools/execute",
        risk_area="Remote Code Execution",
        outcome="ruled_out",
        evidence="Endpoint uses parameter allowlist without shell invocation.",
        agent_id="child",
        agent_name="test-agent",
    )

    # 4. SSRF ruled out via coverage
    _record_impl(
        surface="POST /api/webhook/test",
        risk_area="Server-Side Request Forgery",
        outcome="no_issue_found",
        evidence="Egress traffic restricted to RFC1918 deny-by-default; cloud metadata blocked.",
        agent_id="child",
        agent_name="test-agent",
    )

    # 5. Secrets and Exposed Assets ruled out via coverage
    _record_impl(
        surface="GET /.git/ /_profiler /.env",
        risk_area="Secrets and Exposed Assets",
        outcome="no_issue_found",
        evidence="All sensitive paths returned 404/403 with no leaked keys or directory listings.",
        agent_id="child",
        agent_name="test-agent",
    )

    # 6. Mass Assignment and API Over-exposure ruled out via coverage
    _record_impl(
        surface="PUT /api/user/profile",
        risk_area="Mass Assignment and API Over-exposure",
        outcome="no_issue_found",
        evidence="Controller strictly binds fields using DTO allowlist; extra fields rejected.",
        agent_id="child",
        agent_name="test-agent",
    )

    # 7. Account Takeover and Authentication Flaws ruled out via coverage
    _record_impl(
        surface="POST /api/auth/reset-password",
        risk_area="Account Takeover and Authentication Flaws",
        outcome="no_issue_found",
        evidence="Password reset token generated safely, Host header ignored, no OOB callback.",
        agent_id="child",
        agent_name="test-agent",
    )

    result = await _invoke_finish(coordinator)

    assert result["success"] is True
    assert result["scan_completed"] is True
    assert coordinator.statuses["root"] == "completed"


@pytest.mark.asyncio
async def test_finish_scan_passes_when_force_is_true(
    _reset_state: ReportState,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "metis", parent_id=None)
    await coordinator.register("child", "test-agent", parent_id="root")
    await coordinator.set_status("child", "completed")

    _reset_state.add_vulnerability_report(
        title="Server Version Banner Leaked",
        severity="info",
        target="https://target.local",
    )

    # force=True allows completion
    result = await _invoke_finish(coordinator, force=True)

    assert result["success"] is True
    assert result["scan_completed"] is True
    assert coordinator.statuses["root"] == "completed"


@pytest.mark.asyncio
async def test_finish_scan_passes_when_budget_stopped(
    _reset_state: ReportState,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "metis", parent_id=None)
    await coordinator.register("child", "test-agent", parent_id="root")
    await coordinator.set_status("child", "completed")

    _reset_state.add_vulnerability_report(
        title="Missing HSTS Header",
        severity="low",
        target="https://target.local",
    )

    # Simulate budget exhaustion / reserve stopped
    await coordinator.trigger_budget_stop()
    await coordinator.claim_reserve_notification()
    assert coordinator.reserve_stopped is True

    result = await _invoke_finish(coordinator)

    assert result["success"] is True
    assert result["scan_completed"] is True
    assert coordinator.statuses["root"] == "completed"


@pytest.mark.asyncio
async def test_finish_scan_passes_on_single_root_empty_graph(
    _reset_state: ReportState,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "metis", parent_id=None)

    # No findings and single root agent (like simple test harnesses)
    result = await _invoke_finish(coordinator)

    assert result["success"] is True
    assert result["scan_completed"] is True
