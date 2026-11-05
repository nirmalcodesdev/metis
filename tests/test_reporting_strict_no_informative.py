"""Tests for strict prohibition on informative vulnerability reports.

Verifies that create_vulnerability_report, update_vulnerability_report, and
create_dependency_report strictly reject Informative findings (CVSS 0.0,
severity 'info', zero demonstrated impact, or unchained informative tropes),
directing agents to use record_primitive for attack chaining instead.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

from metis.report.state import ReportState, set_global_report_state
from metis.tools.reporting.tool import (
    _collect_update_changes,
    _do_create,
    _do_create_dependency,
)


if TYPE_CHECKING:
    from pathlib import Path


_CVSS_CRITICAL = {
    "attack_vector": "N",
    "attack_complexity": "L",
    "privileges_required": "N",
    "user_interaction": "N",
    "scope": "U",
    "confidentiality": "H",
    "integrity": "H",
    "availability": "H",
}

_CVSS_ZERO_IMPACT = {
    "attack_vector": "N",
    "attack_complexity": "L",
    "privileges_required": "N",
    "user_interaction": "N",
    "scope": "U",
    "confidentiality": "N",
    "integrity": "N",
    "availability": "N",
}

_CVSS_LOW_INTEGRITY = {
    "attack_vector": "N",
    "attack_complexity": "L",
    "privileges_required": "N",
    "user_interaction": "R",
    "scope": "U",
    "confidentiality": "N",
    "integrity": "L",
    "availability": "N",
}


@pytest.fixture
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ReportState:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="test-run")
    set_global_report_state(state)
    return state


def _base_report_kwargs(**overrides: Any) -> dict[str, Any]:
    kwargs = {
        "title": "SQL Injection in /api/users",
        "description": "id parameter injectable.",
        "impact": "Direct database read and write access.",
        "target": "https://app.example.com",
        "technical_analysis": "Parameter interpolated into SQL query.",
        "poc_description": "1. Send ' OR 1=1-- payload",
        "poc_script_code": "GET /api/users?id=' OR 1=1--",
        "remediation_steps": "Use parameterized queries.",
        "evidence": "All user records returned in response.",
        "assumptions": "Endpoint reachable without auth.",
        "counterevidence": "No WAF or parameterized query observed.",
        "confidence": "high",
        "severity_change_conditions": "WAF filtering quotes would lower severity.",
        "fix_effort": "low",
        "cvss_breakdown": _CVSS_CRITICAL,
        "endpoint": "/api/users",
        "method": "GET",
        "cve": None,
        "cwe": "CWE-89",
        "code_locations": None,
    }
    kwargs.update(overrides)
    return kwargs


@pytest.mark.asyncio
async def test_create_report_rejects_zero_impact_vector(report_state: ReportState) -> None:
    """Findings with C:N, I:N, A:N (CVSS 0.0 / info) must be rejected."""
    kwargs = _base_report_kwargs(
        title="Zero Impact Finding",
        cvss_breakdown=_CVSS_ZERO_IMPACT,
    )
    result = await _do_create(**kwargs)
    assert result["success"] is False
    assert "REPORT_REJECTED_INFORMATIVE" in result["error"]
    assert "record_primitive" in result["error"]
    assert "synthesize_attack_chains" in result["error"]
    assert len(report_state.vulnerability_reports) == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("title", "description"),
    [
        (
            "Missing Security Headers: X-Frame-Options and CSP",
            "The application does not send HSTS or CSP headers.",
        ),
        (
            "Server Software Version Disclosure in Response Headers",
            "Server header reveals Apache/2.4.41 (Ubuntu).",
        ),
        (
            "Cookie Missing HttpOnly Flag",
            "The tracking_id cookie does not set HttpOnly.",
        ),
        (
            "Directory Listing Enabled on /assets/",
            "Server returns directory listing for static files.",
        ),
        (
            "Weak SSL/TLS Ciphers Supported",
            "Server negotiates TLS 1.0 and 1.1.",
        ),
        (
            "Open Redirect on /login redirect parameter",
            "User can be redirected to external domains.",
        ),
    ],
)
async def test_create_report_rejects_informative_tropes_without_exploit_chain(
    report_state: ReportState,
    title: str,
    description: str,
) -> None:
    """Known bug bounty informative noise without high impact is strictly rejected."""
    kwargs = _base_report_kwargs(
        title=title,
        description=description,
        cvss_breakdown=_CVSS_LOW_INTEGRITY,
    )
    result = await _do_create(**kwargs)
    assert result["success"] is False
    assert "REPORT_REJECTED_INFORMATIVE" in result["error"]
    assert "record_primitive" in result["error"]
    assert len(report_state.vulnerability_reports) == 0


@pytest.mark.asyncio
async def test_create_report_accepts_valid_vulnerability(report_state: ReportState) -> None:
    """Valid vulnerabilities with demonstrated impact (e.g. Critical) are accepted."""
    kwargs = _base_report_kwargs()
    result = await _do_create(**kwargs)
    assert result["success"] is True
    assert result["severity"] == "critical"
    assert len(report_state.vulnerability_reports) == 1


@pytest.mark.asyncio
async def test_create_report_accepts_chained_exploit_even_if_mentioning_redirect(
    report_state: ReportState,
) -> None:
    """Chained high-impact findings (e.g. Account Takeover via Open Redirect + OAuth) pass."""
    kwargs = _base_report_kwargs(
        title="Account Takeover via OAuth Open Redirect Token Exfiltration",
        description="Open redirect on identity provider allows stealing authorization codes.",
        impact="Full account takeover of any victim who clicks the link.",
        cvss_breakdown=_CVSS_CRITICAL,
    )
    result = await _do_create(**kwargs)
    assert result["success"] is True
    assert result["severity"] == "critical"
    assert len(report_state.vulnerability_reports) == 1


def test_collect_update_changes_rejects_downgrade_to_info() -> None:
    """Revising a report's CVSS to zero impact or info is strictly rejected."""
    changes, errors = _collect_update_changes({"cvss_breakdown": _CVSS_ZERO_IMPACT})
    assert any("REPORT_REJECTED_INFORMATIVE" in err for err in errors)
    assert "cvss_breakdown" not in changes


@pytest.mark.asyncio
async def test_create_dependency_rejects_zero_cvss_or_info(report_state: ReportState) -> None:
    """Dependency findings with advisory_cvss=None or 0.0 are rejected."""
    result = await _do_create_dependency(
        title="Vulnerable Package",
        description="Dependency CVE with no advisory score.",
        target="repo",
        cve="CVE-2023-12345",
        package_name="vulnerable-lib",
        installed_version="1.0.0",
        impact="Potential crash.",
        remediation_steps="Upgrade to 1.0.1.",
        assumptions="Package imported.",
        package_ecosystem="npm",
        fixed_version="1.0.1",
        manifest_path="package.json",
        cwe="CWE-400",
        advisory_cvss=0.0,
        technical_analysis="Unreachable.",
        fix_effort="low",
        reachability="not_imported",
        reachability_evidence="grep confirmed package is never imported in src/.",
        contextual_cvss_breakdown=_CVSS_ZERO_IMPACT,
        contextual_cvss_reasoning="Zero impact in this codebase.",
    )
    assert result["success"] is False
    assert "REPORT_REJECTED_INFORMATIVE" in result["error"]
    assert len(report_state.vulnerability_reports) == 0
