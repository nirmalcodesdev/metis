"""Tests for hunt duration time gate and mandatory target gates in finish_scan."""

from __future__ import annotations

from unittest.mock import MagicMock

from metis.tools.finish.tool import (
    _check_mandatory_high_impact_targets,
    _do_finish,
)


def test_time_gate_blocks_finish_scan() -> None:
    time_status = {
        "has_duration": True,
        "hunt_duration_seconds": 3600.0,
        "elapsed_seconds": 600.0,
        "remaining_seconds": 3000.0,
        "elapsed_pct": 0.166,
        "active_wave": 1,
        "wave_name": "Recon & Surface Discovery",
        "is_time_gate_active": True,
    }

    result = _do_finish(
        parent_id=None,
        executive_summary="Executive summary text",
        methodology="OWASP methodology",
        technical_analysis="Technical findings",
        recommendations="Fix the bugs",
        agent_graph={},
        force=True,  # Even force cannot bypass time gate!
        is_budget_stopped=False,
        hunt_time_status=time_status,
    )

    assert result["success"] is False
    assert result["scan_completed"] is False
    assert "TIME_GATE_ACTIVE" in result["error"]
    assert "Hunt duration" in result["error"] or "60 minutes" in result["error"]


def test_budget_stop_bypasses_time_gate() -> None:
    time_status = {
        "has_duration": True,
        "hunt_duration_seconds": 3600.0,
        "elapsed_seconds": 600.0,
        "remaining_seconds": 3000.0,
        "elapsed_pct": 0.166,
        "active_wave": 1,
        "wave_name": "Recon & Surface Discovery",
        "is_time_gate_active": True,
    }

    # When is_budget_stopped is True, time gate should not block
    result = _do_finish(
        parent_id=None,
        executive_summary="Summary",
        methodology="Methodology",
        technical_analysis="Analysis",
        recommendations="Recommendations",
        agent_graph={},
        force=True,
        is_budget_stopped=True,
        hunt_time_status=time_status,
    )

    # Report state is None in this headless unit test, so it completes with warning or success
    assert "TIME_GATE_ACTIVE" not in result.get("error", "")


def test_mandatory_targets_block_even_with_high_or_critical_vuln() -> None:
    # A single High vulnerability should NOT allow skipping the rest of the 8 mandatory classes!
    mock_report_state = MagicMock()
    mock_report_state.vulnerability_reports = [
        {
            "id": "vuln-1",
            "title": "SQL Injection in Search",
            "severity": "high",
            "cwe": "CWE-89",
            "vulnerability_class": "sqli",
        }
    ]

    agent_graph = {
        "names": {"root": "root", "worker1": "sqli-tester", "worker2": "idor-tester"},
    }

    gate_error = _check_mandatory_high_impact_targets(
        mock_report_state,
        agent_graph,
        force=False,
        is_budget_stopped=False,
    )

    assert gate_error is not None
    assert "MANDATORY_TARGETS_INCOMPLETE" in gate_error
    # SQLi was found, but IDOR, SSRF, RCE, etc. are still missing
    assert "IDOR" in gate_error
    assert "SSRF" in gate_error
