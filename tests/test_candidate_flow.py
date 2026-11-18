"""End-to-end tests for the finding-candidate validation gate.

Covers the finder → root → validator lifecycle: the HumanReview gate on
``create_vulnerability_report`` (all 8 questions, including the chain-safe
finding-class validity rule), the finder-side ``submit_vulnerability_candidate``
pre-screen, candidate settlement/corroboration, the candidate finish gates on
``agent_finish``/``finish_scan``, and the factory role split.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from metis.agents.factory import build_metis_agent
from metis.agents.prompt import render_system_prompt
from metis.core.agents import AgentCoordinator
from metis.report.candidates import (
    class_rejection_reason,
    get_global_candidate_registry,
    hydrate_candidates_from_disk,
)
from metis.report.state import ReportState, set_global_report_state
from metis.tools.agents_graph.tools import agent_finish
from metis.tools.candidates.tools import (
    reject_finding_candidate,
    submit_vulnerability_candidate,
)
from metis.tools.finish.tool import _check_unsettled_candidates
from metis.tools.reporting.tool import (
    _validate_human_review_gate,
    create_vulnerability_report,
    delete_vulnerability_report,
    update_vulnerability_report,
)


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def _isolated_registries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ReportState:
    get_global_candidate_registry().reset()
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="candidate-flow-test")
    set_global_report_state(state)
    # The dedupe judge would call an LLM; the gate tests assert gate behavior.
    monkeypatch.setattr(
        "metis.report.dedupe.check_duplicate",
        _no_duplicate,
    )
    return state


async def _no_duplicate(_candidate: Any, _existing: Any) -> dict[str, Any]:
    return {"is_duplicate": False, "confidence": 0.0, "reason": ""}


@pytest.fixture
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ReportState:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="candidate-flow-test")
    set_global_report_state(state)
    return state


def _gate(**overrides: Any) -> dict[str, Any]:
    gate: dict[str, Any] = {
        "reproduction_confirmed": True,
        "reproduction_summary": (
            "Re-ran the PoC with repeat_request and observed the other tenant's "
            "invoice object returned without any ownership check."
        ),
        "validation_exchange_ids": ["fresh-1", "fresh-2"],
        "finder_exchange_ids": ["orig-1", "orig-2"],
        "impact_demonstrated": True,
        "counterevidence_refuted": True,
        "counterevidence_check": (
            "Checked whether the endpoint is an intended public listing — it is "
            "not: it enforces tenant scoping on every other field."
        ),
        "finding_class": "idor_bola",
        "target_in_scope": True,
        "severity_justified": True,
        "duplicates_checked": True,
    }
    gate.update(overrides)
    return gate


def _payload() -> dict[str, Any]:
    return {
        "title": "IDOR exposes other tenants' invoices",
        "description": "Invoice ids are sequential and unscoped.",
        "impact": "Any tenant reads every other tenant's invoices.",
        "target": "https://app.example.com",
        "technical_analysis": "Object lookup lacks the tenant clause.",
        "poc_description": "1. Replace the invoice id with another tenant's.",
        "poc_script_code": "GET /api/invoices/1042",
        "evidence": "Response contains tenant B's invoice body.",
        "assumptions": "Valid tenant A session.",
        "counterevidence": "No ownership check observed on any field.",
        "confidence": "high",
        "severity_change_conditions": "Read-only scope keeps it High.",
        "fix_effort": "low",
        "cvss_breakdown": {
            "attack_vector": "N",
            "attack_complexity": "L",
            "privileges_required": "L",
            "user_interaction": "N",
            "scope": "U",
            "confidentiality": "H",
            "integrity": "N",
            "availability": "N",
        },
        "remediation_steps": "Scope the object lookup by tenant.",
    }


def _ctx(context: dict[str, Any], name: str) -> ToolContext[dict[str, Any]]:
    return ToolContext(
        context=context,
        tool_name=name,
        tool_call_id=f"call-{name}",
        tool_arguments="{}",
    )


def _finder_ctx() -> dict[str, Any]:
    return {"agent_id": "finder-1", "parent_id": "root", "interactive": False}


def _validator_ctx() -> dict[str, Any]:
    return {
        "agent_id": "validator-1",
        "parent_id": "root",
        "role": "validation",
        "interactive": False,
    }


# ---------------------------------------------------------------------------
# Root prompt: single validator per candidate
# ---------------------------------------------------------------------------


def test_prompt_requires_one_validator_per_candidate() -> None:
    """One validation agent per candidate, regardless of severity.

    Regression guard: an earlier revision told the root to spawn TWO validators
    for critical/high candidates, but the second validator's gate answers were
    discarded (only a corroboration note survived), so the extra run cost full
    validation spend without adding signal. The design was reverted to a single
    validator per candidate.
    """
    prompt = render_system_prompt(is_root=True)
    assert prompt, "prompt must render"
    assert "TWO validators" not in prompt
    assert "exactly ONE validation agent" in prompt


# ---------------------------------------------------------------------------
# Q6 — finding-class validity (chain-safe)
# ---------------------------------------------------------------------------


def test_q6_rejects_standalone_primitives() -> None:
    for klass in (
        "rate_limit_bypass",
        "rate_limit_missing",
        "brute_force_exposure",
        "captcha_bypass",
        "enumeration_unchained",
    ):
        reason = class_rejection_reason(klass, "Some title", "Some impact")
        assert reason is not None and "not accepted" in reason


def test_q6_accepts_valid_class_with_chain_mention() -> None:
    reason = class_rejection_reason(
        "auth_bypass_ato",
        "Account takeover via rate-limit bypass and credential stuffing",
        "Attacker gains full admin session.",
    )
    assert reason is None


def test_q6_title_tripwire_rejects_laundered_title() -> None:
    reason = class_rejection_reason(
        "idor_bola",
        "Rate limiting missing on /api/login",
        "Attacker can brute force credentials.",
    )
    assert reason is not None and "primitive" in reason


def test_q6_gate_rejects_standalone_class_before_other_questions() -> None:
    failures = _validate_human_review_gate(
        _gate(
            finding_class="rate_limit_bypass",
            reproduction_confirmed=False,
            impact_demonstrated=False,
        ),
        title="Rate limit bypass on /api/login",
        impact="Bypass the rate limiter.",
        http_exchange_ids=["fresh-1"],
    )
    assert failures
    assert failures[0].startswith("GATE_INVALID_FINDING_CLASS")
    assert len(failures) == 1, "an invalid class short-circuits the other questions"


# ---------------------------------------------------------------------------
# Gate question refusals
# ---------------------------------------------------------------------------


def test_gate_happy_path_has_no_failures() -> None:
    assert (
        _validate_human_review_gate(
            _gate(),
            title="IDOR exposes invoices",
            impact="Tenant data exposure.",
            http_exchange_ids=["fresh-1"],
        )
        == []
    )


def test_gate_invalid_object() -> None:
    failures = _validate_human_review_gate(
        "not-a-dict",
        title="t",
        impact="i",
        http_exchange_ids=None,
    )
    assert failures and failures[0].startswith("GATE_INVALID")


def test_gate_reproduction_refusal() -> None:
    failures = _validate_human_review_gate(
        _gate(reproduction_confirmed=False),
        title="t",
        impact="i",
        http_exchange_ids=None,
    )
    assert any(f.startswith("GATE_REPRODUCTION_FAILED") for f in failures)


def test_gate_recycled_evidence_refusal() -> None:
    failures = _validate_human_review_gate(
        _gate(
            validation_exchange_ids=["orig-1", "orig-2"],
        ),
        title="t",
        impact="i",
        http_exchange_ids=["orig-1", "orig-2"],
    )
    assert any(f.startswith("GATE_EVIDENCE_RECYCLED") for f in failures)


def test_gate_static_path_requires_source_trace() -> None:
    failures = _validate_human_review_gate(
        _gate(source_trace_confirmed=False, trace_summary=""),
        title="t",
        impact="i",
        http_exchange_ids=None,
    )
    assert any(f.startswith("GATE_TRACE_UNCONFIRMED") for f in failures)
    assert any(f.startswith("GATE_TRACE_SUMMARY_REQUIRED") for f in failures)


def test_gate_impact_counterevidence_scope_severity_refusals() -> None:
    failures = _validate_human_review_gate(
        _gate(
            impact_demonstrated=False,
            counterevidence_refuted=False,
            target_in_scope=False,
            severity_justified=False,
            duplicates_checked=False,
        ),
        title="t",
        impact="i",
        http_exchange_ids=["fresh-1"],
    )
    codes = [f.split(":")[0] for f in failures]
    assert codes == [
        "GATE_IMPACT_SPECULATIVE",
        "GATE_COUNTEREVIDENCE_OPEN",
        "GATE_SCOPE_UNCONFIRMED",
        "GATE_SEVERITY_UNJUSTIFIED",
        "GATE_DUPLICATES_UNCHECKED",
    ]


# ---------------------------------------------------------------------------
# Runtime: filing tool role restriction + gate + candidate settlement
# ---------------------------------------------------------------------------


async def test_filing_tool_refuses_finder_context() -> None:
    raw = await create_vulnerability_report.on_invoke_tool(
        _ctx(_finder_ctx(), "create_vulnerability_report"),
        json.dumps({**_payload(), "validation_gate": _gate()}),
    )
    result = json.loads(raw)
    assert result["success"] is False
    assert "FILING_RESTRICTED" in result["error"]
    assert "submit_vulnerability_candidate" in result["error"]


@pytest.mark.usefixtures("report_state")
async def test_filing_tool_requires_the_gate() -> None:
    raw = await create_vulnerability_report.on_invoke_tool(
        _ctx(_validator_ctx(), "create_vulnerability_report"),
        json.dumps(_payload()),
    )
    # The SDK's schema validation rejects the missing required gate before the
    # tool body runs, so the raw result is the SDK's error text.
    assert "validation_gate" in raw


def _static_args(**overrides: Any) -> dict[str, Any]:
    """Full filing args on the static-trace path: no proxy client needed."""
    args = {
        **_payload(),
        "validation_gate": _gate(
            finding_class="idor_bola",
            source_trace_confirmed=True,
            trace_summary=(
                "Verified the controller lookup through the ORM (no tenant "
                "clause) to the response sink at the cited code locations."
            ),
        ),
    }
    args.update(overrides)
    return args


async def test_validated_report_settles_the_candidate(
    report_state: ReportState,
) -> None:
    registry = get_global_candidate_registry()
    registry.submit(finder_id="finder-1", finder_name="Finder", payload=_payload())

    raw = await create_vulnerability_report.on_invoke_tool(
        _ctx(_validator_ctx(), "create_vulnerability_report"),
        json.dumps({**_static_args(), "candidate_id": "cand-0001"}),
    )
    result = json.loads(raw)
    assert result["success"] is True
    candidate = registry.get("cand-0001")
    assert candidate is not None
    assert candidate["status"] == "filed"
    assert candidate["report_id"] == result["report_id"]
    assert report_state.vulnerability_reports[0]["finding_class"] == "idor_bola"


async def test_second_validator_corroborates_instead_of_duplicating(
    report_state: ReportState,
) -> None:
    registry = get_global_candidate_registry()
    registry.submit(finder_id="finder-1", finder_name="Finder", payload=_payload())

    for validator in ("validator-1", "validator-2"):
        raw = await create_vulnerability_report.on_invoke_tool(
            _ctx(
                {**_validator_ctx(), "agent_id": validator},
                "create_vulnerability_report",
            ),
            json.dumps({**_static_args(), "candidate_id": "cand-0001"}),
        )
        result = json.loads(raw)
        if validator == "validator-1":
            assert result["success"] is True
        else:
            assert result.get("corroborated") is True
            assert "do not file a duplicate" in result["message"]

    assert len(report_state.vulnerability_reports) == 1
    candidate = registry.get("cand-0001")
    assert candidate is not None
    assert len(candidate["verdicts"]) == 1


@pytest.mark.usefixtures("report_state")
async def test_unknown_candidate_id_is_rejected() -> None:
    raw = await create_vulnerability_report.on_invoke_tool(
        _ctx(_validator_ctx(), "create_vulnerability_report"),
        json.dumps({**_static_args(), "candidate_id": "cand-9999"}),
    )
    result = json.loads(raw)
    assert result["success"] is False
    assert "CANDIDATE_NOT_FOUND" in result["error"]


async def test_rejected_candidate_blocks_filing(report_state: ReportState) -> None:
    registry = get_global_candidate_registry()
    registry.submit(finder_id="finder-1", finder_name="Finder", payload=_payload())
    assert registry.mark_rejected("cand-0001", "did not reproduce", "validator-1")

    raw = await create_vulnerability_report.on_invoke_tool(
        _ctx(_validator_ctx(), "create_vulnerability_report"),
        json.dumps({**_static_args(), "candidate_id": "cand-0001"}),
    )
    result = json.loads(raw)
    assert result["success"] is False
    assert "CANDIDATE_ALREADY_REJECTED" in result["error"]
    assert report_state.vulnerability_reports == []


# ---------------------------------------------------------------------------
# Submit tool: pre-screen + routing
# ---------------------------------------------------------------------------


class _RecordingCoordinator:
    def __init__(self) -> None:
        self.parent_of: dict[str, str | None] = {"root": None}
        self.sent: list[tuple[str, dict[str, Any]]] = []

    async def send(self, agent_id: str, message: dict[str, Any]) -> None:
        self.sent.append((agent_id, message))


async def test_submit_routes_candidate_to_root() -> None:
    coordinator = _RecordingCoordinator()
    ctx = _ctx(
        {**_finder_ctx(), "coordinator": coordinator},
        "submit_vulnerability_candidate",
    )
    raw = await submit_vulnerability_candidate.on_invoke_tool(
        ctx,
        json.dumps({**_payload(), "finding_class": "idor_bola"}),
    )
    result = json.loads(raw)
    assert result["success"] is True
    assert result["status"] == "submitted_for_validation"

    registry = get_global_candidate_registry()
    candidates = registry.all()
    assert len(candidates) == 1
    assert candidates[0]["finder_id"] == "finder-1"
    assert candidates[0]["payload"]["title"] == _payload()["title"]

    assert coordinator.sent and coordinator.sent[0][0] == "root"
    assert "cand-0001" in coordinator.sent[0][1]["content"]


async def test_submit_routes_to_parent_coordinator_when_nested() -> None:
    """When a leaf worker has a Tier-1 coordinator as parent, the candidate action
    goes to the parent coordinator, while root only receives a candidate_notification
    advising not to spawn a duplicate validator."""
    coordinator = _RecordingCoordinator()
    coordinator.parent_of = {"root": None, "coord-1": "root", "leaf-1": "coord-1"}
    coordinator.names = {
        "root": "metis",
        "coord-1": "Injection Coordinator",
        "leaf-1": "SQLi Worker",
    }

    ctx = _ctx(
        {
            "agent_id": "leaf-1",
            "parent_id": "coord-1",
            "agent_name": "SQLi Worker",
            "coordinator": coordinator,
            "interactive": False,
        },
        "submit_vulnerability_candidate",
    )
    raw = await submit_vulnerability_candidate.on_invoke_tool(
        ctx,
        json.dumps({**_payload(), "finding_class": "idor_bola"}),
    )
    result = json.loads(raw)
    assert result["success"] is True

    # Check recipient messages
    # 1. Parent coordinator gets type='candidate'
    coord_msgs = [msg for target, msg in coordinator.sent if target == "coord-1"]
    assert len(coord_msgs) == 1
    assert coord_msgs[0]["type"] == "candidate"

    # 2. Root gets type='candidate_notification' (advising not to spawn validator)
    root_msgs = [msg for target, msg in coordinator.sent if target == "root"]
    assert len(root_msgs) == 1
    assert root_msgs[0]["type"] == "candidate_notification"
    assert "Root MUST NOT spawn a validator" in root_msgs[0]["content"]


async def test_submit_rejects_standalone_primitive() -> None:
    coordinator = _RecordingCoordinator()
    ctx = _ctx(
        {**_finder_ctx(), "coordinator": coordinator},
        "submit_vulnerability_candidate",
    )
    raw = await submit_vulnerability_candidate.on_invoke_tool(
        ctx,
        json.dumps({**_payload(), "finding_class": "rate_limit_bypass"}),
    )
    result = json.loads(raw)
    assert result["success"] is False
    assert "CANDIDATE_INVALID_CLASS" in result["error"]
    assert get_global_candidate_registry().all() == []
    assert coordinator.sent == []


# ---------------------------------------------------------------------------
# Finish gates
# ---------------------------------------------------------------------------


async def test_agent_finish_allows_finder_with_pending_candidate() -> None:
    """A finder may finish while its candidate awaits validation — settlement is
    owned by the root agent's validators, and only the scan-level ``finish_scan``
    gate refuses to finalize while anything is unsettled."""
    coordinator = AgentCoordinator()
    await coordinator.register("root", "metis", parent_id=None)
    await coordinator.register("finder-1", "Finder", parent_id="root")

    registry = get_global_candidate_registry()
    registry.submit(finder_id="finder-1", finder_name="Finder", payload=_payload())

    raw = await agent_finish.on_invoke_tool(
        _ctx(
            {"coordinator": coordinator, "agent_id": "finder-1", "parent_id": "root"},
            "agent_finish",
        ),
        json.dumps({"result_summary": "done"}),
    )
    result = json.loads(raw)
    assert result["success"] is True
    assert "CANDIDATES_UNSETTLED" not in json.dumps(result)


async def test_agent_finish_allows_finder_after_verdict() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "metis", parent_id=None)
    await coordinator.register("finder-1", "Finder", parent_id="root")

    registry = get_global_candidate_registry()
    registry.submit(finder_id="finder-1", finder_name="Finder", payload=_payload())
    registry.mark_rejected("cand-0001", "did not reproduce", "validator-1")

    raw = await agent_finish.on_invoke_tool(
        _ctx(
            {"coordinator": coordinator, "agent_id": "finder-1", "parent_id": "root"},
            "agent_finish",
        ),
        json.dumps({"result_summary": "done"}),
    )
    result = json.loads(raw)
    assert "CANDIDATES_UNSETTLED" not in json.dumps(result)


def test_finish_scan_gate_blocks_and_force_bypasses() -> None:
    registry = get_global_candidate_registry()
    registry.submit(finder_id="finder-1", finder_name="Finder", payload=_payload())

    blocked = _check_unsettled_candidates(force=False, is_budget_stopped=False)
    assert blocked is not None and "CANDIDATES_UNSETTLED" in blocked

    assert _check_unsettled_candidates(force=True, is_budget_stopped=False) is None
    assert _check_unsettled_candidates(force=False, is_budget_stopped=True) is None

    registry.mark_filed("cand-0001", "vuln-0001", "validator-1")
    assert _check_unsettled_candidates(force=False, is_budget_stopped=False) is None


async def test_reject_tool_settles_and_notifies() -> None:
    coordinator = _RecordingCoordinator()
    registry = get_global_candidate_registry()
    registry.submit(finder_id="finder-1", finder_name="Finder", payload=_payload())

    ctx = _ctx(
        {
            **_validator_ctx(),
            "coordinator": coordinator,
        },
        "reject_finding_candidate",
    )
    raw = await reject_finding_candidate.on_invoke_tool(
        ctx,
        json.dumps(
            {
                "candidate_id": "cand-0001",
                "reason": (
                    "Clean reproduction returned 403 with a tenant-scoped object on every path."
                ),
            }
        ),
    )
    result = json.loads(raw)
    assert result["success"] is True
    candidate = registry.get("cand-0001")
    assert candidate is not None
    assert candidate["status"] == "rejected"
    targets = {t for t, _ in coordinator.sent}
    assert targets == {"root", "finder-1"}


# ---------------------------------------------------------------------------
# Report edit policy: validators (and root) own report mutations
# ---------------------------------------------------------------------------


def _filed_report(report_state: ReportState, *, agent_id: str = "validator-1") -> str:
    return report_state.add_vulnerability_report(
        title="Filed finding",
        severity="high",
        description="d",
        impact="i",
        target="https://app.example.com",
        agent_id=agent_id,
        agent_name="Validator",
    )


async def test_validator_may_edit_a_filed_report(report_state: ReportState) -> None:
    report_id = _filed_report(report_state)
    raw = await update_vulnerability_report.on_invoke_tool(
        _ctx(_validator_ctx(), "update_vulnerability_report"),
        json.dumps(
            {
                "report_id": report_id,
                "update_reason": "severity correction",
                "confidence": "high",
            }
        ),
    )
    assert "EDIT_RESTRICTED" not in raw


async def test_finder_cannot_edit_a_validated_report(report_state: ReportState) -> None:
    report_id = _filed_report(report_state)
    raw = await update_vulnerability_report.on_invoke_tool(
        _ctx(_finder_ctx(), "update_vulnerability_report"),
        json.dumps(
            {"report_id": report_id, "update_reason": "lower severity", "confidence": "low"}
        ),
    )
    result = json.loads(raw)
    assert result["success"] is False
    assert "EDIT_RESTRICTED" in result["error"]


async def test_finder_cannot_delete_a_validated_report(report_state: ReportState) -> None:
    report_id = _filed_report(report_state)
    raw = await delete_vulnerability_report.on_invoke_tool(
        _ctx(_finder_ctx(), "delete_vulnerability_report"),
        json.dumps({"report_id": report_id, "delete_reason": "not real"}),
    )
    result = json.loads(raw)
    assert result["success"] is False
    assert "EDIT_RESTRICTED" in result["error"]


async def test_validator_may_delete_a_filed_report(report_state: ReportState) -> None:
    report_id = _filed_report(report_state)
    raw = await delete_vulnerability_report.on_invoke_tool(
        _ctx(_validator_ctx(), "delete_vulnerability_report"),
        json.dumps({"report_id": report_id, "delete_reason": "disproved on re-test"}),
    )
    assert "EDIT_RESTRICTED" not in raw


async def test_root_may_edit_any_report(report_state: ReportState) -> None:
    report_id = _filed_report(report_state)
    raw = await update_vulnerability_report.on_invoke_tool(
        _ctx({"agent_id": "root"}, "update_vulnerability_report"),
        json.dumps(
            {"report_id": report_id, "update_reason": "consolidation", "title": "Merged finding"}
        ),
    )
    assert "EDIT_RESTRICTED" not in raw


async def test_root_cannot_directly_edit_proof_fields_in_multi_agent_run(
    report_state: ReportState,
) -> None:
    report_id = _filed_report(report_state)
    coordinator = AgentCoordinator()
    await coordinator.register("root", "metis", parent_id=None)
    await coordinator.register("worker-1", "ssrf_solver", parent_id="root")

    raw = await update_vulnerability_report.on_invoke_tool(
        _ctx({"agent_id": "root", "coordinator": coordinator}, "update_vulnerability_report"),
        json.dumps(
            {
                "report_id": report_id,
                "update_reason": "escalation probe claimed internal access",
                "poc_description": "Step 3: unverified escalation step",
            }
        ),
    )
    result = json.loads(raw)
    assert result["success"] is False
    assert "EDIT_RESTRICTED" in result["error"]


async def test_root_may_edit_editorial_title_in_multi_agent_run(
    report_state: ReportState,
) -> None:
    report_id = _filed_report(report_state)
    coordinator = AgentCoordinator()
    await coordinator.register("root", "metis", parent_id=None)
    await coordinator.register("worker-1", "ssrf_solver", parent_id="root")

    raw = await update_vulnerability_report.on_invoke_tool(
        _ctx({"agent_id": "root", "coordinator": coordinator}, "update_vulnerability_report"),
        json.dumps(
            {
                "report_id": report_id,
                "update_reason": "consolidation",
                "title": "Consolidated SSRF title",
            }
        ),
    )
    assert "EDIT_RESTRICTED" not in raw


# ---------------------------------------------------------------------------
# Factory role matrix
# ---------------------------------------------------------------------------


def test_factory_role_split_matrix() -> None:
    def names(name: str, *, is_root: bool, role: str | None = None) -> set[str]:
        agent = build_metis_agent(name=name, is_root=is_root, role=role)
        return {t.name for t in agent.tools}

    root = names("root", is_root=True)
    assert "create_vulnerability_report" in root
    assert "reject_finding_candidate" in root
    assert "submit_vulnerability_candidate" not in root

    finder = names("Worker Agent", is_root=False)
    assert "submit_vulnerability_candidate" in finder
    assert "create_vulnerability_report" not in finder
    assert "reject_finding_candidate" not in finder

    validator = names("Validation Specialist", is_root=False, role="validation")
    assert "create_vulnerability_report" in validator
    assert "reject_finding_candidate" in validator
    assert "submit_vulnerability_candidate" not in validator
    assert "create_agent" not in validator

    discovery = names("Recon Scout", is_root=False, role="discovery")
    assert "submit_vulnerability_candidate" not in discovery
    assert "reject_finding_candidate" not in discovery

    coordinator = names("Access Control Coordinator", is_root=False, role="coordinator")
    assert "create_vulnerability_report" not in coordinator
    assert "submit_vulnerability_candidate" not in coordinator
    assert "reject_finding_candidate" not in coordinator


def test_candidate_registry_persists_and_hydrates_from_disk(tmp_path: Path) -> None:
    state_dir = tmp_path / ".metis-state"
    hydrate_candidates_from_disk(state_dir)
    registry = get_global_candidate_registry()
    cand = registry.submit(
        finder_id="worker-1",
        finder_name="SSRF Solver",
        payload={"title": "SSRF", "finding_class": "ssrf"},
    )
    assert registry.mark_filed(cand["id"], "vuln-0001", "val-1") is True

    registry.reset()
    assert registry.all() == []

    hydrate_candidates_from_disk(state_dir)
    restored = registry.get(cand["id"])
    assert restored is not None
    assert restored["status"] == "filed"
    assert restored["report_id"] == "vuln-0001"
    next_cand = registry.submit(
        finder_id="worker-2",
        finder_name="IDOR Solver",
        payload={"title": "IDOR", "finding_class": "idor_bola"},
    )
    assert next_cand["id"] == "cand-0002"
