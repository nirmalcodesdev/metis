"""Risk-class registry, applicability mapper, and the registry-driven finish gate.

The vulnerability skill catalog is the single source of truth for what a scan
must cover; these tests pin the contract end to end:

- frontmatter completeness of every ``skills/vulnerabilities/`` skill,
- the nine legacy finish-gate keys surviving as registry keys,
- applicability: core always, conditionals only via recon triggers,
  methodology never,
- signal hygiene: unbound (non-hydrated) stores contribute nothing,
- the finish gate demanding triggered-but-unclosed classes and accepting
  closed ones,
- frontmatter aliases and validation suggestions,
- the prompt rendering the registry block and the enriched skill catalog.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from metis.agents.prompt import render_system_prompt
from metis.report.state import ReportState
from metis.skills import applicability as applicability_module
from metis.skills import (
    infer_skills_from_context,
    normalize_skill_name,
    validate_requested_skills,
)
from metis.skills.applicability import (
    collect_scan_signals,
    evaluate_applicable_classes,
)
from metis.skills.registry import (
    RiskClass,
    core_class_keys,
    registry_validation_errors,
    risk_class_registry,
)
from metis.tools.coverage.tools import _record_impl, hydrate_coverage_from_disk
from metis.tools.finish.tool import (
    _check_mandatory_high_impact_targets,
    _matches_target_class,
)
from metis.tools.hypotheses.tools import (
    _hypotheses_lock,
    _hypotheses_storage,
    clear_hypotheses,
)
from metis.tools.notes import tools as notes_tools
from metis.tools.threat_model import tools as threat_model_tools


if TYPE_CHECKING:
    from pathlib import Path

    import pytest


LEGACY_CORE_KEYS = {
    "idor",
    "sqli",
    "xss",
    "rce",
    "ssrf",
    "business_logic",
    "account_takeover_auth",
    "secrets_exposed_assets",
    "mass_assignment_api_exposure",
}

METHODOLOGY_SKILLS = {"semantic_confusion"}

#: §4.7 rule 5 — never-class skills removed from the registry by
#: ``class_registry: false``; they remain loadable as reference material.
NON_CLASS_SKILLS = {
    "attack_chaining",
    "403_waf_bypass",
    "crypto_timing_oracles",
    "browser_security",
}


def _registry() -> dict[str, RiskClass]:
    return risk_class_registry()


def _reset_obligation_stores(tmp_path: Path) -> None:
    clear_hypotheses()
    hydrate_coverage_from_disk(tmp_path)


def test_registry_covers_the_whole_vulnerability_catalog() -> None:
    registry = _registry()
    # 39 files, minus the four never-class skills that left the registry (§4.7).
    assert len(registry) == 35
    assert core_class_keys(registry) == LEGACY_CORE_KEYS
    assert registry_validation_errors(registry) == []
    for name in NON_CLASS_SKILLS:
        assert name not in registry


def test_every_conditional_class_declares_triggers() -> None:
    for spec in _registry().values():
        if spec.tier == "conditional":
            assert spec.triggers, f"{spec.key} has no applicability triggers"


def test_methodology_playbooks_carry_no_obligation() -> None:
    registry = _registry()
    assert set(registry) >= METHODOLOGY_SKILLS
    for name in METHODOLOGY_SKILLS:
        assert registry[name].tier == "methodology"
        assert registry[name].key not in core_class_keys(registry)


def test_matches_item_by_cwe_and_keywords() -> None:
    registry = _registry()
    assert registry["idor"].matches_item({"cwe": "CWE-639"})
    assert registry["sqli"].matches_item({"cwe": "CWE-89"})
    assert registry["sqli"].matches_item({"title": "Blind SQL injection in sort"})
    assert registry["account_takeover_auth"].matches_item(
        {"description": "Password reset poisoning via Host header injection"}
    )
    assert not registry["idor"].matches_item({"title": "Missing Content-Security-Policy"})


def test_matches_target_class_keeps_legacy_signature() -> None:
    assert _matches_target_class({"cwe": "CWE-639"}, "idor")
    assert _matches_target_class({"title": "BOLA in /api/v1/orders/{id}"}, "idor")
    assert not _matches_target_class({"title": "Clickjacking protection missing"}, "sqli")
    assert not _matches_target_class({"title": "anything"}, "not_a_registry_key")


def test_core_only_when_no_signals() -> None:
    applicable = evaluate_applicable_classes([""])
    assert set(applicable) == LEGACY_CORE_KEYS


def test_triggers_promote_conditional_classes() -> None:
    applicable = evaluate_applicable_classes(
        ["CDN: cloudflare, Age header present; JWT bearer token observed"],
    )
    assert "cache_poisoning" in applicable
    assert "authentication_jwt" in applicable
    assert "subdomain_takeover" not in applicable
    assert applicable["cache_poisoning"].startswith("recon trigger")


def test_methodology_classes_never_become_applicable() -> None:
    applicable = evaluate_applicable_classes(
        ["attack chaining, browser security and parser confusion everywhere"],
    )
    for name in METHODOLOGY_SKILLS:
        assert name not in applicable

def test_unbound_stores_contribute_no_signals(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(notes_tools, "_notes_path", None)
    monkeypatch.setattr(threat_model_tools, "_store_path", None)
    monkeypatch.setattr("metis.recon.surface._surface_path", None)
    assert collect_scan_signals() == []


def test_bound_notes_become_signals(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(notes_tools, "_notes_path", tmp_path / "notes.json")
    monkeypatch.setattr(threat_model_tools, "_store_path", None)
    with notes_tools._notes_lock:
        notes_tools._notes_storage.clear()
        notes_tools._notes_storage["n1"] = {
            "title": "recon",
            "content": "CDN: cloudflare, Age header present on dynamic responses",
        }
    try:
        signals = collect_scan_signals()
        assert any("cloudflare" in text for text in signals)
        applicable = evaluate_applicable_classes(signals)
        assert "cache_poisoning" in applicable
    finally:
        with notes_tools._notes_lock:
            notes_tools._notes_storage.clear()


def test_bound_threat_models_become_signals(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(notes_tools, "_notes_path", None)
    monkeypatch.setattr(threat_model_tools, "_store_path", tmp_path / "threat_models.json")
    with threat_model_tools._store_lock:
        threat_model_tools._MODELS.clear()
        threat_model_tools._MODELS["t1"] = {
            "content": "Stack: GraphQL gateway, MongoDB store, Fastly CDN in front",
            "amendments": [{"content": "correction: internal redis on 6379"}],
        }
    try:
        signals = collect_scan_signals()
        assert any("graphql" in text.lower() for text in signals)
        applicable = evaluate_applicable_classes(signals)
        assert "cache_poisoning" in applicable
        assert "nosql_injection" in applicable
    finally:
        with threat_model_tools._store_lock:
            threat_model_tools._MODELS.clear()


def _gate_state(tmp_path: Path) -> Any:
    _reset_obligation_stores(tmp_path)
    state = ReportState("test-run")
    state._run_dir = tmp_path
    return state


def _close_core_via_hypotheses(found_key: str) -> None:
    cwe_by_key = {
        "idor": "CWE-639",
        "sqli": "CWE-89",
        "xss": "CWE-79",
        "rce": "CWE-78",
        "ssrf": "CWE-918",
        "business_logic": "CWE-840",
        "account_takeover_auth": "CWE-287",
        "secrets_exposed_assets": "CWE-200",
        "mass_assignment_api_exposure": "CWE-915",
    }
    with _hypotheses_lock:
        for index, (key, cwe) in enumerate(cwe_by_key.items()):
            if key == found_key:
                continue
            _hypotheses_storage[f"h-{key}"] = {
                "id": f"h-{key}",
                "title": f"{key} ruled out",
                "surface": f"/probe/{key}",
                "cwe": cwe,
                "status": "ruled_out",
                "_index": index,
            }


def test_gate_demands_triggered_but_unclosed_conditional(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        applicability_module,
        "collect_scan_signals",
        lambda: ["age header present, x-cache hit on dynamic responses"],
    )
    state = _gate_state(tmp_path)
    state.add_vulnerability_report(
        title="SQL Injection in search",
        severity="high",
        cwe="CWE-89",
        target="https://target.local",
    )
    agent_graph = {"names": {"root": "root", "child": "worker"}}
    error = _check_mandatory_high_impact_targets(state, agent_graph)
    assert error is not None
    assert "MANDATORY_TARGETS_INCOMPLETE" in error
    assert "Web Cache Poisoning" in error
    assert "playbook `cache_poisoning`" in error
    # An untriggered conditional must never be demanded.
    assert "Subdomain Takeover" not in error


def test_gate_accepts_closed_triggered_conditional(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        applicability_module,
        "collect_scan_signals",
        lambda: ["age header present, x-cache hit on dynamic responses"],
    )
    state = _gate_state(tmp_path)
    state.add_vulnerability_report(
        title="SQL Injection in search",
        severity="high",
        cwe="CWE-89",
        target="https://target.local",
    )
    _record_impl(
        surface="GET /products?q=",
        risk_area="Web Cache Poisoning",
        outcome="ruled_out",
        evidence="Cache-Control: no-store on every dynamic response; no shared cache in path.",
        agent_id="child",
        agent_name="worker",
    )
    _close_core_via_hypotheses("sqli")
    agent_graph = {"names": {"root": "root", "child": "worker"}}
    error = _check_mandatory_high_impact_targets(state, agent_graph)
    assert error is None


def test_gate_still_rejects_unclosed_core_classes(tmp_path: Path) -> None:
    state = _gate_state(tmp_path)
    state.add_vulnerability_report(
        title="Missing security header",
        severity="low",
        target="https://target.local",
    )
    agent_graph = {"names": {"root": "root", "child": "worker"}}
    error = _check_mandatory_high_impact_targets(state, agent_graph)
    assert error is not None
    assert "MANDATORY_TARGETS_INCOMPLETE" in error
    for display in ("IDOR/BOLA", "SQL Injection", "Secrets and Exposed Assets"):
        assert display in error


def test_frontmatter_aliases_resolve() -> None:
    assert normalize_skill_name("crlf") == "header_injection"
    assert normalize_skill_name("cache") == "cache_poisoning"
    assert normalize_skill_name("padding_oracle") == "crypto_timing_oracles"


def test_invalid_skill_names_get_closest_match_suggestions() -> None:
    error = validate_requested_skills(["sqli_x"])
    assert error is not None
    assert "sql_injection" in error
    assert "Invalid skill name(s)" in error


def test_inference_carries_registry_matched_playbooks() -> None:
    # No legacy keyword pattern matches, but the registry's cache triggers do.
    inferred = infer_skills_from_context(
        "Cache Specialist", "probe unkeyed header caching behavior"
    )
    assert "cache_poisoning" in inferred


def test_prompt_renders_registry_block_and_enriched_catalog() -> None:
    prompt = render_system_prompt(include_scope=False)
    assert "MANDATORY RISK-CLASS REGISTRY" in prompt
    assert "core — mandatory every scan" in prompt
    # The enriched catalog carries tier and trigger metadata per skill.
    assert "vulnerabilities/cache_poisoning" in prompt
    assert "triggers: x-cache" in prompt
    # Methodology playbooks render in the catalog without obligation framing.
    assert "vulnerabilities/attack_chaining" in prompt


def test_prompt_catalog_stays_before_the_cache_point() -> None:
    prompt = render_system_prompt(skills=["sql_injection"], include_scope=False)
    assert prompt.index("</available_skills>") < prompt.index("<cache_point>")
