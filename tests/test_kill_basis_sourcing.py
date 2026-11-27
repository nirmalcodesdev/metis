"""Tests: a kill's basis must support the claim it makes.

METIS_MASTER_PLAN section 4.1. The failure prevented: a kill whose mechanism
asserts general protocol or platform behavior while the only support is skill
prose. That is how three real errors entered this corpus (a false claim about
``nosniff`` and SVG, a false claim that 404 disproves a shadow route, and a
nonexistent ``text/plain`` transmute).
"""

from __future__ import annotations

import logging

import pytest

from metis.skills.recipes.basis import (
    basis_kind,
    basis_upgrade,
    claims_general_behavior,
    primary_reference_in,
)
from metis.skills.recipes.kill_control import KillControl
from metis.skills.recipes.schema import (
    lint_all_recipes,
    lint_recipe,
    load_recipes,
    recipe_from_dict,
)


# ------------------------------------------------------------- classifier


@pytest.mark.parametrize(
    "basis",
    [
        "RFC 9112 s6.3",
        "CWE-89 parameterization guidance",
        "OWASP API1:2023",
        "git-clone(1) OPTIONS",
        "POSIX execve(2) performs no shell tokenization",
        "PHP manual unserialize()",
        "Microsoft Learn: CommandLineToArgvW",
        "Express 4.x API: express.urlencoded",
        "Spring Boot reference: Endpoints",
        "MDN X-Content-Type-Options",
        "metis/tools/validators/tools.py:45-52",
        "Fetch Standard section 4.10",
    ],
)
def test_recognizes_primary_sources(basis: str) -> None:
    assert basis_kind(basis) == "primary", basis


@pytest.mark.parametrize(
    "basis",
    [
        "skill:xss.md '## 2' items 1-3",
        "skill:idor.md '## 3. Defense Evasion'",
    ],
)
def test_skill_only_basis_is_flagged(basis: str) -> None:
    assert basis_kind(basis) == "skill"


def test_target_basis_is_accepted() -> None:
    assert basis_kind("target: established by this row's observation") == "target"
    assert basis_kind("observed: the header produced no body diff") == "target"


def test_general_behavior_detection() -> None:
    term = claims_general_behavior("the servlet filter chain runs before body parsing")
    assert term in {"servlet", "filter chain"}
    assert claims_general_behavior("GraphQL coerces the operator object") == "graphql"
    assert claims_general_behavior("the mailer renders from a configured base URL") is None


def test_basis_upgrade_lifts_the_reference() -> None:
    assert basis_upgrade("skill:idor.md '## 3' (legacy parsers); CWE-639") == (
        "CWE-639; skill:idor.md '## 3' (legacy parsers)"
    )
    # A semicolon inside a parenthetical must not split the skill pointer.
    upgraded = basis_upgrade("skill:x.md '### A' (one; two); CWE-74")
    assert upgraded.startswith("CWE-74; ")
    assert upgraded.count("(") == upgraded.count(")")
    assert "one; two" in upgraded


def test_primary_reference_extraction() -> None:
    assert primary_reference_in("CWE-639 and RFC 9110") in {"CWE-639", "RFC 9110"}


# ------------------------------------------------------------------- lint


def _recipe_with_basis(basis: str, mechanism: str) -> object:
    kill = KillControl(
        mechanism=mechanism,
        observation="the endpoint returns 403 while the owner gets 200 with the body",
        control="a target without the check returns 200 with the body, proving the probe works",
        basis=basis,
    )
    return recipe_from_dict(
        {
            "class": "basischeck",
            "archetype": "ladder",
            "principals": ["user_a", "user_b"],
            "cost_profile": "read",
            "where": [
                {
                    "situation": "an object id appears in a path",
                    "mistake": "the ownership check is missing",
                    "probe": "request the object as the stranger principal and diff the response",
                    "kill": kill.to_dict(),
                }
            ],
            "stages": [
                {
                    "id": "surface",
                    "gate": {"require": "sinks.count >= 1"},
                    "on_fail": "STOP_AND_RECORD_NO_SURFACE",
                },
                {
                    "id": "capture",
                    "gate": {"require": "binding != null and second_order.answered == true"},
                    "on_fail": "RECORD_AS_NOTE",
                    "emits_primitive": {
                        "capabilities_produced": ["tenant:cross"],
                        "next_hop_hints": ["hint"],
                        "binding": "required",
                    },
                    "second_order": {"question": "where else?", "answered_by": ["route"]},
                },
            ],
        },
        cls="basischeck",
    )


def test_general_claim_on_skill_basis_fails_lint() -> None:
    recipe = _recipe_with_basis(
        "skill:idor.md '## 3'",
        "the servlet filter chain runs before body parsing for every route",
    )
    errors = [str(e) for e in lint_recipe(recipe)]
    assert any("asserts general behavior" in e for e in errors)


def test_general_claim_with_primary_basis_passes() -> None:
    recipe = _recipe_with_basis(
        "RFC 9110 s15.5.4; skill:idor.md '## 3'",
        "the servlet filter chain runs before body parsing for every route",
    )
    assert [e for e in lint_recipe(recipe) if "asserts general behavior" in str(e)] == []


def test_implementation_claim_on_target_basis_passes() -> None:
    recipe = _recipe_with_basis(
        "target: established by this row's observation",
        "the ownership predicate resolves the alternate id form to the same record",
    )
    assert [e for e in lint_recipe(recipe) if "basis" in str(e)] == []


def test_missing_basis_fails_lint() -> None:
    recipe = _recipe_with_basis("", "the ownership predicate runs on the alias route")
    errors = [str(e) for e in lint_recipe(recipe)]
    assert any("has no basis" in e for e in errors)


# ---------------------------------------------------------------- corpus


def test_bundled_corpus_sources_every_general_claim() -> None:
    """Corpus-wide guard: no kill asserts general behavior on skill prose alone."""
    logging.disable(logging.CRITICAL)
    problems: list[str] = []
    for cls, recipe in load_recipes().items():
        for i, row in enumerate(recipe.where):
            kind = basis_kind(row.kill.basis)
            if kind == "none":
                problems.append(f"{cls}[{i}]: no basis")
                continue
            if kind == "target":
                continue
            term = claims_general_behavior(row.kill.mechanism)
            if term is not None and kind != "primary":
                problems.append(f"{cls}[{i}]: general claim ({term}) on a {kind} basis")
    assert not problems, problems


def test_corpus_lints_clean() -> None:
    logging.disable(logging.CRITICAL)
    assert [str(e) for e in lint_all_recipes()] == []
