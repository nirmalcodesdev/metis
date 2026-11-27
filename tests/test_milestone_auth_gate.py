"""Milestone-1 gate must forbid public recon before authentication clears.

Regression cover for two prompt defects that let the root coordinator start an
unauthenticated recon pass while the Authentication Specialist was still running:

  1. ``coordination/root_agent`` told the root that for black-box targets "recon
     comes first: spawn reconnaissance", contradicting Milestone 1.
  2. The sequential gate only forbade "Milestone 2 (Recon & Discovery)", so a
     public/unauth crawl could be reclassified as pre-milestone work, and
     "the target is verified unauthenticated" had no observable meaning.

The gate now names public/unauth recon explicitly and anchors the no-auth
verdict in the principal vault (``unauth``), which the root reads back with
``list_principals()``.
"""

from __future__ import annotations

import pytest

from metis.agents.prompt import render_system_prompt


pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")


@pytest.fixture(scope="module")
def root_prompt() -> str:
    return render_system_prompt(
        scan_mode="blackbox", is_root=True, skills=["xss"], interactive=False
    )


@pytest.fixture(scope="module")
def child_prompt() -> str:
    return render_system_prompt(
        scan_mode="blackbox", is_root=False, skills=["xss"], interactive=False
    )


def test_gate_covers_all_target_contact(root_prompt: str) -> None:
    assert "covers ALL target contact" in root_prompt


@pytest.mark.parametrize(
    "activity",
    [
        "subdomain or port enumeration",
        "crawling",
        "fingerprinting",
        "JS-bundle harvesting",
        "`discover_api_surface`",
        "public, unauthenticated, or passive recon",
    ],
)
def test_gate_names_the_activities_it_forbids(root_prompt: str, activity: str) -> None:
    assert activity in root_prompt, activity


def test_no_auth_verdict_is_vault_backed(root_prompt: str) -> None:
    assert "vaulted an `unauth` principal" in root_prompt
    assert "confirmed by your own `list_principals()` call" in root_prompt


def test_root_may_not_self_certify_target_as_public(root_prompt: str) -> None:
    assert "you may not certify the target as public yourself" in root_prompt
    assert "The landing page has no login link" in root_prompt


def test_no_auth_verdict_has_a_deadlock_escape(root_prompt: str) -> None:
    """A gate that can never clear is its own outage: root may record the verdict."""
    assert "record that verdict yourself with `register_principal`" in root_prompt
    assert "vault bookkeeping is not target contact" in root_prompt


def test_waiting_auth_specialist_is_not_a_stall(root_prompt: str) -> None:
    assert "that is the milestone working, not a stall" in root_prompt
    assert "Filling the gap with a public or unauthenticated recon pass is forbidden" in root_prompt


def test_public_recon_is_placed_inside_milestone_two(root_prompt: str) -> None:
    assert "belongs to Milestone 2" in root_prompt


def test_root_agent_skill_does_not_put_recon_before_auth(root_prompt: str) -> None:
    """The black-box threat-model section must not contradict Milestone 1."""
    assert "so recon comes first: spawn reconnaissance" not in root_prompt
    assert "but only inside the recon milestone" in root_prompt
    assert "first among hunting agents — never before authentication" in root_prompt


def test_unobservable_self_verification_wording_is_gone(root_prompt: str) -> None:
    assert "or verified the target is unauthenticated" not in root_prompt


def test_root_orchestration_skill_stays_root_only(child_prompt: str) -> None:
    assert "but only inside the recon milestone" not in child_prompt
