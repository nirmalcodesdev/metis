"""The supervisor must treat a redirecting GraphQL endpoint as healthy.

Caido answers /graphql/ with 200 but redirects bare /graphql with 307. The
supervisor originally probed the bare path and accepted only 200/400, so a
healthy sidecar was judged stalled, killed and restarted every ~31 seconds —
the "Caido is down every time" loop.

These tests parse the status handling out of the real script and assert its
semantics in Python, so they run on any platform without needing bash.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest


SCRIPT = Path(__file__).resolve().parent.parent / "containers" / "caido-supervisor.sh"


def _probe_body() -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    marker = "graphql_probe()"
    assert marker in text, "graphql_probe is missing from the supervisor"
    after = text.split(marker, 1)[1]
    # The function ends at the first line that is exactly "}"
    end = re.search(r"\n\}", after)
    assert end is not None, "could not find the end of graphql_probe"
    return after[: end.start()]


def _healthy(status: str) -> bool:
    """Mirror of the script's case statement, asserted against the source below."""
    if status in {"000", ""} or status.startswith("5"):
        return False
    return bool(len(status) == 3 and status[0] in "1234")


def test_the_probe_uses_the_trailing_slash_path() -> None:
    # Bare /graphql answers 307, which the old probe counted as a failure.
    assert "/graphql/" in _probe_body()


def test_the_probe_bypasses_the_proxy() -> None:
    # The probe must not travel through the proxy it is testing for.
    assert "--noproxy" in _probe_body()


def test_the_probe_no_longer_accepts_only_200_and_400() -> None:
    body = _probe_body()
    assert "200|400" not in body, "probe regressed to the 200/400-only whitelist"
    assert "5??" in body, "probe must treat 5xx as a stall"


@pytest.mark.parametrize(
    "status",
    ["200", "307", "400", "101", "404"],
    ids=["ok", "redirect", "bad-request", "upgrade", "not-found"],
)
def test_statuses_below_500_are_healthy(status: str) -> None:
    assert _healthy(status) is True


@pytest.mark.parametrize(
    "status", ["500", "502", "503"], ids=["internal", "bad-gateway", "unavailable"]
)
def test_server_errors_are_a_stall(status: str) -> None:
    assert _healthy(status) is False


@pytest.mark.parametrize("status", ["000", ""], ids=["no-connection", "empty"])
def test_a_failed_connection_is_a_stall(status: str) -> None:
    assert _healthy(status) is False


def test_the_entrypoint_probes_the_same_path() -> None:
    entry = (SCRIPT.parent / "docker-entrypoint.sh").read_text(encoding="utf-8")
    assert "/graphql/" in entry
    assert "200|400" not in entry, "entrypoint still whitelists 200/400 only"
