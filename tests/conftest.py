"""Shared test fixtures."""

from __future__ import annotations

import sys

import pytest


# Windows caps environment variables at ~32 KB. pytest exports every item's
# full node id as ``PYTEST_CURRENT_TEST`` during setup, and a few parametrized
# cases embed huge JSON payloads in their ids, which aborts setup with OSError
# before any skip marker could fire. Deselect those oversized ids on Windows
# only; they run unchanged on POSIX CI.
_MAX_WINDOWS_NODEID_CHARS = 20_000


def pytest_collection_modifyitems(
    config: pytest.Config,
    items: list[pytest.Item],
) -> None:
    """Deselect parametrized items whose node id cannot fit a Windows env var."""
    if sys.platform != "win32":
        return
    oversized = [item for item in items if len(item.nodeid) > _MAX_WINDOWS_NODEID_CHARS]
    if not oversized:
        return
    config.hook.pytest_deselected(items=oversized)
    items[:] = [item for item in items if len(item.nodeid) <= _MAX_WINDOWS_NODEID_CHARS]


@pytest.fixture(autouse=True)
def _isolate_mcp_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Keep the whole suite from reading the developer's real MCP config.

    ``run_metis_scan`` connects the MCP servers listed in
    ``~/.metis/mcp-servers.json`` and threads an inventory of them into the
    prompt context. Without isolation, any test that drives the runner on a
    machine that has a real config would do real network I/O and see MCP
    connections it never asked for. Point the loader at a path that does not
    exist so it resolves to "no connections", and clear the per-run selection
    env vars. Tests that exercise the loader itself set their own
    ``METIS_MCP_CONFIG`` after this runs and so override it.
    """
    missing = tmp_path_factory.mktemp("mcp-isolation") / "no-servers.json"
    monkeypatch.setenv("METIS_MCP_CONFIG", str(missing))
    monkeypatch.delenv("METIS_MCP_ONLY", raising=False)
    monkeypatch.delenv("METIS_MCP_EXCLUDE", raising=False)


@pytest.fixture(autouse=True)
def _plain_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make Rich output identical on every developer's machine.

    Many CLI tests force ``isatty()`` to ``True`` to exercise the human-readable
    code path and then assert on the plain text. Rich picks its color system
    from ``TERM``, ``COLORTERM``, and ``FORCE_COLOR``, so on a real terminal
    those assertions would meet ANSI escape codes instead of the words they
    look for. A dumb terminal renders the same text without any styling.
    """
    monkeypatch.setenv("TERM", "dumb")
    for name in ("COLORTERM", "FORCE_COLOR", "NO_COLOR", "TTY_COMPATIBLE"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _isolate_wallet_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep a developer's real mppx wallet out of the top-up tests.

    ``metis cloud billing topup`` chooses the Stripe Link flow or the
    preconfigured mppx wallet from these variables, so leaving them set would
    silently switch which branch a test runs.
    """
    for name in ("MPPX_ACCOUNT", "MPPX_STRIPE_SECRET_KEY", "MPPX_STRIPE_PAYMENT_METHOD"):
        monkeypatch.delenv(name, raising=False)
