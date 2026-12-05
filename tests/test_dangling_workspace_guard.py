"""The dangling-workspace guard must never hand back a dead sandbox.

A run's ``/workspace`` is a bind mount of a host directory under the console's
``runs/<id>/``. If that directory disappears while the sandbox is alive, every
path operation inside the container fails with ENOENT, so Caido's persistence
sync can never write its snapshot and the sidecar comes back against an empty
database. These tests pin the two halves of the fix: the cache must not serve
such a session, and the reaper must find exactly the containers whose mount
source is gone.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from metis.runtime import session_manager


if TYPE_CHECKING:
    from pathlib import Path


def test_a_bundle_whose_workspace_vanished_is_not_intact(tmp_path: Path) -> None:
    gone = tmp_path / "deleted-run" / "workspace"
    bundle = {
        "persist_workspace": True,
        "workspace_sources": [str(gone)],
    }
    assert session_manager._cached_workspace_intact(bundle) is False


def test_a_bundle_whose_workspace_exists_is_intact(tmp_path: Path) -> None:
    alive = tmp_path / "workspace"
    alive.mkdir()
    bundle = {
        "persist_workspace": True,
        "workspace_sources": [str(alive)],
    }
    assert session_manager._cached_workspace_intact(bundle) is True


def test_a_bundle_without_a_workspace_mount_is_always_intact() -> None:
    bundle: dict[str, Any] = {"persist_workspace": False, "workspace_sources": []}
    assert session_manager._cached_workspace_intact(bundle) is True


def test_a_bundle_with_no_recorded_sources_is_treated_as_intact() -> None:
    # Bundles built before this guard existed carry no source list; refusing
    # them would tear down healthy sessions on upgrade.
    bundle: dict[str, Any] = {"persist_workspace": True}
    assert session_manager._cached_workspace_intact(bundle) is True


def test_workspace_sources_picks_only_the_workspace_mount(tmp_path: Path) -> None:
    mounts = [
        {"source": str(tmp_path / "ws"), "target": "/workspace", "read_only": False},
        {"source": str(tmp_path / "tool"), "target": "/workspace/tools", "read_only": True},
    ]
    assert session_manager._workspace_sources(mounts) == [str(tmp_path / "ws")]


def test_workspace_sources_ignores_mounts_without_a_source() -> None:
    assert session_manager._workspace_sources([{"target": "/workspace"}]) == []
