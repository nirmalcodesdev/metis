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


def test_a_root_owned_workspace_becomes_writable_for_the_container(tmp_path: Path) -> None:
    # The console runs as root, so mkdir yields 0755 and the container's
    # uid-1000 user cannot create anything inside it. This is what silently
    # killed Caido persistence on every scan.
    workspace = tmp_path / "workspace"
    workspace.mkdir(mode=0o755)
    workspace.chmod(0o755)

    session_manager._make_container_writable(workspace)

    assert workspace.stat().st_mode & 0o022 == 0o022


def test_making_a_workspace_writable_is_idempotent(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    workspace.chmod(0o777)

    session_manager._make_container_writable(workspace)

    assert workspace.stat().st_mode & 0o777 == 0o777


def test_build_bind_mounts_leaves_the_workspace_writable(tmp_path: Path) -> None:
    workspace = tmp_path / "run" / "workspace"

    mounts = session_manager.build_bind_mounts([], workspace_dir=workspace)

    assert [m["target"] for m in mounts] == ["/workspace"]
    assert workspace.is_dir()
    assert workspace.stat().st_mode & 0o022 == 0o022


def test_a_local_source_subdir_is_writable_too(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    tools = tmp_path / "tools"
    tools.mkdir()

    session_manager.build_bind_mounts(
        [{"workspace_subdir": "tools", "source_path": str(tools)}],
        workspace_dir=workspace,
    )

    subdir = workspace / "tools"
    assert subdir.is_dir()
    assert subdir.stat().st_mode & 0o022 == 0o022
