"""Caido's persisted snapshot must not contain a half-copied WAL database.

Caido runs its SQLite databases in WAL mode. Tarring the live directory copies
``-wal`` but excludes ``-shm``, leaving a write-ahead log with no shared-memory
index; restoring that makes SQLite fail with "Could not acquire a connection to
the database" and the sidecar never becomes ready, so the supervisor recycles it
forever. The snapshot helper must therefore fold the WAL into each database
through SQLite's backup API and emit only whole ``.db`` files.
"""

from __future__ import annotations

import importlib.util
import sqlite3
import sys
import tarfile
from pathlib import Path
from typing import TYPE_CHECKING

import pytest


if TYPE_CHECKING:
    from types import ModuleType


SCRIPT = Path(__file__).resolve().parent.parent / "containers" / "caido-snapshot.py"


@pytest.fixture(scope="module")
def snapshot_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("caido_snapshot", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["caido_snapshot"] = module
    spec.loader.exec_module(module)
    return module


def _wal_database(path: Path, rows: int = 3) -> None:
    """Create a real WAL-mode database with committed rows."""
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, value TEXT)")
    connection.executemany(
        "INSERT INTO t (value) VALUES (?)", [("row",) for _ in range(rows)]
    )
    connection.commit()
    connection.close()


def test_the_archive_holds_only_whole_databases(snapshot_module, tmp_path: Path) -> None:
    data = tmp_path / "caido"
    data.mkdir()
    _wal_database(data / "projects.db")
    # A stray WAL left behind must not be archived on its own.
    (data / "projects.db-wal").write_bytes(b"")
    (data / "projects.db-shm").write_bytes(b"")

    output = tmp_path / "snap.tar"
    work = tmp_path / "work"
    work.mkdir()
    snapshot_module.snapshot(data, output, work)

    with tarfile.open(output) as archive:
        names = archive.getnames()

    assert "projects.db" in names
    assert not any(name.endswith(("-wal", "-shm")) for name in names)
    assert len(names) == len(set(names)), "an entry was archived twice"


def test_the_snapshot_keeps_the_committed_rows(snapshot_module, tmp_path: Path) -> None:
    data = tmp_path / "caido"
    data.mkdir()
    _wal_database(data / "projects.db", rows=7)

    output = tmp_path / "snap.tar"
    work = tmp_path / "work"
    work.mkdir()
    snapshot_module.snapshot(data, output, work)

    restore = tmp_path / "restore"
    restore.mkdir()
    with tarfile.open(output) as archive:
        # The archive is produced by the code under test in this same tmp_path,
        # so there is no untrusted member to escape the destination.
        archive.extractall(restore)  # noqa: S202

    connection = sqlite3.connect(restore / "projects.db")
    try:
        total = connection.execute("SELECT COUNT(*) FROM t").fetchone()[0]
    finally:
        connection.close()
    assert total == 7


def test_non_database_files_are_copied_through(snapshot_module, tmp_path: Path) -> None:
    data = tmp_path / "caido"
    (data / "files").mkdir(parents=True)
    (data / "files" / "blob.bin").write_bytes(b"payload")

    output = tmp_path / "snap.tar"
    work = tmp_path / "work"
    work.mkdir()
    count = snapshot_module.snapshot(data, output, work)

    assert count >= 1
    with tarfile.open(output) as archive:
        assert "files/blob.bin" in archive.getnames()


def test_an_empty_directory_produces_an_empty_archive(snapshot_module, tmp_path: Path) -> None:
    data = tmp_path / "caido"
    data.mkdir()
    output = tmp_path / "snap.tar"
    work = tmp_path / "work"
    work.mkdir()

    assert snapshot_module.snapshot(data, output, work) == 0
    with tarfile.open(output) as archive:
        assert archive.getnames() == []
