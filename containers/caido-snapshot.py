#!/usr/bin/env python3
# ruff: noqa: T201, SIM102, SIM117, TRY300
"""Snapshot a live Caido data directory without corrupting its databases.

Caido keeps its state in SQLite databases running in WAL mode. The naive
approach — ``tar`` the directory while Caido runs — is unsafe in two ways:

* ``-wal`` is copied but ``-shm`` is excluded (it cannot be copied usefully),
  so the archive holds a write-ahead log with no shared-memory index. Restoring
  that snapshot leaves SQLite unable to open the database, which surfaces as
  ``Could not acquire a connection to the database`` and the sidecar never
  becomes ready.
* Reading the files takes shared locks that collide with Caido's own connection
  pool, so requests fail to be logged while the copy is in progress.

This script instead pulls a consistent copy of each database through SQLite's
online backup API, which handles WAL correctly and holds no long-lived lock.
Non-database files are copied verbatim.

Usage: caido-snapshot.py <data-dir> <output.tar>
"""

from __future__ import annotations

import sqlite3
import sys
import tarfile
import tempfile
from pathlib import Path


#: Suffixes SQLite owns. The main file is snapshotted through the backup API;
#: the sidecars are skipped because the backup already contains their effect.
_SQLITE_SIDE_SUFFIXES = ("-wal", "-shm", "-journal")


def _snapshot_database(source: Path, destination: Path) -> bool:
    """Copy one database through the backup API. False if it is unusable."""
    try:
        with sqlite3.connect(f"file:{source}?mode=ro", uri=True, timeout=5) as src:
            with sqlite3.connect(destination) as dst:
                src.backup(dst)
        return True
    except sqlite3.Error:
        return False


def snapshot(data_dir: Path, output: Path, workdir: Path) -> int:
    """Write a consistent tar of ``data_dir`` to ``output``. Returns file count."""
    staged = workdir / "stage"
    staged.mkdir(parents=True, exist_ok=True)
    written = 0

    for path in sorted(data_dir.rglob("*")):
        if not path.is_file():
            continue
        name = path.name
        if name.endswith(_SQLITE_SIDE_SUFFIXES):
            # Already folded into the parent's snapped copy.
            continue
        relative = path.relative_to(data_dir)
        target = staged / relative
        target.parent.mkdir(parents=True, exist_ok=True)

        if path.suffix == ".db":
            if _snapshot_database(path, target):
                written += 1
                continue
            # Fall through: an unreadable DB is copied as-is rather than
            # dropped, so nothing silently disappears from the snapshot.
        target.write_bytes(path.read_bytes())
        written += 1

    partial = output.with_suffix(output.suffix + ".tmp")
    with tarfile.open(partial, "w") as archive:
        for item in sorted(staged.rglob("*")):
            # recursive=False: rglob already yields every descendant, and the
            # default would add each directory's contents a second time.
            archive.add(item, arcname=str(item.relative_to(staged)), recursive=False)
    partial.replace(output)
    return written


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    data_dir = Path(argv[1])
    output = Path(argv[2])
    if not data_dir.is_dir():
        return 0  # Nothing to snapshot yet; Caido may still be starting.

    with tempfile.TemporaryDirectory(prefix="caido-snap-") as tmp:
        try:
            count = snapshot(data_dir, output, Path(tmp))
        except OSError as exc:
            print(f"snapshot failed: {exc}", file=sys.stderr)
            return 1
    print(f"snapshot ok: {count} files -> {output} ({output.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
