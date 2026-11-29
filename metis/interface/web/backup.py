"""Backup and restore for one console instance.

The database and the key file must travel together: ciphertext without
``secrets.key`` is useless, and the key without the database is a loose secret.
Runs are large and already a directory per run, so they are listed in the
manifest rather than copied — the operator can tar them separately.
"""

from __future__ import annotations

import io
import json
import sqlite3
import stat
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from metis.interface.web.db import utc_now
from metis.interface.web.secrets_store import KEY_FILE


MANIFEST = "manifest.json"
DB_FILE = "console.db"
_SECRETS = "secrets"


class BackupError(RuntimeError):
    """The archive is unreadable, foreign, or would write outside the target."""


@dataclass(frozen=True, slots=True)
class BackupInfo:
    created_at: str
    schema: int
    has_key: bool
    run_dirs: int


def _snapshot_database(db_path: Path, target: Path) -> int:
    """Copy the database through SQLite so an open WAL cannot skew it."""
    source = sqlite3.connect(db_path)
    destination = sqlite3.connect(target)
    try:
        source.backup(destination)
        row = destination.execute(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations"
        ).fetchone()
        return int(row[0]) if row else 0
    finally:
        destination.close()
        source.close()


def create_backup(data_dir: Path, out_path: Path) -> BackupInfo:
    db_path = data_dir / DB_FILE
    if not db_path.is_file():
        raise BackupError(f"no console database at {db_path}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    runs_dir = data_dir / "runs"
    run_dirs = (
        len([item for item in runs_dir.iterdir() if item.is_dir()]) if runs_dir.is_dir() else 0
    )

    with tempfile.TemporaryDirectory() as scratch:
        copy = Path(scratch) / DB_FILE
        schema = _snapshot_database(db_path, copy)
        key_path = data_dir / KEY_FILE
        info = BackupInfo(
            created_at=utc_now(),
            schema=schema,
            has_key=key_path.is_file(),
            run_dirs=run_dirs,
        )
        manifest = {
            "created_at": info.created_at,
            "schema": info.schema,
            "has_key": info.has_key,
            "run_dirs": info.run_dirs,
            "files": [DB_FILE] + ([f"{_SECRETS}/{KEY_FILE}"] if info.has_key else []),
        }
        with tarfile.open(out_path, "w:gz") as archive:
            archive.add(copy, arcname=DB_FILE)
            if info.has_key:
                archive.add(key_path, arcname=f"{_SECRETS}/{KEY_FILE}")
            payload = json.dumps(manifest, indent=2).encode("utf-8")
            member = tarfile.TarInfo(MANIFEST)
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
    return info


def read_manifest(archive_path: Path) -> dict[str, object]:
    try:
        with tarfile.open(archive_path, "r:gz") as archive:
            if MANIFEST not in archive.getnames():
                raise BackupError("archive has no manifest; refusing a foreign file")
            handle = archive.extractfile(MANIFEST)
            if handle is None:
                raise BackupError("archive has no manifest; refusing a foreign file")
            data = json.loads(handle.read().decode("utf-8"))
    except (OSError, tarfile.TarError, ValueError, KeyError) as exc:
        raise BackupError(f"cannot read {archive_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise BackupError("manifest is malformed")
    return data


def restore_backup(archive_path: Path, data_dir: Path) -> BackupInfo:
    """Restore into ``data_dir``; refuses members that escape the directory."""
    manifest = read_manifest(archive_path)
    data_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "r:gz") as archive:
        for member in archive.getmembers():
            if member.name == MANIFEST:
                continue
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts:
                raise BackupError(f"archive member escapes the target: {member.name}")
            if not member.isfile():
                continue
            destination = data_dir / Path(*path.parts)
            destination.parent.mkdir(parents=True, exist_ok=True)
            extracted = archive.extractfile(member)
            if extracted is None:
                continue
            destination.write_bytes(extracted.read())
            if path.parts[0] == _SECRETS:
                _restrict(destination)

    key_path = data_dir / KEY_FILE
    # The key travels under secrets/ so it is never mistaken for a database file;
    # put it back beside the database where load_key expects it.
    nested = data_dir / _SECRETS / KEY_FILE
    if nested.is_file():
        nested.replace(key_path)
        (data_dir / _SECRETS).rmdir()

    return BackupInfo(
        created_at=str(manifest.get("created_at", "")),
        schema=int(str(manifest.get("schema", 0))),
        has_key=key_path.is_file(),
        run_dirs=int(str(manifest.get("run_dirs", 0))),
    )


def _restrict(path: Path) -> None:
    path.chmod(stat.S_IRUSR | stat.S_IWUSR)


__all__ = [
    "MANIFEST",
    "BackupError",
    "BackupInfo",
    "create_backup",
    "read_manifest",
    "restore_backup",
]
