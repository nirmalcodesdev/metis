"""Backup/restore and the build identity the console reports."""

from __future__ import annotations

import io
import json
import sqlite3
import tarfile
from pathlib import Path

import pytest

from metis.interface.web.auth import create_user
from metis.interface.web.backup import (
    DB_FILE,
    MANIFEST,
    BackupError,
    create_backup,
    read_manifest,
    restore_backup,
)
from metis.interface.web.build_info import describe
from metis.interface.web.db import SCHEMA_VERSION, connect, migrate
from tests.test_web_api import PASSWORD


def _seed(data_dir: Path, email: str = "owner@example.test") -> Path:
    db_path = data_dir / DB_FILE
    connection = connect(db_path)
    try:
        migrate(connection)
        create_user(
            connection,
            email=email,
            password=PASSWORD,
            display_name="Owner",
            role="owner",
        )
    finally:
        connection.close()
    return db_path


def _emails(db_path: Path) -> list[str]:
    connection = sqlite3.connect(db_path)
    try:
        return [row[0] for row in connection.execute("SELECT email FROM users ORDER BY email")]
    finally:
        connection.close()


def test_backup_restore_round_trip(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.mkdir()
    _seed(source)
    (source / "secrets.key").write_bytes(b"k" * 44)
    (source / "runs" / "abc123").mkdir(parents=True)

    archive = tmp_path / "backup.tar.gz"
    info = create_backup(source, archive)
    assert archive.is_file()
    assert info.has_key is True
    assert info.run_dirs == 1
    assert info.schema == SCHEMA_VERSION

    manifest = read_manifest(archive)
    assert manifest["schema"] == SCHEMA_VERSION
    assert "secrets/secrets.key" in manifest["files"]

    # The archive must carry the key, or the ciphertext in the db is a brick.
    with tarfile.open(archive, "r:gz") as bundle:
        names = bundle.getnames()
    assert "console.db" in names
    assert "secrets/secrets.key" in names
    assert MANIFEST in names

    target = tmp_path / "restored"
    restored = restore_backup(archive, target)
    assert restored.schema == SCHEMA_VERSION
    assert _emails(target / DB_FILE) == ["owner@example.test"]
    assert (target / "secrets.key").read_bytes() == b"k" * 44
    # The key lands beside the database, not in a subdirectory.
    assert not (target / "secrets").exists()


def test_restore_replaces_what_was_there(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.mkdir()
    _seed(source)
    archive = tmp_path / "backup.tar.gz"
    create_backup(source, archive)

    target = tmp_path / "target"
    target.mkdir()
    _seed(target, email="later@example.test")
    assert _emails(target / DB_FILE) == ["later@example.test"]

    restore_backup(archive, target)
    assert _emails(target / DB_FILE) == ["owner@example.test"]


def test_missing_database_is_refused(tmp_path: Path) -> None:
    with pytest.raises(BackupError, match="no console database"):
        create_backup(tmp_path / "empty", tmp_path / "out.tar.gz")


def test_foreign_archive_is_refused(tmp_path: Path) -> None:
    stray = tmp_path / "notes.tar.gz"
    with tarfile.open(stray, "w:gz") as bundle:
        payload = b"hello"
        member = tarfile.TarInfo("notes.txt")
        member.size = len(payload)
        bundle.addfile(member, io.BytesIO(payload))

    with pytest.raises(BackupError, match="no manifest"):
        read_manifest(stray)
    with pytest.raises(BackupError):
        restore_backup(stray, tmp_path / "target")


def test_escaping_member_is_refused(tmp_path: Path) -> None:
    """An archive that writes outside the target is rejected, not extracted."""
    hostile = tmp_path / "hostile.tar.gz"
    with tarfile.open(hostile, "w:gz") as bundle:
        manifest = json.dumps({"created_at": "", "schema": 1, "files": []}).encode()
        head = tarfile.TarInfo(MANIFEST)
        head.size = len(manifest)
        bundle.addfile(head, io.BytesIO(manifest))
        evil_payload = b"owned"
        evil = tarfile.TarInfo("../escaped.txt")
        evil.size = len(evil_payload)
        bundle.addfile(evil, io.BytesIO(evil_payload))

    target = tmp_path / "target"
    target.mkdir()
    with pytest.raises(BackupError, match="escapes the target"):
        restore_backup(hostile, target)
    assert not (tmp_path / "escaped.txt").exists()


def test_build_describes_the_loaded_code() -> None:
    build = describe(Path("metis/interface/web").resolve())
    payload = build.as_dict()
    assert payload["uptime_seconds"] >= 0
    assert payload["code_mtime"] is not None
    # A process that loaded current code is not stale.
    assert build.stale_by(Path("metis/interface/web").resolve()) < 5.0
