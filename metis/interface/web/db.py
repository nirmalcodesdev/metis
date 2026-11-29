"""SQLite storage for the console gateway.

Only the gateway process opens this database. Scan workers write their run
directory and never touch it, so every write here is single-process by design.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from pathlib import Path


SCHEMA_VERSION = 6

_SCHEMA_TABLE = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
)
"""

_MIGRATIONS: dict[int, tuple[str, ...]] = {
    1: (
        """
        CREATE TABLE users (
            id TEXT PRIMARY KEY,
            email TEXT NOT NULL COLLATE NOCASE UNIQUE,
            display_name TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'operator', 'viewer')),
            password_salt TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
            created_at TEXT NOT NULL,
            last_login_at TEXT
        )
        """,
        """
        CREATE TABLE auth_sessions (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            csrf_token TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            ip TEXT,
            user_agent TEXT
        )
        """,
        "CREATE INDEX idx_auth_sessions_user ON auth_sessions(user_id)",
        """
        CREATE TABLE audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            at TEXT NOT NULL,
            actor_id TEXT,
            actor_email TEXT,
            action TEXT NOT NULL,
            object_type TEXT,
            object_id TEXT,
            ip TEXT,
            outcome TEXT NOT NULL,
            detail TEXT
        )
        """,
        "CREATE INDEX idx_audit_log_at ON audit_log(at)",
    ),
    2: (
        """
        CREATE TABLE engagements (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            client TEXT NOT NULL DEFAULT '',
            scope TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'active'
                CHECK (status IN ('active', 'archived')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            created_by TEXT REFERENCES users(id)
        )
        """,
        # Runs live on disk and in the worker supervisor; this table only records
        # which engagement a run belongs to, so the link survives a restart.
        """
        CREATE TABLE run_links (
            run_id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
            created_at TEXT NOT NULL
        )
        """,
        "CREATE INDEX idx_run_links_engagement ON run_links(engagement_id)",
    ),
    3: (
        # BYO credentials. Only ciphertext lands here; the key file sits beside
        # the database (see secrets_store).
        """
        CREATE TABLE profiles (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL CHECK (kind IN ('llm', 'proxy', 'mailbox')),
            name TEXT NOT NULL,
            secret TEXT NOT NULL,
            is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            created_by TEXT REFERENCES users(id)
        )
        """,
        "CREATE INDEX idx_profiles_kind ON profiles(kind)",
        # At most one default per kind, enforced by the database rather than by
        # every caller remembering to clear the previous one.
        """
        CREATE UNIQUE INDEX idx_profiles_one_default
            ON profiles(kind) WHERE is_default = 1
        """,
    ),
    4: (
        # Logical isolation for a trusted team: a member sees an engagement and
        # its runs; everyone else does not, unless they hold a privileged role.
        """
        CREATE TABLE engagement_members (
            engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            added_at TEXT NOT NULL,
            PRIMARY KEY (engagement_id, user_id)
        )
        """,
        "CREATE INDEX idx_engagement_members_user ON engagement_members(user_id)",
    ),
    5: (
        # Small key/value store for instance-level policy (retention first).
        """
        CREATE TABLE console_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """,
    ),
    6: (
        # The supervisor keeps live runs in memory; this table is the durable
        # copy, one row per run, rewritten on every status change. Without it a
        # gateway restart hid every previous scan even though its directory and
        # findings were still on disk. ``usage`` and ``scan_state`` hold the last
        # values the worker reported, so a finished run still shows its cost.
        """
        CREATE TABLE runs (
            id TEXT PRIMARY KEY,
            target TEXT NOT NULL,
            instruction TEXT NOT NULL DEFAULT '',
            mode TEXT NOT NULL DEFAULT 'deep',
            budget REAL,
            status TEXT NOT NULL,
            error TEXT,
            scan_state TEXT,
            usage TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            created_by TEXT REFERENCES users(id) ON DELETE SET NULL
        )
        """,
        "CREATE INDEX idx_runs_created ON runs(created_at)",
    ),
}


def utc_now() -> str:
    """Timestamp stored in every row; ISO 8601, UTC, second precision."""
    return datetime.now(UTC).isoformat(timespec="seconds")


def connect(path: Path) -> sqlite3.Connection:
    """Open the console database with the pragmas the gateway depends on."""
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10.0)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("PRAGMA busy_timeout=5000")
    return connection


def migrate(connection: sqlite3.Connection) -> int:
    """Apply pending migrations and return the schema version now in place."""
    connection.execute(_SCHEMA_TABLE)
    row = connection.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone()
    current = int(row[0]) if row is not None else 0
    for version in sorted(_MIGRATIONS):
        if version <= current:
            continue
        for statement in _MIGRATIONS[version]:
            connection.execute(statement)
        connection.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            (version, utc_now()),
        )
        current = version
    connection.commit()
    return current


def open_database(path: Path) -> sqlite3.Connection:
    """Open and migrate in one step; the gateway's normal entry point."""
    connection = connect(path)
    migrate(connection)
    return connection


__all__ = ["SCHEMA_VERSION", "connect", "migrate", "open_database", "utc_now"]
