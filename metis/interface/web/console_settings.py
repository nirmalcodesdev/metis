"""Instance policy that outlives a restart.

Only retention lives here today. Values are plain text because they are
settings, not secrets; anything sensitive belongs in profiles.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from metis.interface.web.db import utc_now


if TYPE_CHECKING:
    import sqlite3


RETENTION_KEY = "retention_days"


class SettingsError(ValueError):
    """The requested policy value is not acceptable."""


def get_setting(connection: sqlite3.Connection, key: str) -> str | None:
    row = connection.execute("SELECT value FROM console_settings WHERE key = ?", (key,)).fetchone()
    return str(row["value"]) if row is not None else None


def set_setting(connection: sqlite3.Connection, key: str, value: str) -> None:
    connection.execute(
        """
        INSERT INTO console_settings (key, value, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
        """,
        (key, value, utc_now()),
    )
    connection.commit()


def get_retention_days(connection: sqlite3.Connection) -> int | None:
    """Days to keep finished runs, or ``None`` for "keep everything"."""
    raw = get_setting(connection, RETENTION_KEY)
    if raw is None or raw == "":
        return None
    try:
        days = int(raw)
    except ValueError:
        return None
    return days if days > 0 else None


def set_retention_days(connection: sqlite3.Connection, value: Any) -> int | None:
    """Accept a positive day count or ``None``/0 to disable purging."""
    if value is None or value == "":
        set_setting(connection, RETENTION_KEY, "")
        return None
    try:
        days = int(value)
    except (TypeError, ValueError):
        raise SettingsError("retention must be a number of days") from None
    if days < 0:
        raise SettingsError("retention cannot be negative")
    if days == 0:
        set_setting(connection, RETENTION_KEY, "")
        return None
    if days > 3650:
        raise SettingsError("retention beyond ten years is not a policy")
    set_setting(connection, RETENTION_KEY, str(days))
    return days


__all__ = [
    "RETENTION_KEY",
    "SettingsError",
    "get_retention_days",
    "get_setting",
    "set_retention_days",
    "set_setting",
]
