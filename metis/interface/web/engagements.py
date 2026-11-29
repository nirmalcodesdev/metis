"""Engagements: the console's unit of work.

A run is one scan; an engagement is the client or target the scan belongs to.
Runs are owned by the worker supervisor and their directories are the source of
truth, so this module stores the engagement itself plus the run links only.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from metis.interface.web.db import utc_now


if TYPE_CHECKING:
    import sqlite3


MAX_NAME = 120
MAX_TEXT = 2_000
_ID = re.compile(r"^[0-9a-f]{12}$")


class EngagementError(ValueError):
    """Raised when an engagement operation cannot be honoured."""


@dataclass(frozen=True, slots=True)
class Engagement:
    id: str
    name: str
    client: str
    scope: str
    status: str
    created_at: str
    updated_at: str
    created_by: str | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "client": self.client,
            "scope": self.scope,
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


def _row(row: sqlite3.Row) -> Engagement:
    return Engagement(
        id=str(row["id"]),
        name=str(row["name"]),
        client=str(row["client"]),
        scope=str(row["scope"]),
        status=str(row["status"]),
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
        created_by=row["created_by"],
    )


def _clean(value: Any, *, field: str, limit: int, required: bool = False) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise EngagementError(f"{field} must be text")
    cleaned = value.strip()
    if required and not cleaned:
        raise EngagementError(f"{field} is required")
    if len(cleaned) > limit:
        raise EngagementError(f"{field} is longer than {limit} characters")
    return cleaned


def new_id() -> str:
    return secrets.token_hex(6)


def list_engagements(
    connection: sqlite3.Connection, *, include_archived: bool = True
) -> list[Engagement]:
    clause = "" if include_archived else " WHERE status = 'active'"
    rows = connection.execute(
        f"SELECT * FROM engagements{clause} ORDER BY created_at DESC"  # noqa: S608 - fixed clause
    ).fetchall()
    return [_row(row) for row in rows]


def get_engagement(connection: sqlite3.Connection, engagement_id: str) -> Engagement:
    if not _ID.match(engagement_id):
        raise EngagementError("engagement not found")
    row = connection.execute("SELECT * FROM engagements WHERE id = ?", (engagement_id,)).fetchone()
    if row is None:
        raise EngagementError("engagement not found")
    return _row(row)


def create_engagement(
    connection: sqlite3.Connection,
    *,
    name: Any,
    client: Any = "",
    scope: Any = "",
    created_by: str | None = None,
) -> Engagement:
    engagement_id = new_id()
    now = utc_now()
    connection.execute(
        """
        INSERT INTO engagements
            (id, name, client, scope, status, created_at, updated_at, created_by)
        VALUES (?, ?, ?, ?, 'active', ?, ?, ?)
        """,
        (
            engagement_id,
            _clean(name, field="name", limit=MAX_NAME, required=True),
            _clean(client, field="client", limit=MAX_NAME),
            _clean(scope, field="scope", limit=MAX_TEXT),
            now,
            now,
            created_by,
        ),
    )
    connection.commit()
    return get_engagement(connection, engagement_id)


def update_engagement(
    connection: sqlite3.Connection,
    engagement_id: str,
    *,
    name: Any = None,
    client: Any = None,
    scope: Any = None,
    status: Any = None,
) -> Engagement:
    current = get_engagement(connection, engagement_id)
    fields: dict[str, str] = {}
    if name is not None:
        fields["name"] = _clean(name, field="name", limit=MAX_NAME, required=True)
    if client is not None:
        fields["client"] = _clean(client, field="client", limit=MAX_NAME)
    if scope is not None:
        fields["scope"] = _clean(scope, field="scope", limit=MAX_TEXT)
    if status is not None:
        if status not in {"active", "archived"}:
            raise EngagementError("status must be active or archived")
        fields["status"] = str(status)
    if not fields:
        raise EngagementError("nothing to update")
    fields["updated_at"] = utc_now()
    assignments = ", ".join(f"{column} = ?" for column in fields)
    connection.execute(
        f"UPDATE engagements SET {assignments} WHERE id = ?",  # noqa: S608 - column names are fixed above
        (*fields.values(), current.id),
    )
    connection.commit()
    return get_engagement(connection, current.id)


def delete_engagement(connection: sqlite3.Connection, engagement_id: str) -> None:
    """Remove the engagement and its run links. Run directories are untouched."""
    engagement = get_engagement(connection, engagement_id)
    connection.execute("DELETE FROM engagements WHERE id = ?", (engagement.id,))
    connection.commit()


def link_run(connection: sqlite3.Connection, run_id: str, engagement_id: str) -> None:
    get_engagement(connection, engagement_id)
    connection.execute(
        """
        INSERT INTO run_links (run_id, engagement_id, created_at) VALUES (?, ?, ?)
        ON CONFLICT(run_id) DO UPDATE SET engagement_id = excluded.engagement_id
        """,
        (run_id, engagement_id, utc_now()),
    )
    connection.commit()


def run_engagements(connection: sqlite3.Connection) -> dict[str, str]:
    """Map run id to engagement id for every linked run."""
    rows = connection.execute("SELECT run_id, engagement_id FROM run_links").fetchall()
    return {str(row["run_id"]): str(row["engagement_id"]) for row in rows}


def engagement_runs(connection: sqlite3.Connection, engagement_id: str) -> list[str]:
    rows = connection.execute(
        "SELECT run_id FROM run_links WHERE engagement_id = ? ORDER BY created_at",
        (engagement_id,),
    ).fetchall()
    return [str(row["run_id"]) for row in rows]


# -- membership -------------------------------------------------------------

#: Roles that see every engagement regardless of membership.
PRIVILEGED_ROLES = frozenset({"owner", "admin"})


def members(connection: sqlite3.Connection, engagement_id: str) -> list[str]:
    rows = connection.execute(
        "SELECT user_id FROM engagement_members WHERE engagement_id = ? ORDER BY added_at",
        (engagement_id,),
    ).fetchall()
    return [str(row["user_id"]) for row in rows]


def add_member(connection: sqlite3.Connection, engagement_id: str, user_id: str) -> None:
    get_engagement(connection, engagement_id)
    exists = connection.execute("SELECT 1 FROM users WHERE id = ?", (user_id,)).fetchone()
    if exists is None:
        raise EngagementError("account not found")
    connection.execute(
        """
        INSERT INTO engagement_members (engagement_id, user_id, added_at) VALUES (?, ?, ?)
        ON CONFLICT(engagement_id, user_id) DO NOTHING
        """,
        (engagement_id, user_id, utc_now()),
    )
    connection.commit()


def remove_member(connection: sqlite3.Connection, engagement_id: str, user_id: str) -> None:
    connection.execute(
        "DELETE FROM engagement_members WHERE engagement_id = ? AND user_id = ?",
        (engagement_id, user_id),
    )
    connection.commit()


def visible_engagements(
    connection: sqlite3.Connection, *, user_id: str, role: str
) -> set[str] | None:
    """Engagement ids this user may see; ``None`` means unrestricted."""
    if role in PRIVILEGED_ROLES:
        return None
    rows = connection.execute(
        "SELECT engagement_id FROM engagement_members WHERE user_id = ?", (user_id,)
    ).fetchall()
    return {str(row["engagement_id"]) for row in rows}


def can_see(
    connection: sqlite3.Connection, *, user_id: str, role: str, engagement_id: str | None
) -> bool:
    """Whether a run with this engagement is visible to the user."""
    visible = visible_engagements(connection, user_id=user_id, role=role)
    if visible is None:
        return True
    # An unassigned run belongs to nobody in particular, so only privileged
    # roles see it. That keeps an orphaned scan from leaking to every viewer.
    return engagement_id is not None and engagement_id in visible


__all__ = [
    "Engagement",
    "EngagementError",
    "create_engagement",
    "delete_engagement",
    "engagement_runs",
    "get_engagement",
    "link_run",
    "list_engagements",
    "run_engagements",
    "update_engagement",
]
