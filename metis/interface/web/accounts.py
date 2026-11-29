"""Accounts and permissions.

One instance, one trusted team: roles are real gates on the API rather than
labels in a table, but they are not tenant isolation.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from metis.interface.web.auth import ROLES, AuthError, create_user
from metis.interface.web.security import hash_password, new_salt


if TYPE_CHECKING:
    import sqlite3

    from metis.interface.web.auth import User

#: What each role may do. Anything unlisted is denied.
PERMISSIONS: dict[str, frozenset[str]] = {
    "run:write": frozenset({"owner", "admin", "operator"}),
    "engagement:write": frozenset({"owner", "admin", "operator"}),
    "profile:write": frozenset({"owner", "admin"}),
    "member:write": frozenset({"owner", "admin"}),
    "user:read": frozenset({"owner", "admin"}),
    "user:write": frozenset({"owner"}),
    "audit:read": frozenset({"owner", "admin"}),
    "data:export": frozenset({"owner", "admin"}),
    "data:delete": frozenset({"owner", "admin"}),
}


class AccountError(ValueError):
    """A user operation cannot be honoured."""


@dataclass(frozen=True, slots=True)
class Account:
    id: str
    email: str
    display_name: str
    role: str
    is_active: bool
    created_at: str
    last_login_at: str | None


def can(user: User, permission: str) -> bool:
    return user.role in PERMISSIONS.get(permission, frozenset())


def generate_password() -> str:
    """One-time password shown to the owner after creating a reset account."""
    return f"metis-{secrets.token_urlsafe(9)}"


def list_accounts(connection: sqlite3.Connection) -> list[Account]:
    rows = connection.execute(
        "SELECT id, email, display_name, role, is_active, created_at, last_login_at "
        "FROM users ORDER BY created_at"
    ).fetchall()
    return [
        Account(
            id=str(row["id"]),
            email=str(row["email"]),
            display_name=str(row["display_name"]),
            role=str(row["role"]),
            is_active=bool(row["is_active"]),
            created_at=str(row["created_at"]),
            last_login_at=row["last_login_at"],
        )
        for row in rows
    ]


def get_account(connection: sqlite3.Connection, user_id: str) -> Account:
    for account in list_accounts(connection):
        if account.id == user_id:
            return account
    raise AccountError("account not found")


def add_account(
    connection: sqlite3.Connection,
    *,
    email: Any,
    role: Any,
    display_name: Any = "",
) -> tuple[Account, str]:
    """Create an account and return its one-time password (never stored)."""
    role_name = str(role or "")
    if role_name not in ROLES:
        raise AccountError(f"role must be one of {', '.join(sorted(ROLES))}")
    address = str(email or "").strip()
    if "@" not in address:
        raise AccountError("a valid email is required")
    password = generate_password()
    try:
        user = create_user(
            connection,
            email=address,
            password=password,
            display_name=str(display_name or "").strip(),
            role=role_name,
        )
    except (ValueError, AuthError) as exc:
        raise AccountError(str(exc)) from exc
    return get_account(connection, user.id), password


def update_account(
    connection: sqlite3.Connection,
    user_id: str,
    *,
    role: Any = None,
    is_active: bool | None = None,
    display_name: Any = None,
) -> Account:
    current = get_account(connection, user_id)
    changes: dict[str, Any] = {}
    if role is not None:
        role_name = str(role)
        if role_name not in ROLES:
            raise AccountError(f"role must be one of {', '.join(sorted(ROLES))}")
        changes["role"] = role_name
    if is_active is not None:
        changes["is_active"] = 1 if is_active else 0
    if display_name is not None:
        changes["display_name"] = str(display_name).strip()
    if not changes:
        raise AccountError("nothing to update")
    if current.role == "owner" and (
        changes.get("role", "owner") != "owner" or changes.get("is_active") == 0
    ):
        others = [
            account
            for account in list_accounts(connection)
            if account.role == "owner" and account.id != current.id and account.is_active
        ]
        if not others:
            raise AccountError("an instance needs at least one active owner")
    assignments = ", ".join(f"{column} = ?" for column in changes)
    connection.execute(
        f"UPDATE users SET {assignments} WHERE id = ?",  # noqa: S608 - fixed column names
        (*changes.values(), current.id),
    )
    # A role or status change must not leave the old session alive.
    connection.execute("DELETE FROM auth_sessions WHERE user_id = ?", (current.id,))
    connection.commit()
    return get_account(connection, current.id)


def reset_password(connection: sqlite3.Connection, user_id: str) -> str:
    """Set a fresh one-time password and drop that user's sessions."""
    account = get_account(connection, user_id)
    password = generate_password()
    salt = new_salt()
    connection.execute(
        "UPDATE users SET password_salt = ?, password_hash = ? WHERE id = ?",
        (salt, hash_password(password, salt=salt), account.id),
    )
    connection.execute("DELETE FROM auth_sessions WHERE user_id = ?", (account.id,))
    connection.commit()
    return password


def recent_audit(connection: sqlite3.Connection, *, limit: int = 100) -> list[dict[str, Any]]:
    rows = connection.execute(
        "SELECT at, actor_email, action, object_type, object_id, ip, outcome, detail "
        "FROM audit_log ORDER BY id DESC LIMIT ?",
        (max(1, min(limit, 500)),),
    ).fetchall()
    return [
        {
            "at": str(row["at"]),
            "actor": row["actor_email"],
            "action": str(row["action"]),
            "object_type": row["object_type"],
            "object_id": row["object_id"],
            "ip": row["ip"],
            "outcome": str(row["outcome"]),
            "detail": row["detail"],
        }
        for row in rows
    ]


__all__ = [
    "PERMISSIONS",
    "Account",
    "AccountError",
    "add_account",
    "can",
    "generate_password",
    "get_account",
    "list_accounts",
    "recent_audit",
    "reset_password",
    "update_account",
]
