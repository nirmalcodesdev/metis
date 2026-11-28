"""Accounts, password login, server-side sessions, and the audit trail."""

from __future__ import annotations

import sqlite3
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from metis.interface.web.db import utc_now
from metis.interface.web.security import (
    MIN_PASSWORD_LENGTH,
    hash_password,
    new_salt,
    new_token,
    token_fingerprint,
    verify_password,
)


SESSION_IDLE = timedelta(hours=12)
SESSION_ABSOLUTE = timedelta(days=7)
MAX_FAILURES = 5
FAILURE_WINDOW = timedelta(minutes=15)
MAX_THROTTLE_KEYS = 10_000

ROLES = frozenset({"owner", "admin", "operator", "viewer"})

# Burned on a missing account so a login takes the same time either way.
_DUMMY_SALT = "00" * 16
_DUMMY_HASH = "00" * 32


class AuthError(Exception):
    """Authentication failed for a reason that is safe to show a user."""


class ThrottledError(AuthError):
    """Too many failed attempts for this account or address."""


@dataclass(frozen=True, slots=True)
class User:
    id: str
    email: str
    display_name: str
    role: str
    is_active: bool


@dataclass(frozen=True, slots=True)
class Session:
    token: str
    csrf_token: str
    expires_at: datetime


def _row_to_user(row: sqlite3.Row) -> User:
    return User(
        id=str(row["id"]),
        email=str(row["email"]),
        display_name=str(row["display_name"]),
        role=str(row["role"]),
        is_active=bool(row["is_active"]),
    )


def create_user(
    connection: sqlite3.Connection,
    *,
    email: str,
    password: str,
    display_name: str,
    role: str = "operator",
) -> User:
    """Create one account. Raises ValueError on bad input, AuthError on a duplicate."""
    normalized = email.strip().lower()
    if "@" not in normalized:
        raise ValueError("email must contain @")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
    if role not in ROLES:
        raise ValueError(f"unknown role: {role!r}")
    label = display_name.strip() or normalized.split("@", 1)[0]
    salt = new_salt()
    user_id = str(uuid.uuid4())
    try:
        connection.execute(
            """
            INSERT INTO users (id, email, display_name, role, password_salt, password_hash,
                               is_active, created_at, last_login_at)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?, NULL)
            """,
            (user_id, normalized, label, role, salt, hash_password(password, salt=salt), utc_now()),
        )
    except sqlite3.IntegrityError as exc:
        raise AuthError(f"an account already exists for {normalized}") from exc
    connection.commit()
    row = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        raise RuntimeError("created user could not be read back")
    return _row_to_user(row)


def find_user(connection: sqlite3.Connection, email: str) -> User | None:
    row = connection.execute(
        "SELECT * FROM users WHERE email = ?",
        (email.strip().lower(),),
    ).fetchone()
    return None if row is None else _row_to_user(row)


def count_users(connection: sqlite3.Connection) -> int:
    row = connection.execute("SELECT COUNT(*) FROM users").fetchone()
    return int(row[0]) if row is not None else 0


def authenticate(connection: sqlite3.Connection, *, email: str, password: str) -> User:
    """Verify a password and stamp the account's last login."""
    row = connection.execute(
        "SELECT * FROM users WHERE email = ?",
        (email.strip().lower(),),
    ).fetchone()
    if row is None:
        verify_password(password, salt=_DUMMY_SALT, expected_hash=_DUMMY_HASH)
        raise AuthError("email or password is incorrect")
    if not bool(row["is_active"]):
        raise AuthError("this account is disabled")
    if not verify_password(
        password,
        salt=str(row["password_salt"]),
        expected_hash=str(row["password_hash"]),
    ):
        raise AuthError("email or password is incorrect")
    user = _row_to_user(row)
    connection.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (utc_now(), user.id))
    connection.commit()
    return user


def issue_session(
    connection: sqlite3.Connection,
    user: User,
    *,
    ip: str | None = None,
    user_agent: str | None = None,
) -> Session:
    """Create a session row; only the token's fingerprint is stored."""
    token = new_token()
    csrf_token = new_token(24)
    now = datetime.now(UTC)
    expires_at = now + SESSION_ABSOLUTE
    connection.execute(
        """
        INSERT INTO auth_sessions (id, user_id, csrf_token, created_at, last_seen_at,
                                   expires_at, ip, user_agent)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            token_fingerprint(token),
            user.id,
            csrf_token,
            now.isoformat(timespec="seconds"),
            now.isoformat(timespec="seconds"),
            expires_at.isoformat(timespec="seconds"),
            ip,
            (user_agent or "")[:400] or None,
        ),
    )
    connection.commit()
    return Session(token=token, csrf_token=csrf_token, expires_at=expires_at)


def resolve_session(
    connection: sqlite3.Connection,
    token: str,
    *,
    now: datetime | None = None,
) -> tuple[User, str] | None:
    """Return the session's user and CSRF token, or None when it is not valid."""
    moment = now or datetime.now(UTC)
    row = connection.execute(
        """
        SELECT s.csrf_token AS csrf_token, s.last_seen_at AS last_seen_at,
               s.expires_at AS expires_at, u.*
        FROM auth_sessions AS s
        JOIN users AS u ON u.id = s.user_id
        WHERE s.id = ?
        """,
        (token_fingerprint(token),),
    ).fetchone()
    if row is None:
        return None
    try:
        last_seen = datetime.fromisoformat(str(row["last_seen_at"]))
        expires = datetime.fromisoformat(str(row["expires_at"]))
    except ValueError:
        return None
    if expires <= moment or moment - last_seen > SESSION_IDLE:
        revoke_session(connection, token)
        return None
    user = _row_to_user(row)
    if not user.is_active:
        revoke_session(connection, token)
        return None
    if moment - last_seen > timedelta(seconds=60):
        connection.execute(
            "UPDATE auth_sessions SET last_seen_at = ? WHERE id = ?",
            (moment.isoformat(timespec="seconds"), token_fingerprint(token)),
        )
        connection.commit()
    return user, str(row["csrf_token"])


def revoke_session(connection: sqlite3.Connection, token: str) -> None:
    connection.execute("DELETE FROM auth_sessions WHERE id = ?", (token_fingerprint(token),))
    connection.commit()


def audit(
    connection: sqlite3.Connection,
    *,
    action: str,
    outcome: str,
    actor: User | None = None,
    actor_email: str | None = None,
    object_type: str | None = None,
    object_id: str | None = None,
    ip: str | None = None,
    detail: str | None = None,
) -> None:
    """Append one audit row. Callers never pass secrets in ``detail``."""
    connection.execute(
        """
        INSERT INTO audit_log (at, actor_id, actor_email, action, object_type, object_id,
                               ip, outcome, detail)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            utc_now(),
            actor.id if actor is not None else None,
            actor.email if actor is not None else actor_email,
            action,
            object_type,
            object_id,
            ip,
            outcome,
            detail,
        ),
    )
    connection.commit()


class LoginThrottle:
    """Per-key failure counter. Process-local: a gateway restart clears it."""

    def __init__(
        self,
        *,
        max_failures: int = MAX_FAILURES,
        window: timedelta = FAILURE_WINDOW,
    ) -> None:
        self._max_failures = max_failures
        self._window = window
        self._failures: dict[str, list[datetime]] = {}

    def _recent(self, key: str, moment: datetime) -> list[datetime]:
        recent = [stamp for stamp in self._failures.get(key, []) if moment - stamp < self._window]
        if recent:
            self._failures[key] = recent
        else:
            self._failures.pop(key, None)
        return recent

    def ensure_allowed(self, key: str, *, now: datetime | None = None) -> None:
        moment = now or datetime.now(UTC)
        if len(self._recent(key, moment)) >= self._max_failures:
            raise ThrottledError("too many failed attempts; try again in a few minutes")

    def record_failure(self, key: str, *, now: datetime | None = None) -> None:
        moment = now or datetime.now(UTC)
        if len(self._failures) >= MAX_THROTTLE_KEYS and key not in self._failures:
            self._failures.pop(next(iter(self._failures)), None)
        self._recent(key, moment)
        self._failures.setdefault(key, []).append(moment)

    def clear(self, key: str) -> None:
        self._failures.pop(key, None)


__all__ = [
    "AuthError",
    "LoginThrottle",
    "Session",
    "ThrottledError",
    "User",
    "audit",
    "authenticate",
    "count_users",
    "create_user",
    "find_user",
    "issue_session",
    "resolve_session",
    "revoke_session",
]
