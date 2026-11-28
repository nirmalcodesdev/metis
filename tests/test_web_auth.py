"""Accounts, sessions, and throttling for the console gateway."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest

from metis.interface.web.auth import (
    AuthError,
    LoginThrottle,
    ThrottledError,
    audit,
    authenticate,
    count_users,
    create_user,
    issue_session,
    resolve_session,
    revoke_session,
)
from metis.interface.web.db import connect, migrate


if TYPE_CHECKING:
    import sqlite3
    from collections.abc import Iterator
    from pathlib import Path


PASSWORD = "correct horse battery staple"


@pytest.fixture
def db(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = connect(tmp_path / "console.db")
    migrate(connection)
    try:
        yield connection
    finally:
        connection.close()


def test_create_and_authenticate(db: sqlite3.Connection) -> None:
    user = create_user(db, email="Owner@Example.test", password=PASSWORD, display_name="Owner")
    assert user.email == "owner@example.test"
    assert user.role == "operator"
    assert count_users(db) == 1

    signed_in = authenticate(db, email="owner@example.test", password=PASSWORD)
    assert signed_in.id == user.id


def test_duplicate_email_is_rejected(db: sqlite3.Connection) -> None:
    create_user(db, email="a@example.test", password=PASSWORD, display_name="A")
    with pytest.raises(AuthError):
        create_user(db, email="A@example.test", password=PASSWORD, display_name="A again")


def test_short_password_is_rejected(db: sqlite3.Connection) -> None:
    with pytest.raises(ValueError, match="12 characters"):
        create_user(db, email="a@example.test", password="short", display_name="A")


def test_unknown_user_and_wrong_password_share_one_message(db: sqlite3.Connection) -> None:
    create_user(db, email="a@example.test", password=PASSWORD, display_name="A")
    with pytest.raises(AuthError) as wrong_password:
        authenticate(db, email="a@example.test", password="nope nope nope nope")
    with pytest.raises(AuthError) as unknown_user:
        authenticate(db, email="missing@example.test", password=PASSWORD)
    assert str(wrong_password.value) == str(unknown_user.value)


def test_session_round_trip(db: sqlite3.Connection) -> None:
    user = create_user(db, email="a@example.test", password=PASSWORD, display_name="A")
    session = issue_session(db, user, ip="127.0.0.1", user_agent="tests")
    resolved = resolve_session(db, session.token)
    assert resolved is not None
    resolved_user, csrf = resolved
    assert resolved_user.id == user.id
    assert csrf == session.csrf_token


def test_session_is_rejected_after_idle_timeout(db: sqlite3.Connection) -> None:
    user = create_user(db, email="a@example.test", password=PASSWORD, display_name="A")
    session = issue_session(db, user)
    later = datetime.now(UTC) + timedelta(hours=13)
    assert resolve_session(db, session.token, now=later) is None


def test_session_is_rejected_after_absolute_expiry(db: sqlite3.Connection) -> None:
    user = create_user(db, email="a@example.test", password=PASSWORD, display_name="A")
    session = issue_session(db, user)
    later = datetime.now(UTC) + timedelta(days=8)
    assert resolve_session(db, session.token, now=later) is None


def test_revoked_session_is_rejected(db: sqlite3.Connection) -> None:
    user = create_user(db, email="a@example.test", password=PASSWORD, display_name="A")
    session = issue_session(db, user)
    revoke_session(db, session.token)
    assert resolve_session(db, session.token) is None


def test_audit_rows_are_appended(db: sqlite3.Connection) -> None:
    user = create_user(db, email="a@example.test", password=PASSWORD, display_name="A")
    audit(db, action="auth.login", outcome="success", actor=user, ip="127.0.0.1")
    row = db.execute("SELECT action, actor_email, outcome FROM audit_log").fetchone()
    assert row is not None
    assert (row["action"], row["actor_email"], row["outcome"]) == (
        "auth.login",
        "a@example.test",
        "success",
    )


def test_throttle_blocks_after_repeated_failures() -> None:
    throttle = LoginThrottle(max_failures=3)
    for _ in range(3):
        throttle.ensure_allowed("a@example.test|127.0.0.1")
        throttle.record_failure("a@example.test|127.0.0.1")
    with pytest.raises(ThrottledError):
        throttle.ensure_allowed("a@example.test|127.0.0.1")


def test_throttle_window_expires() -> None:
    throttle = LoginThrottle(max_failures=1, window=timedelta(minutes=5))
    throttle.record_failure("key")
    later = datetime.now(UTC) + timedelta(minutes=6)
    throttle.ensure_allowed("key", now=later)


def test_throttle_clear_unblocks() -> None:
    throttle = LoginThrottle(max_failures=1)
    throttle.record_failure("key")
    throttle.clear("key")
    throttle.ensure_allowed("key")
