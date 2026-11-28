"""Engagements: the storage layer and the HTTP routes that expose it."""

from __future__ import annotations

import json
import threading
from typing import TYPE_CHECKING

import pytest

from metis.interface.web.auth import create_user
from metis.interface.web.db import SCHEMA_VERSION, connect, migrate
from metis.interface.web.engagements import (
    EngagementError,
    create_engagement,
    delete_engagement,
    engagement_runs,
    get_engagement,
    link_run,
    list_engagements,
    update_engagement,
)
from metis.interface.web.runs import RunManager
from metis.interface.web.server import ConsoleServer, serve


if TYPE_CHECKING:
    import sqlite3
    from collections.abc import Iterator
    from pathlib import Path

from tests.test_web_api import PASSWORD, _call, _login


@pytest.fixture
def connection(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = connect(tmp_path / "console.db")
    migrate(connection)
    try:
        yield connection
    finally:
        connection.close()


# -- storage ----------------------------------------------------------------


def test_schema_reaches_version_two(connection: sqlite3.Connection) -> None:
    assert SCHEMA_VERSION == 2
    row = connection.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone()
    assert int(row[0]) == 2


def test_create_read_update_and_archive(connection: sqlite3.Connection) -> None:
    created = create_engagement(
        connection,
        name="  Acme Q4  ",
        client="Acme",
        scope="staging.acme.test",
    )
    assert created.name == "Acme Q4"  # trimmed
    assert created.status == "active"
    assert len(created.id) == 12

    fetched = get_engagement(connection, created.id)
    assert fetched == created

    renamed = update_engagement(connection, created.id, name="Acme Q4 retest")
    assert renamed.name == "Acme Q4 retest"
    assert renamed.updated_at >= created.updated_at

    archived = update_engagement(connection, created.id, status="archived")
    assert archived.status == "archived"
    assert [item.id for item in list_engagements(connection, include_archived=False)] == []
    assert [item.id for item in list_engagements(connection)] == [created.id]


def test_rejects_bad_input(connection: sqlite3.Connection) -> None:
    with pytest.raises(EngagementError, match="name is required"):
        create_engagement(connection, name="   ")
    with pytest.raises(EngagementError, match="longer than"):
        create_engagement(connection, name="x" * 121)
    with pytest.raises(EngagementError, match="engagement not found"):
        get_engagement(connection, "not-an-id")

    created = create_engagement(connection, name="Acme")
    with pytest.raises(EngagementError, match="active or archived"):
        update_engagement(connection, created.id, status="deleted")
    with pytest.raises(EngagementError, match="nothing to update"):
        update_engagement(connection, created.id)


def test_run_links_follow_the_engagement(connection: sqlite3.Connection) -> None:
    first = create_engagement(connection, name="First")
    second = create_engagement(connection, name="Second")

    link_run(connection, "run-a", first.id)
    link_run(connection, "run-b", first.id)
    link_run(connection, "run-a", second.id)  # a run belongs to one engagement

    assert engagement_runs(connection, first.id) == ["run-b"]
    assert engagement_runs(connection, second.id) == ["run-a"]

    delete_engagement(connection, second.id)
    assert engagement_runs(connection, second.id) == []


# -- HTTP -------------------------------------------------------------------


@pytest.fixture
def console(tmp_path: Path) -> Iterator[tuple[ConsoleServer, int]]:
    db_path = tmp_path / "console.db"
    connection = connect(db_path)
    try:
        migrate(connection)
        create_user(
            connection,
            email="owner@example.test",
            password=PASSWORD,
            display_name="Owner",
            role="owner",
        )
    finally:
        connection.close()
    manager = RunManager(data_dir=tmp_path, max_concurrent=2)
    httpd = serve(db_path=db_path, port=0, runs=manager)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd, int(httpd.server_address[1])
    finally:
        manager.shutdown()
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5.0)


def _post(port: int, path: str, payload: dict[str, object], *, session: str, csrf: str | None):
    headers = {"Content-Type": "application/json", "Cookie": f"mc_session={session}"}
    if csrf is not None:
        headers["X-CSRF-Token"] = csrf
    return _call(port, "POST", path, body=json.dumps(payload).encode(), headers=headers)


def test_engagement_routes_round_trip(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    session, csrf = _login(port)

    created = _post(
        port, "/api/engagements", {"name": "Acme", "client": "Acme"}, session=session, csrf=csrf
    )
    assert created.status == 201
    engagement_id = created.json()["id"]
    assert created.json()["run_count"] == 0

    listing = _call(port, "GET", "/api/engagements", headers={"Cookie": f"mc_session={session}"})
    assert listing.status == 200
    assert [item["id"] for item in listing.json()["engagements"]] == [engagement_id]

    updated = _post(
        port,
        f"/api/engagements/{engagement_id}/update",
        {"name": "Acme retest", "status": "archived"},
        session=session,
        csrf=csrf,
    )
    assert updated.status == 200
    assert updated.json()["name"] == "Acme retest"
    assert updated.json()["status"] == "archived"

    removed = _post(
        port, f"/api/engagements/{engagement_id}/delete", {}, session=session, csrf=csrf
    )
    assert removed.status == 200
    missing = _call(
        port,
        "GET",
        f"/api/engagements/{engagement_id}",
        headers={"Cookie": f"mc_session={session}"},
    )
    assert missing.status == 404


def test_engagement_mutations_require_csrf(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    session, _csrf = _login(port)
    response = _post(port, "/api/engagements", {"name": "Acme"}, session=session, csrf=None)
    assert response.status == 403
    assert response.json()["error"] == "invalid_csrf"


def test_engagement_create_validates_name(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    session, csrf = _login(port)
    response = _post(port, "/api/engagements", {"name": "  "}, session=session, csrf=csrf)
    assert response.status == 400
    assert "name is required" in response.json()["error"]
