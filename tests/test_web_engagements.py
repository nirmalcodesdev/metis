"""Engagements: the storage layer and the HTTP routes that expose it."""

from __future__ import annotations

import json
import sys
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


def test_schema_reaches_the_engagement_migration(connection: sqlite3.Connection) -> None:
    assert SCHEMA_VERSION >= 2
    row = connection.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone()
    assert int(row[0]) == SCHEMA_VERSION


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


# -- findings ---------------------------------------------------------------


@pytest.fixture
def console_with_runs(tmp_path: Path) -> Iterator[tuple[ConsoleServer, int, Path]]:
    """A console whose worker never becomes ready: run directories still exist."""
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
    manager = RunManager(
        data_dir=tmp_path,
        max_concurrent=4,
        worker_command=[sys.executable, "-c", "import time; time.sleep(30)"],
        ready_timeout=30.0,
    )
    httpd = serve(db_path=db_path, port=0, runs=manager)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd, int(httpd.server_address[1]), tmp_path
    finally:
        manager.shutdown()
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5.0)


def _start_run(port: int, session: str, csrf: str, target: str, engagement_id: str | None = None):
    payload: dict[str, object] = {"target": target, "mode": "quick"}
    if engagement_id:
        payload["engagement_id"] = engagement_id
    return _post(port, "/api/runs", payload, session=session, csrf=csrf)


def test_findings_aggregate_across_an_engagement(
    console_with_runs: tuple[ConsoleServer, int, Path],
) -> None:
    _, port, data_dir = console_with_runs
    session, csrf = _login(port)

    engagement = _post(
        port, "/api/engagements", {"name": "Acme"}, session=session, csrf=csrf
    ).json()
    engagement_id = str(engagement["id"])

    first = _start_run(port, session, csrf, "https://a.example.test", engagement_id).json()
    second = _start_run(port, session, csrf, "https://b.example.test", engagement_id).json()
    outside = _start_run(port, session, csrf, "https://c.example.test").json()

    (data_dir / "runs" / str(first["id"])).mkdir(parents=True, exist_ok=True)
    (data_dir / "runs" / str(first["id"]) / "vulnerabilities.json").write_text(
        json.dumps(
            [
                {
                    "id": "VULN-1",
                    "title": "SQL injection",
                    "severity": "Critical",
                    "endpoint": "/login",
                    "agent_id": "root",
                },
                {"id": "VULN-2", "title": "Missing header", "severity": "low"},
            ]
        ),
        encoding="utf-8",
    )
    (data_dir / "runs" / str(second["id"])).mkdir(parents=True, exist_ok=True)
    (data_dir / "runs" / str(second["id"]) / "vulnerabilities.json").write_text(
        json.dumps([{"id": "VULN-3", "title": "IDOR", "severity": "high"}]), encoding="utf-8"
    )

    scoped = _call(
        port,
        "GET",
        f"/api/engagements/{engagement_id}/findings",
        headers={"Cookie": f"mc_session={session}"},
    )
    assert scoped.status == 200
    body = scoped.json()
    assert body["counts"] == {"critical": 1, "high": 1, "medium": 0, "low": 1, "info": 0}
    assert [item["id"] for item in body["findings"]] == ["VULN-1", "VULN-3", "VULN-2"]
    assert {item["run_id"] for item in body["findings"]} == {first["id"], second["id"]}

    everywhere = _call(port, "GET", "/api/findings", headers={"Cookie": f"mc_session={session}"})
    assert everywhere.status == 200
    # The unlinked run contributes no findings; it has no report on disk.
    assert len(everywhere.json()["findings"]) == 3

    scoped_param = _call(
        port,
        "GET",
        f"/api/findings?engagement_id={engagement_id}",
        headers={"Cookie": f"mc_session={session}"},
    )
    assert len(scoped_param.json()["findings"]) == 3
    assert str(outside["id"]) not in {item["run_id"] for item in scoped_param.json()["findings"]}


def test_findings_require_a_session(console_with_runs: tuple[ConsoleServer, int, Path]) -> None:
    _, port, _ = console_with_runs
    assert _call(port, "GET", "/api/findings").status == 401
