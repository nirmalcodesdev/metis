"""Retention: policy storage and a purge that only touches finished runs."""

from __future__ import annotations

import json
import re
import sys
import threading
import time
from typing import TYPE_CHECKING
from urllib.parse import urlencode

import pytest

from metis.interface.web.auth import create_user
from metis.interface.web.console_settings import (
    SettingsError,
    get_retention_days,
    set_retention_days,
)
from metis.interface.web.db import connect, migrate
from metis.interface.web.runs import RunManager
from metis.interface.web.server import ConsoleServer, serve


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

from tests.test_web_api import PASSWORD, _call, _login


def test_retention_round_trip(tmp_path: Path) -> None:
    connection = connect(tmp_path / "console.db")
    try:
        migrate(connection)
        assert get_retention_days(connection) is None
        assert set_retention_days(connection, 30) == 30
        assert get_retention_days(connection) == 30
        # Zero and empty both mean "keep everything".
        assert set_retention_days(connection, 0) is None
        assert get_retention_days(connection) is None
        with pytest.raises(SettingsError, match="negative"):
            set_retention_days(connection, -1)
        with pytest.raises(SettingsError, match="not a policy"):
            set_retention_days(connection, 4000)
        with pytest.raises(SettingsError, match="number of days"):
            set_retention_days(connection, "soon")
    finally:
        connection.close()


def test_purge_leaves_young_and_active_runs_alone(tmp_path: Path) -> None:
    manager = RunManager(
        data_dir=tmp_path,
        max_concurrent=4,
        worker_command=[sys.executable, "-c", "import time; time.sleep(30)"],
        ready_timeout=30.0,
    )
    try:
        old = manager.create(target="https://old.test", mode="quick")
        young = manager.create(target="https://young.test", mode="quick")
        # Finish the first run for real: its worker must exit before its
        # directory can be deleted, which is exactly what purge relies on.
        manager.stop(old.id)
        old.created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 30 * 86400))
        assert old.workdir.is_dir()

        removed = manager.purge_finished_before(time.time() - 7 * 86400)
        assert removed == [old.id]
        assert not old.workdir.exists()
        # The young run is still starting, so it is untouched.
        assert young.workdir.is_dir()
    finally:
        manager.shutdown()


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
        create_user(
            connection,
            email="viewer@example.test",
            password=PASSWORD,
            display_name="Viewer",
            role="viewer",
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


def _login_as(port: int, email: str) -> tuple[str, str]:
    page = _call(port, "GET", "/login")
    csrf_cookie = page.cookie("mc_csrf")
    match = re.search(r'name="csrf" value="([^"]+)"', page.body.decode("utf-8"))
    assert csrf_cookie is not None and match is not None
    form = urlencode({"email": email, "password": PASSWORD, "csrf": match.group(1)}).encode()
    response = _call(
        port,
        "POST",
        "/login",
        body=form,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Cookie": f"mc_csrf={csrf_cookie}",
        },
    )
    session = response.cookie("mc_session")
    assert session is not None
    me = _call(port, "GET", "/api/me", headers={"Cookie": f"mc_session={session}"})
    return session, str(me.json()["csrf"])


def test_settings_routes_and_purge(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    session, csrf = _login(port)

    initial = _call(port, "GET", "/api/settings", headers={"Cookie": f"mc_session={session}"})
    assert initial.status == 200
    assert initial.json()["retention_days"] is None

    saved = _post(port, "/api/settings", {"retention_days": 14}, session=session, csrf=csrf)
    assert saved.status == 200
    assert saved.json()["retention_days"] == 14

    invalid = _post(port, "/api/settings", {"retention_days": -5}, session=session, csrf=csrf)
    assert invalid.status == 400

    # A run created now is inside the window, so purge removes nothing.
    run = _post(
        port, "/api/runs", {"target": "https://keep.test"}, session=session, csrf=csrf
    ).json()
    purged = _post(port, "/api/maintenance/purge", {}, session=session, csrf=csrf)
    assert purged.status == 200
    assert purged.json()["removed"] == []
    assert (
        _call(
            port, "GET", f"/api/runs/{run['id']}", headers={"Cookie": f"mc_session={session}"}
        ).status
        == 200
    )

    audit_entries = _call(
        port, "GET", "/api/audit?limit=20", headers={"Cookie": f"mc_session={session}"}
    ).json()["entries"]
    actions = {entry["action"] for entry in audit_entries}
    assert "settings.retention" in actions
    assert "maintenance.purge" in actions


def test_viewer_cannot_purge(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    session, csrf = _login_as(port, "viewer@example.test")
    refused = _post(port, "/api/maintenance/purge", {}, session=session, csrf=csrf)
    assert refused.status == 403
    assert "may not data:delete" in refused.json()["error"]
