"""Roles, accounts, audit, export and hard delete."""

from __future__ import annotations

import io
import json
import re
import sys
import threading
import zipfile
from typing import TYPE_CHECKING
from urllib.parse import urlencode

import pytest

from metis.interface.web.accounts import (
    PERMISSIONS,
    AccountError,
    add_account,
    can,
    update_account,
)
from metis.interface.web.auth import User, create_user
from metis.interface.web.db import connect, migrate
from metis.interface.web.runs import RunManager
from metis.interface.web.server import ConsoleServer, serve


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

from tests.test_web_api import PASSWORD, _call, _login


def _user(role: str) -> User:
    return User(id="u1", email=f"{role}@example.test", display_name=role, role=role, is_active=True)


def test_permission_matrix_matches_the_plan() -> None:
    assert can(_user("owner"), "user:write") is True
    assert can(_user("admin"), "user:write") is False
    assert can(_user("admin"), "profile:write") is True
    assert can(_user("operator"), "run:write") is True
    assert can(_user("operator"), "profile:write") is False
    assert can(_user("operator"), "member:write") is False
    assert can(_user("admin"), "member:write") is True
    assert can(_user("viewer"), "run:write") is False
    assert can(_user("viewer"), "audit:read") is False
    # Anything unlisted is denied rather than allowed by default.
    assert can(_user("owner"), "nuclear:launch") is False
    assert set(PERMISSIONS) == {
        "run:write",
        "engagement:write",
        "profile:write",
        "member:write",
        "user:read",
        "user:write",
        "audit:read",
        "data:export",
        "data:delete",
    }


def test_last_owner_cannot_be_locked_out(tmp_path: Path) -> None:
    connection = connect(tmp_path / "console.db")
    try:
        migrate(connection)
        owner, _password = add_account(connection, email="owner@x.test", role="owner")
        with pytest.raises(AccountError, match="at least one active owner"):
            update_account(connection, owner.id, role="viewer")
        with pytest.raises(AccountError, match="at least one active owner"):
            update_account(connection, owner.id, is_active=False)
    finally:
        connection.close()


def test_created_account_returns_a_one_time_password(tmp_path: Path) -> None:
    connection = connect(tmp_path / "console.db")
    try:
        migrate(connection)
        account, password = add_account(connection, email="op@x.test", role="operator")
        assert account.role == "operator"
        assert password.startswith("metis-")
        # The password is not stored anywhere it could be read back.
        row = connection.execute(
            "SELECT password_hash FROM users WHERE id = ?", (account.id,)
        ).fetchone()
        assert password not in row["password_hash"]
    finally:
        connection.close()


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


def test_viewer_is_refused_mutations_but_can_read(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    session, csrf = _login_as(port, "viewer@example.test")

    refused = _post(port, "/api/runs", {"target": "https://x.test"}, session=session, csrf=csrf)
    assert refused.status == 403
    assert "may not run:write" in refused.json()["error"]

    allowed = _call(port, "GET", "/api/runs", headers={"Cookie": f"mc_session={session}"})
    assert allowed.status == 200


def test_owner_manages_accounts(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    session, csrf = _login(port)

    created = _post(
        port,
        "/api/users",
        {"email": "new@example.test", "role": "operator"},
        session=session,
        csrf=csrf,
    )
    assert created.status == 201
    body = created.json()
    assert body["role"] == "operator"
    assert str(body["password"]).startswith("metis-")

    listed = _call(port, "GET", "/api/users", headers={"Cookie": f"mc_session={session}"})
    assert listed.status == 200
    assert {item["email"] for item in listed.json()["users"]} >= {
        "owner@example.test",
        "viewer@example.test",
        "new@example.test",
    }

    demoted = _post(
        port,
        f"/api/users/{body['id']}/update",
        {"role": "viewer"},
        session=session,
        csrf=csrf,
    )
    assert demoted.status == 200
    assert demoted.json()["role"] == "viewer"

    reset = _post(
        port, f"/api/users/{body['id']}/password", {}, session=session, csrf=csrf
    )
    assert reset.status == 200
    assert str(reset.json()["password"]).startswith("metis-")


def test_admin_cannot_manage_accounts(console: tuple[ConsoleServer, int]) -> None:
    httpd, port = console
    connection = connect(httpd.db_path)
    try:
        create_user(
            connection,
            email="admin@example.test",
            password=PASSWORD,
            display_name="Admin",
            role="admin",
        )
    finally:
        connection.close()
    session, csrf = _login_as(port, "admin@example.test")

    assert (
        _call(port, "GET", "/api/users", headers={"Cookie": f"mc_session={session}"}).status
        == 200
    )
    refused = _post(
        port,
        "/api/users",
        {"email": "x@example.test", "role": "viewer"},
        session=session,
        csrf=csrf,
    )
    assert refused.status == 403


def test_audit_log_records_mutations(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    session, csrf = _login(port)
    _post(
        port,
        "/api/users",
        {"email": "audited@example.test", "role": "viewer"},
        session=session,
        csrf=csrf,
    )

    entries = _call(
        port, "GET", "/api/audit?limit=20", headers={"Cookie": f"mc_session={session}"}
    )
    assert entries.status == 200
    actions = [item["action"] for item in entries.json()["entries"]]
    assert "user.create" in actions
    assert any(item["actor"] == "owner@example.test" for item in entries.json()["entries"])


def test_run_export_ships_a_zip_without_transport_files(
    console: tuple[ConsoleServer, int], tmp_path: Path
) -> None:
    _, port = console
    session, csrf = _login(port)
    run = _post(port, "/api/runs", {"target": "https://x.test"}, session=session, csrf=csrf).json()

    workdir = tmp_path / "runs" / str(run["id"])
    (workdir / "vulnerabilities").mkdir(parents=True, exist_ok=True)
    (workdir / "vulnerabilities" / "VULN-1.md").write_text("# finding", encoding="utf-8")
    (workdir / ".worker-ready.json").write_text('{"port": 1}', encoding="utf-8")

    response = _call(
        port,
        "GET",
        f"/api/runs/{run['id']}/export",
        headers={"Cookie": f"mc_session={session}"},
    )
    assert response.status == 200
    assert response.headers["content-type"] == "application/zip"
    with zipfile.ZipFile(io.BytesIO(response.body)) as archive:
        names = archive.namelist()
    assert "vulnerabilities/VULN-1.md" in names
    assert ".worker-ready.json" not in names


def test_hard_delete_removes_the_run_directory(
    console: tuple[ConsoleServer, int], tmp_path: Path
) -> None:
    _, port = console
    session, csrf = _login(port)
    run = _post(port, "/api/runs", {"target": "https://y.test"}, session=session, csrf=csrf).json()
    workdir = tmp_path / "runs" / str(run["id"])
    assert workdir.is_dir()

    deleted = _post(port, f"/api/runs/{run['id']}/delete", {}, session=session, csrf=csrf)
    assert deleted.status == 200
    assert not workdir.exists()
    assert (
        _call(
            port, "GET", f"/api/runs/{run['id']}", headers={"Cookie": f"mc_session={session}"}
        ).status
        == 404
    )
