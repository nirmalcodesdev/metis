"""
The legacy grouping API. Scan visibility is global: every signed-in user sees
every scan; roles gate what they may do, not what they may see. Grouping
membership still exists server-side for API compatibility and is tested here.
"""

from __future__ import annotations

import json
import re
import sys
import threading
from typing import TYPE_CHECKING
from urllib.parse import urlencode

import pytest

from metis.interface.web.auth import create_user
from metis.interface.web.db import connect, migrate
from metis.interface.web.engagements import (
    add_member,
    can_see,
    create_engagement,
    members,
    remove_member,
    visible_engagements,
)
from metis.interface.web.runs import RunManager
from metis.interface.web.server import ConsoleServer, serve


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

from tests.test_web_api import PASSWORD, _call, _login


# -- storage ----------------------------------------------------------------


def test_membership_round_trip(tmp_path: Path) -> None:
    connection = connect(tmp_path / "console.db")
    try:
        migrate(connection)
        owner = create_user(
            connection, email="o@x.test", password=PASSWORD, display_name="O", role="owner"
        )
        operator = create_user(
            connection, email="p@x.test", password=PASSWORD, display_name="P", role="operator"
        )
        acme = create_engagement(connection, name="Acme")
        beta = create_engagement(connection, name="Beta")

        add_member(connection, acme.id, operator.id)
        add_member(connection, acme.id, operator.id)  # idempotent
        assert members(connection, acme.id) == [operator.id]

        visible = visible_engagements(connection, user_id=operator.id, role="operator")
        assert visible == {acme.id}
        assert visible_engagements(connection, user_id=owner.id, role="owner") is None

        assert can_see(connection, user_id=operator.id, role="operator", engagement_id=acme.id)
        assert not can_see(connection, user_id=operator.id, role="operator", engagement_id=beta.id)
        # An unassigned run is visible only to privileged roles.
        assert not can_see(connection, user_id=operator.id, role="operator", engagement_id=None)
        assert can_see(connection, user_id=owner.id, role="owner", engagement_id=None)

        remove_member(connection, acme.id, operator.id)
        assert members(connection, acme.id) == []
    finally:
        connection.close()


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
        create_user(
            connection,
            email="operator@example.test",
            password=PASSWORD,
            display_name="Operator",
            role="operator",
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


def test_scans_are_visible_to_every_signed_in_role(console: tuple[ConsoleServer, int]) -> None:
    """Every scan is visible to every signed-in role; membership gates nothing."""
    _, port = console
    owner_session, owner_csrf = _login(port)

    acme_run = _post(
        port, "/api/runs", {"target": "https://acme.test"}, session=owner_session, csrf=owner_csrf
    ).json()
    beta_run = _post(
        port, "/api/runs", {"target": "https://beta.test"}, session=owner_session, csrf=owner_csrf
    ).json()
    orphan_run = _post(
        port, "/api/runs", {"target": "https://orphan.test"}, session=owner_session, csrf=owner_csrf
    ).json()
    every_id = {acme_run["id"], beta_run["id"], orphan_run["id"]}

    operator_session, operator_csrf = _login_as(port, "operator@example.test")

    # No membership involved anywhere: the operator sees every scan.
    listed = _call(port, "GET", "/api/runs", headers={"Cookie": f"mc_session={operator_session}"})
    assert {item["id"] for item in listed.json()["runs"]} == every_id

    # Findings follow the same rule.
    findings = _call(
        port, "GET", "/api/findings", headers={"Cookie": f"mc_session={operator_session}"}
    ).json()
    assert every_id <= {item["id"] for item in findings["runs"]}

    # The legacy grouping API still works, but it no longer gates scans.
    grouping = _post(
        port, "/api/engagements", {"name": "Acme"}, session=owner_session, csrf=owner_csrf
    ).json()
    users = _call(
        port, "GET", "/api/users", headers={"Cookie": f"mc_session={owner_session}"}
    ).json()["users"]
    operator_id = next(item["id"] for item in users if item["email"] == "operator@example.test")
    added = _post(
        port,
        f"/api/engagements/{grouping['id']}/add_member",
        {"user_id": operator_id},
        session=owner_session,
        csrf=owner_csrf,
    )
    assert added.status == 200
    assert added.json()["members"] == [operator_id]

    listed_again = _call(
        port, "GET", "/api/runs", headers={"Cookie": f"mc_session={operator_session}"}
    )
    assert {item["id"] for item in listed_again.json()["runs"]} == every_id

    # Operators still may not manage grouping membership themselves.
    refused = _post(
        port,
        f"/api/engagements/{grouping['id']}/add_member",
        {"user_id": operator_id},
        session=operator_session,
        csrf=operator_csrf,
    )
    assert refused.status == 403

    # Grouping mutations are still audited.
    audit_entries = _call(
        port, "GET", "/api/audit?limit=20", headers={"Cookie": f"mc_session={owner_session}"}
    ).json()["entries"]
    assert "engagement.add_member" in {entry["action"] for entry in audit_entries}
