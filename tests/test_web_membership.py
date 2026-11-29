"""Per-engagement membership: a member sees their engagement, nobody else's."""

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


def test_operator_sees_only_their_engagement(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    owner_session, owner_csrf = _login(port)

    acme = _post(
        port, "/api/engagements", {"name": "Acme"}, session=owner_session, csrf=owner_csrf
    ).json()
    beta = _post(
        port, "/api/engagements", {"name": "Beta"}, session=owner_session, csrf=owner_csrf
    ).json()

    acme_run = _post(
        port,
        "/api/runs",
        {"target": "https://acme.test", "engagement_id": acme["id"]},
        session=owner_session,
        csrf=owner_csrf,
    ).json()
    beta_run = _post(
        port,
        "/api/runs",
        {"target": "https://beta.test", "engagement_id": beta["id"]},
        session=owner_session,
        csrf=owner_csrf,
    ).json()
    orphan = _post(
        port, "/api/runs", {"target": "https://orphan.test"}, session=owner_session, csrf=owner_csrf
    ).json()

    operator_session, operator_csrf = _login_as(port, "operator@example.test")

    # Before membership the operator sees nothing at all.
    empty = _call(port, "GET", "/api/runs", headers={"Cookie": f"mc_session={operator_session}"})
    assert empty.json()["runs"] == []

    users = _call(
        port, "GET", "/api/users", headers={"Cookie": f"mc_session={owner_session}"}
    ).json()["users"]
    operator_id = next(item["id"] for item in users if item["email"] == "operator@example.test")
    added = _post(
        port,
        f"/api/engagements/{acme['id']}/add_member",
        {"user_id": operator_id},
        session=owner_session,
        csrf=owner_csrf,
    )
    assert added.status == 200
    assert added.json()["members"] == [operator_id]

    listed = _call(port, "GET", "/api/runs", headers={"Cookie": f"mc_session={operator_session}"})
    targets = {item["target"] for item in listed.json()["runs"]}
    assert targets == {"https://acme.test"}
    assert beta_run["id"] not in {item["id"] for item in listed.json()["runs"]}
    assert orphan["id"] not in {item["id"] for item in listed.json()["runs"]}

    engagements = _call(
        port, "GET", "/api/engagements", headers={"Cookie": f"mc_session={operator_session}"}
    ).json()["engagements"]
    assert [item["name"] for item in engagements] == ["Acme"]

    # A non-member engagement looks missing rather than forbidden.
    hidden = _call(
        port,
        "GET",
        f"/api/engagements/{beta['id']}",
        headers={"Cookie": f"mc_session={operator_session}"},
    )
    assert hidden.status == 404
    visible = _call(
        port,
        "GET",
        f"/api/engagements/{acme['id']}",
        headers={"Cookie": f"mc_session={operator_session}"},
    )
    assert visible.status == 200
    assert visible.json()["members"] == [operator_id]

    # Findings follow the same scope.
    findings = _call(
        port, "GET", "/api/findings", headers={"Cookie": f"mc_session={operator_session}"}
    ).json()
    run_ids = {item["id"] for item in findings["runs"]}
    assert acme_run["id"] in run_ids
    assert beta_run["id"] not in run_ids
    assert orphan["id"] not in run_ids

    # Owners are unaffected by membership.
    everything = _call(
        port, "GET", "/api/runs", headers={"Cookie": f"mc_session={owner_session}"}
    ).json()["runs"]
    assert {item["id"] for item in everywhere(acme_run, beta_run, orphan)} <= {
        item["id"] for item in everything
    }

    # Removal restores the empty view, and the action is audited.
    removed = _post(
        port,
        f"/api/engagements/{acme['id']}/remove_member",
        {"user_id": operator_id},
        session=owner_session,
        csrf=owner_csrf,
    )
    assert removed.json()["members"] == []
    after = _call(port, "GET", "/api/runs", headers={"Cookie": f"mc_session={operator_session}"})
    assert after.json()["runs"] == []

    audit_entries = _call(
        port, "GET", "/api/audit?limit=20", headers={"Cookie": f"mc_session={owner_session}"}
    ).json()["entries"]
    actions = {entry["action"] for entry in audit_entries}
    assert "engagement.add_member" in actions
    assert "engagement.remove_member" in actions

    # The operator still may not manage membership themselves.
    refused = _post(
        port,
        f"/api/engagements/{acme['id']}/add_member",
        {"user_id": operator_id},
        session=operator_session,
        csrf=operator_csrf,
    )
    assert refused.status == 403


def everywhere(*runs: dict[str, object]) -> list[dict[str, object]]:
    return list(runs)
