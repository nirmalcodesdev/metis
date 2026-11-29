"""Mutation limits: a shared instance must not be worn down by a stuck client."""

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
from metis.interface.web.db import connect, migrate
from metis.interface.web.ratelimit import RateLimiter
from metis.interface.web.runs import RunManager
from metis.interface.web.server import ConsoleServer, serve


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

from tests.test_web_api import PASSWORD, _call, _login


def test_limiter_counts_and_recovers() -> None:
    limiter = RateLimiter(limit=2, window=0.4)
    assert limiter.hit("a")[0] is True
    assert limiter.hit("a")[0] is True
    allowed, retry_after = limiter.hit("a")
    assert allowed is False
    assert 0 < retry_after <= 0.4
    # A different account has its own budget.
    assert limiter.hit("b")[0] is True
    time.sleep(0.45)
    assert limiter.hit("a")[0] is True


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
    manager = RunManager(
        data_dir=tmp_path,
        max_concurrent=4,
        worker_command=[sys.executable, "-c", "import time; time.sleep(30)"],
        ready_timeout=30.0,
    )
    httpd = serve(db_path=db_path, port=0, runs=manager)
    httpd.rate = RateLimiter(limit=3, window=60.0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd, int(httpd.server_address[1])
    finally:
        manager.shutdown()
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5.0)


def _post(port: int, path: str, payload: dict[str, object], *, session: str, csrf: str):
    return _call(
        port,
        "POST",
        path,
        body=json.dumps(payload).encode(),
        headers={
            "Content-Type": "application/json",
            "Cookie": f"mc_session={session}",
            "X-CSRF-Token": csrf,
        },
    )


def test_mutations_are_metered_with_retry_after(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    session, csrf = _login(port)

    for index in range(3):
        response = _post(
            port, "/api/engagements", {"name": f"E{index}"}, session=session, csrf=csrf
        )
        assert response.status == 201, response.body

    blocked = _post(port, "/api/engagements", {"name": "E4"}, session=session, csrf=csrf)
    assert blocked.status == 429
    assert "slow down" in str(blocked.json()["error"])
    assert blocked.headers.get("retry-after") is not None

    # Reads stay unmetered: the console must remain observable when a client
    # is being throttled for writing.
    reads = [
        _call(port, "GET", "/api/runs", headers={"Cookie": f"mc_session={session}"}).status
        for _ in range(5)
    ]
    assert reads == [200] * 5


def test_limit_is_per_account(console: tuple[ConsoleServer, int]) -> None:
    httpd, port = console
    session, csrf = _login(port)
    for index in range(3):
        assert (
            _post(
                port, "/api/engagements", {"name": f"A{index}"}, session=session, csrf=csrf
            ).status
            == 201
        )
    assert _post(port, "/api/engagements", {"name": "A9"}, session=session, csrf=csrf).status == 429

    # A second operator is unaffected by the first one's spent budget.
    connection = connect(httpd.db_path)
    try:
        create_user(
            connection,
            email="second@example.test",
            password=PASSWORD,
            display_name="Second",
            role="admin",
        )
    finally:
        connection.close()

    page = _call(port, "GET", "/login")
    csrf_cookie = page.cookie("mc_csrf")
    match = re.search(r'name="csrf" value="([^"]+)"', page.body.decode("utf-8"))
    assert csrf_cookie is not None and match is not None
    form = urlencode(
        {"email": "second@example.test", "password": PASSWORD, "csrf": match.group(1)}
    ).encode()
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
    second_session = response.cookie("mc_session")
    assert second_session is not None
    me = _call(port, "GET", "/api/me", headers={"Cookie": f"mc_session={second_session}"})
    second_csrf = str(me.json()["csrf"])

    allowed = _post(
        port,
        "/api/engagements",
        {"name": "Second engagement"},
        session=second_session,
        csrf=second_csrf,
    )
    assert allowed.status == 201
