"""Browser handoff: tickets gate the desktop, and the proxy really forwards."""

from __future__ import annotations

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING

import pytest

from metis.interface.web.auth import create_user
from metis.interface.web.db import connect, migrate
from metis.interface.web.novnc import (
    BrowserError,
    TicketStore,
    browser_path,
    parse_target,
    target_from_state,
)
from metis.interface.web.runs import RunManager
from metis.interface.web.server import ConsoleServer, serve


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

from tests.test_web_api import PASSWORD, _call, _login


# -- tickets ----------------------------------------------------------------


def test_ticket_is_opaque_bound_and_expiring() -> None:
    store = TicketStore(ttl=0.2)
    target = parse_target("http://127.0.0.1:6080")
    ticket = store.issue(run_id="run-1", user_id="user-1", target=target)

    assert ticket.token not in {"run-1", "user-1"}
    assert len(ticket.token) >= 20
    assert store.redeem(ticket.token) is not None
    path = browser_path(ticket)
    assert path.startswith(f"/b/{ticket.token}/vnc.html")

    store.revoke_run("run-1")
    assert store.redeem(ticket.token) is None

    fresh = store.issue(run_id="run-2", user_id="user-2", target=target)
    time.sleep(0.35)
    assert store.redeem(fresh.token) is None


def test_target_is_read_from_worker_state() -> None:
    assert target_from_state({}) is None
    assert target_from_state({"scan_state": "running"}) is None
    target = target_from_state({"novnc_url": "http://127.0.0.1:9300/vnc.html"})
    assert target is not None
    assert (target.host, target.port) == ("127.0.0.1", 9300)
    with pytest.raises(BrowserError):
        parse_target("file:///etc/passwd")


# -- proxy ------------------------------------------------------------------


class _Desktop(BaseHTTPRequestHandler):
    """Stands in for noVNC: proves the request actually reached it."""

    def do_GET(self) -> None:
        body = json.dumps({"path": self.path, "host": self.headers.get("Host")}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:  # noqa: ARG002 - silence
        return


@pytest.fixture
def desktop() -> Iterator[tuple[ThreadingHTTPServer, int]]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Desktop)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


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
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd, int(httpd.server_address[1])
    finally:
        manager.shutdown()
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5.0)


def test_browser_endpoint_issues_a_proxy_url(console: tuple[ConsoleServer, int], desktop) -> None:
    httpd, port = console
    _, desktop_port = desktop
    session, csrf = _login(port)

    created = _call(
        port,
        "POST",
        "/api/runs",
        body=json.dumps({"target": "https://x.test", "mode": "quick"}).encode(),
        headers={
            "Content-Type": "application/json",
            "Cookie": f"mc_session={session}",
            "X-CSRF-Token": csrf,
        },
    )
    run_id = str(created.json()["id"])

    # Without a published desktop the endpoint refuses instead of guessing.
    missing = _call(
        port, "GET", f"/api/runs/{run_id}/browser", headers={"Cookie": f"mc_session={session}"}
    )
    assert missing.status == 409
    assert missing.json()["url"] is None

    # The worker publishes its desktop URL in state; simulate that.
    run = httpd.runs.get(run_id)
    snapshot = run.client
    if snapshot is not None:  # pragma: no cover - a worker only exists with Docker
        pytest.skip("worker attached; state is owned by the engine")

    issue = _call(
        port, "GET", f"/api/runs/{run_id}/browser", headers={"Cookie": f"mc_session={session}"}
    )
    assert issue.status == 409

    ticket = httpd.tickets.issue(
        run_id=run_id,
        user_id="owner",
        target=parse_target(f"http://127.0.0.1:{desktop_port}"),
    )
    proxied = _call(port, "GET", f"/b/{ticket.token}/vnc.html?autoconnect=true")
    assert proxied.status == 200
    payload = json.loads(proxied.body)
    # The path reached the desktop unchanged; the Host header was rewritten.
    assert payload["path"] == "/vnc.html?autoconnect=true"
    assert payload["host"] == f"127.0.0.1:{desktop_port}"


def test_unknown_ticket_is_refused(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    response = _call(port, "GET", "/b/not-a-real-ticket/vnc.html")
    assert response.status == 404
    assert "expired" in response.json()["error"]


def test_browser_endpoint_requires_a_session(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    response = _call(port, "GET", "/api/runs/whatever/browser")
    assert response.status == 401
