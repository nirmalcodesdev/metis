"""Browser handoff: tickets gate the desktop, and the proxy really forwards."""

from __future__ import annotations

import http.client
import json
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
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
    token_from_host,
)
from metis.interface.web.runs import RunManager
from metis.interface.web.server import ConsoleServer, serve


if TYPE_CHECKING:
    from collections.abc import Iterator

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


def test_desktop_url_keeps_the_websocket_path_root_relative() -> None:
    """noVNC resolves ``path`` against the page, so a relative path doubles the prefix.

    The page lives at ``/b/<token>/vnc.html``; a bare ``b/<token>/websockify``
    resolved to ``/b/<token>/b/<token>/websockify`` and the sandbox web server
    404'd it — which the browser showed as "Nothing matches the given URI".
    """
    store = TicketStore()
    ticket = store.issue(
        run_id="run-1", user_id="user-1", target=parse_target("http://127.0.0.1:6080")
    )
    path = browser_path(ticket)

    query = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
    socket_path = query["path"][0]
    assert socket_path.startswith("/"), socket_path
    page_dir = path.rsplit("/vnc.html", 1)[0]
    resolved = urllib.parse.urljoin(f"http://host{page_dir}/", socket_path)
    assert urllib.parse.urlsplit(resolved).path == f"/b/{ticket.token}/websockify"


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


def _serve(tmp_path: Path, *, base_domain: str | None = None) -> ConsoleServer:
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
    return serve(db_path=db_path, port=0, runs=manager, browser_base_domain=base_domain)


@pytest.fixture
def console(tmp_path: Path) -> Iterator[tuple[ConsoleServer, int]]:
    httpd = _serve(tmp_path)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd, int(httpd.server_address[1])
    finally:
        httpd.runs.shutdown()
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


def test_the_issued_url_survives_a_round_trip_through_the_proxy(
    console: tuple[ConsoleServer, int], desktop: tuple[ThreadingHTTPServer, int]
) -> None:
    """Follow the handoff URL the way a browser does and land on the socket.

    Regression: the ``path`` parameter was relative, so noVNC resolved it
    against ``/b/<token>/`` and asked for ``/b/<token>/b/<token>/websockify``.
    The sandbox's web server answered that with its own HTML 404 and the
    operator saw "Nothing matches the given URI".
    """
    httpd, port = console
    _, desktop_port = desktop
    ticket = httpd.tickets.issue(
        run_id="run-1",
        user_id="owner",
        target=parse_target(f"http://127.0.0.1:{desktop_port}"),
    )

    page = browser_path(ticket)
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(page).query)

    # Resolve the socket path the way noVNC does: relative to the page URL.
    page_url = f"http://console.test{page}"
    socket_url = urllib.parse.urljoin(page_url, query["path"][0])
    socket_path = urllib.parse.urlsplit(socket_url).path

    assert socket_path == f"/b/{ticket.token}/websockify"
    proxied = _call(port, "GET", socket_path)
    # The desktop sees the ticket stripped: one prefix, not two.
    assert json.loads(proxied.body)["path"] == "/websockify"


def test_two_requests_on_one_connection_both_reach_the_desktop(
    console: tuple[ConsoleServer, int], desktop: tuple[ThreadingHTTPServer, int]
) -> None:
    """A browser reuses one connection for the page and every asset.

    Regression: the proxy rewrote the ``/b/<token>/`` prefix on the first
    request only, then piped the socket raw. Request two arrived at the
    desktop still prefixed and it answered 404 — the page rendered unstyled
    and then failed.
    """
    httpd, port = console
    _, desktop_port = desktop
    ticket = httpd.tickets.issue(
        run_id="run-1",
        user_id="owner",
        target=parse_target(f"http://127.0.0.1:{desktop_port}"),
    )

    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        for asset in ("vnc.html", "app/styles/base.css"):
            conn.request("GET", f"/b/{ticket.token}/{asset}")
            response = conn.getresponse()
            payload = json.loads(response.read())
            assert response.status == 200, asset
            # The client must be told the socket is done, or it queues the next
            # asset onto a dropped connection and the page never loads.
            assert response.getheader("Connection") == "close", asset
            # Each request arrives with the ticket prefix stripped exactly once.
            assert payload["path"] == f"/{asset}", asset
            conn.close()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    finally:
        conn.close()


def test_unknown_ticket_is_refused(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    response = _call(port, "GET", "/b/not-a-real-ticket/vnc.html")
    assert response.status == 404
    assert "expired" in response.json()["error"]


def test_browser_endpoint_requires_a_session(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    response = _call(port, "GET", "/api/runs/whatever/browser")
    assert response.status == 401


# -- subdomain routing ------------------------------------------------------


def test_subdomain_token_parsing() -> None:
    token = "aBcDeFgHiJkLmNoPqRsTuVwX"  # noqa: S105 - a label, not a credential
    assert token_from_host(f"{token}.b.example.test", "example.test") == token
    # A port on the Host header is not part of the label.
    assert token_from_host(f"{token}.b.example.test:443", "example.test") == token
    # Case is preserved: the ticket is case-sensitive.
    assert token_from_host(f"{token}.b.EXAMPLE.test", "example.test") == token
    # Wrong domain, nested label, or a short label are all rejected.
    assert token_from_host(f"{token}.b.other.test", "example.test") is None
    assert token_from_host(f"x.{token}.b.example.test", "example.test") is None
    assert token_from_host("short.b.example.test", "example.test") is None
    assert token_from_host(f"{token}.b.example.test", None) is None


def test_wildcard_host_route_proxies_the_desktop(desktop) -> None:
    """A <ticket>.b.<domain> request reaches the desktop without a path prefix."""
    _, desktop_port = desktop
    tmp = Path(tempfile.mkdtemp())
    httpd = _serve(tmp, base_domain="example.test")
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        ticket = httpd.tickets.issue(
            run_id="run-x",
            user_id="owner",
            target=parse_target(f"http://127.0.0.1:{desktop_port}"),
        )
        connection = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
        connection.request(
            "GET",
            "/vnc.html?autoconnect=true",
            headers={"Host": f"{ticket.token}.b.example.test"},
        )
        response = connection.getresponse()
        body = response.read()
        connection.close()
        assert response.status == 200
        payload = json.loads(body)
        assert payload["path"] == "/vnc.html?autoconnect=true"
    finally:
        httpd.runs.shutdown()
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5.0)
