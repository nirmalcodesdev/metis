"""HTTP surface for runs: CSRF, creation, listing, commands, and the SSE stream."""

from __future__ import annotations

import http.client
import json
import re
import socket
import sys
import threading
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, cast
from urllib.parse import urlencode

import pytest

from metis.interface.web.auth import create_user
from metis.interface.web.db import connect, migrate
from metis.interface.web.runs import RunManager
from metis.interface.web.server import ConsoleServer, serve


if TYPE_CHECKING:
    import sqlite3
    from collections.abc import Callable, Iterator
    from pathlib import Path

PASSWORD = "correct horse battery staple"
_CSRF_FIELD = re.compile(r'name="csrf" value="([^"]+)"')

_FAKE_WORKER = r"""
import json, os, socket, struct, time
token = os.environ["METIS_WEB_WORKER_TOKEN"].encode()
listener = socket.socket(); listener.bind(("127.0.0.1", 0)); listener.listen(1)
with open(os.environ["METIS_WORKER_READY_FILE"], "w", encoding="utf-8") as fh:
    json.dump({"port": listener.getsockname()[1]}, fh)
conn, _ = listener.accept()
def take(size):
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk: raise SystemExit(1)
        data += chunk
    return data
assert take(len(token)) == token
def send(msg):
    raw = json.dumps(msg).encode(); conn.sendall(struct.pack(">I", len(raw)) + raw)
def recv():
    size = struct.unpack(">I", take(4))[0]; return json.loads(take(size))
caps = ["state-revisions", "collection-deltas", "structured-command-errors", "agents-collection"]
send({"version": 3, "type": "hello", "payload": {"capabilities": caps}})
recv()
send({"version": 3, "type": "state", "payload": {"revision": 1,
      "state": {"scan_state": "running", "usage": {"cost": 0.25}}}})
send({"version": 3, "type": "collection_bootstrap", "payload": {"collection": "agents",
      "revision": 1, "cursor": 0, "next_cursor": 1, "done": True,
      "items": [{"id": "root", "name": "Metis", "status": "running"}]}})
while True:
    message = recv()
    if message["type"] == "app.quit":
        send({"version": 3, "type": "command_result", "request_id": message["request_id"],
              "payload": {"ok": True, "command": "app.quit", "result": {}}})
        break
    send({"version": 3, "type": "command_result", "request_id": message["request_id"],
          "payload": {"ok": True, "command": message["type"], "result": {"sent": True}}})
time.sleep(0.1)
"""


@dataclass(frozen=True, slots=True)
class Response:
    status: int
    headers: dict[str, str]
    cookies: list[str]
    body: bytes

    def cookie(self, name: str) -> str | None:
        for header in self.cookies:
            pair = header.split(";", 1)[0]
            key, _, value = pair.partition("=")
            if key.strip() == name and value:
                return value
        return None

    def json(self) -> dict[str, object]:
        return cast("dict[str, object]", json.loads(self.body.decode("utf-8")))


def _call(
    port: int,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> Response:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        raw = connection.getresponse()
        payload = raw.read()
        return Response(
            status=raw.status,
            headers={key.lower(): value for key, value in raw.getheaders()},
            cookies=raw.headers.get_all("Set-Cookie") or [],
            body=payload,
        )
    finally:
        connection.close()


def _login(port: int) -> tuple[str, str]:
    page = _call(port, "GET", "/login")
    csrf_cookie = page.cookie("mc_csrf")
    match = _CSRF_FIELD.search(page.body.decode("utf-8"))
    assert csrf_cookie is not None
    assert match is not None
    form = urlencode(
        {"email": "owner@example.test", "password": PASSWORD, "csrf": match.group(1)}
    )
    response = _call(
        port,
        "POST",
        "/login",
        body=form.encode("utf-8"),
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Cookie": f"mc_csrf={csrf_cookie}",
        },
    )
    session = response.cookie("mc_session")
    assert session is not None
    me = _call(port, "GET", "/api/me", headers={"Cookie": f"mc_session={session}"})
    return session, str(me.json()["csrf"])


@pytest.fixture
def console(tmp_path: Path) -> Iterator[tuple[ConsoleServer, int]]:
    db_path = tmp_path / "console.db"
    connection: sqlite3.Connection = connect(db_path)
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
        max_concurrent=2,
        worker_command=[sys.executable, "-c", _FAKE_WORKER],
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


def _wait_for(predicate: Callable[[], bool], *, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError("condition not reached in time")


def test_create_requires_csrf(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    session, _csrf = _login(port)
    response = _call(
        port,
        "POST",
        "/api/runs",
        body=json.dumps({"target": "https://example.test"}).encode(),
        headers={"Content-Type": "application/json", "Cookie": f"mc_session={session}"},
    )
    assert response.status == 403
    assert response.json()["error"] == "invalid_csrf"


def test_create_list_and_command(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    session, csrf = _login(port)
    created = _call(
        port,
        "POST",
        "/api/runs",
        body=json.dumps({"target": "https://example.test", "mode": "quick", "budget": 5}).encode(),
        headers={
            "Content-Type": "application/json",
            "Cookie": f"mc_session={session}",
            "X-CSRF-Token": csrf,
        },
    )
    assert created.status == 202
    run_id = str(created.json()["id"])

    def running() -> bool:
        response = _call(
            port,
            "GET",
            f"/api/runs/{run_id}",
            headers={"Cookie": f"mc_session={session}"},
        )
        return response.status == 200 and response.json().get("status") == "running"

    _wait_for(running)
    listing = _call(port, "GET", "/api/runs", headers={"Cookie": f"mc_session={session}"})
    assert [run["id"] for run in cast("list[dict[str, object]]", listing.json()["runs"])] == [
        run_id
    ]

    command = _call(
        port,
        "POST",
        f"/api/runs/{run_id}/command",
        body=json.dumps({"type": "agent.stop", "payload": {"agent_id": "root"}}).encode(),
        headers={
            "Content-Type": "application/json",
            "Cookie": f"mc_session={session}",
            "X-CSRF-Token": csrf,
        },
    )
    assert command.status == 200


def test_stream_starts_with_state(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    session, csrf = _login(port)
    created = _call(
        port,
        "POST",
        "/api/runs",
        body=json.dumps({"target": "https://example.test", "mode": "quick"}).encode(),
        headers={
            "Content-Type": "application/json",
            "Cookie": f"mc_session={session}",
            "X-CSRF-Token": csrf,
        },
    )
    run_id = str(created.json()["id"])
    connection = socket.create_connection(("127.0.0.1", port), timeout=15)
    try:
        request = (
            f"GET /api/runs/{run_id}/stream HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            f"Cookie: mc_session={session}\r\n"
            "Connection: close\r\n\r\n"
        )
        connection.sendall(request.encode())
        data = b""
        while b"event: state" not in data:
            chunk = connection.recv(4096)
            if not chunk:
                break
            data += chunk
        assert data.startswith(b"HTTP/1.1 200")
        assert b"event: state" in data
    finally:
        connection.close()

