"""Acceptance: two real sandbox desktops behind one console, at the same time.

Marked ``docker`` because it starts containers. Run it with ``-m docker``; it
skips itself when Docker or the sandbox image is missing, so a developer
without Docker still gets a green suite.

This is the test Phase F was written against: two engagements, two desktops,
both reachable through the console's own authenticated route, including the
noVNC websocket upgrade that a plain HTTP proxy would break.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import sys
import threading
import time
import uuid
from typing import TYPE_CHECKING

import pytest

from metis.interface.web.auth import create_user
from metis.interface.web.db import connect, migrate
from metis.interface.web.novnc import parse_target
from metis.interface.web.runs import RunManager
from metis.interface.web.server import serve


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

from tests.test_web_api import PASSWORD, _call, _login


IMAGE = os.environ.get("METIS_TEST_SANDBOX_IMAGE", "ghcr.io/usestrix/strix-sandbox:1.3.0")

_LAUNCH = (
    "Xvfb :99 -screen 0 1280x800x24 >/tmp/xvfb.log 2>&1 & sleep 1; "
    "x11vnc -display :99 -forever -shared -nopw -rfbport 5900 >/tmp/x11vnc.log 2>&1 & sleep 1; "
    "exec websockify --web=/usr/share/novnc 6080 127.0.0.1:5900"
)

pytestmark = pytest.mark.docker


def _docker_available() -> bool:
    try:
        probe = subprocess.run(
            ["docker", "image", "inspect", IMAGE], capture_output=True, timeout=60, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return probe.returncode == 0


requires_docker = pytest.mark.skipif(
    not _docker_available(), reason=f"Docker or image {IMAGE} unavailable"
)


def _start_desktop(name: str) -> int:
    subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)
    created = subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--name",
            name,
            "-p",
            "127.0.0.1::6080",
            IMAGE,
            "sh",
            "-lc",
            _LAUNCH,
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    if not created.stdout.strip():
        raise RuntimeError(f"container {name} did not start")

    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        ports = subprocess.run(
            ["docker", "port", name, "6080/tcp"], capture_output=True, text=True, check=False
        )
        line = ports.stdout.strip().splitlines()[0] if ports.stdout.strip() else ""
        if ":" in line:
            port = int(line.rsplit(":", 1)[1])
            if _http_ok(port):
                return port
        time.sleep(1.0)
    raise RuntimeError(f"{name} never served noVNC")


def _http_ok(port: int) -> bool:
    request = (
        f"GET /vnc.html HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    ).encode()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3.0) as conn:
            conn.sendall(request)
            return conn.recv(64).startswith(b"HTTP/1.1 200")
    except OSError:
        return False


@pytest.fixture(scope="module")
def desktops() -> Iterator[list[int]]:
    names = [f"metis-novnc-{index}-{uuid.uuid4().hex[:6]}" for index in (1, 2)]
    ports: list[int] = []
    try:
        ports.extend(_start_desktop(name) for name in names)
        yield ports
    finally:
        for name in names:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)


@pytest.fixture
def console(tmp_path: Path) -> Iterator[tuple[object, int]]:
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
        worker_command=[sys.executable, "-c", "import time; time.sleep(60)"],
        ready_timeout=60.0,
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


@requires_docker
def test_two_engagements_two_desktops_at_once(desktops, console) -> None:
    httpd, port = console
    session, csrf = _login(port)

    engagements = []
    for index, desktop_port in enumerate(desktops, start=1):
        engagement = _call(
            port,
            "POST",
            "/api/engagements",
            body=json.dumps({"name": f"Desktop {index}"}).encode(),
            headers={
                "Content-Type": "application/json",
                "Cookie": f"mc_session={session}",
                "X-CSRF-Token": csrf,
            },
        ).json()
        run = _call(
            port,
            "POST",
            "/api/runs",
            body=json.dumps(
                {
                    "target": f"https://desktop-{index}.test",
                    "mode": "quick",
                    "engagement_id": engagement["id"],
                }
            ).encode(),
            headers={
                "Content-Type": "application/json",
                "Cookie": f"mc_session={session}",
                "X-CSRF-Token": csrf,
            },
        ).json()
        engagements.append((engagement, run, desktop_port))

    # Each run gets its own ticket to its own desktop; both stay alive at once.
    tickets = []
    for _, run, desktop_port in engagements:
        ticket = httpd.tickets.issue(
            run_id=str(run["id"]),
            user_id="owner",
            target=parse_target(f"http://127.0.0.1:{desktop_port}"),
        )
        tickets.append(ticket)

    for ticket in tickets:
        page = _call(port, "GET", f"/b/{ticket.token}/vnc.html")
        assert page.status == 200
        assert b"noVNC" in page.body

    # The websocket upgrade is the part a plain HTTP proxy breaks.
    for ticket in tickets:
        status = _websocket_status(port, ticket.token)
        assert status == 101, f"expected 101 through the proxy, got {status}"


def _websocket_status(port: int, token: str) -> int:
    key = base64.b64encode(os.urandom(16)).decode()
    request = (
        f"GET /b/{token}/websockify HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Protocol: binary\r\n"
        "\r\n"
    ).encode()
    with socket.create_connection(("127.0.0.1", port), timeout=15.0) as conn:
        conn.sendall(request)
        head = conn.recv(256)
    first = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = first.split(" ")
    return int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
