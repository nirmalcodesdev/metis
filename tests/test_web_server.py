"""HTTP behaviour of the console gateway: the login gate, cookies, CSRF, health."""

from __future__ import annotations

import http.client
import json
import re
import threading
from dataclasses import dataclass
from typing import TYPE_CHECKING, cast
from urllib.parse import urlencode

import pytest

from metis.interface.web.auth import create_user
from metis.interface.web.db import connect, migrate
from metis.interface.web.server import ConsoleServer, serve


if TYPE_CHECKING:
    import sqlite3
    from collections.abc import Iterator
    from pathlib import Path


PASSWORD = "correct horse battery staple"
_CSRF_FIELD = re.compile(r'name="csrf" value="([^"]+)"')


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
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        raw = connection.getresponse()
        payload = raw.read()
        response_headers = {key.lower(): value for key, value in raw.getheaders()}
        cookies = raw.headers.get_all("Set-Cookie") or []
        return Response(status=raw.status, headers=response_headers, cookies=cookies, body=payload)
    finally:
        connection.close()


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
    httpd = serve(db_path=db_path, port=0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd, int(httpd.server_address[1])
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5.0)


def _login(port: int, *, password: str = PASSWORD) -> tuple[Response, str, str]:
    page = _call(port, "GET", "/login")
    csrf_cookie = page.cookie("mc_csrf")
    match = _CSRF_FIELD.search(page.body.decode("utf-8"))
    assert csrf_cookie is not None
    assert match is not None
    form = urlencode({"email": "owner@example.test", "password": password, "csrf": match.group(1)})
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
    session = response.cookie("mc_session") or ""
    return response, session, match.group(1)


def test_login_page_sets_csrf_cookie_and_form(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    response = _call(port, "GET", "/login")
    assert response.status == 200
    assert response.cookie("mc_csrf")
    assert _CSRF_FIELD.search(response.body.decode("utf-8")) is not None
    assert response.headers["x-frame-options"] == "DENY"


def test_root_serves_the_console_shell(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    response = _call(port, "GET", "/")
    assert response.status == 200
    assert b"Metis Console" in response.body


def test_csrf_endpoint_sets_cookie(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    response = _call(port, "GET", "/api/csrf")
    assert response.status == 200
    assert response.cookie("mc_csrf")
    assert response.json()["csrf"] == response.cookie("mc_csrf")


def test_login_success_sets_session_and_redirects(
    console: tuple[ConsoleServer, int],
) -> None:
    _, port = console
    response, session, _ = _login(port)
    assert response.status == 303
    assert response.headers["location"] == "/dashboard"
    assert session


def test_login_rejects_wrong_password(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    response, _, _ = _login(port, password="definitely not the password")
    assert response.status == 401
    assert response.cookie("mc_session") is None


def test_login_without_csrf_is_forbidden(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    page = _call(port, "GET", "/login")
    csrf_cookie = page.cookie("mc_csrf")
    assert csrf_cookie is not None
    form = urlencode({"email": "owner@example.test", "password": PASSWORD, "csrf": "forged"})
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
    assert response.status == 403


def test_api_me_requires_a_session(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    response = _call(port, "GET", "/api/me")
    assert response.status == 401
    assert response.json()["error"] == "unauthenticated"


def test_api_me_returns_the_signed_in_user(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    _, session, _ = _login(port)
    response = _call(port, "GET", "/api/me", headers={"Cookie": f"mc_session={session}"})
    assert response.status == 200
    payload = response.json()
    assert payload["email"] == "owner@example.test"
    assert payload["role"] == "owner"


def test_dashboard_renders_and_logout_revokes_the_session(
    console: tuple[ConsoleServer, int],
) -> None:
    _, port = console
    _, session, _ = _login(port)
    dashboard = _call(port, "GET", "/dashboard", headers={"Cookie": f"mc_session={session}"})
    assert dashboard.status == 200
    match = _CSRF_FIELD.search(dashboard.body.decode("utf-8"))
    assert match is not None

    logout = _call(
        port,
        "POST",
        "/logout",
        body=urlencode({"csrf": match.group(1)}).encode("utf-8"),
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Cookie": f"mc_session={session}",
        },
    )
    assert logout.status == 303
    assert logout.headers["location"] == "/login"

    after = _call(port, "GET", "/api/me", headers={"Cookie": f"mc_session={session}"})
    assert after.status == 401


def test_health_is_public(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    response = _call(port, "GET", "/api/health")
    assert response.status == 200
    assert response.json()["status"] == "ok"


def test_unknown_path_returns_404(console: tuple[ConsoleServer, int]) -> None:
    _, port = console
    assert _call(port, "GET", "/nope").status == 404


def test_settings_deep_link_serves_the_spa(console: tuple[ConsoleServer, int]) -> None:
    """A reload on /settings must return the app shell, not a 404."""
    _, port = console
    response = _call(port, "GET", "/settings")
    assert response.status == 200
    assert "text/html" in response.headers.get("content-type", "")
    assert b'<div id="root">' in response.body
