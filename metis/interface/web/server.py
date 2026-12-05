"""HTTP surface for the console gateway: login gate, health, and the M0 shell.

The HTML here is deliberately server-rendered and dependency-free. It is the
bootstrap surface that proves the auth boundary; the React console replaces the
pages, not the routes under ``/api``.
"""

from __future__ import annotations

import contextlib
import html
import io
import json
import logging
import mimetypes
import os
import re
import select
import socket
import time
from collections.abc import Mapping
from contextlib import contextmanager
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlsplit
from zipfile import ZIP_DEFLATED, ZipFile

from metis.interface.web.accounts import (
    AccountError,
    add_account,
    can,
    list_accounts,
    recent_audit,
    reset_password,
    update_account,
)
from metis.interface.web.auth import (
    AuthError,
    LoginThrottle,
    Session,
    ThrottledError,
    User,
    audit,
    authenticate,
    issue_session,
    resolve_session,
    revoke_session,
)
from metis.interface.web.build_info import describe
from metis.interface.web.console_settings import (
    SettingsError,
    get_retention_days,
    set_retention_days,
)
from metis.interface.web.db import SCHEMA_VERSION, connect, open_database
from metis.interface.web.engagements import (
    EngagementError,
    add_member,
    can_see,
    create_engagement,
    delete_engagement,
    engagement_runs,
    get_engagement,
    link_run,
    list_engagements,
    members,
    remove_member,
    run_engagements,
    update_engagement,
    visible_engagements,
)
from metis.interface.web.novnc import (
    TicketStore,
    browser_path,
    subdomain_path,
    target_from_state,
    token_from_host,
)
from metis.interface.web.probe import probe_profile
from metis.interface.web.profiles import (
    KINDS,
    ProfileError,
    create_profile,
    delete_profile,
    get_profile,
    list_profiles,
    public,
    resolve_env,
    update_profile,
)
from metis.interface.web.ratelimit import RateLimiter
from metis.interface.web.runs import CapacityError, RunError, RunManager
from metis.interface.web.security import new_token, tokens_equal


if TYPE_CHECKING:
    import sqlite3
    from collections.abc import Iterator, Mapping, Sequence
    from typing import Any

_STATIC_DIR = Path(__file__).resolve().parent / "static"


logger = logging.getLogger(__name__)

_SESSION_COOKIE = "mc_session"
_CSRF_COOKIE = "mc_csrf"
_MAX_FORM_BYTES = 64 * 1024
_SESSION_COOKIE_MAX_AGE = 7 * 24 * 60 * 60
_SCAN_MODES = frozenset({"quick", "standard", "deep"})
_ALLOWED_COMMANDS = frozenset({"agent.send_message", "agent.stop"})
_TERMINAL_RUN_STATES = frozenset({"completed", "failed", "stopped"})

_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    ),
}

_CSS = """
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; display: grid; place-items: center;
       background: #0b0c0e; color: #e6e8eb;
       font: 14px/1.55 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
main { width: min(380px, calc(100vw - 48px)); padding: 32px 0; }
main.wide { width: min(760px, calc(100vw - 48px)); }
h1 { font-size: 18px; font-weight: 600; letter-spacing: -0.01em; margin: 0 0 6px; }
h2 { font-size: 14px; font-weight: 600; margin: 0 0 8px; }
p { margin: 0; }
.sub { color: #9aa1a9; font-size: 13px; margin: 0 0 24px; }
label { display: block; font-size: 12px; color: #9aa1a9; margin: 0 0 6px; }
input[type=email], input[type=password] { width: 100%; padding: 9px 11px; margin-bottom: 14px;
       border-radius: 6px; border: 1px solid #262a30; background: #121417; color: inherit;
       font: inherit; }
input:focus { outline: 2px solid #3b82f6; outline-offset: 1px; border-color: transparent; }
button { width: 100%; padding: 9px 11px; border: 0; border-radius: 6px; background: #2563eb;
         color: #fff; font: inherit; font-weight: 500; cursor: pointer; }
button:hover { background: #1d4ed8; }
button.link { width: auto; padding: 4px 1px; background: none; color: #9aa1a9;
              font-weight: 400; text-decoration: underline; }
button.link:hover { background: none; color: #e6e8eb; }
.error { color: #f87171; font-size: 13px; margin: 0 0 14px; }
.card { border: 1px solid #22262c; border-radius: 8px; padding: 16px; background: #101215; }
.muted { color: #6b7280; font-size: 12px; margin-top: 24px; }
.row { display: flex; align-items: baseline; justify-content: space-between; gap: 16px; }
"""


def _page(title: str, body: str, *, wide: bool = False) -> str:
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{html.escape(title)}</title><style>{_CSS}</style></head>"
        f"<body><main{' class="wide"' if wide else ''}>{body}</main></body></html>"
    )


class _InvalidBudget:
    """Sentinel: the submitted budget could not be parsed."""


_INVALID_BUDGET = _InvalidBudget()


def _optional_budget(raw: object) -> float | None | _InvalidBudget:
    if raw is None or raw == "":
        return None
    if isinstance(raw, bool):
        return _INVALID_BUDGET
    if not isinstance(raw, int | float | str):
        return _INVALID_BUDGET
    try:
        value = float(raw)
    except ValueError:
        return _INVALID_BUDGET
    return value if value > 0 else _INVALID_BUDGET


# The engine parses '30m', '2h', '1h30m'; refuse anything it would refuse.
_DURATION = re.compile(r"^(\d+[smhd])+$")


def _target_list(body: dict[str, object]) -> list[str]:
    """In-scope targets, accepting the new list form and the old single field."""
    raw = body.get("targets")
    items: list[str] = []
    if isinstance(raw, list):
        items = [item.strip() for item in raw if isinstance(item, str) and item.strip()]
    if not items:
        single = body.get("target")
        if isinstance(single, str) and single.strip():
            items = [single.strip()]
    return items


def _compose_instruction(
    targets: list[str], out_of_scope: list[str], duration: object, notes: str
) -> str:
    """Turn the launch fields into the prompt the agent actually reads.

    The operator fills in scope, exclusions and a time budget; the engine takes
    one instruction, so the framing is composed here, in one place, and the
    worker's opening message shows exactly what was authorised.
    """
    lines = ["Authorised scope — test only these targets:"]
    lines += [f"- {item}" for item in targets]
    if out_of_scope:
        lines += ["", "Out of scope — do not test, touch or enumerate:"]
        lines += [f"- {item}" for item in out_of_scope]
    if isinstance(duration, str) and duration.strip():
        lines += ["", f"Time budget: {duration.strip()}. Finish and report inside it."]
    if notes.strip():
        lines += ["", "Operator notes:", notes.strip()]
    return "\n".join(lines)


_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


class ConsoleServer(ThreadingHTTPServer):
    """One process serving the console; owns the database path and throttles."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        *,
        db_path: Path,
        secure_cookie: bool,
        runs: RunManager,
        browser_base_domain: str | None = None,
    ) -> None:
        self.db_path = db_path
        self.secure_cookie = secure_cookie
        self.runs = runs
        self.throttle = LoginThrottle()
        self.tickets = TicketStore(store_path=db_path.parent / "browser_tickets.json")
        self.browser_base_domain = browser_base_domain or None
        limit = os.environ.get("METIS_MUTATION_LIMIT", "").strip()
        self.rate = RateLimiter(limit=int(limit)) if limit.isdigit() else RateLimiter()
        self._build = describe(Path(__file__).resolve().parent)
        super().__init__(address, handler)

    def build_info(self) -> dict[str, object]:
        """What this process loaded, so a stale console is visible."""
        info: dict[str, object] = dict(self._build.as_dict())
        info["stale_seconds"] = round(self._build.stale_by(Path(__file__).resolve().parent), 1)
        return info

    @property
    def data_dir(self) -> Path:
        """Where the key file and run directories live, beside the database."""
        return self.db_path.parent


class _Handler(BaseHTTPRequestHandler):
    server: ConsoleServer
    protocol_version = "HTTP/1.1"

    # -- routing ---------------------------------------------------------

    def do_GET(self) -> None:  # noqa: PLR0912 - one flat route table
        path = urlsplit(self.path).path
        # A per-run subdomain carries the ticket in the host, so one proxy
        # serves both the path route and the wildcard route.
        host_token = token_from_host(self.headers.get("Host", ""), self.server.browser_base_domain)
        if host_token is not None:
            raw = self.path if self.path.startswith("/") else f"/{self.path}"
            self._proxy_browser(f"/b/{host_token}{raw}")
            return
        if path == "/":
            if self._serve_static("index.html"):
                return
            session = self._session()
            self._redirect("/dashboard" if session is not None else "/login")
        elif path.startswith("/assets/"):
            if not self._serve_static(path.lstrip("/")):
                self._respond_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
        elif path.startswith("/runs/") or path in {"/settings", "/admin", "/scan"}:
            if not self._serve_static("index.html"):
                self._respond_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
        elif path == "/api/csrf":
            self._api_csrf()
        elif path == "/login":
            self._render_login()
        elif path == "/dashboard":
            self._render_dashboard()
        elif path == "/api/health":
            self._respond_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "schema": SCHEMA_VERSION,
                    "build": self.server.build_info(),
                },
            )
        elif path == "/api/me":
            self._api_me()
        elif path == "/api/runs":
            self._api_runs()
        elif path == "/api/engagements":
            self._api_engagements()
        elif path == "/api/findings":
            self._api_all_findings()
        elif path == "/api/profiles":
            self._api_profiles()
        elif path == "/api/env":
            self._api_env()
        elif path == "/api/users":
            self._api_users()
        elif path == "/api/audit":
            self._api_audit()
        elif path == "/api/settings":
            self._api_get_settings()
        elif path.startswith("/api/engagements/"):
            self._api_engagement_path(path)
        elif path.startswith("/api/runs/"):
            self._api_run_path(path)
        elif path.startswith("/b/"):
            # Raw path: the query string is part of the noVNC request.
            self._proxy_browser(self.path)
        else:
            self._respond(
                HTTPStatus.NOT_FOUND,
                body=_page("Not found", '<h1>Not found</h1><p class="sub">No such page.</p>'),
            )

    def do_POST(self) -> None:  # noqa: PLR0912 - one flat route table
        path = urlsplit(self.path).path
        if path.startswith("/api/") and not self._within_rate():
            return
        if path == "/login":
            self._handle_login()
        elif path == "/logout":
            self._handle_logout()
        elif path == "/api/runs":
            self._api_create_run()
        elif path == "/api/engagements":
            self._api_create_engagement()
        elif path == "/api/profiles":
            self._api_create_profile()
        elif path.startswith("/api/profiles/"):
            self._api_profile_action(path)
        elif path == "/api/users":
            self._api_create_user()
        elif path.startswith("/api/users/"):
            self._api_user_action(path)
        elif path == "/api/settings":
            self._api_set_settings()
        elif path == "/api/maintenance/purge":
            self._api_purge()
        elif path.startswith("/api/engagements/"):
            self._api_engagement_action(path)
        elif path.startswith("/api/runs/"):
            self._api_run_action(path)
        else:
            self._respond_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    # -- pages -----------------------------------------------------------

    def _render_login(
        self, error: str | None = None, *, status: HTTPStatus = HTTPStatus.OK
    ) -> None:
        if error is None and self._session() is not None:
            self._redirect("/dashboard")
            return
        csrf = self._cookie(_CSRF_COOKIE)
        cookies: list[str] = []
        if not csrf:
            csrf = new_token(24)
            cookies.append(self._cookie_header(_CSRF_COOKIE, csrf, max_age=3600, http_only=False))
        error_html = f'<p class="error">{html.escape(error)}</p>' if error else ""
        body = (
            '<h1>Metis</h1><p class="sub">Sign in to the console</p>'
            f"{error_html}"
            '<form method="post" action="/login">'
            f'<input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}">'
            '<label for="email">Email</label>'
            '<input id="email" name="email" type="email" autocomplete="username" required>'
            '<label for="password">Password</label>'
            '<input id="password" name="password" type="password" '
            'autocomplete="current-password" required>'
            '<button type="submit">Sign in</button></form>'
            '<p class="muted">Accounts are created by the instance owner.</p>'
        )
        self._respond(status, body=_page("Sign in · Metis", body), cookies=cookies)

    def _render_dashboard(self) -> None:
        session = self._session()
        if session is None:
            self._redirect("/login")
            return
        user, csrf = session
        body = (
            '<div class="row"><h1>Metis console</h1>'
            '<form method="post" action="/logout">'
            f'<input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}">'
            '<button class="link" type="submit">Sign out</button></form></div>'
            f'<p class="sub">Signed in as {html.escape(user.email)} · {html.escape(user.role)}</p>'
            '<section class="card"><h2>Gateway online</h2>'
            f"<p>Schema v{SCHEMA_VERSION}. The engagement and run surfaces are the next milestone; "
            "this build proves the account gate and the storage layer.</p></section>"
        )
        self._respond(HTTPStatus.OK, body=_page("Dashboard · Metis", body, wide=True))

    def _api_me(self) -> None:
        session = self._session()
        if session is None:
            self._respond_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthenticated"})
            return
        user, csrf = session
        self._respond_json(
            HTTPStatus.OK,
            {
                "id": user.id,
                "email": user.email,
                "display_name": user.display_name,
                "role": user.role,
                "csrf": csrf,
            },
        )

    # -- auth actions ----------------------------------------------------

    def _handle_login(self) -> None:
        form = self._read_form()
        email = form.get("email", "").strip()
        password = form.get("password", "")
        cookie_csrf = self._cookie(_CSRF_COOKIE)
        form_csrf = form.get("csrf", "")
        if not cookie_csrf or not form_csrf or not tokens_equal(cookie_csrf, form_csrf):
            self._render_login("Your sign-in form expired. Try again.", status=HTTPStatus.FORBIDDEN)
            return

        ip = self.client_address[0]
        key = f"{email.lower()}|{ip}"
        try:
            self.server.throttle.ensure_allowed(key)
        except ThrottledError as exc:
            self._render_login(str(exc), status=HTTPStatus.TOO_MANY_REQUESTS)
            return

        try:
            with self._database() as connection:
                user = authenticate(connection, email=email, password=password)
        except AuthError:
            self.server.throttle.record_failure(key)
            with self._database() as connection:
                audit(
                    connection,
                    action="auth.login",
                    outcome="denied",
                    actor_email=email,
                    ip=ip,
                )
            self._render_login("Email or password is incorrect.", status=HTTPStatus.UNAUTHORIZED)
            return

        self.server.throttle.clear(key)
        with self._database() as connection:
            session = issue_session(
                connection,
                user,
                ip=ip,
                user_agent=self.headers.get("User-Agent"),
            )
            audit(
                connection,
                action="auth.login",
                outcome="success",
                actor=user,
                ip=ip,
            )
        self._redirect("/dashboard", cookies=[self._session_cookie(session)])

    def _handle_logout(self) -> None:
        form = self._read_form()
        session = self._session()
        if session is not None:
            user, csrf = session
            supplied = form.get("csrf", "")
            if not supplied or not tokens_equal(csrf, supplied):
                self._respond_json(HTTPStatus.FORBIDDEN, {"error": "invalid_csrf"})
                return
            token = self._cookie(_SESSION_COOKIE)
            if token:
                with self._database() as connection:
                    revoke_session(connection, token)
                    audit(
                        connection,
                        action="auth.logout",
                        outcome="success",
                        actor=user,
                        ip=self.client_address[0],
                    )
        self._redirect(
            "/login",
            cookies=[
                self._cookie_header(_SESSION_COOKIE, "", max_age=0, http_only=True),
                self._cookie_header(_CSRF_COOKIE, "", max_age=0, http_only=False),
            ],
        )

    # -- runs ------------------------------------------------------------

    def _serve_static(self, relative: str) -> bool:
        root = _STATIC_DIR
        if not root.is_dir():
            return False
        candidate = (root / relative).resolve()
        if root not in candidate.parents or not candidate.is_file():
            return False
        content_type = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
        if content_type.startswith("text/") or content_type in {
            "application/javascript",
            "application/json",
            "image/svg+xml",
        }:
            body = candidate.read_text(encoding="utf-8")
        else:
            # Fonts and images are binary; decoding them as text crashed the
            # request thread on every page load.
            body = candidate.read_bytes()
        self._respond(
            HTTPStatus.OK,
            body=body,
            content_type=content_type,
        )
        return True

    def _api_csrf(self) -> None:
        csrf = self._cookie(_CSRF_COOKIE)
        cookies: list[str] = []
        if not csrf:
            csrf = new_token(24)
            cookies.append(self._cookie_header(_CSRF_COOKIE, csrf, max_age=3600, http_only=False))
        self._respond_json(HTTPStatus.OK, {"csrf": csrf}, cookies=cookies)

    def _api_runs(self) -> None:
        """Every scan is visible to every signed-in user; roles gate actions."""
        session = self._session()
        if session is None:
            self._respond_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthenticated"})
            return
        self._respond_json(HTTPStatus.OK, {"runs": self.server.runs.summaries()})

    # -- engagements -----------------------------------------------------

    def _api_engagements(self) -> None:
        session = self._session()
        if session is None:
            self._respond_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthenticated"})
            return
        with self._database() as connection:
            records = [record.as_dict() for record in list_engagements(connection)]
            links = run_engagements(connection)
            visible = visible_engagements(connection, user_id=session[0].id, role=session[0].role)
        if visible is not None:
            records = [record for record in records if str(record["id"]) in visible]
        counts: dict[str, int] = {}
        for engagement_id in links.values():
            counts[engagement_id] = counts.get(engagement_id, 0) + 1
        with self._database() as connection:
            member_map = {
                record.id: members(connection, record.id) for record in list_engagements(connection)
            }
        for record in records:
            record["run_count"] = counts.get(str(record["id"]), 0)
            record["members"] = member_map.get(str(record["id"]), [])
        self._respond_json(HTTPStatus.OK, {"engagements": records})

    def _api_create_engagement(self) -> None:
        session = self._authorize("engagement:write")
        if session is None:
            return
        if not self._csrf_ok(session[1]):
            self._respond_json(HTTPStatus.FORBIDDEN, {"error": "invalid_csrf"})
            return
        body = self._read_json()
        try:
            with self._database() as connection:
                engagement = create_engagement(
                    connection,
                    name=body.get("name"),
                    client=body.get("client", ""),
                    scope=body.get("scope", ""),
                    created_by=session[0].id,
                )
        except EngagementError as exc:
            self._respond_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        record = engagement.as_dict()
        record["run_count"] = 0
        self._respond_json(HTTPStatus.CREATED, record)

    def _api_engagement_path(self, path: str) -> None:
        """GET /api/engagements/{id} or /api/engagements/{id}/findings."""
        if self._session() is None:
            self._respond_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthenticated"})
            return
        parts = [part for part in path.split("/") if part]
        engagement_id = parts[2] if len(parts) >= 3 else ""
        try:
            with self._database() as connection:
                engagement = get_engagement(connection, engagement_id)
                session = self._session()
                assert session is not None  # checked above
                if not can_see(
                    connection,
                    user_id=session[0].id,
                    role=session[0].role,
                    engagement_id=engagement.id,
                ):
                    # Same answer as a missing engagement: existence is not a leak.
                    self._respond_json(HTTPStatus.NOT_FOUND, {"error": "engagement not found"})
                    return
                run_ids = engagement_runs(connection, engagement.id)
                member_ids = members(connection, engagement.id)
        except EngagementError as exc:
            self._respond_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            return
        if len(parts) == 4 and parts[3] == "findings":
            self._respond_json(HTTPStatus.OK, self._findings(run_ids))
            return
        if len(parts) == 4 and parts[3] == "members":
            self._respond_json(
                HTTPStatus.OK, {"engagement_id": engagement.id, "members": member_ids}
            )
            return
        if len(parts) != 3:
            self._respond_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return
        record = engagement.as_dict()
        record["members"] = member_ids
        self._respond_json(HTTPStatus.OK, record)

    # -- accounts and audit ----------------------------------------------

    def _api_users(self) -> None:
        if self._authorize("user:read") is None:
            return
        with self._database() as connection:
            accounts = [
                {
                    "id": account.id,
                    "email": account.email,
                    "display_name": account.display_name,
                    "role": account.role,
                    "is_active": account.is_active,
                    "created_at": account.created_at,
                    "last_login_at": account.last_login_at,
                }
                for account in list_accounts(connection)
            ]
        self._respond_json(HTTPStatus.OK, {"users": accounts})

    def _api_create_user(self) -> None:
        session = self._authorize("user:write")
        if session is None:
            return
        if not self._csrf_ok(session[1]):
            self._respond_json(HTTPStatus.FORBIDDEN, {"error": "invalid_csrf"})
            return
        body = self._read_json()
        try:
            with self._database() as connection:
                account, password = add_account(
                    connection,
                    email=body.get("email"),
                    role=body.get("role"),
                    display_name=body.get("display_name", ""),
                )
                audit(
                    connection,
                    action="user.create",
                    outcome="ok",
                    actor=session[0],
                    object_type="user",
                    object_id=account.id,
                    detail=f"role={account.role}",
                )
        except AccountError as exc:
            self._respond_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        self._respond_json(
            HTTPStatus.CREATED,
            {
                "id": account.id,
                "email": account.email,
                "role": account.role,
                "password": password,
            },
        )

    def _api_user_action(self, path: str) -> None:
        session = self._authorize("user:write")
        if session is None:
            return
        if not self._csrf_ok(session[1]):
            self._respond_json(HTTPStatus.FORBIDDEN, {"error": "invalid_csrf"})
            return
        parts = [part for part in path.split("/") if part]
        if len(parts) != 4:
            self._respond_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return
        user_id, action = parts[2], parts[3]
        body = self._read_json()
        try:
            if action == "update":
                with self._database() as connection:
                    account = update_account(
                        connection,
                        user_id,
                        role=body.get("role"),
                        is_active=body.get("is_active"),
                        display_name=body.get("display_name"),
                    )
                    audit(
                        connection,
                        action="user.update",
                        outcome="ok",
                        actor=session[0],
                        object_type="user",
                        object_id=account.id,
                        detail=f"role={account.role} active={account.is_active}",
                    )
                self._respond_json(
                    HTTPStatus.OK,
                    {"id": account.id, "role": account.role, "is_active": account.is_active},
                )
                return
            if action == "password":
                with self._database() as connection:
                    password = reset_password(connection, user_id)
                    audit(
                        connection,
                        action="user.password_reset",
                        outcome="ok",
                        actor=session[0],
                        object_type="user",
                        object_id=user_id,
                    )
                self._respond_json(HTTPStatus.OK, {"password": password})
                return
        except AccountError as exc:
            message = str(exc)
            status = HTTPStatus.NOT_FOUND if "not found" in message else HTTPStatus.BAD_REQUEST
            self._respond_json(status, {"error": message})
            return
        self._respond_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def _api_audit(self) -> None:
        if self._authorize("audit:read") is None:
            return
        query = parse_qs(urlsplit(self.path).query)
        try:
            limit = int((query.get("limit") or ["100"])[0])
        except ValueError:
            limit = 100
        with self._database() as connection:
            entries = recent_audit(connection, limit=limit)
        self._respond_json(HTTPStatus.OK, {"entries": entries})

    def _api_get_settings(self) -> None:
        if self._authorize("audit:read") is None:
            return
        with self._database() as connection:
            retention = get_retention_days(connection)
        self._respond_json(HTTPStatus.OK, {"retention_days": retention})

    def _api_set_settings(self) -> None:
        session = self._authorize("data:delete")
        if session is None:
            return
        if not self._csrf_ok(session[1]):
            self._respond_json(HTTPStatus.FORBIDDEN, {"error": "invalid_csrf"})
            return
        body = self._read_json()
        if "retention_days" not in body:
            self._respond_json(HTTPStatus.BAD_REQUEST, {"error": "retention_days is required"})
            return
        try:
            with self._database() as connection:
                retention = set_retention_days(connection, body.get("retention_days"))
                audit(
                    connection,
                    action="settings.retention",
                    outcome="ok",
                    actor=session[0],
                    object_type="settings",
                    detail=f"retention_days={retention}",
                )
        except SettingsError as exc:
            self._respond_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        self._respond_json(HTTPStatus.OK, {"retention_days": retention})

    def _api_purge(self) -> None:
        """Delete finished runs past the retention window."""
        session = self._authorize("data:delete")
        if session is None:
            return
        if not self._csrf_ok(session[1]):
            self._respond_json(HTTPStatus.FORBIDDEN, {"error": "invalid_csrf"})
            return
        body = self._read_json()
        with self._database() as connection:
            days = body.get("days")
            if days is None:
                days = get_retention_days(connection)
            else:
                try:
                    days = int(days)
                except (TypeError, ValueError):
                    self._respond_json(HTTPStatus.BAD_REQUEST, {"error": "days must be a number"})
                    return
            links = run_engagements(connection)
        if not days:
            self._respond_json(HTTPStatus.OK, {"removed": [], "message": "retention is disabled"})
            return
        cutoff = time.time() - int(days) * 86400
        removed = self.server.runs.purge_finished_before(cutoff)
        with self._database() as connection:
            for run_id in removed:
                connection.execute("DELETE FROM run_links WHERE run_id = ?", (run_id,))
            connection.commit()
            audit(
                connection,
                action="maintenance.purge",
                outcome="ok",
                actor=session[0],
                object_type="run",
                detail=f"removed={len(removed)} days={days} linked={len(links)}",
            )
        self._respond_json(HTTPStatus.OK, {"removed": removed, "days": days})

    # -- environment lock ------------------------------------------------

    _ENV_NAMES: tuple[str, ...] = (
        "METIS_LLM",
        "LLM_API_KEY",
        "LLM_API_BASE",
        "METIS_PROXY_ENABLED",
        "METIS_PROXY_SERVER",
        "METIS_MAIL_USER_A_EMAIL",
        "METIS_MAIL_USER_A_PASSWORD",
        "METIS_MAIL_USER_A_HOST",
        "METIS_MAIL_USER_B_EMAIL",
        "METIS_MAIL_USER_B_PASSWORD",
        "METIS_MAIL_USER_B_HOST",
        "METIS_MAIL_USER_C_EMAIL",
        "METIS_MAIL_USER_C_PASSWORD",
        "METIS_MAIL_USER_C_HOST",
    )

    def _api_env(self) -> None:
        """What a new scan inherits, and from where.

        Profiles win over the gateway environment because they are what the run
        actually receives; the panel exists so that precedence is visible
        instead of guessed.
        """
        if self._session() is None:
            self._respond_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthenticated"})
            return
        from_profile: dict[str, str] = {}
        try:
            with self._database() as connection:
                from_profile = resolve_env(connection, self.server.data_dir)
        except (ProfileError, ValueError):
            from_profile = {}
        gateway = os.environ
        entries = []
        for name in self._ENV_NAMES:
            if name in from_profile:
                source = "profile"
            elif gateway.get(name):
                source = "gateway"
            else:
                source = "unset"
            secret = "KEY" in name or "PASSWORD" in name
            value = from_profile.get(name) or gateway.get(name) or ""
            entries.append(
                {
                    "name": name,
                    "source": source,
                    "secret": secret,
                    "preview": (f"••••{value[-4:]}" if secret and len(value) > 4 else value)
                    if secret
                    else value,
                }
            )
        self._respond_json(HTTPStatus.OK, {"entries": entries})

    # -- profiles --------------------------------------------------------

    def _api_profiles(self) -> None:
        if self._session() is None:
            self._respond_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthenticated"})
            return
        with self._database() as connection:
            records = [
                public(profile) for profile in list_profiles(connection, self.server.data_dir)
            ]
        self._respond_json(HTTPStatus.OK, {"profiles": records, "kinds": list(KINDS)})

    def _api_create_profile(self) -> None:
        session = self._authorize("profile:write")
        if session is None:
            return
        if not self._csrf_ok(session[1]):
            self._respond_json(HTTPStatus.FORBIDDEN, {"error": "invalid_csrf"})
            return
        body = self._read_json()
        try:
            with self._database() as connection:
                profile = create_profile(
                    connection,
                    self.server.data_dir,
                    kind=body.get("kind"),
                    name=body.get("name"),
                    fields=body.get("fields", {}),
                    created_by=session[0].id,
                    is_default=bool(body.get("is_default", False)),
                )
        except ProfileError as exc:
            self._respond_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        self._respond_json(HTTPStatus.CREATED, public(profile))

    def _api_profile_action(self, path: str) -> None:  # noqa: PLR0911 - one branch per verb
        session = self._authorize("profile:write")
        if session is None:
            return
        if not self._csrf_ok(session[1]):
            self._respond_json(HTTPStatus.FORBIDDEN, {"error": "invalid_csrf"})
            return
        parts = [part for part in path.split("/") if part]
        if len(parts) != 4:
            self._respond_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return
        profile_id, action = parts[2], parts[3]
        body = self._read_json()
        try:
            if action == "update":
                with self._database() as connection:
                    profile = update_profile(
                        connection,
                        self.server.data_dir,
                        profile_id,
                        name=body.get("name"),
                        fields=body.get("fields"),
                        is_default=body.get("is_default"),
                    )
                self._respond_json(HTTPStatus.OK, public(profile))
                return
            if action == "delete":
                with self._database() as connection:
                    delete_profile(connection, self.server.data_dir, profile_id)
                self._respond_json(HTTPStatus.OK, {"deleted": profile_id})
                return
            if action == "test":
                with self._database() as connection:
                    profile = get_profile(connection, self.server.data_dir, profile_id)
                result = probe_profile(profile.kind, profile.fields)
                self._respond_json(HTTPStatus.OK, {"ok": result.ok, "detail": result.detail})
                return
        except ProfileError as exc:
            message = str(exc)
            status = HTTPStatus.NOT_FOUND if "not found" in message else HTTPStatus.BAD_REQUEST
            self._respond_json(status, {"error": message})
            return
        self._respond_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def _api_all_findings(self) -> None:
        """Findings across every scan, or scoped by the legacy grouping parameter."""
        session = self._session()
        if session is None:
            self._respond_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthenticated"})
            return
        query = parse_qs(urlsplit(self.path).query)
        wanted = (query.get("engagement_id") or [""])[0]
        if wanted:
            with self._database() as connection:
                try:
                    run_ids = engagement_runs(connection, wanted)
                except EngagementError as exc:
                    self._respond_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
        else:
            run_ids = [str(run["id"]) for run in self.server.runs.summaries()]
        self._respond_json(HTTPStatus.OK, self._findings(run_ids))

    def _findings(self, run_ids: list[str]) -> dict[str, object]:
        """Normalise findings across runs; the raw records carry too much to ship."""
        findings: list[dict[str, object]] = []
        per_run: list[dict[str, object]] = []
        counts = dict.fromkeys(_SEVERITY_ORDER, 0)
        for run_id in run_ids:
            try:
                run = self.server.runs.get(run_id)
                records = self.server.runs.findings(run_id)
            except RunError:
                continue
            per_run.append(
                {
                    "id": run.id,
                    "target": run.target,
                    "status": run.status,
                    "count": len(records),
                }
            )
            for record in records:
                severity = str(record.get("severity") or "info").lower().strip()
                if severity not in counts:
                    severity = "info"
                counts[severity] += 1
                findings.append(
                    {
                        "id": str(record.get("id") or ""),
                        "title": str(record.get("title") or "Untitled finding"),
                        "severity": severity,
                        "endpoint": str(record.get("endpoint") or ""),
                        "agent_id": record.get("agent_id"),
                        "run_id": run.id,
                        "run_target": run.target,
                    }
                )
        order = {level: index for index, level in enumerate(_SEVERITY_ORDER)}
        findings.sort(key=lambda item: order.get(str(item["severity"]), len(order)))
        return {"findings": findings, "counts": counts, "runs": per_run}

    def _api_engagement_action(self, path: str) -> None:  # noqa: PLR0911 - one branch per verb
        session = self._authorize("engagement:write")
        if session is None:
            return
        if not self._csrf_ok(session[1]):
            self._respond_json(HTTPStatus.FORBIDDEN, {"error": "invalid_csrf"})
            return
        parts = [part for part in path.split("/") if part]
        if len(parts) != 4:
            self._respond_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return
        engagement_id, action = parts[2], parts[3]
        body = self._read_json()
        try:
            if action == "update":
                with self._database() as connection:
                    engagement = update_engagement(
                        connection,
                        engagement_id,
                        name=body.get("name"),
                        client=body.get("client"),
                        scope=body.get("scope"),
                        status=body.get("status"),
                    )
                self._respond_json(HTTPStatus.OK, engagement.as_dict())
                return
            if action == "delete":
                with self._database() as connection:
                    delete_engagement(connection, engagement_id)
                self._respond_json(HTTPStatus.OK, {"deleted": engagement_id})
                return
            if action in {"add_member", "remove_member"}:
                # Running scans does not imply granting access to an engagement.
                if not can(session[0], "member:write"):
                    self._respond_json(
                        HTTPStatus.FORBIDDEN,
                        {"error": f"{session[0].role} may not member:write"},
                    )
                    return
                user_id = str(body.get("user_id") or "")
                if not user_id:
                    self._respond_json(HTTPStatus.BAD_REQUEST, {"error": "user_id is required"})
                    return
                with self._database() as connection:
                    if action == "add_member":
                        add_member(connection, engagement_id, user_id)
                    else:
                        remove_member(connection, engagement_id, user_id)
                    current = members(connection, engagement_id)
                    audit(
                        connection,
                        action=f"engagement.{action}",
                        outcome="ok",
                        actor=session[0],
                        object_type="engagement",
                        object_id=engagement_id,
                        detail=f"user={user_id}",
                    )
                self._respond_json(HTTPStatus.OK, {"members": current})
                return
        except EngagementError as exc:
            message = str(exc)
            status = HTTPStatus.NOT_FOUND if "not found" in message else HTTPStatus.BAD_REQUEST
            self._respond_json(status, {"error": message})
            return
        self._respond_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def _api_run_path(self, path: str) -> None:
        if self._session() is None:
            self._respond_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthenticated"})
            return
        parts = [part for part in path.split("/") if part]
        if len(parts) < 3:
            self._respond_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return
        run_id = parts[2]
        try:
            if len(parts) == 3:
                self._respond_json(HTTPStatus.OK, self.server.runs.snapshot(run_id))
            elif len(parts) == 4 and parts[3] == "stream":
                self._stream_run(run_id)
            elif len(parts) == 4 and parts[3] == "events":
                self._api_run_events(run_id)
            elif len(parts) == 4 and parts[3] == "export":
                self._export_run(run_id)
            elif len(parts) == 4 and parts[3] == "browser":
                self._api_browser(run_id)
            else:
                self._respond_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
        except RunError as exc:
            self._respond_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})

    def _api_run_events(self, run_id: str) -> None:
        """Older transcript events, for reading a deep run backwards.

        The stream only seeds the last 200 changes; the page asks for the window
        before its oldest loaded event until ``before`` comes back as 0.
        """
        query = parse_qs(urlsplit(self.path).query)
        try:
            before = max(0, int(query.get("before", ["0"])[0]))
            limit = int(query.get("limit", ["200"])[0])
        except ValueError:
            self._respond_json(HTTPStatus.BAD_REQUEST, {"error": "bad_cursor"})
            return
        agent = (query.get("agent") or [None])[0]
        try:
            payload = self.server.runs.event_history(
                run_id,
                # before <= 0 means "start from the newest event": a reader seeds
                # a contiguous tail by sequence, then walks it backwards.
                before if before > 0 else (1 << 62),
                limit=max(1, min(limit, 500)),
                agent=agent,
            )
        except RunError as exc:
            self._respond_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            return
        self._respond_json(HTTPStatus.OK, payload)

    def _within_rate(self) -> bool:
        """Meter one mutation; answers 429 itself when the account is over.

        An unauthenticated request is left to the handler, which answers 401:
        metering it here would spend the budget of a session that does not exist.
        """
        session = self._session()
        if session is None:
            return True
        allowed, retry_after = self.server.rate.hit(session[0].id)
        if allowed:
            return True
        self._respond_json(
            HTTPStatus.TOO_MANY_REQUESTS,
            {"error": "too many changes; slow down", "retry_after": retry_after},
            headers={"Retry-After": str(int(retry_after) or 1)},
        )
        return False

    def _authorize(self, permission: str) -> tuple[User, str] | None:
        """Session plus permission, responding 401/403 itself on failure."""
        session = self._session()
        if session is None:
            self._respond_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthenticated"})
            return None
        if not can(session[0], permission):
            self._respond_json(
                HTTPStatus.FORBIDDEN,
                {"error": f"{session[0].role} may not {permission}"},
            )
            return None
        return session

    def _proxy_browser(self, path: str) -> None:  # noqa: PLR0912, PLR0915 - one linear pipe
        """Forward /b/<ticket>/... to the sandbox desktop, bytes and all.

        A raw TCP pipe, because noVNC upgrades to a websocket and any HTTP-level
        rewriting would break it. The ticket is the credential: it is bound to a
        run and a user and expires, so a leaked URL stops working.
        """
        parts = path.split("/", 3)
        token = parts[2] if len(parts) > 2 else ""
        rest = f"/{parts[3]}" if len(parts) > 3 and parts[3] else "/"
        ticket = self.server.tickets.redeem(token)
        if ticket is None:
            self._respond_json(HTTPStatus.NOT_FOUND, {"error": "browser session expired"})
            return
        target = ticket.target
        try:
            upstream = socket.create_connection((target.host, target.port), timeout=10.0)
        except OSError as exc:
            self._respond_json(HTTPStatus.BAD_GATEWAY, {"error": f"desktop unreachable: {exc}"})
            return

        request_lines = [f"{self.command} {rest} {self.request_version}"]
        upgrade = bool(self.headers.get("Upgrade"))
        if not upgrade:
            # Only one request travels on this upstream connection: the prefix
            # rewrite below applies to the request line, and a keep-alive pipe
            # would forward every later request unrewritten — the browser then
            # asks for /b/<token>/app/ui.js and the desktop answers 404.
            request_lines.append("Connection: close")
        for key, value in self.headers.items():
            lowered = key.lower()
            if lowered in {"host", "cookie", "connection", "upgrade", "origin"}:
                continue
            request_lines.append(f"{key}: {value}")
        request_lines.append(f"Host: {target.authority}")
        # Upgrade requests must survive verbatim or noVNC never connects.
        if upgrade:
            for header in ("Upgrade", "Connection", "Origin"):
                upgrade_value = self.headers.get(header)
                if upgrade_value:
                    request_lines.append(f"{header}: {upgrade_value}")
        payload = ("\r\n".join(request_lines) + "\r\n\r\n").encode("latin-1")
        body = self._read_body()
        try:
            upstream.sendall(payload + body)
        except OSError:
            upstream.close()
            self._respond_json(HTTPStatus.BAD_GATEWAY, {"error": "desktop closed the connection"})
            return

        if not upgrade:
            self._stream_browser_response(upstream)
            return

        client = self.connection
        self.close_connection = True
        sockets = [client, upstream]
        deadline = time.monotonic() + 3600.0
        try:
            while time.monotonic() < deadline:
                readable, _, errored = select.select(sockets, [], sockets, 30.0)
                if errored:
                    break
                if not readable:
                    continue
                for source in readable:
                    other = upstream if source is client else client
                    chunk = source.recv(65536)
                    if not chunk:
                        return
                    other.sendall(chunk)
        except OSError:
            return
        finally:
            with contextlib.suppress(OSError):
                upstream.close()

    def _stream_browser_response(  # noqa: PLR0912 - one linear relay
        self, upstream: socket.socket
    ) -> None:
        """Relay exactly one desktop response, then hang up.

        A browser opens one connection per origin and pipelines every asset
        over it. Piping the raw socket kept the upstream connection alive, so
        request two onward arrived with the ``/b/<token>/`` prefix still
        attached and the desktop answered 404 — the page loaded, lost its CSS,
        then failed. Closing after each response makes the browser reconnect,
        which is also the only way the prefix rewrite can be applied per
        request.
        """
        self.close_connection = True
        try:
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = upstream.recv(65536)
                if not chunk:
                    return
                head += chunk
                if len(head) > 65536:
                    return
            header_blob, _, remainder = head.partition(b"\r\n\r\n")
            lines = header_blob.split(b"\r\n")
            status_line = lines[0]
            headers: list[tuple[str, str]] = []
            for line in lines[1:]:
                name, _, value = line.decode("latin-1").partition(":")
                if name.strip():
                    headers.append((name.strip(), value.strip()))
            stripped = [
                (name, value)
                for name, value in headers
                if name.lower() not in {"connection", "keep-alive", "transfer-encoding"}
            ]
            declared = next(
                (value for name, value in headers if name.lower() == "content-length"), None
            )
            self.wfile.write(status_line + b"\r\n")
            for name, value in stripped:
                self.wfile.write(f"{name}: {value}\r\n".encode("latin-1"))
            # Without this the client believes the socket is reusable, queues
            # its next asset on it, and sees a dropped connection instead of a
            # fresh request — so the page still never finishes loading.
            self.wfile.write(b"Connection: close\r\n")
            self.wfile.write(b"\r\n")

            if declared is not None and declared.isdigit():
                wanted = int(declared)
                if remainder:
                    self.wfile.write(remainder[:wanted])
                    wanted -= len(remainder[:wanted])
                while wanted > 0:
                    chunk = upstream.recv(min(65536, wanted))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    wanted -= len(chunk)
            else:
                # Chunked or close-delimited: relay as-is until the peer ends.
                if remainder:
                    self.wfile.write(remainder)
                while True:
                    chunk = upstream.recv(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
            self.wfile.flush()
        except OSError:
            return
        finally:
            with contextlib.suppress(OSError):
                upstream.close()

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return b""
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def _api_browser(self, run_id: str) -> None:
        """Issue a ticket for the run's desktop, if it has one."""
        session = self._session()
        if session is None:
            self._respond_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthenticated"})
            return
        try:
            snapshot = self.server.runs.snapshot(run_id)
        except RunError as exc:
            self._respond_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            return
        state = snapshot.get("state") or {}
        target = target_from_state(state if isinstance(state, dict) else {})
        if target is None:
            self._respond_json(
                HTTPStatus.CONFLICT,
                {"error": "this run has no browser desktop yet", "url": None},
            )
            return
        ticket = self.server.tickets.issue(run_id=run_id, user_id=session[0].id, target=target)
        base = self.server.browser_base_domain
        if base:
            # One subdomain per ticket: two desktops, two tabs, no cookie clash.
            url = f"https://{ticket.token}.b.{base}{subdomain_path(ticket)}"
        else:
            url = browser_path(ticket)
        self._respond_json(HTTPStatus.OK, {"url": url, "mode": "subdomain" if base else "path"})

    def _export_run(self, run_id: str) -> None:
        """Stream the run directory as a zip; artifacts belong to the operator."""
        if self._authorize("data:export") is None:
            return
        try:
            run = self.server.runs.get(run_id)
        except RunError as exc:
            self._respond_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            return
        buffer = io.BytesIO()
        with ZipFile(buffer, "w", ZIP_DEFLATED) as archive:
            for path in sorted(run.workdir.rglob("*")):
                if not path.is_file():
                    continue
                # Transport files are not evidence and must not ship.
                if path.name in {".worker-ready.json", ".worker-token"}:
                    continue
                archive.write(path, path.relative_to(run.workdir).as_posix())
        payload = buffer.getvalue()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/zip")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Content-Disposition", f'attachment; filename="metis-run-{run.id}.zip"')
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(payload)

    def _api_create_run(self) -> None:  # noqa: PLR0911 - each branch is a distinct 4xx
        session = self._authorize("run:write")
        if session is None:
            return
        if not self._csrf_ok(session[1]):
            self._respond_json(HTTPStatus.FORBIDDEN, {"error": "invalid_csrf"})
            return
        body = self._read_json()
        targets = _target_list(body)
        if not targets:
            self._respond_json(HTTPStatus.BAD_REQUEST, {"error": "at least one target is required"})
            return
        notes = body.get("instruction", "")
        if not isinstance(notes, str):
            self._respond_json(HTTPStatus.BAD_REQUEST, {"error": "instruction must be text"})
            return
        out_of_scope = body.get("out_of_scope") or []
        if not isinstance(out_of_scope, list) or not all(
            isinstance(item, str) for item in out_of_scope
        ):
            self._respond_json(HTTPStatus.BAD_REQUEST, {"error": "out_of_scope must be a list"})
            return
        duration = body.get("duration")
        if duration is not None and (
            not isinstance(duration, str) or not _DURATION.match(duration.strip())
        ):
            self._respond_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "duration must look like 30m, 2h or 1h30m"},
            )
            return
        instruction = _compose_instruction(
            targets, [item.strip() for item in out_of_scope if item.strip()], duration, notes
        )
        mode = body.get("mode", "deep")
        if mode not in _SCAN_MODES:
            self._respond_json(HTTPStatus.BAD_REQUEST, {"error": "unknown scan mode"})
            return
        budget = _optional_budget(body.get("budget"))
        if isinstance(budget, _InvalidBudget):
            self._respond_json(HTTPStatus.BAD_REQUEST, {"error": "budget must be positive"})
            return
        try:
            run = self.server.runs.create(
                target=targets[0] if len(targets) == 1 else f"{targets[0]} +{len(targets) - 1}",
                targets=targets,
                duration=str(duration).strip() if isinstance(duration, str) else None,
                instruction=instruction,
                mode=str(mode),
                budget=budget,
                extra_env=self._run_env(body),
                console_origin=self._console_origin(),
                created_by=session[0].id,
            )
        except CapacityError as exc:
            self._respond_json(HTTPStatus.CONFLICT, {"error": str(exc)})
            return
        except ValueError as exc:
            self._respond_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        engagement_id = body.get("engagement_id")
        if isinstance(engagement_id, str) and engagement_id:
            try:
                with self._database() as connection:
                    link_run(connection, run.id, engagement_id)
            except EngagementError as exc:
                self._respond_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
        self._respond_json(HTTPStatus.ACCEPTED, self.server.runs.summary(run.id))

    def _run_env(self, body: dict[str, object]) -> dict[str, str]:
        """Env for one worker, from the stored profiles.

        A missing profile is not an error — the worker then inherits the
        gateway's environment, which is what a local install expects.
        """
        overrides = {
            str(key): str(value)
            for key, value in body.items()
            if key.endswith("_profile_id") and isinstance(value, str) and value
        }
        try:
            with self._database() as connection:
                return resolve_env(connection, self.server.data_dir, overrides)
        except (ProfileError, ValueError):
            return {}

    def _console_origin(self) -> str | None:
        """The origin the operator is browsing this console from, if knowable.

        Passed to the worker as ``METIS_CONSOLE_ORIGIN`` so the system prompt
        and the browser-gateway tool hand off a desktop URL that works for the
        operator's browser instead of a server-side loopback address.
        """
        host = (self.headers.get("Host") or "").strip()
        if not host:
            return None
        proto = (self.headers.get("X-Forwarded-Proto") or "http").split(",")[0].strip()
        return f"{proto}://{host}"

    def _api_run_action(self, path: str) -> None:
        session = self._authorize("run:write")
        if session is None:
            return
        if not self._csrf_ok(session[1]):
            self._respond_json(HTTPStatus.FORBIDDEN, {"error": "invalid_csrf"})
            return
        parts = [part for part in path.split("/") if part]
        if len(parts) != 4:
            self._respond_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return
        run_id, action = parts[2], parts[3]
        try:
            if action == "command":
                body = self._read_json()
                message_type = body.get("type")
                if message_type not in _ALLOWED_COMMANDS:
                    self._respond_json(HTTPStatus.BAD_REQUEST, {"error": "unsupported command"})
                    return
                payload = body.get("payload", {})
                if not isinstance(payload, dict):
                    self._respond_json(HTTPStatus.BAD_REQUEST, {"error": "invalid payload"})
                    return
                result = self.server.runs.command(run_id, str(message_type), payload)
                self._respond_json(HTTPStatus.OK, {"ok": True, "result": result})
            elif action == "stop":
                self.server.runs.stop(run_id)
                self._respond_json(HTTPStatus.OK, {"ok": True})
            elif action == "delete":
                if self._authorize("data:delete") is None:
                    return
                self.server.runs.remove(run_id)
                with self._database() as connection:
                    connection.execute("DELETE FROM run_links WHERE run_id = ?", (run_id,))
                    audit(
                        connection,
                        action="run.delete",
                        outcome="ok",
                        actor=session[0],
                        object_type="run",
                        object_id=run_id,
                    )
                self._respond_json(HTTPStatus.OK, {"deleted": run_id})
            else:
                self._respond_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
        except RunError as exc:
            self._respond_json(HTTPStatus.CONFLICT, {"error": str(exc)})

    def _stream_run(self, run_id: str) -> None:
        try:
            snapshot = self.server.runs.snapshot(run_id)
        except RunError as exc:
            self._respond_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("Connection", "close")
        for name, value in _SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        self.close_connection = True
        cursor = max(0, int(snapshot.get("cursor", 0)) - 200)
        run = self.server.runs.get(run_id)
        try:
            while True:
                run.changed.clear()
                payload = self.server.runs.snapshot(run_id)
                self._sse("state", payload)
                client = run.client
                if client is not None:
                    events, cursor = client.event_page(cursor)
                    if events:
                        self._sse(
                            "events",
                            {"events": events, "cursor": cursor, "total": client.event_total()},
                        )
                # A stopped or failed run whose worker is still attached is
                # parked, not finished: a message wakes the agent and the scan
                # continues, so the stream has to stay open to show it. Only a
                # run that cannot be resumed gets an "end".
                if payload.get("status") in _TERMINAL_RUN_STATES and not payload.get("resumable"):
                    self._sse("end", {"status": payload.get("status")})
                    return
                if not run.changed.wait(timeout=15.0):
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def _sse(self, event: str, data: dict[str, Any]) -> None:
        body = json.dumps(data, separators=(",", ":"), default=str)
        self.wfile.write(f"event: {event}\ndata: {body}\n\n".encode())
        self.wfile.flush()

    def _csrf_ok(self, session_csrf: str) -> bool:
        supplied = self.headers.get("X-CSRF-Token")
        return isinstance(supplied, str) and bool(supplied) and tokens_equal(supplied, session_csrf)

    def _read_json(self) -> dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return {}
        if length <= 0 or length > _MAX_FORM_BYTES:
            return {}
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}
        return parsed if isinstance(parsed, dict) else {}

    # -- plumbing --------------------------------------------------------

    def _session(self) -> tuple[User, str] | None:
        token = self._cookie(_SESSION_COOKIE)
        if not token:
            return None
        with self._database() as connection:
            return resolve_session(connection, token)

    @contextmanager
    def _database(self) -> Iterator[sqlite3.Connection]:
        connection = connect(self.server.db_path)
        try:
            yield connection
            connection.commit()
        finally:
            connection.close()

    def _read_form(self) -> dict[str, str]:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return {}
        if length <= 0 or length > _MAX_FORM_BYTES:
            return {}
        raw = self.rfile.read(length)
        try:
            parsed = parse_qs(raw.decode("utf-8"), keep_blank_values=True)
        except UnicodeDecodeError:
            return {}
        return {key: values[0] for key, values in parsed.items() if values}

    def _cookie(self, name: str) -> str | None:
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        jar = SimpleCookie()
        try:
            jar.load(raw)
        except CookieError:
            return None
        morsel = jar.get(name)
        return None if morsel is None else morsel.value

    def _cookie_header(
        self,
        name: str,
        value: str,
        *,
        max_age: int,
        http_only: bool,
    ) -> str:
        jar = SimpleCookie()
        jar[name] = value
        morsel = jar[name]
        morsel["path"] = "/"
        morsel["samesite"] = "Lax"
        morsel["max-age"] = str(max_age)
        if http_only:
            morsel["httponly"] = True
        if self.server.secure_cookie:
            morsel["secure"] = True
        return morsel.OutputString()

    def _session_cookie(self, session: Session) -> str:
        return self._cookie_header(
            _SESSION_COOKIE, session.token, max_age=_SESSION_COOKIE_MAX_AGE, http_only=True
        )

    def _respond(
        self,
        status: HTTPStatus,
        *,
        body: str | bytes = "",
        content_type: str = "text/html; charset=utf-8",
        cookies: Sequence[str] = (),
        location: str | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        payload = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        if location is not None:
            self.send_header("Location", location)
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        for cookie in cookies:
            self.send_header("Set-Cookie", cookie)
        for name, value in _SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def _redirect(self, location: str, *, cookies: Sequence[str] = ()) -> None:
        self._respond(HTTPStatus.SEE_OTHER, cookies=cookies, location=location)

    def _respond_json(
        self,
        status: HTTPStatus,
        payload: dict[str, object],
        *,
        cookies: Sequence[str] = (),
        headers: Mapping[str, str] | None = None,
    ) -> None:
        self._respond(
            status,
            body=json.dumps(payload, separators=(",", ":")),
            content_type="application/json; charset=utf-8",
            cookies=cookies,
            extra_headers=headers,
        )

    def log_message(self, fmt: str, *args: object) -> None:
        logger.debug("console %s - %s", self.client_address[0], fmt % args)


def serve(
    *,
    db_path: Path,
    host: str = "127.0.0.1",
    port: int = 8787,
    secure_cookie: bool = False,
    runs: RunManager | None = None,
    browser_base_domain: str | None = None,
) -> ConsoleServer:
    """Bind the console server. The caller owns ``serve_forever`` and shutdown."""
    open_database(db_path).close()
    manager = runs if runs is not None else RunManager(data_dir=db_path.parent)
    return ConsoleServer(
        (host, port),
        _Handler,
        db_path=db_path,
        secure_cookie=secure_cookie,
        runs=manager,
        browser_base_domain=browser_base_domain,
    )


__all__ = ["ConsoleServer", "serve"]
