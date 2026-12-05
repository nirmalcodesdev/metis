"""Authenticated browser handoff for the sandbox's noVNC desktop.

A sandbox publishes noVNC on a loopback port with no authentication of its
own. Rather than exposing that port, the gateway issues a short-lived ticket
for one run and proxies the traffic itself, so the only URL a browser ever
sees is one this process serves.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from urllib.parse import quote, urlsplit


if TYPE_CHECKING:
    from pathlib import Path


DEFAULT_TTL = 3600.0

#: Snapshot state keys a worker may use to publish its desktop URL.
_TARGET_KEYS = ("novnc_url", "browser_url", "novnc", "vnc_url")


class BrowserError(RuntimeError):
    """No desktop is available for this run."""


@dataclass(frozen=True, slots=True)
class Target:
    scheme: str
    host: str
    port: int
    base_path: str

    @property
    def authority(self) -> str:
        return f"{self.host}:{self.port}"


@dataclass(frozen=True, slots=True)
class Ticket:
    token: str
    run_id: str
    user_id: str
    target: Target
    expires_at: float


@dataclass
class TicketStore:
    """Tickets are opaque, bound to a run and a user, and expire.

    The store persists to a JSON file beside the database: a console restart
    must not strand an operator's open desktop — a gateway redeploy wiped
    every live ticket once and left the noVNC page loading assets that all
    answered ``browser session expired``.
    """

    ttl: float = DEFAULT_TTL
    store_path: Path | None = None
    _tickets: dict[str, Ticket] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        if self.store_path is not None:
            self._load_persisted()

    def _load_persisted(self) -> None:
        if self.store_path is None or not self.store_path.is_file():
            return
        try:
            raw = json.loads(self.store_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(raw, list):
            return
        for entry in raw:
            if not isinstance(entry, dict):
                continue
            target = entry.get("target") or {}
            if not isinstance(target, dict):
                continue
            try:
                ticket = Ticket(
                    token=str(entry.get("token") or ""),
                    run_id=str(entry.get("run_id") or ""),
                    user_id=str(entry.get("user_id") or ""),
                    target=Target(
                        scheme=str(target.get("scheme") or "http"),
                        host=str(target.get("host") or ""),
                        port=int(target.get("port") or 0),
                        base_path=str(target.get("base_path") or "/"),
                    ),
                    expires_at=float(entry.get("expires_at") or 0.0),
                )
            except (TypeError, ValueError):
                continue
            if not ticket.token or ticket.expires_at <= time.time():
                continue
            if not ticket.target.host or not ticket.target.port:
                continue
            self._tickets[ticket.token] = ticket

    def _persist(self) -> None:
        if self.store_path is None:
            return
        payload = [
            {
                "token": ticket.token,
                "run_id": ticket.run_id,
                "user_id": ticket.user_id,
                "target": {
                    "scheme": ticket.target.scheme,
                    "host": ticket.target.host,
                    "port": ticket.target.port,
                    "base_path": ticket.target.base_path,
                },
                "expires_at": ticket.expires_at,
            }
            for ticket in self._tickets.values()
        ]
        try:
            self.store_path.parent.mkdir(parents=True, exist_ok=True)
            self.store_path.write_text(json.dumps(payload), encoding="utf-8")
        except OSError:
            pass

    def issue(self, *, run_id: str, user_id: str, target: Target) -> Ticket:
        token = secrets.token_urlsafe(24)
        ticket = Ticket(
            token=token,
            run_id=run_id,
            user_id=user_id,
            target=target,
            expires_at=time.time() + self.ttl,
        )
        with self._lock:
            self._purge_locked()
            self._tickets[token] = ticket
            self._persist()
        return ticket

    def redeem(self, token: str) -> Ticket | None:
        with self._lock:
            self._purge_locked()
            return self._tickets.get(token)

    def revoke_run(self, run_id: str) -> None:
        with self._lock:
            for token in [key for key, value in self._tickets.items() if value.run_id == run_id]:
                self._tickets.pop(token, None)
            self._persist()

    def _purge_locked(self) -> None:
        now = time.time()
        for token in [key for key, value in self._tickets.items() if value.expires_at <= now]:
            self._tickets.pop(token, None)


def target_from_state(state: dict[str, object]) -> Target | None:
    """Read the desktop URL a worker published, if any."""
    for key in _TARGET_KEYS:
        raw = state.get(key)
        if isinstance(raw, str) and raw.strip():
            return parse_target(raw)
    return None


def parse_target(url: str) -> Target:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise BrowserError(f"unsupported desktop URL: {url}")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return Target(
        scheme=parts.scheme,
        host=parts.hostname,
        port=port,
        base_path=parts.path or "/",
    )


def token_from_host(host_header: str, base_domain: str | None) -> str | None:
    """Extract the ticket from ``<token>.b.<base>``, if that is this host.

    A per-run subdomain keeps two desktops in two tabs without cookies fighting
    over one name, and the wildcard certificate covers every future run. Only
    the domain is compared case-insensitively: the ticket is case-sensitive and
    lowercasing it here would break every lookup.
    """
    if not base_domain or not host_header:
        return None
    host = host_header.split(":", 1)[0].strip()
    suffix = f".b.{base_domain.strip().lstrip('.')}"
    if not host.lower().endswith(suffix.lower()):
        return None
    label = host[: -len(suffix)]
    if not label or "." in label or len(label) < 20:
        return None
    return label


def browser_path(ticket: Ticket) -> str:
    """URL the console shows; the ticket is the whole credential.

    The websocket path must be root-relative. noVNC resolves ``path`` against
    the page URL, and the page already lives under ``/b/<token>/``, so a
    relative ``b/<token>/websockify`` became ``/b/<token>/b/<token>/websockify``
    and the desktop's own web server answered 404 — which noVNC renders as
    "404 - Nothing matches the given URI".
    """
    socket_path = quote(f"/b/{ticket.token}/websockify", safe="")
    return f"/b/{ticket.token}/vnc.html?autoconnect=true&resize=scale&path={socket_path}"


def subdomain_path(ticket: Ticket) -> str:  # noqa: ARG001 - kept for symmetry
    """Same page, served from ``<token>.b.<base>`` where the root *is* the run."""
    return "/vnc.html?autoconnect=true&resize=scale&path=websockify"


__all__ = [
    "DEFAULT_TTL",
    "BrowserError",
    "Target",
    "Ticket",
    "TicketStore",
    "browser_path",
    "parse_target",
    "subdomain_path",
    "target_from_state",
    "token_from_host",
]
