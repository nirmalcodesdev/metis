"""Authenticated browser handoff for the sandbox's noVNC desktop.

A sandbox publishes noVNC on a loopback port with no authentication of its
own. Rather than exposing that port, the gateway issues a short-lived ticket
for one run and proxies the traffic itself, so the only URL a browser ever
sees is one this process serves.
"""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit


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
    """Tickets are opaque, bound to a run and a user, and expire."""

    ttl: float = DEFAULT_TTL
    _tickets: dict[str, Ticket] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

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
        return ticket

    def redeem(self, token: str) -> Ticket | None:
        with self._lock:
            self._purge_locked()
            return self._tickets.get(token)

    def revoke_run(self, run_id: str) -> None:
        with self._lock:
            for token in [key for key, value in self._tickets.items() if value.run_id == run_id]:
                self._tickets.pop(token, None)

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
    """URL the console shows; the ticket is the whole credential."""
    return (
        f"/b/{ticket.token}/vnc.html?autoconnect=true&resize=scale&path=b/{ticket.token}/websockify"
    )


__all__ = [
    "DEFAULT_TTL",
    "BrowserError",
    "Target",
    "Ticket",
    "TicketStore",
    "browser_path",
    "parse_target",
    "target_from_state",
    "token_from_host",
]
