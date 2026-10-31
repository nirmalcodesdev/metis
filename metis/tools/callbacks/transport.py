"""Transport abstraction for Metis Out-of-Band (OOB) callbacks.

Provides a unified interface across:
1. 'local': Embedded asyncio HTTP server bound to 0.0.0.0/127.0.0.1 and host.docker.internal
   for private network / Docker / localhost targets, custom XML DTD hosting, and HTTP redirects.
2. 'interactsh': Zero-infrastructure public or self-hosted collaborator using the ProjectDiscovery
   Interactsh protocol for remote bug-bounty targets, supporting public HTTP and DNS interactions.
"""

from __future__ import annotations

import abc
import ipaddress
import logging
import socket
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from metis.config import Settings, load_settings


if TYPE_CHECKING:
    from metis.tools.callbacks.interactsh import InteractshClient


logger = logging.getLogger(__name__)


def is_private_ip(ip_str: str) -> bool:
    """Return True if an IP address string is loopback, private, link-local, or reserved."""
    try:
        ip = ipaddress.ip_address(ip_str)
        return bool(
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
        )
    except ValueError:
        return False


def _is_local_hostname(hostname: str) -> bool:
    if not hostname:
        return True
    if hostname in {
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "::1",
        "host.docker.internal",
    }:
        return True
    if hostname.endswith((".localhost", ".local", ".internal")):
        return True
    if is_private_ip(hostname):
        return True
    try:
        resolved_ip = socket.gethostbyname(hostname)
        return bool(is_private_ip(resolved_ip))
    except Exception:  # noqa: BLE001
        return "." not in hostname


def is_local_or_private_target(target: Any) -> bool:
    """Detect whether a target represents a local lab, localhost, or private-network asset."""
    if not target or (isinstance(target, dict) and target.get("type") == "local_code"):
        return True
    if isinstance(target, list):
        return all(is_local_or_private_target(t) for t in target)
    if isinstance(target, dict):
        url_or_orig = (
            target.get("original")
            or (target.get("details") or {}).get("url")
            or target.get("url")
            or ""
        )
        return is_local_or_private_target(url_or_orig)
    if isinstance(target, str):
        target_str = target.strip()
        if not target_str or target_str.startswith((".", "/", "\\")) or ":\\" in target_str:
            return True
        parsed = urlsplit(
            target_str if "://" in target_str else f"http://{target_str}"
        )
        return _is_local_hostname((parsed.hostname or "").strip().lower())
    return True


class CallbackTransport(abc.ABC):
    """Abstract interface for OOB callback transports."""

    @abc.abstractmethod
    async def configure(
        self,
        path: str = "/oob",
        response_body: str = "OK",
        status_code: int = 200,
        content_type: str = "text/plain",
        redirect_location: str | None = None,
        correlation_token: str | None = None,
    ) -> dict[str, Any]:
        """Configure and register a callback endpoint."""

    @abc.abstractmethod
    def poll_hits(self) -> list[dict[str, Any]]:
        """Poll for new interactions on demand."""

    @abc.abstractmethod
    def export_state(self) -> dict[str, Any]:
        """Export transport state for disk persistence."""

    @abc.abstractmethod
    def hydrate_state(self, state: dict[str, Any]) -> None:
        """Hydrate transport state from disk."""

    @abc.abstractmethod
    async def close(self) -> None:
        """Close listener or deregister session."""


class LocalCallbackTransport(CallbackTransport):
    """Local embedded HTTP listener transport."""

    def __init__(self, register_fn: Any, close_fn: Any) -> None:
        self._register_fn = register_fn
        self._close_fn = close_fn

    async def configure(
        self,
        path: str = "/oob",
        response_body: str = "OK",
        status_code: int = 200,
        content_type: str = "text/plain",
        redirect_location: str | None = None,
        correlation_token: str | None = None,
    ) -> dict[str, Any]:
        res: dict[str, Any] = dict(
            await self._register_fn(
                path=path,
                response_body=response_body,
                status_code=status_code,
                content_type=content_type,
                redirect_location=redirect_location,
                correlation_token=correlation_token,
            )
        )
        res["transport"] = "local"
        return res

    def poll_hits(self) -> list[dict[str, Any]]:
        return []

    def export_state(self) -> dict[str, Any]:
        return {}

    def hydrate_state(self, state: dict[str, Any]) -> None:
        pass

    async def close(self) -> None:
        if self._close_fn is not None:
            await self._close_fn()


class InteractshCallbackTransport(CallbackTransport):
    """Interactsh protocol collaborator transport."""

    def __init__(self, client: InteractshClient) -> None:
        self.client = client

    async def configure(
        self,
        path: str = "/oob",
        response_body: str = "OK",
        status_code: int = 200,
        content_type: str = "text/plain",
        redirect_location: str | None = None,
        correlation_token: str | None = None,
    ) -> dict[str, Any]:
        return self.client.generate_endpoint(
            path=path,
            correlation_token=correlation_token,
            response_body=response_body,
            status_code=status_code,
            content_type=content_type,
            redirect_location=redirect_location,
        )

    def poll_hits(self) -> list[dict[str, Any]]:
        return self.client.poll(timeout=3.0)

    def export_state(self) -> dict[str, Any]:
        return self.client.export_state()

    def hydrate_state(self, state: dict[str, Any]) -> None:
        self.client.hydrate_state(state)

    async def close(self) -> None:
        self.client.close()


def resolve_transport_name(
    requested: str | None = None,
    targets: list[dict[str, Any]] | None = None,
    settings: Settings | None = None,
) -> str:
    """Resolve whether 'local' or 'interactsh' transport should be active.

    Precedence:
    1. Explicit caller request (e.g. transport='local' or transport='interactsh')
    2. METIS_CALLBACK_TRANSPORT environment setting (if not 'auto')
    3. 'auto' mode evaluation against target scope (local if loopback/private,
       interactsh if remote).
    """
    if requested and requested.strip() in {"local", "interactsh"}:
        return requested.strip()

    cfg = settings or load_settings()
    configured_mode = cfg.callback.transport.strip().lower()

    if configured_mode in {"local", "interactsh"}:
        return configured_mode

    # 'auto' mode: inspect target scope
    if targets and not is_local_or_private_target(targets):
        return "interactsh"

    return "local"
