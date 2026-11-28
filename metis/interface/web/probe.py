"""Liveness probes for credential profiles.

Each probe talks to the real service with the stored credentials: an LLM
gateway's ``/models`` endpoint, a TCP connection to the proxy, an IMAP login.
Nothing here reports success it did not observe — a console that says "looks
fine" without checking is worse than no button.
"""

from __future__ import annotations

import imaplib
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any


DEFAULT_LLM_BASE = "https://api.openai.com/v1"
DEFAULT_IMAP_HOST = "imap.gmail.com"
DEFAULT_IMAP_PORT = 993


@dataclass(frozen=True, slots=True)
class ProbeResult:
    ok: bool
    detail: str


def _probe_llm(fields: dict[str, Any], timeout: float) -> ProbeResult:
    base = str(fields.get("api_base") or DEFAULT_LLM_BASE).rstrip("/")
    url = f"{base}/models"
    host = urllib.parse.urlsplit(base).hostname or base
    request = urllib.request.Request(  # noqa: S310 - scheme checked below
        url,
        headers={
            "Authorization": f"Bearer {fields.get('api_key', '')}",
            "Accept": "application/json",
        },
    )
    if urllib.parse.urlsplit(url).scheme not in {"http", "https"}:
        return ProbeResult(ok=False, detail=f"{base} is not an http(s) URL")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            return ProbeResult(ok=True, detail=f"{host} answered {response.status} for /models")
    except urllib.error.HTTPError as exc:
        if exc.code in {401, 403}:
            return ProbeResult(ok=False, detail=f"{host} rejected the key (HTTP {exc.code})")
        return ProbeResult(ok=False, detail=f"{host} answered HTTP {exc.code} for /models")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        return ProbeResult(ok=False, detail=f"cannot reach {host}: {reason}")


def _probe_proxy(fields: dict[str, Any], timeout: float) -> ProbeResult:
    raw = str(fields.get("server") or "")
    parsed = urllib.parse.urlsplit(raw if "://" in raw else f"http://{raw}")
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if not host:
        return ProbeResult(ok=False, detail="proxy server has no host")
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return ProbeResult(ok=True, detail=f"TCP connection to {host}:{port} accepted")
    except OSError as exc:
        return ProbeResult(ok=False, detail=f"cannot reach {host}:{port} ({exc})")


def _probe_mailbox(fields: dict[str, Any], timeout: float) -> ProbeResult:
    host = str(fields.get("host") or DEFAULT_IMAP_HOST)
    try:
        port = int(str(fields.get("port") or DEFAULT_IMAP_PORT))
    except ValueError:
        return ProbeResult(ok=False, detail="IMAP port must be a number")
    email = str(fields.get("email") or "")
    password = str(fields.get("password") or "")
    try:
        with imaplib.IMAP4_SSL(
            host, port, ssl_context=ssl.create_default_context(), timeout=timeout
        ) as imap:
            imap.login(email, password)
            return ProbeResult(ok=True, detail=f"{host}:{port} accepted the login")
    except imaplib.IMAP4.error:
        return ProbeResult(ok=False, detail=f"{host}:{port} rejected the credentials")
    except (OSError, ssl.SSLError) as exc:
        return ProbeResult(ok=False, detail=f"cannot reach {host}:{port} ({exc})")


def probe_profile(kind: str, fields: dict[str, Any], *, timeout: float = 8.0) -> ProbeResult:
    """Probe one profile. Unknown kinds fail rather than pretend to pass."""
    if kind == "llm":
        return _probe_llm(fields, timeout)
    if kind == "proxy":
        return _probe_proxy(fields, timeout)
    if kind == "mailbox":
        return _probe_mailbox(fields, timeout)
    return ProbeResult(ok=False, detail=f"no probe for {kind}")


__all__ = ["ProbeResult", "probe_profile"]
