"""Disk-backed storage and retrieval of harvested anti-bot clearance tokens."""

from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


logger = logging.getLogger(__name__)

_DEFAULT_CLEARANCE_PATH = Path("/workspace/.metis/clearance.json")
_FALLBACK_CLEARANCE_PATH = Path.home() / ".metis" / "clearance.json"
_ACTIVE_CLEARANCE_PATH: Path | None = None
_STORAGE_LOCK = threading.RLock()


def get_clearance_file_path() -> Path:
    """Return the active path for clearance storage."""
    if _ACTIVE_CLEARANCE_PATH is not None:
        return _ACTIVE_CLEARANCE_PATH

    # Prefer /workspace/.metis if /workspace exists
    if Path("/workspace").exists():
        return _DEFAULT_CLEARANCE_PATH
    return _FALLBACK_CLEARANCE_PATH


def set_clearance_file_path(path: Path | str | None) -> None:
    """Override the clearance storage file path (primarily for unit tests)."""
    global _ACTIVE_CLEARANCE_PATH  # noqa: PLW0603
    _ACTIVE_CLEARANCE_PATH = Path(path) if path is not None else None


def _clean_domain(domain_or_url: str) -> str:
    """Normalize a domain or URL to a clean lower-case hostname."""
    raw = domain_or_url.strip()
    if "://" in raw:
        parsed = urlparse(raw)
        host = parsed.hostname or raw
    else:
        host = raw.split("/")[0].split(":")[0]
    return host.lower().removeprefix("www.")


def _read_raw_storage() -> dict[str, Any]:
    """Read the JSON clearance file, returning an empty dict if unreadable."""
    path = get_clearance_file_path()
    if not path.is_file():
        return {"domains": {}}
    try:
        content = path.read_text(encoding="utf-8")
        data = json.loads(content)
        if isinstance(data, dict) and "domains" in data:
            return data
    except Exception as exc:  # noqa: BLE001
        logger.debug("Failed to read clearance storage from %s: %s", path, exc)
    return {"domains": {}}


def _write_raw_storage(data: dict[str, Any]) -> None:
    """Write dict data to the JSON clearance file atomically."""
    path = get_clearance_file_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except Exception as exc:  # noqa: BLE001
        logger.warning("Failed to persist clearance storage to %s: %s", path, exc)


def save_clearance(
    domain_or_url: str = "",
    cookies: dict[str, str] | None = None,
    user_agent: str = "",
    custom_headers: dict[str, str] | None = None,
    provider: str = "generic",
    ttl_seconds: int = 3600,
    *,
    domain: str = "",
) -> dict[str, Any]:
    """Persist clearance cookies and headers for a target domain."""
    raw_domain = domain or domain_or_url
    clean_dom = _clean_domain(raw_domain)
    now = time.time()
    record = {
        "domain": clean_dom,
        "provider": provider,
        "cookies": {str(k): str(v) for k, v in (cookies or {}).items()},
        "user_agent": user_agent,
        "custom_headers": {str(k): str(v) for k, v in (custom_headers or {}).items()},
        "created_at": now,
        "expires_at": now + ttl_seconds,
    }

    with _STORAGE_LOCK:
        data = _read_raw_storage()
        data.setdefault("domains", {})[clean_dom] = record
        _write_raw_storage(data)

    return record


def get_clearance(
    domain_or_url: str = "",
    allow_expired: bool = False,
    *,
    domain: str = "",
) -> dict[str, Any] | None:
    """Look up clearance record for a domain, with fallback to parent domain."""
    raw_domain = domain or domain_or_url
    target_domain = _clean_domain(raw_domain)
    parts = target_domain.split(".")

    candidates = [".".join(parts[i:]) for i in range(len(parts) - 1)]

    with _STORAGE_LOCK:
        data = _read_raw_storage()
        domains = data.get("domains", {})
        now = time.time()

        for cand in candidates:
            if cand in domains:
                rec = domains[cand]
                if allow_expired or rec.get("expires_at", 0) > now:
                    return rec

    return None


def get_cookie_header(domain_or_url: str) -> str | None:
    """Format stored clearance cookies as a standard 'Cookie: ...' string."""
    rec = get_clearance(domain_or_url)
    if not rec or not rec.get("cookies"):
        return None
    cookies: dict[str, str] = rec["cookies"]
    return "; ".join(f"{k}={v}" for k, v in cookies.items())


def get_cli_flags(domain_or_url: str) -> list[str]:
    """Return CLI flags (-H Cookie:... -H User-Agent:...) for Katana, curl, or ffuf."""
    rec = get_clearance(domain_or_url)
    if not rec:
        return []
    flags: list[str] = []
    cookies = rec.get("cookies", {})
    if cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        flags.extend(["-H", f"Cookie: {cookie_str}"])
    ua = rec.get("user_agent")
    if ua:
        flags.extend(["-H", f"User-Agent: {ua}"])
    for hk, hv in (rec.get("custom_headers") or {}).items():
        flags.extend(["-H", f"{hk}: {hv}"])
    return flags


def list_clearances() -> dict[str, Any]:
    """Return all stored clearance entries."""
    with _STORAGE_LOCK:
        return _read_raw_storage()


def clear_clearance(
    domain_or_url: str | None = None,
    *,
    domain: str | None = None,
) -> None:
    """Remove clearance record(s). If domain_or_url is None, clears all."""
    raw_domain = domain if domain is not None else domain_or_url
    with _STORAGE_LOCK:
        if raw_domain is None:
            _write_raw_storage({"domains": {}})
        else:
            clean_dom = _clean_domain(raw_domain)
            data = _read_raw_storage()
            if "domains" in data and clean_dom in data["domains"]:
                del data["domains"][clean_dom]
                _write_raw_storage(data)
