"""Core dynamic proxy management engine supporting Webshare.io and custom proxies."""

from __future__ import annotations

import json
import logging
import secrets
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse, urlunparse

import httpx

from metis.config import load_settings
from metis.tools.proxy import caido_api


logger = logging.getLogger(__name__)

_DEFAULT_IP_CHECK_SERVICES = [
    "https://api.ipify.org?format=json",
    "https://httpbin.org/ip",
    "https://ifconfig.me/all.json",
]


class ProxyManager:
    """Manages active proxy state, dynamic IP rotation, and health verification."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        settings = load_settings().proxy
        self.enabled = bool(settings.enabled)
        self.provider = str(settings.provider or "webshare").lower()
        self.server = str(settings.server or "http://p.webshare.io:80")
        self.username = str(settings.username or "")
        self.password = str(settings.password or "")
        self.api_key = str(settings.api_key or "")
        self.residential = bool(settings.residential)
        self.current_session_nonce: str = secrets.token_hex(4)
        self.current_egress_ip: str | None = None
        self.last_rotated_at: float = time.time()
        self.caido_base_url: str | None = None
        self._workspace_config_path = Path("/workspace/.metis/proxy.json")

    def get_effective_proxy_url(self, with_auth: bool = True) -> str | None:
        """Return the fully formatted proxy URL including authentication and session nonce."""
        with self._lock:
            if not self.enabled:
                return None

            base_server = self.server
            if self.provider == "webshare" and self.residential and "residential.webshare.io" not in base_server:
                base_server = "http://residential.webshare.io:80"

            parsed = urlparse(base_server)
            scheme = parsed.scheme or "http"
            host = parsed.hostname or "p.webshare.io"
            port = parsed.port or (443 if scheme == "https" else 80)

            if not with_auth or not self.username:
                return f"{scheme}://{host}:{port}"

            eff_username = self.username
            if self.provider == "webshare":
                # Webshare authentication rules:
                # - Residential proxy (residential.webshare.io) supports sticky sessions (-session-<nonce>) or -rotate.
                # - Datacenter backbone (p.webshare.io) ONLY accepts -rotate for rotating pools.
                #   Passing -session-<nonce> to p.webshare.io results in HTTP 407 Proxy Authentication Required!
                clean_user = eff_username.split("-session-")[0].removesuffix("-rotate")
                if self.residential:
                    if self.current_session_nonce:
                        eff_username = f"{clean_user}-session-{self.current_session_nonce}"
                    else:
                        eff_username = f"{clean_user}-rotate"
                else:
                    eff_username = f"{clean_user}-rotate"

            encoded_user = quote(eff_username, safe="")
            encoded_pass = quote(self.password, safe="") if self.password else ""
            auth_part = f"{encoded_user}:{encoded_pass}@" if encoded_pass else f"{encoded_user}@"
            return f"{scheme}://{auth_part}{host}:{port}"

    def get_safe_proxy_url(self) -> str | None:
        """Return proxy URL with password redacted for display and logging."""
        raw = self.get_effective_proxy_url(with_auth=True)
        if not raw:
            return None
        parsed = urlparse(raw)
        if parsed.password:
            safe_netloc = f"{parsed.username}:***@{parsed.hostname}:{parsed.port}"
            return urlunparse(parsed._replace(netloc=safe_netloc))
        return raw

    def enable(self, test: bool = False) -> dict[str, Any]:
        """Activate proxy routing."""
        with self._lock:
            self.enabled = True
        self._sync_workspace_state()
        if test:
            test_res = self.test_connection()
            if test_res.get("success") and test_res.get("egress_ip"):
                with self._lock:
                    self.current_egress_ip = test_res.get("egress_ip")
            elif not test_res.get("success"):
                logger.warning(
                    "Proxy enable test failed (%s). Triggering circuit breaker to decouple Caido.",
                    test_res.get("error"),
                )
                with self._lock:
                    self.enabled = False
                self._sync_workspace_state()
                status = self.get_status()
                status["success"] = False
                status["error"] = test_res.get("error", "Proxy connection test failed")
                status["circuit_breaker_tripped"] = True
                return status
        status = self.get_status()
        status["success"] = True
        return status

    def disable(self) -> dict[str, Any]:
        """Deactivate proxy routing."""
        with self._lock:
            self.enabled = False
            self.current_egress_ip = None
        self._sync_workspace_state()
        status = self.get_status()
        status["success"] = True
        return status

    def rotate(self, session_nonce: str | None = None) -> dict[str, Any]:
        """Rotate to a fresh egress IP address by renewing the session nonce."""
        old_ip = self.current_egress_ip
        with self._lock:
            self.current_session_nonce = session_nonce.strip() if session_nonce else secrets.token_hex(4)
            self.last_rotated_at = time.time()
            self.enabled = True

        self._sync_workspace_state()
        test_res = self.test_connection()
        if not test_res.get("success"):
            failed_proxy = self.get_safe_proxy_url()
            # Circuit breaker: if rotation failed (e.g. Webshare trial expired, 402/407, or unreachable upstream),
            # decouple Caido and workspace state from the broken upstream proxy immediately so Caido does not choke or hang.
            logger.warning(
                "Proxy rotation test failed (%s). Triggering circuit breaker to decouple Caido from dead upstream.",
                test_res.get("error"),
            )
            with self._lock:
                self.enabled = False
            self._sync_workspace_state()

            return {
                "success": False,
                "action": "rotate",
                "provider": self.provider,
                "error": test_res.get("error", "Proxy connection test failed"),
                "previous_ip": old_ip,
                "new_ip": None,
                "session_nonce": self.current_session_nonce,
                "proxy": failed_proxy,
                "latency_ms": test_res.get("latency_ms"),
                "circuit_breaker_tripped": True,
            }

        new_ip = test_res.get("egress_ip") or "unknown"
        with self._lock:
            self.current_egress_ip = new_ip

        return {
            "success": True,
            "action": "rotate",
            "provider": self.provider,
            "previous_ip": old_ip or "uninitialized",
            "new_ip": new_ip,
            "session_nonce": self.current_session_nonce,
            "proxy": self.get_safe_proxy_url(),
            "latency_ms": test_res.get("latency_ms"),
        }

    def get_status(self) -> dict[str, Any]:
        """Retrieve current proxy operational status."""
        with self._lock:
            return {
                "enabled": self.enabled,
                "provider": self.provider,
                "server": self.server,
                "residential": self.residential,
                "session_nonce": self.current_session_nonce,
                "current_egress_ip": self.current_egress_ip,
                "last_rotated_at": self.last_rotated_at,
                "proxy": self.get_safe_proxy_url() if self.enabled else None,
            }

    def test_connection(self) -> dict[str, Any]:
        """Test egress connectivity and retrieve current public IP."""
        proxy_url = self.get_effective_proxy_url(with_auth=True) if self.enabled else None
        start_time = time.time()
        last_error: Exception | None = None

        for svc in _DEFAULT_IP_CHECK_SERVICES:
            try:
                with httpx.Client(proxy=proxy_url, timeout=10.0, follow_redirects=True) as client:
                    resp = client.get(svc)
                    if resp.status_code == 200:
                        elapsed = int((time.time() - start_time) * 1000)
                        try:
                            data = resp.json()
                            ip = data.get("ip") or data.get("origin")
                        except Exception:  # noqa: BLE001
                            ip = resp.text.strip()

                        if ip:
                            # httpbin returns multiple IPs separated by comma if proxies chain
                            clean_ip = ip.split(",")[0].strip()
                            with self._lock:
                                self.current_egress_ip = clean_ip
                            return {
                                "success": True,
                                "egress_ip": clean_ip,
                                "latency_ms": elapsed,
                                "proxy_active": bool(proxy_url),
                                "service": svc,
                            }
            except Exception as exc:  # noqa: BLE001
                last_error = exc
                logger.debug("IP test failed against %s: %s", svc, exc)
                continue

        elapsed = int((time.time() - start_time) * 1000)
        err_msg = "Failed to connect to IP check services"
        if last_error:
            if "407" in str(last_error):
                if self.provider == "webshare":
                    err_msg = (
                        f"Proxy authentication failed (HTTP 407 Proxy Authentication Required): {last_error}. "
                        "Note: On Webshare, datacenter proxies (p.webshare.io) only accept '-rotate' and reject "
                        "'-session-<nonce>', while residential proxies (residential.webshare.io) require a valid "
                        "Residential subscription."
                    )
                else:
                    err_msg = f"Proxy authentication failed (HTTP 407 Proxy Authentication Required): {last_error}"
            else:
                err_msg = f"Failed to connect to IP check services: {last_error}"

        return {
            "success": False,
            "error": err_msg,
            "latency_ms": elapsed,
            "proxy_active": bool(proxy_url),
        }

    def _sync_workspace_state(self) -> None:
        """Persist active proxy state for sandbox scripts and child processes, and sync with Caido."""
        eff_url = self.get_effective_proxy_url(with_auth=True)
        try:
            state = self.get_status()
            state["effective_proxy_url"] = eff_url
            self._workspace_config_path.parent.mkdir(parents=True, exist_ok=True)
            self._workspace_config_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
        except Exception as exc:  # noqa: BLE001
            logger.debug("Could not write /workspace/.metis/proxy.json: %s", exc)

        try:
            caido_api.sync_caido_upstream_proxy(
                effective_proxy_url=eff_url,
                enabled=self.enabled,
                caido_base_url=self.caido_base_url,
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("Could not sync Caido upstream proxy: %s", exc)


# Singleton ProxyManager instance
_GLOBAL_PROXY_MANAGER: ProxyManager | None = None
_GLOBAL_LOCK = threading.RLock()


def get_proxy_manager() -> ProxyManager:
    """Retrieve or initialize the global ProxyManager singleton."""
    global _GLOBAL_PROXY_MANAGER  # noqa: PLW0603
    if _GLOBAL_PROXY_MANAGER is None:
        with _GLOBAL_LOCK:
            if _GLOBAL_PROXY_MANAGER is None:
                _GLOBAL_PROXY_MANAGER = ProxyManager()
    return _GLOBAL_PROXY_MANAGER


def reset_proxy_manager() -> None:
    """Reset the global ProxyManager singleton (for tests)."""
    global _GLOBAL_PROXY_MANAGER  # noqa: PLW0603
    with _GLOBAL_LOCK:
        _GLOBAL_PROXY_MANAGER = None
