"""Centralized target health and liveness monitoring for Metis engagements."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlparse

import httpx


class HealthState(StrEnum):
    """Observed target liveness state."""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNRESPONSIVE = "unresponsive"
    WAF_BLOCKED = "waf_blocked"


def normalize_origin(url: str) -> str:
    """Return scheme://netloc for a URL, or the stripped input if unparseable."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw)
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    return raw.rstrip("/")


@dataclass
class OriginHealth:
    """Per-origin health counters and state."""

    state: HealthState = HealthState.HEALTHY
    consecutive_failures: int = 0
    consecutive_waf_blocks: int = 0
    last_status_code: int = 0
    last_error: str | None = None
    outage_notified: bool = False


class TargetHealthMonitor:
    """Tracks target liveness across proxy, terminal, and browser tools."""

    def __init__(self, *, failure_threshold: int = 5, waf_threshold: int = 5) -> None:
        self._failure_threshold = max(1, int(failure_threshold))
        self._waf_threshold = max(1, int(waf_threshold))
        self._origins: dict[str, OriginHealth] = {}
        self._lock = asyncio.Lock()

    def get_health(self, origin: str) -> OriginHealth:
        """Return a snapshot copy of health state for ``origin``."""
        key = normalize_origin(origin) or "_default"
        cur = self._origins.get(key)
        if cur is None:
            return OriginHealth()
        return OriginHealth(
            state=cur.state,
            consecutive_failures=cur.consecutive_failures,
            consecutive_waf_blocks=cur.consecutive_waf_blocks,
            last_status_code=cur.last_status_code,
            last_error=cur.last_error,
            outage_notified=cur.outage_notified,
        )

    def is_target_responsive(self, origin: str = "") -> bool:
        """Return False if ``origin`` (or any tracked origin when empty) is UNRESPONSIVE."""
        if origin:
            return self.get_health(origin).state != HealthState.UNRESPONSIVE
        return all(h.state != HealthState.UNRESPONSIVE for h in self._origins.values())

    async def record_success(self, origin: str, status_code: int = 200) -> HealthState:
        """Record a valid HTTP response (``status_code > 0``) from ``origin``."""
        key = normalize_origin(origin) or "_default"
        async with self._lock:
            entry = self._origins.setdefault(key, OriginHealth())
            entry.last_status_code = int(status_code)
            entry.last_error = None
            if status_code in (403, 429):
                entry.consecutive_failures = 0
                entry.consecutive_waf_blocks += 1
                if entry.consecutive_waf_blocks >= self._waf_threshold:
                    entry.state = HealthState.WAF_BLOCKED
                return entry.state
            entry.consecutive_failures = 0
            entry.consecutive_waf_blocks = 0
            entry.outage_notified = False
            entry.state = HealthState.HEALTHY
            return entry.state

    async def record_failure(
        self,
        origin: str,
        *,
        status_code: int = 0,
        error: str | None = None,
    ) -> tuple[HealthState, bool]:
        """Record a failed or zero-response probe.

        Returns ``(new_state, newly_unresponsive)`` where ``newly_unresponsive``
        is True only on the transition into ``UNRESPONSIVE`` (once per outage).
        """
        key = normalize_origin(origin) or "_default"
        async with self._lock:
            entry = self._origins.setdefault(key, OriginHealth())
            entry.last_status_code = int(status_code)
            entry.last_error = error
            if status_code in (403, 429):
                entry.consecutive_waf_blocks += 1
                if entry.consecutive_waf_blocks >= self._waf_threshold:
                    entry.state = HealthState.WAF_BLOCKED
                return entry.state, False

            entry.consecutive_failures += 1
            if entry.consecutive_failures >= self._failure_threshold:
                entry.state = HealthState.UNRESPONSIVE
                newly = not entry.outage_notified
                entry.outage_notified = True
                return entry.state, newly

            entry.state = HealthState.DEGRADED
            return entry.state, False

    async def probe_liveness(self, origin: str, *, timeout: float = 3.0) -> bool:
        """Actively probe ``origin`` with an HTTP HEAD request (GET fallback on 405)."""
        target = normalize_origin(origin)
        if not target or not target.startswith(("http://", "https://")):
            return False
        try:
            async with httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=False,
                verify=False,  # noqa: S501
            ) as client:
                resp = await client.head(f"{target}/")
                if resp.status_code == 405:
                    resp = await client.get(f"{target}/")
                await self.record_success(target, status_code=resp.status_code)
                return resp.status_code > 0
        except Exception as exc:  # noqa: BLE001
            await self.record_failure(target, status_code=0, error=str(exc))
            return False
