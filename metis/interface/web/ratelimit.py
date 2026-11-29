"""Per-account limits on mutations.

A console is a single shared instance for a trusted team, so this is not a
defence against an attacker with an account — it is a guard against a script or
a stuck UI hammering the gateway and starving the worker supervision thread.
Reads are cheap and stay unmetered; writes are what cost the engine work.
"""

from __future__ import annotations

import threading
import time


#: Mutations allowed per account inside one window.
DEFAULT_LIMIT = 60
DEFAULT_WINDOW = 60.0
_MAX_KEYS = 2_048


class RateLimiter:
    """Fixed-window counter keyed by account."""

    def __init__(self, limit: int = DEFAULT_LIMIT, window: float = DEFAULT_WINDOW) -> None:
        self._limit = max(1, limit)
        self._window = max(0.001, window)
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def hit(self, key: str) -> tuple[bool, float]:
        """Record one mutation. Returns ``(allowed, retry_after_seconds)``."""
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            stamps = [stamp for stamp in self._hits.get(key, []) if stamp > cutoff]
            if len(stamps) >= self._limit:
                self._hits[key] = stamps
                oldest = stamps[0]
                return False, round(max(0.0, self._window - (now - oldest)), 1)
            stamps.append(now)
            if len(self._hits) >= _MAX_KEYS and key not in self._hits:
                self._hits.pop(next(iter(self._hits)), None)
            self._hits[key] = stamps
            return True, 0.0

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._hits.clear()
            else:
                self._hits.pop(key, None)


__all__ = ["DEFAULT_LIMIT", "DEFAULT_WINDOW", "RateLimiter"]
