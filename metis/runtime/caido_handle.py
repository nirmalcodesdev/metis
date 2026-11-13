"""Handles for the scan's shared Caido client: lazy bootstrap + reconnect.

Two layers live here:

- :class:`SharedCaidoClient` — the live client holder every host-side proxy
  call runs through. It serializes calls (the Caido GraphQL transport is not
  safe for concurrent use), detects transport death (the caido-cli sidecar
  crashed or was restarted by its in-container supervisor), rebuilds the
  client via ``reconnect_caido`` — re-selecting the SAME project so captured
  traffic and evidence ids survive — and retries idempotent (read) calls once
  on the healed client. Mutations heal the client but re-raise, so a side
  effect is never applied twice.

- :class:`CaidoBootstrapHandle` — wraps the in-flight bootstrap task so
  session bring-up can return as soon as the container is up; consumers
  resolve the :class:`SharedCaidoClient` at first use.

A failed bootstrap is surfaced (once) to every ``get()`` caller as the
original exception; proxy tools degrade to their "client unavailable" result
instead of the failure killing the scan at bring-up.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections import deque
from typing import TYPE_CHECKING

from metis.tools.proxy.caido_api import is_restartable_transport_error


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable
    from typing import Any

    from caido_sdk_client import Client

    ReconnectFn = Callable[[str | None], Awaitable[tuple[Client, str | None]]]


logger = logging.getLogger(__name__)

# How far back ``health_hint()`` looks when classifying sidecar instability:
# reconnects older than this window are considered settled history.
_RECENT_RECONNECT_WINDOW_SECONDS = 600.0


class SharedCaidoClient:
    """Serialized, reconnect-safe holder for the scan's live Caido client.

    All host-side proxy calls run through :meth:`call`, which

    * serializes on one asyncio lock — the GraphQL transport is not safe for
      concurrent use ("Transport is already connected"),
    * on a transport-shaped failure rebuilds the client via ``reconnect``
      (re-login + re-select the same project) — this is what makes the
      in-container caido-cli supervisor's restarts transparent to agents,
    * retries idempotent (read) calls once on the healed client, and
    * for mutations (``idempotent=False``) heals the client but re-raises the
      original error instead of re-applying a side effect.
    """

    def __init__(
        self,
        client: Client,
        project_id: str | None = None,
        *,
        reconnect: ReconnectFn | None = None,
    ) -> None:
        self._client = client
        self._project_id = project_id
        self._reconnect = reconnect
        self._lock = asyncio.Lock()
        self._closed = False
        self.reconnect_count = 0
        self._reconnect_times: deque[float] = deque(maxlen=20)

    @property
    def project_id(self) -> str | None:
        """ID of the currently selected Caido project (for diagnostics)."""
        return self._project_id

    def peek_client(self) -> Client:
        """Return the current live client (diagnostics only; do not call through it)."""
        return self._client

    def health_hint(self) -> dict[str, Any] | None:
        """Return a proxy-health advisory when the sidecar was recently unstable.

        ``None`` means "healthy — nothing to report", so tool payloads stay
        unchanged (and token-cheap) in the normal case. One recent reconnect
        yields ``status="degraded"`` (verify sweeps that overlapped the death);
        several within the window yield ``status="unstable"`` (throttle bulk
        load now).
        """
        if not self._reconnect_times:
            return None
        now = time.monotonic()
        window = _RECENT_RECONNECT_WINDOW_SECONDS
        recent = sum(1 for ts in self._reconnect_times if now - ts <= window)
        if recent == 0:
            return None
        if recent == 1:
            return {
                "status": "degraded",
                "reconnects_recent": 1,
                "reconnects_total": self.reconnect_count,
                "advisory": (
                    "The Caido proxy sidecar restarted recently; requests in "
                    "flight at that moment failed. Re-run any sweep that reported "
                    "connection errors, and keep bulk concurrency modest "
                    "(ffuf -t 10 -rate 50, nuclei -rl 50 -c 20) until no further "
                    "restarts occur."
                ),
            }
        return {
            "status": "unstable",
            "reconnects_recent": recent,
            "reconnects_total": self.reconnect_count,
            "advisory": (
                f"The Caido proxy sidecar restarted {recent} times in the last "
                "10 minutes — it is overloaded or unstable. Do NOT launch new "
                "bulk sweeps. Halve fuzzer concurrency (ffuf -t 5 -rate 20; "
                "nuclei -rl 15 -c 5), narrow wordlists, and re-verify recent "
                "results that may contain failed requests."
            ),
        }

    async def call[T](self, fn: Callable[[Client], Awaitable[T]], *, idempotent: bool = True) -> T:
        """Run ``fn`` against the current client, serialized under the lock.

        ``fn`` receives the raw, currently-live SDK client. On a
        transport-shaped failure the holder reconnects and — for idempotent
        calls — retries ``fn`` once against the healed client.
        """
        if self._closed:
            raise RuntimeError("SharedCaidoClient is closed")
        async with self._lock:
            try:
                return await fn(self._client)
            except Exception as exc:
                if self._reconnect is None or not is_restartable_transport_error(exc):
                    raise
                logger.warning("Caido transport failure (%s); reconnecting the shared client", exc)
                try:
                    new_client, new_project_id = await self._reconnect(self._project_id)
                except Exception as heal_exc:
                    logger.warning("Caido reconnect failed; transport remains down", exc_info=True)
                    raise RuntimeError(
                        "Caido proxy transport died and reconnect failed; the proxy "
                        "sidecar may be restarting — retry the call in a few seconds"
                    ) from heal_exc
                stale = self._client
                self._client = new_client
                self._project_id = new_project_id
                self.reconnect_count += 1
                self._reconnect_times.append(time.monotonic())
                with contextlib.suppress(Exception):
                    await stale.aclose()
                logger.info(
                    "Caido client reconnected (project=%s, reconnects=%d)",
                    new_project_id,
                    self.reconnect_count,
                )
                if not idempotent:
                    raise
                return await fn(self._client)

    async def aclose(self) -> None:
        """Mark the holder closed and close the current client best-effort."""
        async with self._lock:
            if self._closed:
                return
            self._closed = True
            client = self._client
        with contextlib.suppress(Exception):
            await client.aclose()


class CaidoBootstrapHandle:
    """Resolves to the scan's :class:`SharedCaidoClient` once bootstrap finishes.

    The Caido sidecar login + project setup costs a couple of seconds of
    guest-side polling, and nothing needs the client until the first proxy
    tool call (or the first traffic poll). The handle wraps the in-flight
    bootstrap task so session bring-up can return as soon as the container is
    up; consumers resolve the client at first use.

    A failed bootstrap is surfaced (once) to every ``get()`` caller as the
    original exception; proxy tools degrade to their "client unavailable"
    result instead of the failure killing the scan at bring-up.
    """

    def __init__(self, task: asyncio.Task[SharedCaidoClient]) -> None:
        self._task = task

    async def get(self) -> SharedCaidoClient:
        """Wait for the bootstrap and return the shared client.

        Shielded so one caller's cancellation (e.g. a tool timeout) does not
        cancel the shared bootstrap for everyone else.
        """
        return await asyncio.shield(self._task)

    def peek(self) -> SharedCaidoClient | None:
        """Return the client if the bootstrap already finished cleanly."""
        if self._task.done() and not self._task.cancelled() and self._task.exception() is None:
            return self._task.result()
        return None

    async def aclose(self) -> None:
        """Cancel an in-flight bootstrap or close the finished client."""
        if not self._task.done():
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._task
            return
        shared = self.peek()
        if shared is not None:
            with contextlib.suppress(Exception):
                await shared.aclose()
