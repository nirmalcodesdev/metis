"""Scan worker: runs one scan and serves protocol v3 to the console gateway.

The worker is a normal Metis process with the TUI replaced by a loopback socket.
It owns the scan, the coordinator, and the run directory; the gateway only
observes and forwards commands, so a gateway restart never kills a scan.
"""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import os
import socket
from pathlib import Path
from typing import TYPE_CHECKING

from metis.interface.tui.backend.server import TuiBackendServer
from metis.interface.tui.runtime import GoTuiRuntime


if TYPE_CHECKING:
    import argparse

TOKEN_ENV = "METIS_WEB_WORKER_TOKEN"  # noqa: S105 - env var name, not a secret
READY_ENV = "METIS_WORKER_READY_FILE"
_ACCEPT_TIMEOUT = 30.0


class WebWorkerRuntime(GoTuiRuntime):
    """One scan, one socket, one client at a time (reattach allowed)."""

    def __init__(self, args: argparse.Namespace) -> None:
        super().__init__(args)
        self._token = os.environ.get(TOKEN_ENV, "").strip()
        self._ready_file = os.environ.get(READY_ENV, "").strip()
        if not self._token:
            raise RuntimeError(f"{TOKEN_ENV} is not set")

    def _listener(self) -> socket.socket:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(_ACCEPT_TIMEOUT)
        return listener

    def _announce(self, listener: socket.socket) -> None:
        if not self._ready_file:
            raise RuntimeError(f"{READY_ENV} is not set")
        port = int(listener.getsockname()[1])
        payload = json.dumps({"port": port, "pid": os.getpid()})
        ready_path = Path(self._ready_file)
        ready_path.parent.mkdir(parents=True, exist_ok=True)
        ready_path.write_text(payload, encoding="utf-8")

    async def run(self) -> None:
        if not self.controller.setup_mode:
            self.init_run_state()
        listener = self._listener()
        self._announce(listener)
        self.start_scan()
        sync_task = asyncio.create_task(self.sync_state())
        try:
            while True:
                try:
                    connection = await asyncio.to_thread(
                        _accept_authenticated, listener, self._token
                    )
                except TimeoutError:
                    if self.scan_task is not None and self.scan_task.done():
                        break
                    continue
                server = TuiBackendServer(self.controller)
                self.server = server
                await server.start(connection)
                await server.wait_closed()
                await server.close()
                if self.scan_task is not None and self.scan_task.done():
                    break
        finally:
            sync_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await sync_task
            listener.close()
            await self.quit()
        if self.scan_error is not None:
            raise self.scan_error


def _recv_exactly(connection: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = connection.recv(remaining)
        if not chunk:
            raise ConnectionError("worker peer closed during authentication")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _accept_authenticated(listener: socket.socket, token: str) -> socket.socket:
    """Accept loopback connections until one presents the worker token."""
    while True:
        connection, address = listener.accept()
        if address[0] not in {"127.0.0.1", "::1"}:
            connection.close()
            continue
        try:
            supplied = _recv_exactly(connection, len(token)).decode("ascii")
        except (OSError, UnicodeDecodeError):
            connection.close()
            continue
        if not hmac.compare_digest(supplied, token):
            connection.close()
            continue
        return connection


async def run_web_worker(args: argparse.Namespace) -> None:
    runtime = WebWorkerRuntime(args)
    await runtime.run()


__all__ = ["READY_ENV", "TOKEN_ENV", "WebWorkerRuntime", "run_web_worker"]
