"""Gateway-side client for the TUI protocol (v3).

The gateway speaks exactly what the Go TUI speaks: framed JSON over a loopback
socket, one connection per worker. This module owns the framing, the
handshake, command correlation, and a thread-safe cache of the last state and
collections so any number of browsers can be served from one worker stream.
"""

from __future__ import annotations

import contextlib
import json
import logging
import queue
import socket
import struct
import threading
import uuid
from dataclasses import dataclass, field
from typing import Any

from metis.interface.tui.backend.protocol import (
    MAX_COLLECTION_FRAME_BYTES,
    PROTOCOL_CAPABILITIES,
    PROTOCOL_VERSION,
)


_HEADER = struct.Struct(">I")
_COLLECTIONS = ("agents", "events", "vulnerabilities")
_COMMAND_TIMEOUT = 30.0


class ProtocolError(RuntimeError):
    """The worker stream ended, or spoke something that is not protocol v3."""


class CommandError(RuntimeError):
    """A worker command returned ``ok: false``."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class RunSnapshot:
    """Immutable view of everything the gateway knows about one run."""

    revision: int
    state: dict[str, Any]
    agents: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    vulnerabilities: list[dict[str, Any]] = field(default_factory=list)
    #: The cursor to page from: it counts changes, because a stream must replay
    #: events that were updated, not only events that were appended.
    event_cursor: int = 0


class ProtocolClient:
    """One authenticated connection to a scan worker."""

    def __init__(
        self,
        connection: socket.socket,
        *,
        on_change: threading.Event | None = None,
    ) -> None:
        self._connection = connection
        self._on_change = on_change
        self._write_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._pending: dict[str, queue.Queue[dict[str, Any]]] = {}
        self._state: dict[str, Any] = {}
        self._revision = 0
        self._items: dict[str, dict[str, dict[str, Any]]] = {name: {} for name in _COLLECTIONS}
        self._bootstrap: dict[str, list[dict[str, Any]]] = {name: [] for name in _COLLECTIONS}
        self._deltas: dict[str, list[dict[str, Any]]] = {name: [] for name in _COLLECTIONS}
        self._event_seq: dict[str, int] = {}
        # Events mutate (a tool row goes running -> completed, a message streams).
        # The insertion sequence alone would never resend them, so a second
        # counter tracks the last change and drives the browser's paging.
        self._event_changed: dict[str, int] = {}
        self._change_cursor = 0
        self._event_cursor = 0
        self._reader: threading.Thread | None = None
        self._closed = threading.Event()

    # -- lifecycle -------------------------------------------------------

    def start(self) -> None:
        """Negotiate v3 and start the reader thread."""
        hello = self._read_message()
        if hello.get("version") != PROTOCOL_VERSION or hello.get("type") != "hello":
            raise ProtocolError("worker did not open with a v3 hello")
        payload = hello.get("payload")
        capabilities = payload.get("capabilities") if isinstance(payload, dict) else None
        if capabilities != list(PROTOCOL_CAPABILITIES):
            raise ProtocolError("worker advertised unexpected capabilities")
        self._send(
            {
                "version": PROTOCOL_VERSION,
                "type": "ready",
                "payload": {"capabilities": list(PROTOCOL_CAPABILITIES)},
            }
        )
        self._reader = threading.Thread(target=self._read_loop, name="worker-reader", daemon=True)
        self._reader.start()

    def close(self) -> None:
        self._closed.set()
        with self._write_lock, contextlib.suppress(OSError):
            self._connection.shutdown(socket.SHUT_RDWR)
            self._connection.close()

    @property
    def closed(self) -> bool:
        return self._closed.is_set()

    # -- commands --------------------------------------------------------

    def command(
        self,
        message_type: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout: float = _COMMAND_TIMEOUT,
    ) -> dict[str, Any]:
        """Send one command and wait for its correlated result."""
        request_id = str(uuid.uuid4())
        result_queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=1)
        with self._state_lock:
            self._pending[request_id] = result_queue
        try:
            self._send(
                {
                    "version": PROTOCOL_VERSION,
                    "type": message_type,
                    "payload": payload or {},
                    "request_id": request_id,
                }
            )
            try:
                result = result_queue.get(timeout=timeout)
            except queue.Empty as exc:
                raise ProtocolError(f"worker did not answer {message_type!r} in time") from exc
        finally:
            with self._state_lock:
                self._pending.pop(request_id, None)
        response = result.get("payload")
        if not isinstance(response, dict) or not response.get("ok"):
            error = response.get("error") if isinstance(response, dict) else None
            code = (
                str(error.get("code", "command_failed"))
                if isinstance(error, dict)
                else "command_failed"
            )
            message = (
                str(error.get("message", "worker command failed"))
                if isinstance(error, dict)
                else "worker command failed"
            )
            raise CommandError(code, message)
        result_payload = response.get("result")
        return result_payload if isinstance(result_payload, dict) else {}

    # -- reading ---------------------------------------------------------

    def _read_exactly(self, size: int) -> bytes:
        chunks: list[bytes] = []
        remaining = size
        while remaining:
            chunk = self._connection.recv(remaining)
            if not chunk:
                raise EOFError("worker connection closed")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _read_message(self) -> dict[str, Any]:
        (size,) = _HEADER.unpack(self._read_exactly(_HEADER.size))
        if size == 0 or size > MAX_COLLECTION_FRAME_BYTES:
            raise ProtocolError(f"invalid worker frame size: {size}")
        raw = self._read_exactly(size)
        message = json.loads(raw.decode("utf-8"))
        if not isinstance(message, dict):
            raise ProtocolError("worker frame is not an object")
        return message

    def _read_loop(self) -> None:
        try:
            while not self._closed.is_set():
                self._handle(self._read_message())
        except (EOFError, OSError, ProtocolError, ValueError):
            pass
        except Exception:
            # A dead reader silently freezes every browser watching the run:
            # the socket stays open, the worker keeps writing into a buffer
            # nobody drains. At minimum, say so.
            logging.getLogger(__name__).exception("worker protocol reader died")
        finally:
            self._closed.set()
            self._fail_pending()

    def _handle(self, message: dict[str, Any]) -> None:
        message_type = message.get("type")
        if message_type == "state":
            self._apply_state(message.get("payload"))
        elif message_type == "collection_bootstrap":
            self._apply_bootstrap(message.get("payload"))
        elif message_type == "collection_delta":
            self._apply_delta(message.get("payload"))
        elif message_type == "command_result":
            self._resolve_command(message)
        if self._on_change is not None:
            self._on_change.set()

    def _apply_state(self, payload: object) -> None:
        if not isinstance(payload, dict):
            return
        state = payload.get("state")
        revision = payload.get("revision")
        if not isinstance(state, dict) or not isinstance(revision, int):
            return
        with self._state_lock:
            self._state = state
            self._revision = revision

    def _apply_bootstrap(self, payload: object) -> None:
        if not isinstance(payload, dict):
            return
        name = payload.get("collection")
        items = payload.get("items")
        if name not in _COLLECTIONS or not isinstance(items, list):
            return
        buffer = self._bootstrap[name]
        buffer.extend(item for item in items if isinstance(item, dict))
        if payload.get("done") is not True:
            return
        with self._state_lock:
            self._items[name] = {
                str(item["id"]): item
                for item in buffer
                if isinstance(item, dict) and item.get("id")
            }
            if name == "events":
                self._assign_event_sequences()
        buffer.clear()

    def _apply_delta(self, payload: object) -> None:
        if not isinstance(payload, dict):
            return
        name = payload.get("collection")
        operations = payload.get("operations")
        if name not in _COLLECTIONS or not isinstance(operations, list):
            return
        buffer = self._deltas[name]
        buffer.extend(op for op in operations if isinstance(op, dict))
        if payload.get("done") is not True:
            return
        with self._state_lock:
            items = self._items[name]
            touched: list[str] = []
            for operation in buffer:
                item_id = str(operation.get("id", ""))
                if operation.get("op") == "delete":
                    items.pop(item_id, None)
                    continue
                item = operation.get("item")
                if isinstance(item, dict) and item.get("id"):
                    items[str(item["id"])] = item
                    touched.append(str(item["id"]))
            if name == "events":
                self._assign_event_sequences()
                # An upsert is a change even when the id is already known: this is
                # what lets a tool row leave "running" and a message finish
                # streaming in the browser.
                for item_id in touched:
                    self._change_cursor += 1
                    self._event_changed[item_id] = self._change_cursor
        buffer.clear()

    def _assign_event_sequences(self) -> None:
        events = self._items["events"]
        for item_id in events:
            if item_id not in self._event_seq:
                self._event_cursor += 1
                self._event_seq[item_id] = self._event_cursor
        known = set(events)
        for item_id in [key for key in self._event_seq if key not in known]:
            del self._event_seq[item_id]
            self._event_changed.pop(item_id, None)
        for item_id in events:
            if item_id not in self._event_changed:
                self._change_cursor += 1
                self._event_changed[item_id] = self._change_cursor

    def _resolve_command(self, message: dict[str, Any]) -> None:
        request_id = message.get("request_id")
        if not isinstance(request_id, str):
            return
        with self._state_lock:
            target = self._pending.get(request_id)
        if target is not None:
            target.put(message)

    def _fail_pending(self) -> None:
        with self._state_lock:
            pending = list(self._pending.values())
            self._pending.clear()
        for target in pending:
            target.put(
                {
                    "type": "command_result",
                    "payload": {
                        "ok": False,
                        "error": {"code": "connection_lost", "message": "worker connection closed"},
                    },
                }
            )

    # -- writing ---------------------------------------------------------

    def _send(self, message: dict[str, Any]) -> None:
        raw = json.dumps(message, default=str, separators=(",", ":")).encode("utf-8")
        with self._write_lock:
            try:
                self._connection.sendall(_HEADER.pack(len(raw)) + raw)
            except OSError as exc:
                raise ProtocolError("worker connection is not writable") from exc

    # -- snapshots -------------------------------------------------------

    def snapshot(self) -> RunSnapshot:
        with self._state_lock:
            events = list(self._items["events"].values())
            sequences = dict(self._event_seq)
            # Hand out the change cursor: event_page() compares against it, and
            # seeding a stream from the insertion counter silently replays a
            # stale slice of the run.
            cursor = self._change_cursor
        ordered = sorted(events, key=lambda item: sequences.get(str(item.get("id")), 0))
        return RunSnapshot(
            revision=self._revision,
            state=dict(self._state),
            agents=list(self._items["agents"].values()),
            events=ordered,
            vulnerabilities=list(self._items["vulnerabilities"].values()),
            event_cursor=cursor,
        )

    def events_after(self, cursor: int, *, limit: int = 200) -> list[dict[str, Any]]:
        """Return events first seen after ``cursor``, oldest first."""
        return self.event_page(cursor, limit=limit)[0]

    def event_page(self, cursor: int, *, limit: int = 200) -> tuple[list[dict[str, Any]], int]:
        """Return ``(events, next_cursor)`` for changes after ``cursor``.

        A page carries new events *and* events that changed since the cursor,
        because a tool row that goes ``running`` -> ``completed`` is the same id
        with a new body. Each item is annotated with its insertion sequence so
        the client can keep transcript order while merging updates by id.
        """
        with self._state_lock:
            pairs = [
                (changed, seq, item)
                for item_id, item in self._items["events"].items()
                if (changed := self._event_changed.get(item_id, 0)) > cursor
                and (seq := self._event_seq.get(item_id, 0))
            ]
        pairs.sort(key=lambda pair: pair[0])
        page = pairs[:limit]
        next_cursor = page[-1][0] if page else cursor
        return [{**item, "seq": seq, "rev": changed} for changed, seq, item in page], next_cursor

    def event_total(self) -> int:
        """How many distinct events this run has emitted so far."""
        with self._state_lock:
            return len(self._items["events"])

    def event_history(
        self, before: int, *, limit: int = 200, agent: str | None = None
    ) -> tuple[list[dict[str, Any]], int, int]:
        """Return ``(events, next_before, total)`` - the newest events older than ``before``.

        ``before`` is an insertion-*sequence* cursor: a reader passes the seq of
        its oldest loaded event and gets the window just before it, oldest
        first. The stream alone only ever seeds the last 200 changes, so without
        this a deep run is unreachable past its tail. ``agent`` narrows the
        page to one agent's transcript, so an operator can read an early
        specialist without paging through the whole run.
        """
        with self._state_lock:
            total = len(self._items["events"])
            pairs = sorted(
                (seq, item_id)
                for item_id in self._items["events"]
                if (seq := self._event_seq.get(item_id, 0))
                and seq < before
                and (
                    agent is None
                    or self._items["events"][item_id].get("agent_id") == agent
                )
            )
            page = pairs[-limit:]
            events = [
                {
                    **self._items["events"][item_id],
                    "seq": seq,
                    "rev": self._event_changed.get(item_id, 0),
                }
                for seq, item_id in page
            ]
        next_before = page[0][0] if page else 0
        return events, next_before, total


__all__ = ["CommandError", "ProtocolClient", "ProtocolError", "RunSnapshot"]
