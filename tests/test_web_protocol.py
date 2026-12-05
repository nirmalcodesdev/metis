"""The gateway's protocol-v3 client, exercised against a scripted worker."""

from __future__ import annotations

import contextlib
import json
import socket
import struct
import threading
import time
from typing import TYPE_CHECKING, Any

import pytest

from metis.interface.tui.backend.protocol import PROTOCOL_CAPABILITIES, PROTOCOL_VERSION
from metis.interface.web.protocol import CommandError, ProtocolClient, ProtocolError


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


_HEADER = struct.Struct(">I")


def _send_frame(connection: socket.socket, message: dict[str, Any]) -> None:
    raw = json.dumps(message).encode("utf-8")
    connection.sendall(_HEADER.pack(len(raw)) + raw)


def _recv_exactly(connection: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = connection.recv(remaining)
        if not chunk:
            raise EOFError
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _recv_frame(connection: socket.socket) -> dict[str, Any]:
    (size,) = _HEADER.unpack(_recv_exactly(connection, _HEADER.size))
    return json.loads(_recv_exactly(connection, size).decode("utf-8"))


def _hello() -> dict[str, Any]:
    return {
        "version": PROTOCOL_VERSION,
        "type": "hello",
        "payload": {"capabilities": list(PROTOCOL_CAPABILITIES)},
    }


def _state(revision: int, state: dict[str, Any]) -> dict[str, Any]:
    return {
        "version": PROTOCOL_VERSION,
        "type": "state",
        "payload": {"revision": revision, "state": state},
    }


def _bootstrap(
    collection: str, items: list[dict[str, Any]], *, done: bool = True
) -> dict[str, Any]:
    return {
        "version": PROTOCOL_VERSION,
        "type": "collection_bootstrap",
        "payload": {
            "collection": collection,
            "revision": 1,
            "cursor": 0,
            "next_cursor": len(items),
            "done": done,
            "items": items,
        },
    }


def _delta(collection: str, operations: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "version": PROTOCOL_VERSION,
        "type": "collection_delta",
        "payload": {
            "collection": collection,
            "base_revision": 1,
            "revision": 2,
            "cursor": 0,
            "next_cursor": len(operations),
            "done": True,
            "operations": operations,
        },
    }


@pytest.fixture
def pair() -> Iterator[tuple[socket.socket, socket.socket]]:
    left, right = socket.socketpair()
    try:
        yield left, right
    finally:
        for connection in (left, right):
            with contextlib.suppress(OSError):
                connection.close()


def _start_client(connection: socket.socket) -> ProtocolClient:
    client = ProtocolClient(connection)
    client.start()
    return client


def _wait_for(predicate: Callable[[], bool], *, timeout: float = 2.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError("condition not reached in time")


def test_handshake_state_and_collections(pair: tuple[socket.socket, socket.socket]) -> None:
    client_socket, worker_socket = pair

    def worker() -> None:
        _send_frame(worker_socket, _hello())
        ready = _recv_frame(worker_socket)
        assert ready["type"] == "ready"
        _send_frame(worker_socket, _state(1, {"scan_state": "running", "usage": {"cost": 0.1}}))
        _send_frame(worker_socket, _bootstrap("agents", [{"id": "root", "name": "Metis"}]))
        _send_frame(
            worker_socket, _bootstrap("events", [{"id": "e1", "type": "system"}], done=False)
        )
        _send_frame(worker_socket, _bootstrap("events", [{"id": "e2", "type": "tool"}], done=True))

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    client = _start_client(client_socket)
    try:
        _wait_for(lambda: client.snapshot().revision == 1)
        # Collections land in their own frames, so wait for them rather than
        # assuming they arrived with the state revision.
        _wait_for(lambda: [agent["id"] for agent in client.snapshot().agents] == ["root"])
        _wait_for(lambda: client.snapshot().event_cursor == 2)
        snapshot = client.snapshot()
        assert snapshot.state["scan_state"] == "running"
        assert [agent["id"] for agent in snapshot.agents] == ["root"]
        assert [event["id"] for event in snapshot.events] == ["e1", "e2"]
        assert snapshot.event_cursor == 2
    finally:
        client.close()


def test_delta_upserts_and_deletes(pair: tuple[socket.socket, socket.socket]) -> None:
    client_socket, worker_socket = pair

    def worker() -> None:
        _send_frame(worker_socket, _hello())
        _recv_frame(worker_socket)
        _send_frame(worker_socket, _bootstrap("vulnerabilities", [{"id": "v1", "title": "IDOR"}]))
        _send_frame(
            worker_socket,
            _delta(
                "vulnerabilities",
                [
                    {"op": "upsert", "item": {"id": "v1", "title": "IDOR (validated)"}},
                    {"op": "upsert", "item": {"id": "v2", "title": "SQLi"}},
                    {"op": "delete", "id": "missing"},
                ],
            ),
        )
        threading.Event().wait(1.0)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    client = _start_client(client_socket)
    try:
        _wait_for(lambda: len(client.snapshot().vulnerabilities) == 2)
        titles = {item["id"]: item["title"] for item in client.snapshot().vulnerabilities}
        assert titles == {"v1": "IDOR (validated)", "v2": "SQLi"}
    finally:
        client.close()


def test_command_round_trip(pair: tuple[socket.socket, socket.socket]) -> None:
    client_socket, worker_socket = pair

    def worker() -> None:
        _send_frame(worker_socket, _hello())
        _recv_frame(worker_socket)
        message = _recv_frame(worker_socket)
        _send_frame(
            worker_socket,
            {
                "version": PROTOCOL_VERSION,
                "type": "command_result",
                "request_id": message["request_id"],
                "payload": {"ok": True, "command": message["type"], "result": {"sent": True}},
            },
        )
        threading.Event().wait(1.0)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    client = _start_client(client_socket)
    try:
        result = client.command("agent.send_message", {"agent_id": "root", "message": "hi"})
        assert result == {"sent": True}
    finally:
        client.close()


def test_command_error_is_raised(pair: tuple[socket.socket, socket.socket]) -> None:
    client_socket, worker_socket = pair

    def worker() -> None:
        _send_frame(worker_socket, _hello())
        _recv_frame(worker_socket)
        message = _recv_frame(worker_socket)
        _send_frame(
            worker_socket,
            {
                "version": PROTOCOL_VERSION,
                "type": "command_result",
                "request_id": message["request_id"],
                "payload": {
                    "ok": False,
                    "command": message["type"],
                    "error": {"code": "invalid_request", "message": "bad agent id"},
                },
            },
        )
        threading.Event().wait(1.0)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    client = _start_client(client_socket)
    try:
        with pytest.raises(CommandError) as raised:
            client.command("agent.stop", {"agent_id": ""})
        assert raised.value.code == "invalid_request"
    finally:
        client.close()


def test_wrong_protocol_version_is_rejected(pair: tuple[socket.socket, socket.socket]) -> None:
    client_socket, worker_socket = pair

    def worker() -> None:
        _send_frame(worker_socket, {"version": 2, "type": "hello", "payload": {}})

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    with pytest.raises(ProtocolError):
        ProtocolClient(client_socket).start()
    client_socket.close()


def test_events_after_cursor_returns_only_newer(pair: tuple[socket.socket, socket.socket]) -> None:
    client_socket, worker_socket = pair

    def worker() -> None:
        _send_frame(worker_socket, _hello())
        _recv_frame(worker_socket)
        _send_frame(worker_socket, _bootstrap("events", [{"id": "e1"}, {"id": "e2"}]))
        threading.Event().wait(1.0)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    client = _start_client(client_socket)
    try:
        _wait_for(lambda: client.snapshot().event_cursor == 2)
        assert [event["id"] for event in client.events_after(1)] == ["e2"]
        assert client.events_after(2) == []
    finally:
        client.close()


def test_event_updates_are_republished_to_readers(
    pair: tuple[socket.socket, socket.socket],
) -> None:
    """A tool row that goes running -> completed must be visible to a reader.

    The insertion sequence alone never resends an existing id, which left every
    tool row stuck on "running" in the browser and stopped streamed messages
    from ever finishing.
    """
    client_socket, worker_socket = pair

    def worker() -> None:
        _send_frame(worker_socket, _hello())
        _recv_frame(worker_socket)
        _send_frame(
            worker_socket,
            _bootstrap(
                "events",
                [{"id": "e1", "type": "tool", "data": {"tool_name": "shell", "status": "running"}}],
            ),
        )
        threading.Event().wait(0.3)
        _send_frame(
            worker_socket,
            _delta(
                "events",
                [
                    {
                        "op": "upsert",
                        "item": {
                            "id": "e1",
                            "type": "tool",
                            "data": {"tool_name": "shell", "status": "completed"},
                        },
                    }
                ],
            ),
        )
        threading.Event().wait(1.0)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    client = _start_client(client_socket)
    try:
        _wait_for(lambda: client.snapshot().event_cursor >= 1)
        cursor = client.snapshot().event_cursor
        page, _ = client.event_page(0)
        assert [item["id"] for item in page] == ["e1"]
        assert page[0]["data"]["status"] == "running"

        # Reading past the first publish must surface the update, not nothing.
        _wait_for(
            lambda: any(
                item["data"].get("status") == "completed"
                for item in client.event_page(cursor - 1)[0]
            )
        )
        later, _ = client.event_page(cursor - 1)
        assert later[0]["data"]["status"] == "completed"
        # Insertion order is preserved for the transcript.
        assert later[0]["seq"] == 1
    finally:
        client.close()


def test_first_page_from_the_snapshot_cursor_holds_the_newest_change(
    pair: tuple[socket.socket, socket.socket],
) -> None:
    """A reader seeding from snapshot().event_cursor must not miss the head.

    The insertion counter and the change counter diverge the moment anything
    updates: seeding from insertions replayed a stale window (e50..e249) that
    did not contain e0, the event that had just changed, so a reloaded page
    could open on the middle of a run and never reach its end.
    """
    client_socket, worker_socket = pair

    def worker() -> None:
        _send_frame(worker_socket, _hello())
        _recv_frame(worker_socket)
        _send_frame(
            worker_socket,
            _bootstrap("events", [{"id": f"e{index}"} for index in range(300)]),
        )
        for _ in range(50):
            _send_frame(
                worker_socket,
                _delta(
                    "events",
                    [
                        {
                            "op": "upsert",
                            "item": {"id": "e0", "type": "tool", "data": {"status": "running"}},
                        }
                    ],
                ),
            )
        threading.Event().wait(1.5)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    client = _start_client(client_socket)
    try:
        _wait_for(lambda: client.snapshot().event_cursor == 350)
        snapshot = client.snapshot()
        page, _ = client.event_page(max(0, snapshot.event_cursor - 200))
        # e0 changed most recently, so it is the newest item of the first page.
        assert page[-1]["id"] == "e0"
    finally:
        client.close()


def test_event_history_walks_a_deep_run_backwards(
    pair: tuple[socket.socket, socket.socket],
) -> None:
    """A deep run is readable from its start, not just its tail.

    The stream seeds only the last 200 changes. event_history(before) returns
    the window just before the reader's oldest loaded event plus the run total,
    until it reports that nothing older exists.
    """
    client_socket, worker_socket = pair

    def worker() -> None:
        _send_frame(worker_socket, _hello())
        _recv_frame(worker_socket)
        _send_frame(
            worker_socket,
            _bootstrap("events", [{"id": f"e{index}"} for index in range(600)]),
        )
        threading.Event().wait(1.5)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    client = _start_client(client_socket)
    try:
        _wait_for(lambda: client.event_total() == 600)
        head, _ = client.event_page(max(0, client.snapshot().event_cursor - 200))
        assert len(head) == 200
        loaded = {event["id"] for event in head}
        before = min(event["seq"] for event in head)
        pages = 0
        while before:
            events, before, total = client.event_history(before)
            assert total == 600
            seqs = [event["seq"] for event in events]
            assert seqs == sorted(seqs)  # oldest first, ready to prepend
            loaded.update(event["id"] for event in events)
            pages += 1
        assert pages == 3  # 401..600, 201..400, 1..200, then an empty page
        assert loaded == {f"e{index}" for index in range(600)}
    finally:
        client.close()


def test_event_history_filters_by_agent(
    pair: tuple[socket.socket, socket.socket],
) -> None:
    """agent= narrows the page so an early agent's transcript is reachable.

    The run page filters the loaded tail client side; an agent that finished
    outside the tail showed the empty placeholder. The filtered walk fetches
    just that agent's window.
    """
    client_socket, worker_socket = pair

    def worker() -> None:
        _send_frame(worker_socket, _hello())
        _recv_frame(worker_socket)
        _send_frame(
            worker_socket,
            _bootstrap(
                "events",
                [
                    {"id": f"root{index}", "agent_id": "root"}
                    for index in range(50)
                ]
                + [
                    {"id": f"auth{index}", "agent_id": "auth"}
                    for index in range(5)
                ],
            ),
        )
        threading.Event().wait(1.5)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    client = _start_client(client_socket)
    try:
        _wait_for(lambda: client.event_total() == 55)
        events, before, total = client.event_history(1 << 62, agent="auth")
        assert total == 55
        assert len(events) == 5
        assert all(event["agent_id"] == "auth" for event in events)
        # The cursor continues before the oldest auth event; one more page
        # is empty and reports exhaustion.
        assert before == 51
        rest, exhausted, _ = client.event_history(before, agent="auth")
        assert rest == [] and exhausted == 0
        # The unfiltered walk still sees everything.
        everything, _, _ = client.event_history(1 << 62)
        assert len(everything) == 55
    finally:
        client.close()
